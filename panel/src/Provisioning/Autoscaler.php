<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Autoscaling across PHP servers (control plane, once a minute).
 *
 * A site with autoscaling on grows onto servers in the shared pool when it is
 * busy and shrinks back when it is quiet:
 *
 *  - scale out when, over the last 3 minutes, the average per server is above
 *    the requests-per-minute or CPU threshold (or p95 response time, if set),
 *    up to the site's maximum. The least-loaded eligible pool server is added
 *    the safe way (Clusters::addPlacement): installed, environment and
 *    services applied, databases opened, live commit deployed, and only then
 *    put into rotation;
 *  - scale in when, over the last 15 minutes, the remaining servers would
 *    still be under half the thresholds. Only servers the autoscaler added are
 *    removed, newest first, drained before anything is deleted;
 *  - one change at a time per site, then a cooldown.
 *
 * Every server is a full copy (git release), so sites must use git deploys;
 * see docs/STORAGE.md for files written at runtime.
 */
final class Autoscaler
{
    public const OUT_WINDOW = 3;   // minutes
    public const IN_WINDOW = 15;   // minutes

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
        private readonly ?\ManageHost\Cloudflare\Client $cf = null,
    ) {
    }

    public function run(?int $now = null): void
    {
        $now ??= time();
        foreach ($this->db->all("SELECT * FROM sites WHERE autoscale_enabled = 1 AND status = 'active'") as $site) {
            try {
                $this->evaluateSite($site, $now);
            } catch (\Throwable $e) {
                $this->status((int) $site['id'], 'Error: ' . $e->getMessage());
                fwrite(STDERR, "autoscale {$site['domain']}: {$e->getMessage()}\n");
            }
        }
    }

    /** @param array<string, mixed> $site */
    public function evaluateSite(array $site, int $now): ?string
    {
        $siteId = (int) $site['id'];
        $placements = (new Placements($this->db))->forSite($siteId, true);
        if (array_filter($placements, static fn ($p) => $p['status'] !== 'active' || $p['rotation_hold'] === 'joining')) {
            return $this->status($siteId, 'A server is being added or removed');
        }
        if (array_filter($placements, static fn ($p) => $p['rotation_hold'] === 'patching')) {
            return $this->status($siteId, 'Waiting for patching to finish');
        }
        if (!$site['current_release']) {
            return $this->status($siteId, 'Autoscaling needs git deployments: deploy the site once');
        }
        if ($this->db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type IN ('site.placement_add','site.placement_ready','site.placement_remove','site.deploy','release.build','release.activate') AND status IN ('queued','running') LIMIT 1", [$siteId])) {
            return $this->status($siteId, 'Waiting for a deployment or server change to finish');
        }

        $servers = count($placements);
        $out = $this->load($siteId, $now, self::OUT_WINDOW);
        $in = $this->load($siteId, $now, self::IN_WINDOW);
        $decision = self::decide($site, $servers, (int) count(array_filter($placements, static fn ($p) => (int) $p['autoscaled'] === 1)), $out, $in, $now);
        $this->status($siteId, $decision['reason']);

        if ($decision['action'] === 'out') {
            $target = $this->pickServer($site, array_map('intval', array_column($placements, 'server_id')));
            if ($target === null) {
                if (\ManageHost\Cloud\CloudNodes::enabled() && \ManageHost\Core\Config::get('katapult.auto_provision', true)) {
                    $why = null;
                    $how = null;
                    $new = (new \ManageHost\Cloud\CloudNodes($this->db, $this->jobs, $this->system))->request(null, "Requested by autoscaling for {$site['domain']}", $why, $how);
                    if ($new !== null) {
                        $this->event($siteId, 'blocked', null, $servers, $decision['reason'] . ($how === 'started' ? ' – no pool server has room: starting a stopped one at Katapult' : ' – no pool server has room: creating one at Katapult'));
                        return $this->status($siteId, $how === 'started' ? 'Busy: starting a stopped pool server at Katapult (usually 3–8 minutes, with updates)' : 'Busy: creating a new pool server at Katapult (usually 5–10 minutes)');
                    }
                    return $this->status($siteId, "Busy, but no pool server has room and no new one can be created yet: {$why}");
                }
                $this->event($siteId, 'blocked', null, $servers, $decision['reason'] . ' – but no pool server has room');
                return $this->status($siteId, 'Busy, but no pool server has room to take it');
            }
            (new Clusters($this->db, $this->jobs, $this->system, $this->cf))->addPlacement($siteId, $target, null);
            $this->db->update('site_placements', ['autoscaled' => 1], 'site_id = ? AND server_id = ?', [$siteId, $target]);
            $this->db->update('sites', ['autoscaled_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$siteId]);
            $this->event($siteId, 'scale_out', $target, $servers + 1, $decision['reason']);
            return 'out';
        }
        if ($decision['action'] === 'in') {
            $victim = $this->db->first("SELECT server_id FROM site_placements WHERE site_id = ? AND autoscaled = 1 AND status = 'active' ORDER BY id DESC LIMIT 1", [$siteId]);
            if ($victim === null) {
                return null;
            }
            (new Clusters($this->db, $this->jobs, $this->system, $this->cf))->removePlacement($siteId, (int) $victim['server_id'], null);
            $this->db->update('sites', ['autoscaled_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$siteId]);
            $this->event($siteId, 'scale_in', (int) $victim['server_id'], $servers - 1, $decision['reason']);
            return 'in';
        }
        return null;
    }

    /**
     * Per-server averages over the last $minutes complete minutes.
     * @return array{rpm: float, cpu: float, p95: int, minutes: int}
     */
    public function load(int $siteId, int $now, int $minutes): array
    {
        $end = gmdate('Y-m-d H:i:00', $now);              // the current minute is still filling up
        $start = gmdate('Y-m-d H:i:00', $now - $minutes * 60);
        $row = $this->db->first(
            'SELECT COUNT(DISTINCT minute) AS minutes, COUNT(DISTINCT server_id) AS servers,
                    COALESCE(SUM(requests), 0) AS requests, COALESCE(AVG(cpu_pct), 0) AS cpu, COALESCE(MAX(p95_ms), 0) AS p95
               FROM site_metrics WHERE site_id = ? AND minute >= ? AND minute < ?',
            [$siteId, $start, $end],
        );
        $mins = max(1, (int) $row['minutes']);
        $srv = max(1, (int) $row['servers']);
        return ['rpm' => (int) $row['requests'] / $mins / $srv, 'cpu' => (float) $row['cpu'], 'p95' => (int) $row['p95'], 'minutes' => (int) $row['minutes']];
    }

    /**
     * Pure decision, unit-tested.
     * @param array<string, mixed> $site
     * @param array{rpm: float, cpu: float, p95: int, minutes: int} $out short window
     * @param array{rpm: float, cpu: float, p95: int, minutes: int} $in long window
     * @return array{action: string, reason: string}
     */
    public static function decide(array $site, int $servers, int $autoscaled, array $out, array $in, int $now): array
    {
        $rpm = max(1, (int) $site['autoscale_rpm']);
        $cpu = max(1, (int) $site['autoscale_cpu']);
        $p95 = (int) $site['autoscale_p95_ms'];
        $min = max(1, (int) $site['autoscale_min']);
        $max = max($min, (int) $site['autoscale_max']);
        $summary = sprintf('%d server(s); per server %s req/min, CPU %d%%%s', $servers, number_format($out['rpm']), (int) round($out['cpu']), $p95 > 0 ? ", p95 {$out['p95']} ms" : '');

        if ($site['autoscaled_at'] !== null && $now - (int) strtotime($site['autoscaled_at'] . ' UTC') < (int) $site['autoscale_cooldown']) {
            return ['action' => 'none', 'reason' => "{$summary} – cooling down after the last change"];
        }
        $busy = [];
        if ($out['minutes'] >= self::OUT_WINDOW - 1) {
            if ($out['rpm'] > $rpm) {
                $busy[] = 'requests ' . number_format($out['rpm']) . '/min per server > ' . number_format($rpm);
            }
            if ($out['cpu'] > $cpu) {
                $busy[] = 'CPU ' . (int) round($out['cpu']) . "% per server > {$cpu}%";
            }
            if ($p95 > 0 && $out['p95'] > $p95) {
                $busy[] = "p95 {$out['p95']} ms > {$p95} ms";
            }
        }
        if ($busy && $servers < $max) {
            return ['action' => 'out', 'reason' => 'Busy: ' . implode(', ', $busy)];
        }
        if ($busy) {
            return ['action' => 'none', 'reason' => "Busy, but already at the maximum of {$max} server(s): " . implode(', ', $busy)];
        }
        if ($servers < $min) {
            return ['action' => 'out', 'reason' => "Below the minimum of {$min} server(s)"];
        }
        // Would the remaining servers stay comfortably under the thresholds?
        if ($autoscaled > 0 && $servers > $min && $in['minutes'] >= self::IN_WINDOW - 2) {
            $f = $servers / ($servers - 1);
            $quiet = $in['rpm'] * $f < $rpm * 0.5 && $in['cpu'] * $f < $cpu * 0.5 && ($p95 === 0 || $in['p95'] < $p95 * 0.7);
            if ($quiet) {
                return ['action' => 'in', 'reason' => sprintf('Quiet for %d minutes: %s req/min, CPU %d%% per server', self::IN_WINDOW, number_format($in['rpm']), (int) round($in['cpu']))];
            }
        }
        return ['action' => 'none', 'reason' => $summary];
    }

    /**
     * The pool server to grow onto: active, approved, not already serving the
     * site, shared or dedicated to the site's owner, recently heard from, with
     * headroom; lowest load first.
     * @param list<int> $exclude
     */
    public function pickServer(array $site, array $exclude): ?int
    {
        $candidates = $this->db->all(
            "SELECT s.*, (SELECT COUNT(*) FROM site_placements p WHERE p.server_id = s.id) AS sites
               FROM servers s
              WHERE s.autoscale_pool = 1 AND s.status = 'active' AND s.public_key IS NOT NULL
                AND (s.user_id IS NULL OR s.user_id = ?) AND s.last_seen_at > UTC_TIMESTAMP() - INTERVAL 2 MINUTE
                AND (? = 'local' OR (s.shared_storage_path IS NOT NULL AND s.shared_storage_ok = 1))",
            [$site['user_id'], $site['shared_storage'] ?? 'local'],
        );
        return self::choose($candidates, $exclude);
    }

    /**
     * Pure choice, unit-tested.
     * @param list<array<string, mixed>> $candidates
     * @param list<int> $exclude
     */
    public static function choose(array $candidates, array $exclude): ?int
    {
        $best = null;
        $bestScore = PHP_FLOAT_MAX;
        foreach ($candidates as $s) {
            if (in_array((int) $s['id'], $exclude, true)) {
                continue;
            }
            $loadRatio = (float) $s['load1'] / max(1, (int) $s['cpu_count']);
            $memRatio = (int) $s['mem_total_mb'] > 0 ? (int) $s['mem_used_mb'] / (int) $s['mem_total_mb'] : 0.0;
            $diskRatio = (float) $s['disk_total_gb'] > 0 ? (float) $s['disk_used_gb'] / (float) $s['disk_total_gb'] : 0.0;
            if ($loadRatio > 0.8 || $memRatio > 0.85 || $diskRatio > 0.9) {
                continue; // no headroom
            }
            $score = $loadRatio + $memRatio + 0.01 * (int) ($s['sites'] ?? 0);
            if ($score < $bestScore) {
                $bestScore = $score;
                $best = (int) $s['id'];
            }
        }
        return $best;
    }

    private function status(int $siteId, string $message): string
    {
        $this->db->update('sites', ['autoscale_status' => mb_substr($message, 0, 255)], 'id = ?', [$siteId]);
        return $message;
    }

    private function event(int $siteId, string $action, ?int $serverId, int $servers, string $reason): void
    {
        $this->db->insert('autoscale_events', [
            'site_id' => $siteId, 'action' => $action, 'server_id' => $serverId, 'servers' => max(0, $servers),
            'reason' => mb_substr($reason, 0, 500), 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->system->log("autoscale site {$siteId}: {$action} – {$reason}");
    }
}
