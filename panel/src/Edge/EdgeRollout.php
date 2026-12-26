<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/**
 * Moving sites from Cloudflare onto the WILDYE firewall, one at a time.
 *
 * Each site in the queue, in turn:
 *  1. is checked through Cloudflare first (a site already failing isn't moved);
 *  2. switches to the WILDYE firewall in monitor mode: the edge logs what it
 *     would have stopped and lets everything through;
 *  3. is fetched through every edge server every few minutes for the monitor
 *     period. Failures in a row put it straight back on Cloudflare;
 *  4. is then ready: an administrator looks at what the edge would have
 *     stopped, adds allow rules if needed and promotes it to normal (blocking).
 *
 * Only one site is switching or being watched at a time, and none starts while
 * any other site's switch is under way. The zone's DNS stays at Cloudflare
 * throughout, so going back is a record change.
 */
final class EdgeRollout
{
    public const ACTIVE = ['switching', 'monitoring'];
    public const OPEN = ['queued', 'switching', 'monitoring', 'ready'];

    /** @var (\Closure(string $domain, string $ip): array{int, string})|null tests: fetch https://domain/ at ip; [status, error] */
    public static ?\Closure $probe = null;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    /** @return array{monitor_hours: int, check_minutes: int, fail_after: int, auto_promote: bool} */
    public static function settings(): array
    {
        $c = EdgeNodes::config();
        return [
            'monitor_hours' => max(1, (int) ($c['rollout_monitor_hours'] ?? 48)),
            'check_minutes' => max(1, (int) ($c['rollout_check_minutes'] ?? 5)),
            'fail_after' => max(1, (int) ($c['rollout_fail_after'] ?? 3)),
            'auto_promote' => (bool) ($c['rollout_auto_promote'] ?? false),
        ];
    }

    /** Why a site can't join the roll-out, or null. @param array<string, mixed> $site */
    public function ineligible(array $site): ?string
    {
        if ($this->db->scalar('SELECT 1 FROM edge_rollouts WHERE site_id = ? AND status IN (' . self::in(self::OPEN) . ') LIMIT 1', [$site['id']])) {
            return 'it is in the roll-out already';
        }
        if ($site['status'] !== 'active') {
            return 'it isn\'t active';
        }
        if (($site['dns_state'] ?? 'live') !== 'live') {
            return 'it isn\'t live yet';
        }
        if ($site['edge'] !== 'cloudflare' || $site['edge_target'] !== null) {
            return $site['edge_target'] !== null ? 'it is switching already' : 'it is already on ' . EdgeSwitch::label((string) $site['edge']);
        }
        if ($why = EdgeConfig::unsupported($site, 'wildye', $this->db)) {
            return $why;
        }
        if (!$site['zone_id']) {
            return 'it has no DNS zone';
        }
        $zone = $this->db->first('SELECT dns_provider, dns_target FROM zones WHERE id = ?', [$site['zone_id']]);
        if ($zone !== null && ($zone['dns_provider'] !== 'cloudflare' || $zone['dns_target'] !== null)) {
            return 'its zone\'s DNS isn\'t at Cloudflare';
        }
        return null;
    }

    /** @param list<int> $siteIds @return int how many were added */
    public function queue(array $siteIds, ?int $actor): int
    {
        $added = 0;
        $errors = [];
        $position = (int) $this->db->scalar('SELECT COALESCE(MAX(position), 0) FROM edge_rollouts');
        foreach (array_unique(array_map('intval', $siteIds)) as $id) {
            $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$id]);
            if ($site === null) {
                continue;
            }
            if ($why = $this->ineligible($site)) {
                $errors[] = "{$site['domain']}: {$why}";
                continue;
            }
            $this->db->insert('edge_rollouts', ['site_id' => $id, 'status' => 'queued', 'position' => ++$position, 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s')]);
            $added++;
        }
        if ($added === 0) {
            throw new ValidationException(['sites' => $errors !== [] ? implode('; ', array_slice($errors, 0, 5)) : 'Choose at least one site.']);
        }
        return $added;
    }

    public function pause(bool $paused): void
    {
        (new EdgeNodes($this->db))->settings();
        $this->db->update('edge_settings', ['rollout_paused' => $paused ? 1 : 0], 'id = 1');
    }

    public function paused(): bool
    {
        return (bool) $this->db->scalar('SELECT rollout_paused FROM edge_settings WHERE id = 1');
    }

    /** Take a queued site out, or stop watching one: it stays where it is now. */
    public function remove(int $rolloutId): void
    {
        $r = $this->load($rolloutId);
        if (!in_array($r['status'], ['queued', 'ready'], true)) {
            throw new ValidationException(['rollout' => $r['status'] === 'monitoring' ? 'It is being watched: roll it back, or wait until it is ready.' : 'That can\'t be removed now.']);
        }
        $this->finish($r, 'cancelled', $r['status'] === 'ready' ? 'Left on the WILDYE firewall in monitor mode (taken out of the roll-out).' : 'Taken out of the queue.');
    }

    /** An administrator's decision after looking at what the edge would have stopped. */
    public function promote(int $rolloutId, ?int $actor): void
    {
        $r = $this->load($rolloutId);
        if (!in_array($r['status'], ['monitoring', 'ready'], true)) {
            throw new ValidationException(['rollout' => 'Only a site on the edge in monitor mode can be promoted.']);
        }
        $this->db->update('sites', ['edge_mode' => 'normal'], 'id = ?', [$r['site_id']]);
        $this->finish($r, 'done', 'Promoted: the edge now blocks.' . ($actor === null ? ' (automatically, after a clean monitor period)' : ''));
        $this->system->log("roll-out: {$this->domain($r)} promoted to normal");
    }

    /** Back on Cloudflare, by an administrator or after failed checks. */
    public function rollback(int $rolloutId, string $why, ?int $actor): void
    {
        $r = $this->load($rolloutId);
        if (!in_array($r['status'], ['switching', 'monitoring', 'ready'], true)) {
            throw new ValidationException(['rollout' => 'Nothing to roll back.']);
        }
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$r['site_id']]);
        $switch = new EdgeSwitch($this->db, $this->jobs, $this->system);
        if ($site !== null) {
            if ($site['edge_target'] !== null) {
                $switch->cancel($site, $actor);
            } elseif ($site['edge'] !== 'cloudflare') {
                $switch->request($site, 'cloudflare', $actor);
            }
            $this->db->update('sites', ['edge_mode' => 'normal'], 'id = ?', [$site['id']]);
        }
        $this->finish($r, 'rolled_back', mb_substr("Back on Cloudflare: {$why}", 0, 500));
        $this->system->log("roll-out: {$this->domain($r)} rolled back: {$why}");
    }

    /**
     * Every minute on the control server.
     * @return list<string>
     */
    public function tick(?int $now = null): array
    {
        $now ??= time();
        $log = [];
        $set = self::settings();
        foreach ($this->db->all('SELECT * FROM edge_rollouts WHERE status IN (' . self::in(self::ACTIVE) . ') ORDER BY position') as $r) {
            $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$r['site_id']]);
            if ($site === null || $site['status'] === 'deleting') {
                $this->finish($r, 'cancelled', 'The site was deleted.');
                continue;
            }
            if ($r['status'] === 'switching') {
                if ($site['edge'] === 'wildye' && $site['edge_target'] === null) {
                    $this->db->update('edge_rollouts', ['status' => 'monitoring', 'monitor_until' => gmdate('Y-m-d H:i:s', $now + $set['monitor_hours'] * 3600), 'message' => 'On the WILDYE firewall in monitor mode: nothing is blocked yet'], 'id = ?', [$r['id']]);
                    $log[] = "{$site['domain']}: on the edge, watching for {$set['monitor_hours']}h";
                } elseif ($site['edge_target'] === null) {
                    $this->finish($r, 'failed', mb_substr('The switch stopped: ' . ($site['edge_message'] ?: 'cancelled'), 0, 500));
                    $this->db->update('sites', ['edge_mode' => 'normal'], 'id = ?', [$site['id']]);
                    $log[] = "{$site['domain']}: the switch stopped";
                }
                continue;
            }
            // Monitoring: fetch it through every edge server.
            if ($r['checked_at'] !== null && strtotime($r['checked_at'] . ' UTC') > $now - $set['check_minutes'] * 60 + 5) {
                continue;
            }
            if ($site['edge'] !== 'wildye' || $site['edge_target'] !== null) {
                $this->finish($r, 'cancelled', 'The site was moved off the edge by hand.');
                continue;
            }
            $failed = $this->check((string) $site['domain']);
            $streak = $failed === [] ? 0 : (int) $r['fail_streak'] + 1;
            $this->db->update('edge_rollouts', [
                'checked_at' => gmdate('Y-m-d H:i:s', $now), 'fail_streak' => $streak,
                'checks_ok' => (int) $r['checks_ok'] + ($failed === [] ? 1 : 0), 'checks_failed' => (int) $r['checks_failed'] + ($failed === [] ? 0 : 1),
                'last_check' => mb_substr($failed === [] ? 'Every edge server answered' : implode('; ', $failed), 0, 500),
            ], 'id = ?', [$r['id']]);
            if ($streak >= $set['fail_after']) {
                $this->rollback((int) $r['id'], implode('; ', $failed) . " ({$streak} checks in a row)", null);
                $log[] = "{$site['domain']}: rolled back to Cloudflare";
                continue;
            }
            if ($failed === [] && $r['monitor_until'] !== null && strtotime($r['monitor_until'] . ' UTC') <= $now) {
                if ($set['auto_promote'] && (int) $r['checks_failed'] === 0) {
                    $this->promote((int) $r['id'], null);
                    $log[] = "{$site['domain']}: promoted";
                } else {
                    $hits = (int) $this->db->scalar('SELECT COUNT(*) FROM edge_monitor WHERE site_id = ? AND occurred_at >= ?', [$site['id'], $r['started_at']]);
                    $this->db->update('edge_rollouts', ['status' => 'ready', 'message' => "Monitor period over: {$hits} request(s) would have been stopped. Look at them, then promote."], 'id = ?', [$r['id']]);
                    $log[] = "{$site['domain']}: ready to promote";
                }
            }
        }
        $started = $this->startNext($now);
        if ($started !== null) {
            $log[] = $started;
        }
        return $log;
    }

    /** The next queued site, when nothing else is moving. */
    private function startNext(int $now): ?string
    {
        if ($this->paused()
            || $this->db->scalar('SELECT 1 FROM edge_rollouts WHERE status IN (' . self::in(self::ACTIVE) . ') LIMIT 1')
            || $this->db->scalar('SELECT 1 FROM sites WHERE edge_target IS NOT NULL LIMIT 1')
            || (new EdgeNodes($this->db))->inService() === []) {
            return null;
        }
        $r = $this->db->first("SELECT * FROM edge_rollouts WHERE status = 'queued' ORDER BY position LIMIT 1");
        if ($r === null) {
            return null;
        }
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$r['site_id']]);
        // (id 0: this entry itself doesn't count as "in the roll-out already")
        if ($site === null || ($why = $this->ineligible(['id' => 0] + $site)) !== null) {
            $this->finish($r, 'failed', 'Not moved: ' . ($why ?? 'the site was deleted'));
            return null;
        }
        // Working now, through Cloudflare? A site that's already failing isn't moved.
        [$status, $error] = self::fetch((string) $site['domain'], null);
        if ($status === 0 || $status >= 500) {
            $this->finish($r, 'failed', mb_substr('Not moved: through Cloudflare it answers ' . ($status ? "HTTP {$status}" : $error) . '. Fix that first, then add it again.', 0, 500));
            return "{$site['domain']}: not moved, failing already";
        }
        $this->db->update('sites', ['edge_mode' => 'monitor'], 'id = ?', [$site['id']]);
        try {
            (new EdgeSwitch($this->db, $this->jobs, $this->system))->request($this->db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), 'wildye', $r['created_by'] !== null ? (int) $r['created_by'] : null);
        } catch (ValidationException $e) {
            $this->db->update('sites', ['edge_mode' => 'normal'], 'id = ?', [$site['id']]);
            $this->finish($r, 'failed', mb_substr('Not moved: ' . implode(' ', $e->errors), 0, 500));
            return "{$site['domain']}: not moved";
        }
        $this->db->update('edge_rollouts', ['status' => 'switching', 'started_at' => gmdate('Y-m-d H:i:s', $now), 'message' => 'Switching to the WILDYE firewall (monitor mode)'], 'id = ?', [$r['id']]);
        return "{$site['domain']}: switching to the edge in monitor mode";
    }

    /** @return list<string> what failed, per edge server */
    private function check(string $domain): array
    {
        $failed = [];
        foreach ((new EdgeNodes($this->db))->inService() as $node) {
            [$status, $error] = self::fetch($domain, (string) $node['ipv4']);
            // It answered through Cloudflare before the move, so no answer or a 5xx here is the edge's doing.
            if ($status === 0 || $status >= 500) {
                $failed[] = "{$node['name']}: " . ($status ? "HTTP {$status}" : $error);
            }
        }
        return $failed;
    }

    /**
     * https://domain/ at a given address (an edge server), or as public DNS has it.
     * @return array{int, string} [HTTP status (0: no answer), error]
     */
    public static function fetch(string $domain, ?string $ip): array
    {
        if (self::$probe !== null) {
            return (self::$probe)($domain, (string) $ip);
        }
        $ch = curl_init("https://{$domain}/");
        $got = 0;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_USERAGENT => 'ManageHost edge check', CURLOPT_HTTPHEADER => ['Accept: text/html'],
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$got): int {
                $got += strlen($chunk);
                return $got > 65536 ? 0 : strlen($chunk);
            },
        ] + ($ip !== null && $ip !== '' ? [CURLOPT_RESOLVE => ["{$domain}:443:{$ip}"]] : []));
        curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_errno($ch) === CURLE_WRITE_ERROR ? '' : curl_error($ch);
        curl_close($ch);
        return [$status, $status === 0 ? ($error ?: 'no answer') : ''];
    }

    /** The edge's "monitor: would have block: SQL injection" as "SQL injection (would block)". */
    public static function reason(string $reason): string
    {
        if (preg_match('/^monitor: would have (\w+): ?(.*)$/s', $reason, $m)) {
            $verb = match ($m[1]) { 'rate_limited' => 'would rate-limit', 'banned' => 'would refuse (banned)', default => 'would ' . $m[1] };
            return $m[2] !== '' ? "{$m[2]} ({$verb})" : ucfirst($verb);
        }
        return $reason;
    }

    /** @param array<string, mixed> $r */
    private function finish(array $r, string $status, string $message): void
    {
        $this->db->update('edge_rollouts', ['status' => $status, 'message' => $message, 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$r['id']]);
    }

    /** @return array<string, mixed> */
    private function load(int $id): array
    {
        return $this->db->first('SELECT * FROM edge_rollouts WHERE id = ?', [$id]) ?? throw new ValidationException(['rollout' => 'That roll-out entry no longer exists.']);
    }

    /** @param array<string, mixed> $r */
    private function domain(array $r): string
    {
        return (string) ($this->db->scalar('SELECT domain FROM sites WHERE id = ?', [$r['site_id']]) ?: "site #{$r['site_id']}");
    }

    /** @param list<string> $values */
    private static function in(array $values): string
    {
        return implode(',', array_map(static fn ($v) => "'{$v}'", $values));
    }
}
