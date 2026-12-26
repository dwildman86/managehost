<?php
declare(strict_types=1);

namespace ManageHost\Reports;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * The heads-up display for administrators: the whole platform on one
 * screen, for a wall screen or a second monitor. The page asks for this
 * snapshot every 15 seconds. Every part is read on its own, so one table
 * that is missing or slow never blanks the rest.
 */
final class Hud
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @return array<string, mixed> */
    public function snapshot(?int $now = null): array
    {
        $now ??= time();
        $parts = [
            'alerts' => fn () => $this->alerts($now),
            'attack' => fn () => $this->underAttack($now),
            'servers' => fn () => $this->servers($now),
            'traffic' => fn () => $this->traffic($now),
            'clusters' => fn () => $this->clusters(),
            'backups' => fn () => $this->backups($now),
            'work' => fn () => $this->work($now),
            'security' => fn () => $this->security($now),
            'platform' => fn () => $this->platform($now),
            'business' => fn () => $this->business(),
        ];
        $out = ['now' => $now, 'version' => MH_VERSION];
        foreach ($parts as $name => $read) {
            try {
                $out[$name] = $read();
            } catch (\Throwable $e) {
                $out[$name] = null;
                error_log("hud {$name}: " . $e->getMessage());
            }
        }
        $out['status'] = self::status($out);
        return $out;
    }

    /**
     * One word for the whole platform: ok, warning or critical, and why.
     * @param array<string, mixed> $s
     * @return array{level: string, headline: string}
     */
    public static function status(array $s): array
    {
        $critical = (int) ($s['alerts']['critical'] ?? 0);
        $warning = (int) ($s['alerts']['warning'] ?? 0);
        $attacks = count((array) ($s['attack'] ?? []));
        $down = count(array_filter((array) ($s['servers'] ?? []), static fn ($v) => in_array($v['state'], ['offline', 'isolated'], true)));
        if ($critical > 0 || $down > 0) {
            $bits = array_filter([
                $critical ? "{$critical} critical alert" . ($critical === 1 ? '' : 's') : null,
                $down ? "{$down} server" . ($down === 1 ? '' : 's') . ' down' : null,
                $attacks ? "{$attacks} under attack" : null,
            ]);
            return ['level' => 'critical', 'headline' => ucfirst(implode(' · ', $bits))];
        }
        if ($attacks > 0) {
            return ['level' => 'critical', 'headline' => $attacks === 1 ? (string) $s['attack'][0]['zone'] . ' is under attack' : "{$attacks} sites under attack"];
        }
        if ($warning > 0) {
            return ['level' => 'warning', 'headline' => "{$warning} warning" . ($warning === 1 ? '' : 's') . ' open'];
        }
        return ['level' => 'ok', 'headline' => 'All systems normal'];
    }

    /** @return array{critical: int, warning: int, info: int, list: list<array<string, mixed>>} */
    private function alerts(int $now): array
    {
        $rows = $this->db->all(
            "SELECT id, severity, subject, url, opened_at FROM alerts WHERE status = 'open'
              ORDER BY FIELD(severity, 'critical', 'warning', 'info'), opened_at DESC LIMIT 200",
        );
        $count = array_count_values(array_column($rows, 'severity'));
        return [
            'critical' => (int) ($count['critical'] ?? 0),
            'warning' => (int) ($count['warning'] ?? 0),
            'info' => (int) ($count['info'] ?? 0),
            'list' => array_map(static fn ($r) => [
                'severity' => (string) $r['severity'], 'subject' => (string) $r['subject'],
                'url' => (string) ($r['url'] ?: '/alerts'), 'age' => max(0, $now - (int) strtotime($r['opened_at'] . ' UTC')),
            ], array_slice($rows, 0, 8)),
        ];
    }

    /** Zones in Under Attack mode now. @return list<array<string, mixed>> */
    private function underAttack(int $now): array
    {
        return array_map(static fn ($z) => [
            'zone' => (string) $z['name'], 'id' => (int) $z['id'],
            'for' => max(0, $now - (int) strtotime($z['attack_mode_since'] . ' UTC')),
            'reason' => (string) ($z['attack_mode_reason'] ?? ''),
        ], $this->db->all("SELECT id, name, attack_mode_since, attack_mode_reason FROM zones WHERE attack_mode_since IS NOT NULL ORDER BY attack_mode_since"));
    }

    /** @return list<array<string, mixed>> */
    private function servers(int $now): array
    {
        $rows = $this->db->all("SELECT * FROM servers WHERE status <> 'retired' ORDER BY FIELD(role, 'control') DESC, name LIMIT 60");
        $spark = [];
        foreach ($this->db->all(
            'SELECT server_id, minute, cpu_pct FROM server_metrics WHERE minute >= ? ORDER BY minute',
            [gmdate('Y-m-d H:i:00', $now - 3600)],
        ) as $m) {
            $spark[(int) $m['server_id']][] = round((float) $m['cpu_pct'], 1);
        }
        $out = [];
        foreach ($rows as $s) {
            $seen = $s['last_seen_at'] ? $now - (int) strtotime($s['last_seen_at'] . ' UTC') : null;
            $state = match (true) {
                $s['isolated_at'] !== null => 'isolated',
                $s['status'] === 'offline' || ($s['status'] === 'active' && $seen !== null && $seen > 300) => 'offline',
                $s['status'] === 'active' && (int) $s['db_fenced'] === 0 && ($s['db_healthy'] === null || (int) $s['db_healthy'] === 1) => 'ok',
                $s['status'] === 'active' => 'degraded',
                default => (string) $s['status'],   // provisioning, stopped…
            };
            $pct = static fn ($used, $total) => (float) $total > 0 ? (int) round(100 * (float) $used / (float) $total) : null;
            $out[] = [
                'id' => (int) $s['id'], 'name' => (string) $s['name'],
                'role' => (string) ($s['kind'] ?? '') === 'email' ? 'email' : ((string) $s['role'] === 'control' ? 'control' : ((int) $s['shared_host'] ? 'shared' : 'node')),
                'state' => $state,
                'load' => $s['load1'] !== null && (int) $s['cpu_count'] > 0 ? (int) round(100 * (float) $s['load1'] / (int) $s['cpu_count']) : null,
                'mem' => $pct($s['mem_used_mb'], $s['mem_total_mb']),
                'disk' => $pct($s['disk_used_gb'], $s['disk_total_gb']),
                'seen' => $seen,
                'db' => $s['db_cluster_id'] && $s['db_role'] ? ['role' => (string) $s['db_role'], 'lag' => $s['db_lag_seconds'] !== null ? (int) $s['db_lag_seconds'] : null] : null,
                'updates' => (int) $s['security_updates'],
                'reboot' => (bool) $s['reboot_required'],
                'cpu' => array_slice($spark[(int) $s['id']] ?? [], -60),
            ];
        }
        return $out;
    }

    /** Requests and errors per minute across every site, the last hour. @return array<string, mixed> */
    private function traffic(int $now): array
    {
        $from = gmdate('Y-m-d H:i:00', $now - 3600);
        $by = [];
        foreach ($this->db->all(
            'SELECT minute, SUM(requests) AS req, SUM(s5xx) AS err, SUM(waf_blocked) AS blocked, MAX(p95_ms) AS p95
               FROM site_metrics WHERE minute >= ? GROUP BY minute ORDER BY minute',
            [$from],
        ) as $r) {
            $by[(string) $r['minute']] = $r;
        }
        $req = $err = $blk = [];
        $p95 = 0;
        // To the last minute whose figures have surely arrived: servers send them a minute late.
        for ($t = (int) (floor(($now - 3600) / 60) * 60); $t <= $now - 120; $t += 60) {
            $r = $by[gmdate('Y-m-d H:i:00', $t)] ?? null;
            $req[] = (int) ($r['req'] ?? 0);
            $err[] = (int) ($r['err'] ?? 0);
            $blk[] = (int) ($r['blocked'] ?? 0);
            $p95 = max($p95, (int) ($r['p95'] ?? 0));
        }
        $total = array_sum($req);
        // Sites whose errors are high in the last 15 minutes.
        $struggling = array_map(static fn ($r) => ['site' => (string) $r['domain'], 'id' => (int) $r['site_id'], 'rate' => round(100 * (int) $r['err'] / max(1, (int) $r['req']), 1)], $this->db->all(
            "SELECT m.site_id, s.domain, SUM(m.requests) AS req, SUM(m.s5xx) AS err FROM site_metrics m JOIN sites s ON s.id = m.site_id
              WHERE m.minute >= ? GROUP BY m.site_id, s.domain HAVING req >= 50 AND err / req >= 0.05 ORDER BY err / req DESC LIMIT 5",
            [gmdate('Y-m-d H:i:00', $now - 900)],
        ));
        return [
            'requests' => $req, 'errors' => $err, 'blocked' => $blk,
            'total' => $total, 'per_minute' => count($req) ? (int) round($total / count($req)) : 0,
            'error_rate' => $total > 0 ? round(100 * array_sum($err) / $total, 2) : 0.0,
            'p95' => $p95,
            'sites' => (int) $this->db->scalar("SELECT COUNT(*) FROM sites WHERE status = 'active'"),
            'struggling' => $struggling,
        ];
    }

    /** @return list<array<string, mixed>> */
    private function clusters(): array
    {
        $out = [];
        foreach ($this->db->all('SELECT id, name, status, status_message, last_failover_at FROM db_clusters ORDER BY name') as $c) {
            $members = $this->db->all('SELECT name, db_role, db_healthy, db_lag_seconds FROM servers WHERE db_cluster_id = ? ORDER BY FIELD(db_role, \'primary\') DESC, name', [$c['id']]);
            $out[] = [
                'name' => (string) $c['name'], 'status' => (string) $c['status'], 'message' => (string) ($c['status_message'] ?? ''),
                'lag' => max(array_merge([0], array_map(static fn ($m) => (int) $m['db_lag_seconds'], $members))),
                'members' => array_map(static fn ($m) => ['name' => (string) $m['name'], 'role' => (string) $m['db_role'], 'ok' => $m['db_healthy'] === null || (int) $m['db_healthy'] === 1], $members),
            ];
        }
        return $out;
    }

    /** @return array<string, mixed> */
    private function backups(int $now): array
    {
        $day = gmdate('Y-m-d H:i:s', $now - 86400);
        $r = $this->db->first(
            "SELECT COALESCE(SUM(status = 'done'), 0) AS ok, COALESCE(SUM(status = 'failed'), 0) AS failed, COALESCE(SUM(status IN ('queued','running')), 0) AS running
               FROM backups WHERE started_at >= ?",
            [$day],
        ) ?? [];
        $last = $this->db->scalar("SELECT MAX(finished_at) FROM backups WHERE status = 'done'");
        $late = 0;
        try {
            $late = \ManageHost\Backup\Offsite::enabled() ? count(\ManageHost\Backup\Offsite::late($this->db, $now)) : 0;
        } catch (\Throwable) {
        }
        return [
            'ok' => (int) ($r['ok'] ?? 0), 'failed' => (int) ($r['failed'] ?? 0), 'running' => (int) ($r['running'] ?? 0),
            'last' => $last !== null ? $now - (int) strtotime($last . ' UTC') : null,
            'offsite' => \ManageHost\Backup\Offsite::enabled(), 'offsite_late' => $late,
        ];
    }

    /** Jobs and deployments. @return array<string, mixed> */
    private function work(int $now): array
    {
        $quiet = "'site.log_tail','autoscale.evaluate'";
        $deploys = array_map(static fn ($d) => [
            'site' => (string) $d['domain'], 'status' => (string) $d['status'], 'guard' => (string) ($d['guard_status'] ?? ''),
            'ago' => max(0, $now - (int) strtotime(($d['finished_at'] ?? $d['started_at']) . ' UTC')),
            'commit' => mb_substr((string) ($d['commit_message'] ?? ''), 0, 60),
        ], $this->db->all(
            'SELECT d.status, d.guard_status, d.started_at, d.finished_at, d.commit_message, s.domain FROM deployments d JOIN sites s ON s.id = d.site_id
              WHERE d.started_at >= ? ORDER BY d.id DESC LIMIT 5',
            [gmdate('Y-m-d H:i:s', $now - 86400)],
        ));
        return [
            'running' => (int) $this->db->scalar("SELECT COUNT(*) FROM jobs WHERE status = 'running' AND type NOT IN ({$quiet})"),
            'queued' => (int) $this->db->scalar("SELECT COUNT(*) FROM jobs WHERE status = 'queued' AND type NOT IN ({$quiet})"),
            'failed' => (int) $this->db->scalar("SELECT COUNT(*) FROM jobs WHERE status = 'failed' AND type NOT IN ({$quiet}) AND finished_at >= ?", [gmdate('Y-m-d H:i:s', $now - 86400)]),
            'deploys' => (int) $this->db->scalar('SELECT COUNT(*) FROM deployments WHERE started_at >= ?', [gmdate('Y-m-d H:i:s', $now - 86400)]),
            'recent' => $deploys,
        ];
    }

    /** @return array<string, mixed> */
    private function security(int $now): array
    {
        $day = gmdate('Y-m-d H:i:s', $now - 86400);
        $events = $this->db->first(
            "SELECT COALESCE(SUM(severity = 'critical'), 0) AS critical, COUNT(*) AS total FROM security_events WHERE occurred_at >= ?",
            [$day],
        ) ?? [];
        $cis = null;
        try {
            $cis = $this->db->scalar(
                "SELECT ROUND(AVG(h.score), 1) FROM cis_scan_hosts h JOIN (SELECT server_id, MAX(scan_id) AS scan_id FROM cis_scan_hosts WHERE status = 'done' GROUP BY server_id) l
                   ON l.server_id = h.server_id AND l.scan_id = h.scan_id",
            );
        } catch (\PDOException) {
        }
        $vuln = $this->db->first("SELECT critical, high, finished_at FROM vuln_scans WHERE status = 'done' ORDER BY id DESC LIMIT 1");
        return [
            'waf' => (int) $this->db->scalar("SELECT COUNT(*) FROM waf_events WHERE action = 'blocked' AND occurred_at >= ?", [$day]),
            'bans' => (int) $this->db->scalar('SELECT COUNT(*) FROM blocked_ips WHERE created_at >= ?', [$day]),
            'events' => (int) ($events['total'] ?? 0), 'events_critical' => (int) ($events['critical'] ?? 0),
            'cis' => $cis !== null ? (float) $cis : null,
            'vulns' => $vuln ? ['critical' => (int) $vuln['critical'], 'high' => (int) $vuln['high']] : null,
            'updates' => (int) $this->db->scalar("SELECT COALESCE(SUM(security_updates), 0) FROM servers WHERE status = 'active'"),
        ];
    }

    /** Is the platform watching itself? @return array<string, mixed> */
    private function platform(int $now): array
    {
        $alive = \ManageHost\Alerts\Alerts::aliveFile();
        clearstatcache(true, $alive);
        $dead = \ManageHost\Alerts\Deadman::state($this->db);
        $email = $this->db->first("SELECT status, sent_at FROM alert_deliveries WHERE channel = 'email' ORDER BY id DESC LIMIT 1");
        $devices = 0;
        try {
            $devices = (int) $this->db->scalar("SELECT COUNT(*) FROM push_subscriptions s JOIN users u ON u.id = s.user_id WHERE u.role = 'admin' AND u.is_active = 1");
        } catch (\PDOException) {
        }
        return [
            'worker' => is_file($alive) ? $now - (int) filemtime($alive) : null,
            'deadman' => $dead === null ? null : (bool) ($dead['ok'] ?? false),
            'email' => $email ? (string) $email['status'] : null,
            'devices' => $devices,
            'zone' => (string) Config::get('app.timezone', 'UTC'),
        ];
    }

    /** @return array<string, int> */
    private function business(): array
    {
        $r = $this->db->first(
            "SELECT COUNT(*) AS customers, COALESCE(SUM(billing_status IN ('past_due','unpaid')), 0) AS past_due
               FROM users WHERE role = 'customer' AND is_active = 1",
        ) ?? [];
        return ['customers' => (int) ($r['customers'] ?? 0), 'past_due' => (int) ($r['past_due'] ?? 0)];
    }
}
