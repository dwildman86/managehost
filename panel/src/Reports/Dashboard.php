<?php
declare(strict_types=1);

namespace ManageHost\Reports;

use ManageHost\Core\Database;

/**
 * The figures on the dashboard, for everything (admins) or for one
 * customer's sites and zones. Plain SQL that runs on MySQL and SQLite, with
 * dates worked out here, so the tests can use an in-memory database.
 */
final class Dashboard
{
    /** Edge actions that stop a request (as AttackStats counts them). */
    private const BLOCK_ACTIONS = "'block','drop','connection_close','force_connection_close','deny'";

    /** Jobs that run all the time and would drown out everything else. */
    public const QUIET_JOBS = ['site.log_tail', 'autoscale.evaluate'];

    /**
     * @param list<int>|null $siteIds the sites to count, or null for every site
     * @param list<int>|null $zoneIds the Cloudflare zones to count, or null for every zone
     */
    public function __construct(
        private readonly Database $db,
        private readonly ?array $siteIds,
        private readonly ?array $zoneIds,
        private readonly int $now,
    ) {
    }

    /** The last $n days, oldest first, as Y-m-d. @return list<string> */
    public function days(int $n = 7): array
    {
        $out = [];
        for ($i = $n - 1; $i >= 0; $i--) {
            $out[] = gmdate('Y-m-d', $this->now - $i * 86400);
        }
        return $out;
    }

    /**
     * Attacks stopped in the last 7 days, per day: blocked or unsolved
     * challenges at the edge, and blocks by the servers' firewall and probe monitor.
     * @return array{edge: int, firewall: int, total: int, daily: array<string, int>, previous: int}
     */
    public function attacks(): array
    {
        $days = $this->days(7);
        $from = $days[0] . ' 00:00:00';
        $prevFrom = gmdate('Y-m-d 00:00:00', strtotime($from . ' UTC') - 7 * 86400);
        $daily = array_fill_keys($days, 0);
        $edge = $firewall = 0;

        if ($this->zoneIds !== []) {
            [$zw, $zp] = $this->in('zone_id', $this->zoneIds);
            $rows = $this->db->all(
                "SELECT SUBSTR(bucket, 1, 10) AS day,
                        COALESCE(SUM(CASE WHEN action IN (" . self::BLOCK_ACTIONS . ") THEN events END), 0) AS blocked,
                        COALESCE(SUM(CASE WHEN source <> 'securitylevel' AND action LIKE '%challenge' THEN events END), 0) AS challenged,
                        COALESCE(SUM(CASE WHEN source <> 'securitylevel' AND (action LIKE '%solved' OR action LIKE '%bypassed') THEN events END), 0) AS passed
                   FROM edge_counts WHERE bucket >= ? AND {$zw} GROUP BY SUBSTR(bucket, 1, 10)",
                [$from, ...$zp],
            );
            foreach ($rows as $r) {
                $n = (int) $r['blocked'] + max(0, (int) $r['challenged'] - (int) $r['passed']);
                if (isset($daily[$r['day']])) {
                    $daily[$r['day']] += $n;
                    $edge += $n;
                }
            }
        }
        if ($this->siteIds !== []) {
            [$sw, $sp] = $this->in('site_id', $this->siteIds);
            $rows = array_merge(
                $this->db->all("SELECT SUBSTR(occurred_at, 1, 10) AS day, COUNT(*) AS n FROM waf_events WHERE action = 'blocked' AND occurred_at >= ? AND {$sw} GROUP BY SUBSTR(occurred_at, 1, 10)", [$from, ...$sp]),
                $this->db->all("SELECT SUBSTR(occurred_at, 1, 10) AS day, COUNT(*) AS n FROM probe_alerts WHERE action IN ('throttled','banned') AND occurred_at >= ? AND {$sw} GROUP BY SUBSTR(occurred_at, 1, 10)", [$from, ...$sp]),
            );
            foreach ($rows as $r) {
                if (isset($daily[$r['day']])) {
                    $daily[$r['day']] += (int) $r['n'];
                    $firewall += (int) $r['n'];
                }
            }
        }

        // The week before, for the change.
        $previous = 0;
        if ($this->siteIds !== []) {
            [$sw, $sp] = $this->in('site_id', $this->siteIds);
            $previous += (int) $this->db->scalar("SELECT COUNT(*) FROM waf_events WHERE action = 'blocked' AND occurred_at >= ? AND occurred_at < ? AND {$sw}", [$prevFrom, $from, ...$sp]);
        }
        if ($this->zoneIds !== []) {
            [$zw, $zp] = $this->in('zone_id', $this->zoneIds);
            $r = $this->db->all(
                "SELECT COALESCE(SUM(CASE WHEN action IN (" . self::BLOCK_ACTIONS . ") THEN events END), 0) AS blocked,
                        COALESCE(SUM(CASE WHEN source <> 'securitylevel' AND action LIKE '%challenge' THEN events END), 0) AS challenged,
                        COALESCE(SUM(CASE WHEN source <> 'securitylevel' AND (action LIKE '%solved' OR action LIKE '%bypassed') THEN events END), 0) AS passed
                   FROM edge_counts WHERE bucket >= ? AND bucket < ? AND {$zw}",
                [$prevFrom, $from, ...$zp],
            )[0] ?? [];
            $previous += (int) ($r['blocked'] ?? 0) + max(0, (int) ($r['challenged'] ?? 0) - (int) ($r['passed'] ?? 0));
        }

        return ['edge' => $edge, 'firewall' => $firewall, 'total' => $edge + $firewall, 'daily' => $daily, 'previous' => $previous];
    }

    /**
     * Requests answered without a server error over the last 7 days.
     * @return array{requests: int, errors: int, pct: ?float, daily: array<string, ?float>}
     */
    public function served(): array
    {
        $days = $this->days(7);
        $daily = array_fill_keys($days, null);
        $requests = $errors = 0;
        if ($this->siteIds !== []) {
            [$sw, $sp] = $this->in('site_id', $this->siteIds);
            foreach ($this->db->all("SELECT day, SUM(requests) AS r, SUM(s5xx) AS e FROM site_daily WHERE day >= ? AND {$sw} GROUP BY day", [$days[0], ...$sp]) as $row) {
                $day = substr((string) $row['day'], 0, 10);
                if (array_key_exists($day, $daily) && (int) $row['r'] > 0) {
                    $daily[$day] = 100 - (int) $row['e'] / (int) $row['r'] * 100;
                    $requests += (int) $row['r'];
                    $errors += (int) $row['e'];
                }
            }
        }
        return ['requests' => $requests, 'errors' => $errors, 'pct' => $requests > 0 ? 100 - $errors / $requests * 100 : null, 'daily' => $daily];
    }

    /**
     * Sites with a finished backup in the last 26 hours, out of the active sites.
     * @return array{fresh: int, sites: int, failed: int, stale: list<string>}
     */
    public function backups(): array
    {
        $since = gmdate('Y-m-d H:i:s', $this->now - 26 * 3600);
        [$sw, $sp] = $this->in('s.id', $this->siteIds);
        $rows = $this->db->all(
            "SELECT s.domain,
                    (SELECT MAX(b.finished_at) FROM backups b WHERE b.site_id = s.id AND b.status = 'done') AS last_done,
                    (SELECT COUNT(*) FROM backups b WHERE b.site_id = s.id AND b.status = 'failed' AND b.started_at >= ?) AS failed
               FROM sites s WHERE s.status = 'active' AND {$sw} ORDER BY s.domain",
            [$since, ...$sp],
        );
        $stale = [];
        $failed = 0;
        foreach ($rows as $r) {
            if ($r['last_done'] === null || (string) $r['last_done'] < $since) {
                $stale[] = (string) $r['domain'];
            }
            $failed += (int) $r['failed'];
        }
        return ['fresh' => count($rows) - count($stale), 'sites' => count($rows), 'failed' => $failed, 'stale' => $stale];
    }

    /**
     * Each site's last hour (requests, server errors, 95th percentile) and its live release.
     * @param list<array<string, mixed>> $sites
     * @return list<array<string, mixed>> the sites, each with 'hour' and 'release' added
     */
    public function siteRows(array $sites): array
    {
        if ($sites === []) {
            return [];
        }
        $ids = array_map(static fn ($s) => (int) $s['id'], $sites);
        [$w, $p] = $this->in('site_id', $ids);
        $hour = [];
        foreach ($this->db->all(
            "SELECT site_id, SUM(requests) AS r, SUM(s5xx) AS e, SUM(COALESCE(p95_ms, 0) * requests) AS p95w, SUM(CASE WHEN p95_ms IS NULL THEN 0 ELSE requests END) AS pr
               FROM site_metrics WHERE minute >= ? AND {$w} GROUP BY site_id",
            [gmdate('Y-m-d H:i:s', $this->now - 3600), ...$p],
        ) as $r) {
            $hour[(int) $r['site_id']] = [
                'requests' => (int) $r['r'],
                'errors' => (int) $r['e'],
                'p95' => (int) $r['pr'] > 0 ? (int) round((int) $r['p95w'] / (int) $r['pr']) : null,
            ];
        }
        $release = [];
        foreach ($this->db->all("SELECT site_id, commit_sha, commit_message, finished_at FROM deployments WHERE status = 'active' AND {$w}", $p) as $r) {
            $release[(int) $r['site_id']] = $r;
        }
        foreach ($sites as &$s) {
            $s['hour'] = $hour[(int) $s['id']] ?? null;
            $s['release'] = $release[(int) $s['id']] ?? null;
            $s['health'] = self::health($s);
        }
        return $sites;
    }

    /** 'good', 'warn' or 'bad' for a site row. @param array<string, mixed> $s */
    public static function health(array $s): string
    {
        if (in_array($s['status'] ?? '', ['failed', 'suspended', 'error'], true)) {
            return 'bad';
        }
        if (($s['status'] ?? '') !== 'active') {
            return 'warn';
        }
        $h = $s['hour'] ?? null;
        if ($h && $h['requests'] >= 20 && $h['errors'] / $h['requests'] >= 0.05) {
            return 'bad';
        }
        if ($h && (($h['p95'] ?? 0) >= 1500 || ($h['requests'] >= 20 && $h['errors'] / $h['requests'] >= 0.01))) {
            return 'warn';
        }
        return 'good';
    }

    /**
     * What needs someone, most serious first: open alerts (admins only),
     * failing sites, failed jobs, missing backups.
     * @param list<array<string, mixed>> $siteRows from siteRows()
     * @param array{stale: list<string>, failed: int} $backups from backups()
     * @return list<array{level: string, text: string, url: string}>
     */
    public function attention(bool $admin, array $siteRows, array $backups, int $failedJobs): array
    {
        $out = [];
        if ($admin) {
            foreach ($this->db->all("SELECT severity, subject, url FROM alerts WHERE status = 'open' AND severity IN ('critical','warning') ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END, opened_at DESC LIMIT 5") as $a) {
                $out[] = ['level' => $a['severity'] === 'critical' ? 'bad' : 'warn', 'text' => (string) $a['subject'], 'url' => (string) ($a['url'] ?: '/alerts')];
            }
            try {
                // The last few days' log reviews that found something and nobody has marked reviewed.
                $since = gmdate('Y-m-d', $this->now - 3 * 86400);
                foreach ($this->db->all("SELECT id, day, attention FROM log_reviews WHERE verdict = 'attention' AND reviewed_at IS NULL AND day >= ? ORDER BY day DESC LIMIT 1", [$since]) as $r) {
                    $n = (int) $r['attention'];
                    $out[] = ['level' => 'warn', 'text' => 'Log review for ' . gmdate('D j M', (int) strtotime($r['day'] . ' UTC')) . ' found ' . ($n === 1 ? '1 thing' : "{$n} things") . ' to look at', 'url' => '/security/logs/' . (int) $r['id']];
                }
            } catch (\PDOException) {
                // not migrated yet
            }
        }
        foreach ($siteRows as $s) {
            if ($s['health'] === 'bad') {
                $why = ($s['status'] ?? '') !== 'active' ? 'is ' . $s['status'] : 'is answering with server errors';
                $out[] = ['level' => 'bad', 'text' => $s['domain'] . ' ' . $why, 'url' => '/sites/' . (int) $s['id'] . (($s['status'] ?? '') === 'active' ? '/errors' : '')];
            }
        }
        if ($failedJobs > 0) {
            $out[] = ['level' => 'warn', 'text' => $failedJobs === 1 ? '1 job failed today' : "{$failedJobs} jobs failed today", 'url' => '/jobs'];
        }
        if ($backups['stale'] !== []) {
            $n = count($backups['stale']);
            $out[] = ['level' => 'warn', 'text' => $n === 1 ? "No backup of {$backups['stale'][0]} in the last day" : "{$n} sites have no backup from the last day", 'url' => $admin ? '/backups' : '/sites'];
        }
        usort($out, static fn ($a, $b) => ($a['level'] === 'bad' ? 0 : 1) <=> ($b['level'] === 'bad' ? 0 : 1));
        return $out;
    }

    /**
     * Recent things that happened, newest first: deployments, finished or
     * failed jobs, and (for admins) alerts opening and clearing.
     * @param array{0: string, 1: list<mixed>} $jobScope SQL condition on jobs and its parameters
     * @return list<array{kind: string, tone: string, title: string, target: string, detail: string, at: string, url: string}>
     */
    public function feed(bool $admin, array $jobScope, int $limit = 8): array
    {
        $items = [];
        if ($this->siteIds !== []) {
            [$w, $p] = $this->in('d.site_id', $this->siteIds);
            foreach ($this->db->all(
                "SELECT d.site_id, d.kind, d.status, d.commit_sha, d.commit_message, d.error, d.started_at, d.finished_at, s.domain
                   FROM deployments d JOIN sites s ON s.id = d.site_id
                  WHERE d.status IN ('active','superseded','failed') AND {$w} ORDER BY d.id DESC LIMIT {$limit}",
                $p,
            ) as $d) {
                $failed = $d['status'] === 'failed';
                $took = $d['finished_at'] ? max(0, strtotime((string) $d['finished_at'] . ' UTC') - strtotime((string) $d['started_at'] . ' UTC')) : null;
                $items[] = [
                    'kind' => 'deploy', 'tone' => $failed ? 'bad' : 'good',
                    'title' => $failed ? ($d['kind'] === 'rollback' ? 'Roll back failed on' : 'Deploy failed on') : ($d['kind'] === 'rollback' ? 'Rolled back' : 'Deployed'),
                    'target' => (string) $d['domain'],
                    'detail' => $failed ? (string) ($d['error'] ?? '') : trim(self::firstLine((string) ($d['commit_message'] ?? '')) . ($took !== null ? ' · ' . self::duration($took) : '')),
                    'at' => (string) ($d['finished_at'] ?? $d['started_at']), 'url' => '/sites/' . (int) $d['site_id'] . '/deploy',
                ];
            }
        }
        [$jw, $jp] = $jobScope;
        $quiet = "'" . implode("','", [...self::QUIET_JOBS, 'site.deploy', 'site.rollback']) . "'";
        foreach ($this->db->all(
            "SELECT j.id, j.type, j.status, j.finished_at, j.created_at, s.domain FROM jobs j LEFT JOIN sites s ON s.id = j.site_id
              WHERE j.status IN ('done','failed') AND j.type NOT IN ({$quiet}) AND {$jw} ORDER BY j.id DESC LIMIT {$limit}",
            $jp,
        ) as $j) {
            $items[] = [
                'kind' => 'job', 'tone' => $j['status'] === 'failed' ? 'bad' : 'neutral',
                'title' => job_label((string) $j['type']) . ($j['status'] === 'failed' ? ' failed' : ''),
                'target' => (string) ($j['domain'] ?? ''), 'detail' => '',
                'at' => (string) ($j['finished_at'] ?? $j['created_at']), 'url' => '/jobs/' . (int) $j['id'],
            ];
        }
        if ($admin) {
            foreach ($this->db->all("SELECT severity, subject, status, opened_at, resolved_at, url FROM alerts WHERE severity IN ('critical','warning') ORDER BY COALESCE(resolved_at, opened_at) DESC LIMIT {$limit}") as $a) {
                $open = $a['status'] === 'open';
                $items[] = [
                    'kind' => 'alert', 'tone' => $open ? ($a['severity'] === 'critical' ? 'bad' : 'warn') : 'good',
                    'title' => $open ? (string) $a['subject'] : 'Cleared: ' . $a['subject'], 'target' => '', 'detail' => '',
                    'at' => (string) ($open ? $a['opened_at'] : $a['resolved_at']), 'url' => (string) ($a['url'] ?: '/alerts'),
                ];
            }
        }
        usort($items, static fn ($a, $b) => strcmp($b['at'], $a['at']));
        return array_slice($items, 0, $limit);
    }

    /** "Good morning" etc. for an hour of the day. */
    public static function greeting(int $hour): string
    {
        return match (true) {
            $hour < 5 => 'Good evening',
            $hour < 12 => 'Good morning',
            $hour < 18 => 'Good afternoon',
            default => 'Good evening',
        };
    }

    /** The change from last week, as a whole percentage, or null with nothing to compare. */
    public static function change(int $now, int $before): ?int
    {
        return $before > 0 ? (int) round(($now - $before) / $before * 100) : null;
    }

    /**
     * An SVG path through the values, scaled to the box (a sparkline).
     * @param list<int|float|null> $values nulls are skipped
     */
    public static function sparkPath(array $values, int $w = 200, int $h = 34, int $pad = 3): string
    {
        $pts = array_filter($values, static fn ($v) => $v !== null);
        if (count($pts) < 2) {
            return '';
        }
        $min = min($pts);
        $max = max($pts);
        $span = $max - $min ?: 1;
        $step = $w / (count($values) - 1);
        $d = [];
        foreach ($values as $i => $v) {
            if ($v === null) {
                continue;
            }
            $y = $max === $min ? $h / 2 : $h - $pad - ($v - $min) / $span * ($h - 2 * $pad);
            $d[] = ($d === [] ? 'M' : 'L') . round($i * $step, 1) . ' ' . round($y, 1);
        }
        return implode(' ', $d);
    }

    public static function duration(int $seconds): string
    {
        return $seconds < 90 ? "{$seconds} s" : (int) round($seconds / 60) . ' min';
    }

    private static function firstLine(string $s): string
    {
        $line = trim(strtok($s, "\n") ?: '');
        return mb_strlen($line) > 70 ? mb_substr($line, 0, 69) . '…' : $line;
    }

    /** @param list<int>|null $ids @return array{0: string, 1: list<int>} */
    private function in(string $column, ?array $ids): array
    {
        if ($ids === null) {
            return ['1 = 1', []];
        }
        if ($ids === []) {
            return ['1 = 0', []];
        }
        return [$column . ' IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', array_values(array_map('intval', $ids))];
    }
}
