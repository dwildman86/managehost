<?php
declare(strict_types=1);

namespace ManageHost\Reports;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * How full the platform is getting, and when it will be full.
 *
 * Each server's disk, memory and CPU (from its minute heartbeats), each site's
 * files and each database's size are rolled up into one figure a day and kept
 * for 400 days. A straight line through the last 30 days says how fast each is
 * growing and, where there is a limit, how many days are left: "disk 90% full
 * in about 23 days". Lines that don't fit the data well are shown but not alerted.
 */
final class Capacity
{
    public const DAYS = 30;
    private const KEEP_DAYS = 400;

    public function __construct(private readonly Database $db)
    {
    }

    /** Roll yesterday and today up (hourly; it overwrites). */
    public function rollup(?int $now = null): void
    {
        $now ??= time();
        foreach ([$now - 86400, $now] as $t) {
            $day = gmdate('Y-m-d', $t);
            [$from, $to] = ["{$day} 00:00:00", gmdate('Y-m-d', $t + 86400) . ' 00:00:00'];
            // Disk: the day's highest; memory and CPU: the busiest hour's average (a peak that lasts, not a spike).
            $this->db->query(
                "INSERT INTO capacity_daily (kind, ref_id, day, value, capacity)
                 SELECT 'server_disk', m.server_id, ?, MAX(m.disk_used_gb), MAX(s.disk_total_gb) FROM server_metrics m JOIN servers s ON s.id = m.server_id
                  WHERE m.minute >= ? AND m.minute < ? AND m.disk_used_gb IS NOT NULL GROUP BY m.server_id
                 ON DUPLICATE KEY UPDATE value = VALUES(value), capacity = VALUES(capacity)",
                [$day, $from, $to],
            );
            foreach (['server_mem' => ['mem_used_mb', 's.mem_total_mb'], 'server_cpu' => ['cpu_pct', '100']] as $kind => [$col, $cap]) {
                $this->db->query(
                    "INSERT INTO capacity_daily (kind, ref_id, day, value, capacity)
                     SELECT '{$kind}', h.server_id, ?, MAX(h.v), MAX({$cap}) FROM (
                         SELECT server_id, AVG({$col}) AS v FROM server_metrics WHERE minute >= ? AND minute < ? AND {$col} IS NOT NULL GROUP BY server_id, HOUR(minute)
                     ) h JOIN servers s ON s.id = h.server_id GROUP BY h.server_id
                     ON DUPLICATE KEY UPDATE value = VALUES(value), capacity = VALUES(capacity)",
                    [$day, $from, $to],
                );
            }
            $this->db->query(
                "INSERT INTO capacity_daily (kind, ref_id, day, value, capacity)
                 SELECT 'site_disk', site_id, ?, MAX(disk_mb), NULL FROM site_metrics WHERE minute >= ? AND minute < ? AND disk_mb IS NOT NULL GROUP BY site_id
                 ON DUPLICATE KEY UPDATE value = VALUES(value)",
                [$day, $from, $to],
            );
            $this->db->query(
                "INSERT INTO capacity_daily (kind, ref_id, day, value, capacity)
                 SELECT 'db_size', id, ?, size_mb, NULL FROM `databases` WHERE size_mb IS NOT NULL AND size_at >= ? AND size_at < ?
                 ON DUPLICATE KEY UPDATE value = VALUES(value)",
                [$day, $from, $to],
            );
        }
    }

    /**
     * A straight line through daily figures (least squares).
     * @param list<array{0: int, 1: float}> $points unix day start => value
     * @return ?array{slope: float, last: float, r2: float, days: int} slope per day, the line's value at the last day, fit (0–1); null with too few days
     */
    public static function trend(array $points): ?array
    {
        $n = count($points);
        if ($n < 7) {
            return null;
        }
        $xs = array_map(static fn ($p) => ($p[0] - $points[0][0]) / 86400, $points);
        $ys = array_map(static fn ($p) => (float) $p[1], $points);
        $span = max($xs) - min($xs);
        if ($span < 6) {
            return null;
        }
        $mx = array_sum($xs) / $n;
        $my = array_sum($ys) / $n;
        $sxx = $sxy = $syy = 0.0;
        foreach ($xs as $i => $x) {
            $sxx += ($x - $mx) ** 2;
            $sxy += ($x - $mx) * ($ys[$i] - $my);
            $syy += ($ys[$i] - $my) ** 2;
        }
        $slope = $sxx > 0 ? $sxy / $sxx : 0.0;
        $r2 = $syy > 0 && $sxx > 0 ? ($sxy * $sxy) / ($sxx * $syy) : 1.0;
        return ['slope' => $slope, 'last' => $my + $slope * (max($xs) - $mx), 'r2' => $r2, 'days' => (int) round($span) + 1];
    }

    /** Days until a line reaches a level, or null when it isn't heading there. @param array{slope: float, last: float} $trend */
    public static function daysUntil(array $trend, float $level): ?int
    {
        if ($trend['last'] >= $level) {
            return 0;
        }
        if ($trend['slope'] <= 0) {
            return null;
        }
        $days = ($level - $trend['last']) / $trend['slope'];
        return $days > 3650 ? null : (int) floor($days);
    }

    /**
     * Every active server's forecast.
     * @return list<array<string, mixed>>
     */
    public function servers(?int $now = null): array
    {
        $now ??= time();
        $percent = (float) Config::get('alerts.disk_percent', 90);
        $out = [];
        $servers = $this->db->all("SELECT id, name, role, disk_used_gb, disk_total_gb, mem_used_mb, mem_total_mb, cpu_count FROM servers WHERE status <> 'retired' ORDER BY name");
        $series = $this->series(['server_disk', 'server_mem', 'server_cpu'], $now);
        foreach ($servers as $s) {
            $id = (int) $s['id'];
            $row = ['id' => $id, 'name' => $s['name'], 'role' => $s['role']];
            foreach (['disk' => ['server_disk', (float) $s['disk_total_gb']], 'mem' => ['server_mem', (float) $s['mem_total_mb']], 'cpu' => ['server_cpu', 100.0]] as $key => [$kind, $cap]) {
                $points = $series[$kind][$id] ?? [];
                $trend = self::trend($points);
                $level = $key === 'cpu' ? (float) Config::get('capacity.cpu_percent', 80) : ($key === 'mem' ? (float) Config::get('capacity.memory_percent', 90) : $percent);
                $row[$key] = [
                    'points' => $points,
                    'now' => $points === [] ? null : (float) end($points)[1],
                    'capacity' => $cap > 0 ? $cap : null,
                    'trend' => $trend,
                    'level' => $level,
                    'days' => $trend !== null && $cap > 0 && $trend['r2'] >= 0.5 ? self::daysUntil($trend, $cap * $level / 100) : null,
                    'full' => $trend !== null && $cap > 0 && $key === 'disk' && $trend['r2'] >= 0.5 ? self::daysUntil($trend, $cap) : null,
                ];
            }
            $out[] = $row;
        }
        return $out;
    }

    /**
     * The sites and databases growing fastest (over the last 30 days).
     * @return array{sites: list<array<string, mixed>>, databases: list<array<string, mixed>>}
     */
    public function growth(?int $now = null, int $limit = 10): array
    {
        $now ??= time();
        $series = $this->series(['site_disk', 'db_size'], $now);
        $names = [
            'site_disk' => array_column($this->db->all('SELECT id, domain FROM sites'), 'domain', 'id'),
            'db_size' => array_column($this->db->all('SELECT d.id, CONCAT(d.name, IFNULL(CONCAT(\' · \', s.domain), \'\')) AS label FROM `databases` d LEFT JOIN sites s ON s.id = d.site_id'), 'label', 'id'),
        ];
        $out = ['sites' => [], 'databases' => []];
        foreach (['site_disk' => 'sites', 'db_size' => 'databases'] as $kind => $key) {
            foreach ($series[$kind] ?? [] as $id => $points) {
                if (!isset($names[$kind][$id])) {
                    continue;
                }
                $trend = self::trend($points);
                $first = (float) $points[0][1];
                $last = (float) end($points)[1];
                $out[$key][] = [
                    'id' => $id, 'name' => $names[$kind][$id], 'now_mb' => $last, 'change_mb' => $last - $first,
                    'per_month_mb' => $trend !== null ? $trend['slope'] * 30 : null, 'points' => $points,
                ];
            }
            usort($out[$key], static fn ($a, $b) => ($b['per_month_mb'] ?? $b['change_mb']) <=> ($a['per_month_mb'] ?? $a['change_mb']));
            $out[$key] = array_slice($out[$key], 0, $limit);
        }
        return $out;
    }

    /** Servers to warn about: disk, memory or CPU reaching its level within capacity.warn_days. @return list<array<string, mixed>> */
    public function warnings(?int $now = null): array
    {
        $warn = (int) Config::get('capacity.warn_days', 30);
        $out = [];
        foreach ($this->servers($now) as $s) {
            foreach (['disk' => 'disk', 'mem' => 'memory', 'cpu' => 'CPU'] as $key => $label) {
                $f = $s[$key];
                if ($f['days'] !== null && $f['days'] > 0 && $f['days'] <= $warn) {
                    $out[] = ['server_id' => $s['id'], 'name' => $s['name'], 'what' => $key, 'label' => $label, 'days' => $f['days'], 'level' => $f['level'], 'full' => $f['full'], 'trend' => $f['trend'], 'capacity' => $f['capacity']];
                }
            }
        }
        return $out;
    }

    /** @param list<string> $kinds @return array<string, array<int, list<array{0: int, 1: float}>>> */
    private function series(array $kinds, int $now): array
    {
        $in = implode(',', array_map(static fn ($k) => "'" . preg_replace('/[^a-z_]/', '', $k) . "'", $kinds));
        $out = [];
        foreach ($this->db->all(
            "SELECT kind, ref_id, day, value FROM capacity_daily WHERE kind IN ({$in}) AND day >= ? ORDER BY kind, ref_id, day",
            [gmdate('Y-m-d', $now - self::DAYS * 86400)],
        ) as $r) {
            $out[(string) $r['kind']][(int) $r['ref_id']][] = [(int) strtotime($r['day'] . ' 00:00:00 UTC'), (float) $r['value']];
        }
        return $out;
    }

    /** On a server holding databases (hourly): how big each one is now. */
    /** @param \PDO|\Closure(): \PDO $root */
    public static function databaseSizes(Database $db, \PDO|\Closure $root, int $serverId, ?int $now = null): int
    {
        $dbs = $db->all("SELECT id, name FROM `databases` WHERE server_id = ? AND status = 'active'", [$serverId]);
        if ($dbs === []) {
            return 0;
        }
        $root = $root instanceof \Closure ? $root() : $root;
        $in = implode(',', array_fill(0, count($dbs), '?'));
        $st = $root->prepare("SELECT TABLE_SCHEMA, SUM(DATA_LENGTH + INDEX_LENGTH) FROM information_schema.TABLES WHERE TABLE_SCHEMA IN ({$in}) GROUP BY TABLE_SCHEMA");
        $st->execute(array_column($dbs, 'name'));
        $sizes = $st->fetchAll(\PDO::FETCH_KEY_PAIR);
        $at = gmdate('Y-m-d H:i:s', $now ?? time());
        foreach ($dbs as $d) {
            $db->update('databases', ['size_mb' => (int) ceil(((float) ($sizes[$d['name']] ?? 0)) / 1048576), 'size_at' => $at], 'id = ?', [$d['id']]);
        }
        return count($dbs);
    }

    public static function prune(Database $db): void
    {
        try {
            $db->query('DELETE FROM capacity_daily WHERE day < ?', [gmdate('Y-m-d', time() - self::KEEP_DAYS * 86400)]);
        } catch (\PDOException) {
            // not migrated yet
        }
    }
}
