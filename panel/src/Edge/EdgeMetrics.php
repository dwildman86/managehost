<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;

/**
 * Each edge server's performance and health, from its reports: requests and
 * what it stopped, how quickly the origins answered through it, and the
 * server's CPU, load, memory, disk and network. Kept KEEP_DAYS days.
 */
final class EdgeMetrics
{
    public const KEEP_DAYS = 14;
    public const RANGES = ['1h' => 3600, '24h' => 86400, '7d' => 604800];

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * One report's row. $before is the node's summary from its last report (counters are since the edge started).
     * @param array<string, mixed> $before @param array<string, mixed> $after the summary just made
     */
    public function record(int $nodeId, array $before, array $after, int $now): void
    {
        $then = isset($before['at']) ? strtotime((string) $before['at']) : false;
        $seconds = $then !== false ? $now - $then : 0;
        if ($seconds <= 0 || $seconds > 3600) {
            return; // the first report, or after a long gap: no span to count over
        }
        $delta = static function (float|int $was, float|int $is): float {
            return $is >= $was ? (float) ($is - $was) : (float) $is; // smaller: the edge restarted
        };
        $c0 = (array) ($before['counts'] ?? []);
        $c1 = (array) ($after['counts'] ?? []);
        $perf = is_array($after['perf'] ?? null) ? $after['perf'] : null;
        $sys = is_array($after['system'] ?? null) ? $after['system'] : null;
        $sys0 = is_array($before['system'] ?? null) ? $before['system'] : null;
        $num = static fn ($v): ?float => is_int($v) || is_float($v) ? (float) $v : null;
        $pct = static fn (?float $used, ?float $total): ?float => $total !== null && $total > 0 && $used !== null ? round(100 * $used / $total, 1) : null;
        $row = [
            'node_id' => $nodeId, 'at' => gmdate('Y-m-d H:i:s', $now), 'seconds' => min($seconds, 65535),
            'requests' => (int) $delta($c0['requests'] ?? 0, $c1['requests'] ?? 0),
            'stopped' => (int) $delta(self::stopped($c0), self::stopped($c1)),
        ];
        if ($perf !== null) {
            $row += [
                'responses' => (int) ($perf['responses'] ?? 0),
                'p50_ms' => $num($perf['p50_ms'] ?? null), 'p95_ms' => $num($perf['p95_ms'] ?? null), 'p99_ms' => $num($perf['p99_ms'] ?? null),
                'errors_5xx' => (int) (((array) ($perf['status'] ?? []))['5xx'] ?? 0), 'origin_errors' => (int) ($perf['origin_errors'] ?? 0),
            ];
        }
        if ($sys !== null) {
            $memTotal = $num($sys['mem_total'] ?? null);
            $diskTotal = $num($sys['disk_total'] ?? null);
            $row += [
                'cpu_percent' => $num($sys['cpu_percent'] ?? null), 'load1' => $num($sys['load1'] ?? null),
                'mem_percent' => $pct($memTotal !== null ? $memTotal - (float) ($sys['mem_available'] ?? 0) : null, $memTotal),
                'disk_percent' => $pct($diskTotal !== null ? $diskTotal - (float) ($sys['disk_free'] ?? 0) : null, $diskTotal),
            ];
            if ($sys0 !== null) {
                $row['rx_bps'] = (int) ($delta((float) ($sys0['rx_bytes'] ?? 0), (float) ($sys['rx_bytes'] ?? 0)) * 8 / $seconds);
                $row['tx_bps'] = (int) ($delta((float) ($sys0['tx_bytes'] ?? 0), (float) ($sys['tx_bytes'] ?? 0)) * 8 / $seconds);
            }
        }
        $this->db->insert('edge_node_metrics', $row);
    }

    /** Requests an edge stopped: blocked, rate limited, banned, challenged or sent into the maze. @param array<string, mixed> $counts */
    public static function stopped(array $counts): float
    {
        $n = 0.0;
        foreach ($counts as $k => $v) {
            if (preg_match('/\|(block|rate_limited|banned|challenge|maze)$/', (string) $k)) {
                $n += (float) $v;
            }
        }
        return $n;
    }

    public function prune(int $now): int
    {
        return $this->db->query('DELETE FROM edge_node_metrics WHERE at < ? LIMIT 50000', [gmdate('Y-m-d H:i:s', $now - self::KEEP_DAYS * 86400)])->rowCount();
    }

    /**
     * Charts for the server page: per-minute (1h), 10-minute (24h) or hourly (7d) points.
     * @return array{times: list<int>, rps: list<?float>, stopped: list<?float>, p50: list<?float>, p95: list<?float>, cpu: list<?float>, mem: list<?float>, rx: list<?float>, tx: list<?float>, errors: list<?float>}
     */
    public function series(int $nodeId, string $range, ?int $now = null): array
    {
        $now ??= time();
        $span = self::RANGES[$range] ?? 86400;
        $step = match (true) { $span <= 3600 => 60, $span <= 86400 => 600, default => 3600 };
        $end = intdiv($now, $step) * $step + $step;
        $start = $end - intdiv($span, $step) * $step;
        $out = ['times' => [], 'rps' => [], 'stopped' => [], 'p50' => [], 'p95' => [], 'cpu' => [], 'mem' => [], 'rx' => [], 'tx' => [], 'errors' => []];
        $slot = [];
        for ($t = $start; $t < $end; $t += $step) {
            $slot[$t] = count($out['times']);
            $out['times'][] = $t;
            foreach (array_keys($out) as $k) {
                if ($k !== 'times') {
                    $out[$k][] = null;
                }
            }
        }
        $rows = $this->db->all(
            "SELECT (UNIX_TIMESTAMP(at) DIV {$step}) * {$step} AS t, SUM(requests) AS requests, SUM(stopped) AS stopped, SUM(seconds) AS seconds,
                    AVG(p50_ms) AS p50, MAX(p95_ms) AS p95, AVG(cpu_percent) AS cpu, AVG(mem_percent) AS mem, AVG(rx_bps) AS rx, AVG(tx_bps) AS tx,
                    SUM(COALESCE(errors_5xx, 0) + COALESCE(origin_errors, 0)) AS errors
               FROM edge_node_metrics WHERE node_id = ? AND at >= ? GROUP BY t",
            [$nodeId, gmdate('Y-m-d H:i:s', $start)],
        );
        foreach ($rows as $r) {
            $i = $slot[(int) $r['t']] ?? null;
            if ($i === null) {
                continue;
            }
            $secs = max(1, (int) $r['seconds']);
            $out['rps'][$i] = round((float) $r['requests'] / $secs, 2);
            $out['stopped'][$i] = round((float) $r['stopped'] / $secs, 2);
            $out['errors'][$i] = (float) $r['errors'];
            foreach (['p50', 'p95', 'cpu', 'mem'] as $k) {
                $out[$k][$i] = $r[$k] !== null ? round((float) $r[$k], 1) : null;
            }
            foreach (['rx', 'tx'] as $k) {
                $out[$k][$i] = $r[$k] !== null ? round((float) $r[$k] / 1e6, 2) : null; // Mbit/s
            }
        }
        return $out;
    }

    /**
     * Totals for the span: requests, stopped, average rate, worst p95.
     * @return array{requests: int, stopped: int, p95: ?float, errors: int}
     */
    public function totals(int $nodeId, string $range, ?int $now = null): array
    {
        $now ??= time();
        $r = $this->db->first(
            'SELECT COALESCE(SUM(requests), 0) AS requests, COALESCE(SUM(stopped), 0) AS stopped, MAX(p95_ms) AS p95,
                    COALESCE(SUM(COALESCE(errors_5xx, 0) + COALESCE(origin_errors, 0)), 0) AS errors
               FROM edge_node_metrics WHERE node_id = ? AND at >= ?',
            [$nodeId, gmdate('Y-m-d H:i:s', $now - (self::RANGES[$range] ?? 86400))],
        ) ?? [];
        return ['requests' => (int) ($r['requests'] ?? 0), 'stopped' => (int) ($r['stopped'] ?? 0), 'p95' => isset($r['p95']) ? (float) $r['p95'] : null, 'errors' => (int) ($r['errors'] ?? 0)];
    }

    /** The firewall build the panel installs on new edges (installer: edge_firewall.katapult.build_dir/.source), or null. */
    public static function currentBuild(): ?string
    {
        $v = @file_get_contents(EdgeCloud::settings()['build_dir'] . '/.source');
        return is_string($v) && trim($v) !== '' ? trim($v) : null;
    }
}
