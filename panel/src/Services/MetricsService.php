<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;

/** Aggregates per-minute metrics into chart buckets (summed across servers). */
final class MetricsService
{
    /** range => [bucket seconds, bucket count] */
    public const RANGES = ['1h' => [60, 60], '24h' => [900, 96], '7d' => [7200, 84], '30d' => [28800, 90]];

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @return array{times: list<int>, rpm: list<?float>, s4xx: list<?int>, s5xx: list<?int>, p50: list<?int>, p95: list<?int>, cpu: list<?float>, rss: list<?int>, totals: array<string, mixed>}
     */
    public function site(int $siteId, string $range, ?int $now = null): array
    {
        [$step, $count] = self::RANGES[$range] ?? self::RANGES['24h'];
        $now ??= time();
        $end = intdiv($now, $step) * $step;
        $start = $end - ($count - 1) * $step;
        $rows = $this->db->all(
            'SELECT (UNIX_TIMESTAMP(minute) DIV ?) * ? AS b, SUM(requests) AS req, SUM(s4xx) AS e4, SUM(s5xx) AS e5,
                    MAX(p50_ms) AS p50, MAX(p95_ms) AS p95, SUM(bytes_out) AS bytes, COUNT(DISTINCT minute) AS minutes
               FROM site_metrics WHERE site_id = ? AND minute >= FROM_UNIXTIME(?) GROUP BY b',
            [$step, $step, $siteId, $start],
        );
        $res = $this->db->all(
            'SELECT (UNIX_TIMESTAMP(minute) DIV ?) * ? AS b, AVG(cpu) AS cpu, AVG(rss) AS rss FROM (
                 SELECT minute, SUM(cpu_pct) AS cpu, SUM(rss_mb) AS rss FROM site_metrics
                  WHERE site_id = ? AND minute >= FROM_UNIXTIME(?) AND cpu_pct IS NOT NULL GROUP BY minute
             ) m GROUP BY b',
            [$step, $step, $siteId, $start],
        );
        $by = array_column($rows, null, 'b');
        $byRes = array_column($res, null, 'b');
        $out = ['times' => [], 'rpm' => [], 's4xx' => [], 's5xx' => [], 'p50' => [], 'p95' => [], 'cpu' => [], 'rss' => []];
        $tot = ['requests' => 0, 'e5' => 0, 'bytes' => 0, 'p95' => null, 'cpu' => []];
        for ($t = $start; $t <= $end; $t += $step) {
            $r = $by[$t] ?? $by[(string) $t] ?? null;
            $x = $byRes[$t] ?? $byRes[(string) $t] ?? null;
            $out['times'][] = $t;
            $out['rpm'][] = $r ? round((int) $r['req'] / max(1, $step / 60), 1) : null;
            $out['s4xx'][] = $r ? (int) $r['e4'] : null;
            $out['s5xx'][] = $r ? (int) $r['e5'] : null;
            $out['p50'][] = $r && $r['p50'] !== null ? (int) $r['p50'] : null;
            $out['p95'][] = $r && $r['p95'] !== null ? (int) $r['p95'] : null;
            $out['cpu'][] = $x ? round((float) $x['cpu'], 1) : null;
            $out['rss'][] = $x ? (int) round((float) $x['rss']) : null;
            if ($r) {
                $tot['requests'] += (int) $r['req'];
                $tot['e5'] += (int) $r['e5'];
                $tot['bytes'] += (int) $r['bytes'];
                $tot['p95'] = max($tot['p95'] ?? 0, (int) $r['p95']);
            }
            if ($x) {
                $tot['cpu'][] = (float) $x['cpu'];
            }
        }
        $out['totals'] = [
            'requests' => $tot['requests'],
            'error_rate' => $tot['requests'] ? round($tot['e5'] / $tot['requests'] * 100, 2) : null,
            'bytes' => $tot['bytes'],
            'p95' => $tot['p95'],
            'cpu' => $tot['cpu'] ? round(array_sum($tot['cpu']) / count($tot['cpu']), 1) : null,
            'disk_mb' => $this->db->scalar('SELECT SUM(disk_mb) FROM (SELECT server_id, disk_mb FROM site_metrics WHERE site_id = ? AND disk_mb IS NOT NULL AND minute >= UTC_TIMESTAMP() - INTERVAL 1 DAY ORDER BY minute DESC LIMIT 1) d', [$siteId]),
        ];
        return $out;
    }

    /** @return array{times: list<int>, load: list<?float>, cpu: list<?float>, mem: list<?int>, disk: list<?float>} */
    public function server(int $serverId, string $range, ?int $now = null): array
    {
        [$step, $count] = self::RANGES[$range] ?? self::RANGES['24h'];
        $now ??= time();
        $end = intdiv($now, $step) * $step;
        $start = $end - ($count - 1) * $step;
        $rows = array_column($this->db->all(
            'SELECT (UNIX_TIMESTAMP(minute) DIV ?) * ? AS b, AVG(load1) AS load1, AVG(cpu_pct) AS cpu, AVG(mem_used_mb) AS mem, MAX(disk_used_gb) AS disk
               FROM server_metrics WHERE server_id = ? AND minute >= FROM_UNIXTIME(?) GROUP BY b',
            [$step, $step, $serverId, $start],
        ), null, 'b');
        $out = ['times' => [], 'load' => [], 'cpu' => [], 'mem' => [], 'disk' => []];
        for ($t = $start; $t <= $end; $t += $step) {
            $r = $rows[$t] ?? $rows[(string) $t] ?? null;
            $out['times'][] = $t;
            $out['load'][] = $r ? round((float) $r['load1'], 2) : null;
            $out['cpu'][] = $r && $r['cpu'] !== null ? round((float) $r['cpu'], 1) : null;
            $out['mem'][] = $r ? (int) round((float) $r['mem']) : null;
            $out['disk'][] = $r ? round((float) $r['disk'], 1) : null;
        }
        return $out;
    }
}
