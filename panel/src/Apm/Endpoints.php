<?php
declare(strict_types=1);

namespace ManageHost\Apm;

use ManageHost\Core\Database;

/** A site's routes over a time range: the slowest, the busiest and those failing most. */
final class Endpoints
{
    public const RANGES = ['1h' => 3600, '24h' => 86400, '7d' => 7 * 86400, '30d' => 30 * 86400];
    /** Fewer requests than this in the range don't make a route "slow": one odd request isn't a pattern. */
    public const MIN_FOR_SLOW = 5;

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @return array{routes: int, has_php_time: bool, slowest: list<array<string, mixed>>, busiest: list<array<string, mixed>>, failing: list<array<string, mixed>>}
     */
    public function site(int $siteId, string $range, ?int $now = null, int $limit = 10): array
    {
        $now ??= time();
        $seconds = self::RANGES[$range] ?? self::RANGES['24h'];
        $since = gmdate('Y-m-d H:00:00', $now - $seconds);
        $rows = $this->db->all(
            'SELECT method, route, SUM(requests) AS requests, SUM(s4xx) AS s4xx, SUM(s5xx) AS s5xx, SUM(total_ms) AS total_ms,
                    SUM(php_ms) AS php_ms, SUM(php_requests) AS php_requests, MAX(max_ms) AS max_ms,
                    SUM(h0) AS h0, SUM(h1) AS h1, SUM(h2) AS h2, SUM(h3) AS h3, SUM(h4) AS h4, SUM(h5) AS h5, SUM(h6) AS h6, SUM(h7) AS h7
               FROM route_stats WHERE site_id = ? AND hour >= ?
              GROUP BY method, route',
            [$siteId, $since],
        );
        $routes = [];
        $hasPhp = false;
        foreach ($rows as $r) {
            $requests = (int) $r['requests'];
            if ($requests <= 0) {
                continue;
            }
            $h = [];
            for ($i = 0; $i <= 7; $i++) {
                $h[] = (int) $r["h{$i}"];
            }
            $phpRequests = (int) $r['php_requests'];
            $hasPhp = $hasPhp || $phpRequests > 0;
            $routes[] = [
                'method' => (string) $r['method'],
                'route' => (string) $r['route'],
                'requests' => $requests,
                's4xx' => (int) $r['s4xx'],
                's5xx' => (int) $r['s5xx'],
                'error_rate' => round((int) $r['s5xx'] / $requests * 100, 2),
                'avg_ms' => (int) round((int) $r['total_ms'] / $requests),
                'p50_ms' => Routes::percentile($h, 0.50, (int) $r['max_ms']),
                'p95_ms' => Routes::percentile($h, 0.95, (int) $r['max_ms']),
                'max_ms' => (int) $r['max_ms'],
                'php_ms' => $phpRequests > 0 ? (int) round((int) $r['php_ms'] / $phpRequests) : null,
                'php_share' => $phpRequests > 0 ? round($phpRequests / $requests * 100) : 0,
                'time_share' => 0.0,
                'total_ms' => (int) $r['total_ms'],
            ];
        }
        $allTime = array_sum(array_column($routes, 'total_ms')) ?: 1;
        foreach ($routes as &$r) {
            $r['time_share'] = round($r['total_ms'] / $allTime * 100, 1);
        }
        unset($r);

        $slowest = array_values(array_filter($routes, static fn ($r) => $r['requests'] >= self::MIN_FOR_SLOW && $r['route'] !== Routes::OTHER));
        usort($slowest, static fn ($a, $b) => [$b['p95_ms'], $b['requests']] <=> [$a['p95_ms'], $a['requests']]);
        $busiest = $routes;
        usort($busiest, static fn ($a, $b) => $b['requests'] <=> $a['requests']);
        $failing = array_values(array_filter($routes, static fn ($r) => $r['s5xx'] > 0));
        usort($failing, static fn ($a, $b) => [$b['s5xx'], $b['error_rate']] <=> [$a['s5xx'], $a['error_rate']]);

        return [
            'routes' => count($routes),
            'has_php_time' => $hasPhp,
            'slowest' => array_slice($slowest, 0, $limit),
            'busiest' => array_slice($busiest, 0, $limit),
            'failing' => array_slice($failing, 0, $limit),
        ];
    }
}
