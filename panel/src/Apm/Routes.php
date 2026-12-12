<?php
declare(strict_types=1);

namespace ManageHost\Apm;

/**
 * Requests grouped by route: /product/123 and /product/456 are /product/{id}.
 *
 * Each route keeps a latency histogram rather than a percentile, because
 * histograms add up across minutes, hours and servers and percentiles don't.
 */
final class Routes
{
    /** Upper bounds (ms) of the histogram buckets h0..h6; h7 is everything slower. */
    public const BOUNDS = [100, 250, 500, 1000, 2500, 5000, 10000];
    public const MAX_PER_HOUR = 300;
    public const OTHER = '(other)';
    private const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
    private const STATIC = ['css', 'js', 'mjs', 'map', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico', 'woff', 'woff2', 'ttf', 'otf', 'eot',
        'mp4', 'webm', 'mp3', 'pdf', 'zip', 'txt', 'xml', 'json', 'csv'];

    public static function method(string $method): string
    {
        $m = strtoupper($method);
        return in_array($m, self::METHODS, true) ? $m : 'OTHER';
    }

    /** The route a path belongs to. The query string is dropped: it is where tokens and personal data are. */
    public static function normalise(string $target): string
    {
        $path = explode('?', explode('#', $target, 2)[0], 2)[0];
        if ($path === '' || $path[0] !== '/') {
            return $path === '*' ? '*' : self::OTHER; // absolute-form or garbage request lines
        }
        $path = rawurldecode($path);
        if (!mb_check_encoding($path, 'UTF-8')) {
            return self::OTHER;
        }
        $segments = array_values(array_filter(explode('/', $path), static fn ($s) => $s !== ''));
        if ($segments === []) {
            return '/';
        }
        $last = end($segments);
        if (preg_match('/\.([A-Za-z0-9]{1,5})$/', $last, $m) && in_array(strtolower($m[1]), self::STATIC, true) && count($segments) > 1) {
            return mb_substr('/' . self::segment($segments[0]) . '/*.' . strtolower($m[1]), 0, 255);
        }
        $out = [];
        foreach (array_slice($segments, 0, 12) as $s) {
            $out[] = self::segment($s);
        }
        if (count($segments) > 12) {
            $out[] = '…';
        }
        return mb_substr('/' . implode('/', $out), 0, 255);
    }

    private static function segment(string $s): string
    {
        return match (true) {
            (bool) preg_match('/^\d+$/', $s) => '{id}',
            (bool) preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $s) => '{uuid}',
            (bool) preg_match('/^[0-9a-f]{16,}$/i', $s) => '{hash}',
            (bool) preg_match('/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i', $s) => '{email}',
            mb_strlen($s) > 60 => '{long}',
            // Opaque tokens: long, mixed letters and digits (ULIDs, signed ids, session keys).
            strlen($s) >= 16 && (bool) preg_match('/^[\w-]+$/', $s) && (bool) preg_match('/\d/', $s) && (bool) preg_match('/[A-Za-z]/', $s) && !str_contains($s, '-') => '{token}',
            // Slugs: words joined by hyphens (/blog/my-first-post), with or without a number on the end.
            (bool) preg_match('/^[\p{L}\p{N}]+(-[\p{L}\p{N}]+){2,}$/u', $s) => '{slug}',
            (bool) preg_match('/^[\p{L}]+-\d+$/u', $s) => '{slug}',
            default => $s,
        };
    }

    public static function bucket(int $ms): int
    {
        foreach (self::BOUNDS as $i => $bound) {
            if ($ms < $bound) {
                return $i;
            }
        }
        return count(self::BOUNDS);
    }

    /**
     * A percentile from a histogram, interpolated within its bucket.
     * @param list<int> $h counts h0..h7
     */
    public static function percentile(array $h, float $q, int $maxMs = 0): ?int
    {
        $total = array_sum($h);
        if ($total <= 0) {
            return null;
        }
        $want = $q * $total;
        $seen = 0;
        foreach ($h as $i => $count) {
            if ($count > 0 && $seen + $count >= $want) {
                $lo = $i === 0 ? 0 : self::BOUNDS[$i - 1];
                $hi = self::BOUNDS[$i] ?? max($maxMs, $lo);
                if ($maxMs > 0) {
                    $hi = min($hi, max($maxMs, $lo));
                }
                return (int) round($lo + ($hi - $lo) * (($want - $seen) / $count));
            }
            $seen += $count;
        }
        return $maxMs ?: null;
    }

    /** Seconds from $upstream_response_time: "-", "0.012", or several upstreams ("0.010, 0.020" or "0.010 : 0.020"). */
    public static function upstreamSeconds(?string $value): ?float
    {
        if ($value === null || !preg_match_all('/\d+(?:\.\d+)?/', $value, $m)) {
            return null;
        }
        return array_sum(array_map('floatval', $m[0]));
    }

    /**
     * One request into the hour's tally for a site.
     * @param array<string, array<string, mixed>> $tally key "hour|method|route", updated in place
     * @param array{hour: string, routes: array<string, true>} $seen routes kept this hour (capped), updated in place
     */
    public static function add(array &$tally, array &$seen, int $at, string $method, string $target, int $status, float $seconds, ?float $upstream): void
    {
        $hour = gmdate('Y-m-d H:00:00', $at);
        if (($seen['hour'] ?? '') !== $hour) {
            $seen = ['hour' => $hour, 'routes' => []];
        }
        $method = self::method($method);
        $route = self::normalise($target);
        $id = "{$method} {$route}";
        if (!isset($seen['routes'][$id])) {
            if (count($seen['routes']) >= self::MAX_PER_HOUR) {
                $route = self::OTHER;
            } else {
                $seen['routes'][$id] = true;
            }
        }
        $key = "{$hour}|{$method}|{$route}";
        $t = &$tally[$key];
        $t ??= ['hour' => $hour, 'method' => $method, 'route' => $route, 'requests' => 0, 's4xx' => 0, 's5xx' => 0,
            'total_ms' => 0, 'php_ms' => 0, 'php_requests' => 0, 'max_ms' => 0, 'h' => array_fill(0, count(self::BOUNDS) + 1, 0)];
        $ms = (int) round($seconds * 1000);
        $t['requests']++;
        $t['s4xx'] += intdiv($status, 100) === 4 ? 1 : 0;
        $t['s5xx'] += intdiv($status, 100) === 5 ? 1 : 0;
        $t['total_ms'] += $ms;
        $t['max_ms'] = max($t['max_ms'], $ms);
        $t['h'][self::bucket($ms)]++;
        if ($upstream !== null) {
            $t['php_ms'] += (int) round($upstream * 1000);
            $t['php_requests']++;
        }
        unset($t);
    }
}
