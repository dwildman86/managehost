<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Apm\Routes;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\Placements;

/**
 * Per-minute metrics for every site on this server, collected by the agent:
 *
 *  - traffic from the nginx access log (read incrementally from a saved offset):
 *    requests, status classes, bytes out, p50/p95 response time;
 *  - CPU (delta of the site user's process CPU time) and memory (RSS);
 *  - disk use of the site's home (every 15 minutes);
 *  - requests by route, an hour at a time (route_stats, Apm\Routes);
 *  - new PHP and Laravel errors (AppLogs), named by the page that failed.
 *
 * Rows go to site_metrics through the node's restricted database view, so a
 * server only ever writes its own numbers.
 */
final class Metrics
{
    /** The managehost log format; urt= ($upstream_response_time) is newer, so it is optional. */
    private const LINE = '/^\S+ - \S+ \[([^\]]+)\] "(?:([A-Z]{1,10}) (\S+)[^"]*|[^"]*)" (\d{3}) (\d+) "[^"]*" "[^"]*"(?: cf_ray=\S*)? rt=([\d.]+)(?: urt=(-|[\d.,: ]+))?/';
    private const MAX_BYTES_PER_RUN = 50_000_000;

    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    public function collect(int $serverId): void
    {
        $stateDir = rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/');
        $this->system->ensureDir($stateDir, 0700, 'root', 'root');
        $sites = $this->db->all(
            "SELECT s.id, s.system_user FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE p.status = 'active'",
            [$serverId],
        );
        foreach ($sites as $site) {
            try {
                $this->collectSite((int) $site['id'], (string) $site['system_user'], $serverId, $stateDir);
            } catch (\Throwable $e) {
                fwrite(STDERR, "metrics {$site['system_user']}: {$e->getMessage()}\n");
            }
        }
    }

    public function collectSite(int $siteId, string $user, int $serverId, string $stateDir, ?int $now = null): void
    {
        if (!\ManageHost\Core\Validator::systemUser($user)) {
            return;
        }
        $now ??= time();
        if (!is_dir($stateDir)) {
            $this->system->ensureDir($stateDir, 0700, 'root', 'root');
        }
        $home = Paths::siteHome($user);
        $statePath = "{$stateDir}/{$user}.json";
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];

        $routes = [];
        $failures = [];
        $seen = is_array($state['routes_seen'] ?? null) ? $state['routes_seen'] : [];
        $watch = is_array($state['data_watch'] ?? null) ? $state['data_watch'] : [];
        $watch['decoys'] = \ManageHost\Security\Decoys::enabled() ? \ManageHost\Security\Decoys::tokens($this->db, $siteId) : [];
        $buckets = $this->readAccessLog("{$home}/logs/access.log", $state, $routes, $seen, $failures, $watch);
        $state['routes_seen'] = $seen;
        if (\ManageHost\Security\DataWatch::enabled()) {
            try {
                // Bytes each address downloaded this hour, against the site's normal (DataWatch).
                $domain = (string) ($this->db->scalar('SELECT domain FROM sites WHERE id = ?', [$siteId]) ?: "site #{$siteId}");
                (new \ManageHost\Security\DataWatch($this->db))->checkHttp($siteId, $serverId, $domain, $watch, $now);
            } catch (\Throwable $e) {
                fwrite(STDERR, "data watch {$user}: {$e->getMessage()}\n");
            }
        }
        if (!empty($watch['seen'])) {
            foreach ($watch['seen'] as $seen) {
                // A request naming a decoy customer: someone is working through a copy of the site's data.
                (new \ManageHost\Security\SecurityEvents($this->db))->record($serverId, $siteId, 'decoy_seen', 'critical',
                    "A request named a decoy customer of this site, from {$seen['ip']}",
                    "{$seen['request']}\n\nThe address exists only in the site's database (site page → Databases → decoy), so whoever sent this has a copy of that table. Open an incident for the site and ban the address if it isn't the customer's own staff.",
                    "decoy_seen:{$seen['id']}:{$seen['ip']}:" . gmdate('Y-m-d', $now), $seen['ip'], $now);
            }
        }
        unset($watch['decoys'], $watch['seen']);
        $state['data_watch'] = $watch;

        // CPU: delta of the user's cumulative CPU ticks since the last run.
        [$ticks, $rssKb] = self::processUsage($user);
        $cpuPct = null;
        if (isset($state['ticks'], $state['at']) && $now > (int) $state['at'] && $ticks >= (int) $state['ticks']) {
            $hz = 100;
            $cpuPct = round(($ticks - (int) $state['ticks']) / $hz / ($now - (int) $state['at']) * 100, 2);
        }
        $state['ticks'] = $ticks;
        $state['at'] = $now;

        if (!isset($state['disk_at']) || $now - (int) $state['disk_at'] >= 900) {
            [$code, $out] = $this->system->run(['du', '-sxm', $home], false);
            if ($code === 0 && preg_match('/^(\d+)/', trim($out), $m)) {
                $state['disk_mb'] = (int) $m[1];
            }
            $state['disk_at'] = $now;
        }

        $minute = gmdate('Y-m-d H:i:00', $now);
        $buckets[$minute] ??= [];
        foreach ($buckets as $at => $times) {
            $stats = self::summarise($times);
            $isNow = $at === $minute;
            $this->db->query(
                'INSERT INTO site_metrics (site_id, server_id, minute, requests, s2xx, s3xx, s4xx, s5xx, p50_ms, p95_ms, bytes_out, cpu_pct, rss_mb, disk_mb)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE requests = requests + VALUES(requests), s2xx = s2xx + VALUES(s2xx), s3xx = s3xx + VALUES(s3xx),
                    s4xx = s4xx + VALUES(s4xx), s5xx = s5xx + VALUES(s5xx), bytes_out = bytes_out + VALUES(bytes_out),
                    p50_ms = COALESCE(GREATEST(p50_ms, VALUES(p50_ms)), VALUES(p50_ms), p50_ms),
                    p95_ms = COALESCE(GREATEST(p95_ms, VALUES(p95_ms)), VALUES(p95_ms), p95_ms),
                    cpu_pct = COALESCE(VALUES(cpu_pct), cpu_pct), rss_mb = COALESCE(VALUES(rss_mb), rss_mb), disk_mb = COALESCE(VALUES(disk_mb), disk_mb)',
                [
                    $siteId, $serverId, $at, $stats['requests'], $stats['s2xx'], $stats['s3xx'], $stats['s4xx'], $stats['s5xx'],
                    $stats['p50'], $stats['p95'], $stats['bytes'],
                    $isNow ? $cpuPct : null, $isNow ? (int) round($rssKb / 1024) : null, $isNow ? ($state['disk_mb'] ?? null) : null,
                ],
            );
        }
        $this->storeRoutes($siteId, $serverId, $routes);
        if (Config::get('apm.errors', true)) {
            try {
                (new AppLogs($this->db, $this->system))->collectSite($siteId, $user, $serverId, $state, $failures);
            } catch (\Throwable $e) {
                fwrite(STDERR, "errors {$user}: {$e->getMessage()}\n");
            }
        }
        file_put_contents($statePath, json_encode($state));
    }

    /** @param array<string, array<string, mixed>> $routes */
    private function storeRoutes(int $siteId, int $serverId, array $routes): void
    {
        foreach ($routes as $r) {
            $h = $r['h'];
            $this->db->query(
                'INSERT INTO route_stats (site_id, server_id, hour, method, route, requests, s4xx, s5xx, total_ms, php_ms, php_requests, max_ms, h0, h1, h2, h3, h4, h5, h6, h7)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE requests = requests + VALUES(requests), s4xx = s4xx + VALUES(s4xx), s5xx = s5xx + VALUES(s5xx),
                    total_ms = total_ms + VALUES(total_ms), php_ms = php_ms + VALUES(php_ms), php_requests = php_requests + VALUES(php_requests),
                    max_ms = GREATEST(max_ms, VALUES(max_ms)), h0 = h0 + VALUES(h0), h1 = h1 + VALUES(h1), h2 = h2 + VALUES(h2), h3 = h3 + VALUES(h3),
                    h4 = h4 + VALUES(h4), h5 = h5 + VALUES(h5), h6 = h6 + VALUES(h6), h7 = h7 + VALUES(h7)',
                [$siteId, $serverId, $r['hour'], $r['method'], $r['route'], $r['requests'], $r['s4xx'], $r['s5xx'], $r['total_ms'], $r['php_ms'], $r['php_requests'], $r['max_ms'], ...$h],
            );
        }
    }

    /**
     * Read new access-log lines since the saved offset (handles rotation).
     * @param array<string, mixed> $state updated in place
     * @param array<string, array<string, mixed>> $routes requests by hour and route (Apm\Routes::add), filled in
     * @param array{hour?: string, routes?: array<string, true>} $seen routes kept this hour, updated in place
     * @param array<int, string> $failures unix second => "METHOD path" of 5xx answers, filled in
     * @param array<string, mixed> $watch bytes per address and hour (DataWatch::tally), updated in place
     * @return array<string, list<array{0: int, 1: float, 2: int}>> minute => [status, seconds, bytes]
     */
    private function readAccessLog(string $path, array &$state, array &$routes = [], array &$seen = [], array &$failures = [], array &$watch = []): array
    {
        clearstatcache(true, $path);
        $stat = is_link($path) ? false : @stat($path);
        if ($stat === false) {
            return [];
        }
        $offset = (int) ($state['offset'] ?? 0);
        if (($state['inode'] ?? null) !== $stat['ino'] || $offset > $stat['size']) {
            // New or rotated log. On the very first run, start at the end (no backfill of old traffic).
            $offset = isset($state['inode']) ? 0 : (int) $stat['size'];
        }
        $state['inode'] = $stat['ino'];
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return [];
        }
        fseek($fh, $offset);
        $buckets = [];
        $read = 0;
        while (($line = fgets($fh, 16384)) !== false) {
            if (!str_ends_with($line, "\n")) {
                break; // partial line still being written: pick it up next time
            }
            $read += strlen($line);
            if (preg_match(self::LINE, $line, $m)) {
                $ts = \DateTimeImmutable::createFromFormat('d/M/Y:H:i:s O', $m[1]);
                if ($ts !== false) {
                    $at = $ts->getTimestamp();
                    $status = (int) $m[4];
                    $buckets[gmdate('Y-m-d H:i:00', $at)][] = [$status, (float) $m[6], (int) $m[5]];
                    if ($status < 400) {
                        \ManageHost\Security\DataWatch::tally($watch, $at, (string) strstr($line, ' ', true), (string) ($m[3] ?? ''), (int) $m[5]);
                    }
                    foreach ($watch['decoys'] ?? [] as $d) {
                        if (count($watch['seen'] ?? []) < 20 && stripos(rawurldecode($line), $d['token']) !== false) {
                            $watch['seen'][] = ['id' => $d['id'], 'ip' => (string) strstr($line, ' ', true), 'request' => mb_substr(trim($line), 0, 1000)];
                        }
                    }
                    if (($m[2] ?? '') !== '') {
                        Routes::add($routes, $seen, $at, $m[2], $m[3], $status, (float) $m[6], Routes::upstreamSeconds($m[7] ?? null));
                        if ($status >= 500 && count($failures) < 5000) {
                            $failures[$at] = $m[2] . ' ' . mb_substr(explode('?', $m[3], 2)[0], 0, 400);
                        }
                    }
                }
            }
            if ($read >= self::MAX_BYTES_PER_RUN) {
                break;
            }
        }
        fclose($fh);
        $state['offset'] = $offset + $read;
        return $buckets;
    }

    /**
     * @param list<array{0: int, 1: float, 2: int}> $entries
     * @return array{requests: int, s2xx: int, s3xx: int, s4xx: int, s5xx: int, p50: ?int, p95: ?int, bytes: int}
     */
    public static function summarise(array $entries): array
    {
        $out = ['requests' => count($entries), 's2xx' => 0, 's3xx' => 0, 's4xx' => 0, 's5xx' => 0, 'p50' => null, 'p95' => null, 'bytes' => 0];
        $times = [];
        foreach ($entries as [$status, $seconds, $bytes]) {
            $class = intdiv($status, 100);
            if ($class >= 2 && $class <= 5) {
                $out["s{$class}xx"]++;
            }
            $out['bytes'] += $bytes;
            $times[] = $seconds * 1000;
        }
        if ($times) {
            sort($times);
            $pick = static fn (float $q) => (int) round($times[min(count($times) - 1, (int) ceil($q * count($times)) - 1)]);
            $out['p50'] = $pick(0.50);
            $out['p95'] = $pick(0.95);
        }
        return $out;
    }

    /** @return array{0: int, 1: int} cumulative CPU ticks and resident memory (kB) of a user's processes */
    public static function processUsage(string $user): array
    {
        $pw = posix_getpwnam($user);
        if ($pw === false) {
            return [0, 0];
        }
        $ticks = 0;
        $rss = 0;
        foreach (glob('/proc/[0-9]*', GLOB_ONLYDIR) ?: [] as $dir) {
            $status = @file_get_contents("{$dir}/status");
            if ($status === false || !preg_match('/^Uid:\s+(\d+)/m', $status, $u) || (int) $u[1] !== $pw['uid']) {
                continue;
            }
            if (preg_match('/^VmRSS:\s+(\d+)/m', $status, $r)) {
                $rss += (int) $r[1];
            }
            $stat = (string) @file_get_contents("{$dir}/stat");
            $fields = explode(' ', substr($stat, (int) strrpos($stat, ')') + 2));
            $ticks += (int) ($fields[11] ?? 0) + (int) ($fields[12] ?? 0); // utime + stime
        }
        return [$ticks, $rss];
    }

    /** Control plane: keep 30 days of metrics. */
    public static function prune(Database $db, int $days = 30): void
    {
        $db->query('DELETE FROM site_metrics WHERE minute < UTC_TIMESTAMP() - INTERVAL ? DAY LIMIT 50000', [$days]);
        $db->query('DELETE FROM server_metrics WHERE minute < UTC_TIMESTAMP() - INTERVAL ? DAY LIMIT 50000', [$days]);
        $db->query("DELETE FROM jobs WHERE type IN ('site.log_tail', 'autoscale.evaluate') AND status IN ('done','failed') AND created_at < UTC_TIMESTAMP() - INTERVAL 1 HOUR");
        // Lines of jobs that are gone, or that stopped without folding them (a crashed worker).
        $db->query('DELETE l FROM job_log_lines l LEFT JOIN jobs j ON j.id = l.job_id WHERE j.id IS NULL');
        $db->query('DELETE FROM autoscale_events WHERE created_at < UTC_TIMESTAMP() - INTERVAL 90 DAY');
    }
}
