<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Data being taken in bulk, noticed while it happens. Break-ins are caught elsewhere; this catches the copying:
 *
 *  - database: rows each site's database user reads, a minute at a time, from MySQL's own counters
 *    (performance_schema). A dump through SQL injection or a stolen app password reads far more than the
 *    site ever does.
 *  - web: bytes each address downloads from a site in an hour, from its access log. A scraper or an API
 *    being drained pulls far more than any one visitor normally does.
 *
 * Each site is compared with itself: the 95th percentile of its own hourly peaks over the last 14 days,
 * times data_watch.factor, and never below a floor. Until a site has 2 days of history, only far larger
 * amounts (5 × the floor) count. A crossing is a critical security event, once per site (or address) an
 * hour; add bulk_read_db to security.auto_freeze_on to freeze the site as well.
 */
final class DataWatch
{
    public const KIND_DB = 'bulk_read_db';
    public const KIND_HTTP = 'bulk_download';
    private const HISTORY_DAYS = 14;
    private const MIN_SAMPLES = 48;
    private const MAX_IPS = 5000;
    private const SYSTEM_USERS = ['root', 'debian-sys-maint', 'mysql.sys', 'mysql.session', 'mysql.infoschema'];

    public function __construct(private readonly Database $db)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('data_watch.enabled', true);
    }

    public static function dbFloor(): int
    {
        return max(1000, (int) Config::get('data_watch.db_rows_floor', 100000));
    }

    public static function httpFloor(): int
    {
        return max(1, (int) Config::get('data_watch.http_mb_floor', 500)) * 1048576;
    }

    public static function factor(): float
    {
        return max(2.0, (float) Config::get('data_watch.factor', 10));
    }

    /**
     * What counts as bulk for a site, from its own hourly peaks: p95 × factor, at least the floor. With too little
     * history, 5 × the floor (a new site's normal isn't known yet).
     * @param list<int> $history
     */
    public static function threshold(array $history, int $floor, float $factor): int
    {
        if (count($history) < self::MIN_SAMPLES) {
            return $floor * 5;
        }
        sort($history);
        $p95 = $history[min(count($history) - 1, (int) ceil(0.95 * count($history)) - 1)];
        return max($floor, (int) ceil($p95 * $factor));
    }

    /** Rows read since the last look: counters only go up, unless MySQL restarted (then the new count is all new). */
    public static function delta(int $before, int $now): int
    {
        return $now >= $before ? $now - $before : $now;
    }

    /**
     * Add one request to the per-address tally of its hour (kept in the agent's state for this site).
     * @param array<string, mixed> $state
     */
    public static function tally(array &$state, int $at, string $ip, string $path, int $bytes): void
    {
        if ($bytes <= 0 || $ip === '' || self::ignored($ip)) {
            return;
        }
        $hour = gmdate('Y-m-d H:00:00', $at);
        $state['hours'] ??= [];
        $h = &$state['hours'][$hour];
        $h ??= [];
        $route = mb_substr(explode('?', $path, 2)[0], 0, 200);
        $row = &$h[$ip];
        $row ??= ['b' => 0, 'p' => []];
        $row['b'] += $bytes;
        if (isset($row['p'][$route]) || count($row['p']) < 20) {
            $row['p'][$route] = ($row['p'][$route] ?? 0) + $bytes;
        }
        unset($row, $h);
    }

    /** Loopback, and the addresses in data_watch.ignore_ips (an integration you know pulls a lot). */
    public static function ignored(string $ip): bool
    {
        if ($ip === '127.0.0.1' || $ip === '::1') {
            return true;
        }
        foreach ((array) Config::get('data_watch.ignore_ips', []) as $cidr) {
            if (self::inCidr($ip, (string) $cidr)) {
                return true;
            }
        }
        return false;
    }

    public static function inCidr(string $ip, string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', trim($cidr), 2), 2, null);
        $a = @inet_pton($ip);
        $b = @inet_pton((string) $net);
        if ($a === false || $b === false || strlen($a) !== strlen($b)) {
            return false;
        }
        $bits = $bits === null ? strlen($a) * 8 : max(0, min(strlen($a) * 8, (int) $bits));
        $bytes = intdiv($bits, 8);
        if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
            return false;
        }
        $rest = $bits % 8;
        return $rest === 0 || ((ord($a[$bytes]) ^ ord($b[$bytes])) & (0xFF << (8 - $rest)) & 0xFF) === 0;
    }

    // ------------------------------------------------------------------ web

    /**
     * After the access log is read (Metrics): record this hour's biggest downloader and report any address
     * past the site's threshold. Hours before the previous one are dropped from the state.
     * @param array<string, mixed> $state the site's tally, updated in place
     * @return int events recorded
     */
    public function checkHttp(int $siteId, int $serverId, string $domain, array &$state, ?int $now = null): int
    {
        $now ??= time();
        $events = 0;
        $keep = [gmdate('Y-m-d H:00:00', $now), gmdate('Y-m-d H:00:00', $now - 3600)];
        foreach (array_keys($state['hours'] ?? []) as $hour) {
            if (!in_array($hour, $keep, true)) {
                unset($state['hours'][$hour]);
            }
        }
        foreach ($state['hours'] ?? [] as $hour => $ips) {
            if (count($ips) > self::MAX_IPS) {
                uasort($ips, static fn ($a, $b) => $b['b'] <=> $a['b']);
                $state['hours'][$hour] = $ips = array_slice($ips, 0, self::MAX_IPS, true);
            }
            $top = $ips === [] ? 0 : max(array_column($ips, 'b'));
            $this->store($siteId, $serverId, (string) $hour, 'http_ip_bytes_max', $top);
            $limit = self::threshold($this->history($siteId, $serverId, 'http_ip_bytes_max', (string) $hour), self::httpFloor(), self::factor());
            foreach ($ips as $ip => $row) {
                if ($row['b'] < $limit || !empty($row['alerted'])) {
                    continue;
                }
                arsort($row['p']);
                $paths = array_slice($row['p'], 0, 3, true);
                $usual = $this->usual($siteId, $serverId, 'http_ip_bytes_max', (string) $hour);
                $summary = "{$ip} downloaded " . self::bytes($row['b']) . " from {$domain} in an hour";
                $detail = $summary . ($usual !== null ? ' (the most any one address usually downloads in an hour: ' . self::bytes($usual) . ')' : ' (the site has little history yet)') . '. '
                    . 'Mostly: ' . implode(', ', array_map(static fn ($p, $b) => "{$p} (" . self::bytes((int) $b) . ')', array_keys($paths), $paths)) . '. '
                    . 'A scraper, or an API or export being drained. If it isn\'t a known integration, ban the address (site → Incident) and check what those URLs return. Known integrations: data_watch.ignore_ips.';
                if ((new SecurityEvents($this->db))->record($serverId, $siteId, self::KIND_HTTP, 'critical', $summary, $detail, self::KIND_HTTP . ":{$siteId}:{$ip}:" . substr((string) $hour, 0, 13), (string) $ip, $now)) {
                    $events++;
                }
                $state['hours'][$hour][$ip]['alerted'] = true;
            }
        }
        return $events;
    }

    // ------------------------------------------------------------------ database

    /**
     * Each minute on a database server: rows read per site database user since the last look.
     * @param array<string, mixed> $state updated in place (counters at the last look)
     * @return int events recorded
     */
    public function checkDatabase(int $serverId, \PDO $mysql, array &$state, ?int $now = null): int
    {
        $now ??= time();
        $sites = [];
        foreach ($this->db->all("SELECT d.db_user, d.site_id, s.domain FROM `databases` d JOIN sites s ON s.id = d.site_id WHERE d.server_id = ? AND d.site_id IS NOT NULL", [$serverId]) as $d) {
            if (!in_array((string) $d['db_user'], self::SYSTEM_USERS, true)) {
                $sites[(string) $d['db_user']] = ['id' => (int) $d['site_id'], 'domain' => (string) $d['domain']];
            }
        }
        if ($sites === []) {
            return 0;
        }
        $counts = [];
        foreach ($mysql->query('SELECT USER, SUM(SUM_ROWS_SENT) FROM performance_schema.events_statements_summary_by_user_by_event_name WHERE USER IS NOT NULL GROUP BY USER')->fetchAll(\PDO::FETCH_NUM) as [$user, $rows]) {
            if (isset($sites[(string) $user])) {
                $counts[(string) $user] = (int) $rows;
            }
        }
        $first = !isset($state['rows']);
        $minutes = $first ? 1.0 : max(1.0, ($now - (int) ($state['at'] ?? $now - 60)) / 60);
        $bySite = [];
        foreach ($counts as $user => $total) {
            if (!$first && isset($state['rows'][$user])) {
                $site = $sites[$user];
                $bySite[$site['id']] ??= ['domain' => $site['domain'], 'rows' => 0, 'users' => []];
                $d = self::delta((int) $state['rows'][$user], $total);
                $bySite[$site['id']]['rows'] += $d;
                $bySite[$site['id']]['users'][$user] = $d;
            }
        }
        $state['rows'] = $counts;
        $state['at'] = $now;
        $events = 0;
        $hour = gmdate('Y-m-d H:00:00', $now);
        foreach ($bySite as $siteId => $s) {
            $perMinute = (int) round($s['rows'] / $minutes);
            $this->store($siteId, $serverId, $hour, 'db_rows_max_minute', $perMinute, $s['rows']);
            $limit = self::threshold($this->history($siteId, $serverId, 'db_rows_max_minute', $hour), self::dbFloor(), self::factor());
            if ($perMinute < $limit) {
                continue;
            }
            $usual = $this->usual($siteId, $serverId, 'db_rows_max_minute', $hour);
            $summary = "{$s['domain']}: its database read " . number_format($perMinute) . ' rows in a minute';
            arsort($s['users']);
            $detail = $summary . ($usual !== null ? ' (its busiest minute is usually about ' . number_format($usual) . ')' : ' (the site has little history yet)')
                . '. Database user: ' . implode(', ', array_keys($s['users'])) . '. Someone may be copying the database: through SQL injection, the app\'s password, or a planted script. '
                . 'Check the site\'s requests at that minute (Logs) and the Slow queries list; if it isn\'t an export you know about, freeze the site (site → Incident).';
            if ((new SecurityEvents($this->db))->record($serverId, $siteId, self::KIND_DB, 'critical', $summary, $detail, self::KIND_DB . ":{$siteId}:" . substr($hour, 0, 13), null, $now)) {
                $events++;
            }
        }
        return $events;
    }

    // ------------------------------------------------------------------ history

    private function store(int $siteId, int $serverId, string $hour, string $column, int $peak, int $add = 0): void
    {
        $this->db->query(
            "INSERT INTO data_reads (site_id, server_id, hour, db_rows, db_rows_max_minute, http_ip_bytes_max) VALUES (?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE db_rows = db_rows + VALUES(db_rows), {$column} = GREATEST({$column}, VALUES({$column}))",
            [$siteId, $serverId, $hour, $add, $column === 'db_rows_max_minute' ? $peak : 0, $column === 'http_ip_bytes_max' ? $peak : 0],
        );
    }

    /** @return list<int> the site's hourly peaks before $hour */
    private function history(int $siteId, int $serverId, string $column, string $hour): array
    {
        $since = gmdate('Y-m-d H:00:00', (int) strtotime("{$hour} UTC") - self::HISTORY_DAYS * 86400);
        return array_map('intval', array_column($this->db->all(
            "SELECT {$column} AS v FROM data_reads WHERE site_id = ? AND server_id = ? AND hour >= ? AND hour < ?",
            [$siteId, $serverId, $since, $hour],
        ), 'v'));
    }

    private function usual(int $siteId, int $serverId, string $column, string $hour): ?int
    {
        $h = $this->history($siteId, $serverId, $column, $hour);
        if (count($h) < self::MIN_SAMPLES) {
            return null;
        }
        sort($h);
        return $h[min(count($h) - 1, (int) ceil(0.95 * count($h)) - 1)];
    }

    public static function prune(Database $db): void
    {
        $db->query('DELETE FROM data_reads WHERE hour < ? LIMIT 50000', [gmdate('Y-m-d H:00:00', time() - 30 * 86400)]);
    }

    public static function bytes(int $n): string
    {
        return match (true) {
            $n >= 1073741824 => round($n / 1073741824, 1) . ' GB',
            $n >= 1048576 => round($n / 1048576, 1) . ' MB',
            $n >= 1024 => round($n / 1024) . ' KB',
            default => "{$n} B",
        };
    }
}
