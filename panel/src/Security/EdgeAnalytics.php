<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * What Cloudflare's edge stopped before it reached the servers.
 *
 * The control server reads each zone's security events from the GraphQL
 * Analytics API (firewallEventsAdaptive, on every plan) in 15-minute buckets,
 * a few minutes after each closes. It keeps per-address counts for each rule
 * and action (edge_counts) and a sample of the events with their hosts, paths
 * and user agents (edge_events), both for edge.keep_days (90).
 *
 * The data feeds:
 *  - the edge view on each zone's DNS page and the platform-wide one under
 *    Security;
 *  - the blocklist: an address the edge blocked on edge.ban_zones zones
 *    (default 3) within an hour is banned on every zone, with the doubling
 *    bans the other platform-wide bans have;
 *  - alerts and automatic "I'm Under Attack" mode: a bucket with far more
 *    blocks and challenges than the zone normally sees.
 *
 * The API token needs Zone · Analytics : Read. Without it the panel says so
 * on the zone and security pages and tries again every few hours. Cloudflare
 * samples the events of busy zones, so counts are estimates at busy times.
 */
final class EdgeAnalytics
{
    public const BUCKET = 900;

    private const DEFAULTS = [
        'enabled' => true,
        'keep_days' => 90,
        'delay_minutes' => 5,        // Cloudflare's events arrive a little late
        'first_hours' => 1,          // how far back a new zone starts
        'max_catchup_hours' => 24,   // a zone further behind skips ahead
        'page_size' => 5000,
        'pages' => 3,                // per bucket: beyond that the counts are a floor
        'sample' => 200,             // events kept per zone and bucket
        'top' => 1000,               // address/rule combinations counted per bucket
        'queries_per_run' => 40,     // Cloudflare allows 300 GraphQL queries in 5 minutes
        'retry_hours' => 6,          // after a permission error
        'ban_zones' => 3,
        'ban_window_minutes' => 60,
        'ban_min_events' => 10,
        'ban_probe_events' => 50,    // exploit-probe blocks on one zone alone that ban an address (0: off)
        'ban_minutes' => 1440,
        'spike_min_events' => 500,   // in one 15-minute bucket
        'spike_factor' => 10,        // times the zone's normal bucket
    ];

    /** Every field we'd like; some zones or plans refuse a few, so a smaller set is the fallback. */
    private const FIELDS_FULL = 'datetime action source ruleId description rayName clientIP clientCountryName clientAsn clientASNDescription clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath userAgent';
    private const FIELDS_BASIC = 'datetime action source clientIP clientCountryName clientAsn clientRequestPath userAgent';

    /** Events that aren't a block or challenge: not kept. */
    private const IGNORED = ['log', 'allow', 'skip', 'bypass'];

    /** Our own rules whose blocks don't make an address an attacker: it's already banned, or it's from a blocked country/network. */
    private const NOT_EVIDENCE = ['Platform IP blocklist', 'Blocked countries and networks'];

    /** Readable names for what Cloudflare calls the source. */
    private const SOURCES = [
        'firewallCustom' => 'Custom rule',
        'firewallrules' => 'Firewall rule',
        'ratelimit' => 'Rate limiting',
        'securitylevel' => 'Security level',
        'bic' => 'Browser integrity check',
        'hot' => 'Hotlink protection',
        'l7ddos' => 'DDoS protection',
        'waf' => 'Managed rules',
        'firewallManaged' => 'Managed rules',
        'botFight' => 'Bot Fight Mode',
        'botManagement' => 'Bot management',
        'uablock' => 'User agent blocking',
        'ip' => 'IP access rule',
        'iprange' => 'IP access rule',
        'asn' => 'IP access rule',
        'country' => 'IP access rule',
        'zonelockdown' => 'Zone lockdown',
        'validation' => 'Request validation',
        'sanitycheck' => 'Request validation',
        'apiShield' => 'API Shield',
        'dlp' => 'Data loss prevention',
    ];

    private bool $basicFields = false;

    public function __construct(private readonly Database $db, private readonly ?Client $cf = null)
    {
    }

    /** @return array<string, mixed> */
    public static function config(): array
    {
        return array_replace(self::DEFAULTS, (array) Config::get('edge', []));
    }

    public static function enabled(): bool
    {
        return (bool) self::config()['enabled'];
    }

    /** blocked, challenged, solved, failed or other. */
    public static function classify(string $action): string
    {
        $a = strtolower($action);
        return match (true) {
            str_contains($a, 'solved') || str_contains($a, 'bypassed') => 'solved',
            str_contains($a, 'failed') => 'failed',
            str_contains($a, 'challenge') => 'challenged',
            in_array($a, ['block', 'drop', 'connection_close', 'force_connection_close', 'deny'], true) => 'blocked',
            default => 'other',
        };
    }

    /** What stopped it, in words: our rule names without the prefix, Cloudflare features by name. */
    public static function ruleName(string $rule, string $source): string
    {
        $rule = trim((string) preg_replace('/^\[ManageHost\]\s*/', '', $rule));
        $feature = self::SOURCES[$source] ?? ($source !== '' ? $source : 'Cloudflare');
        if ($rule === '' || $source === 'securitylevel') {
            return $feature;
        }
        return in_array($source, ['firewallCustom', 'firewallrules'], true) ? $rule : "{$feature}: {$rule}";
    }

    // ------------------------------------------------------------ collection

    /**
     * Fetch every zone's complete buckets that haven't been read yet.
     * @return list<string> what happened, for the log
     */
    public function collect(?int $now = null): array
    {
        if (!self::enabled() || $this->cf === null) {
            return [];
        }
        $now ??= time();
        $c = self::config();
        $budget = max(1, (int) $c['queries_per_run']);
        $ready = intdiv($now - (int) $c['delay_minutes'] * 60, self::BUCKET) * self::BUCKET; // buckets ending by now
        $log = [];
        $zones = $this->db->all(
            "SELECT z.* FROM zones z WHERE z.status = 'active' AND z.cf_zone_id <> ''
              ORDER BY z.edge_synced_until IS NOT NULL, z.edge_synced_until, z.id",
        );
        foreach ($zones as $zone) {
            if ($budget <= 0) {
                break;
            }
            $zoneId = (int) $zone['id'];
            $checked = $zone['edge_checked_at'] ? strtotime($zone['edge_checked_at'] . ' UTC') : 0;
            if (!empty($zone['edge_message']) && $checked > $now - (int) $c['retry_hours'] * 3600) {
                continue; // it failed recently; don't spend the query budget on it again yet
            }
            $from = $zone['edge_synced_until'] ? strtotime($zone['edge_synced_until'] . ' UTC') : $ready - (int) $c['first_hours'] * 3600;
            $from = max($from, $ready - (int) $c['max_catchup_hours'] * 3600);
            $from = intdiv($from, self::BUCKET) * self::BUCKET;
            $stored = 0;
            try {
                while ($from + self::BUCKET <= $ready && $budget > 0) {
                    [$rows, $queries] = $this->fetch((string) $zone['cf_zone_id'], $from, $from + self::BUCKET, $budget);
                    $budget -= $queries;
                    $stored += $this->store($zoneId, $from, $rows);
                    $from += self::BUCKET;
                    $this->db->update('zones', ['edge_synced_until' => gmdate('Y-m-d H:i:s', $from), 'edge_checked_at' => gmdate('Y-m-d H:i:s', $now), 'edge_message' => null], 'id = ?', [$zoneId]);
                }
            } catch (CloudflareException $e) {
                $this->db->update('zones', ['edge_checked_at' => gmdate('Y-m-d H:i:s', $now), 'edge_message' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$zoneId]);
                $log[] = "{$zone['name']}: {$e->getMessage()}";
                continue;
            }
            if ($stored > 0) {
                $log[] = "{$zone['name']}: {$stored} event(s) blocked or challenged at the edge";
            }
        }
        return $log;
    }

    /**
     * One bucket's events, a page at a time.
     * @return array{list<array<string, mixed>>, int} the events and the queries spent
     */
    private function fetch(string $zoneTag, int $start, int $end, int $budget): array
    {
        $c = self::config();
        $size = max(10, (int) $c['page_size']);
        $rows = [];
        $queries = 0;
        $since = $start;
        $after = null;
        for ($page = 0; $page < max(1, (int) $c['pages']) && $queries < $budget; $page++) {
            $filter = ['datetime_geq' => gmdate('Y-m-d\TH:i:s\Z', $since), 'datetime_lt' => gmdate('Y-m-d\TH:i:s\Z', $end)];
            if ($after !== null) {
                unset($filter['datetime_geq']);
                $filter['datetime_gt'] = $after;
            }
            $batch = $this->page($zoneTag, $filter, $size);
            $queries++;
            $rows = [...$rows, ...$batch];
            if (count($batch) < $size) {
                break;
            }
            $after = (string) end($batch)['datetime'];
        }
        return [$rows, $queries];
    }

    /**
     * @param array<string, string> $filter
     * @return list<array<string, mixed>>
     */
    private function page(string $zoneTag, array $filter, int $size): array
    {
        $query = static fn (string $fields): string => 'query ($zone: String!, $filter: FirewallEventsAdaptiveFilter_InputObject, $limit: Int!) {'
            . ' viewer { zones(filter: {zoneTag: $zone}) { firewallEventsAdaptive(filter: $filter, limit: $limit, orderBy: [datetime_ASC]) { ' . $fields . ' } } } }';
        $vars = ['zone' => $zoneTag, 'filter' => $filter, 'limit' => $size];
        try {
            $data = $this->cf->graphql($query($this->basicFields ? self::FIELDS_BASIC : self::FIELDS_FULL), $vars);
        } catch (CloudflareException $e) {
            // An unknown field fails the whole query: try again with the fields every plan has.
            if ($this->basicFields || !preg_match('/unknown field|cannot query field|not.*(field|available)/i', $e->getMessage())) {
                throw $e;
            }
            $this->basicFields = true;
            $data = $this->cf->graphql($query(self::FIELDS_BASIC), $vars);
        }
        $zones = $data['viewer']['zones'] ?? [];
        return array_values((array) ($zones[0]['firewallEventsAdaptive'] ?? []));
    }

    /**
     * Store a bucket: the counts and a sample.
     * @param list<array<string, mixed>> $rows
     */
    public function store(int $zoneId, int $bucket, array $rows): int
    {
        $c = self::config();
        $rows = array_values(array_filter($rows, static fn ($r) => !in_array(strtolower((string) ($r['action'] ?? '')), self::IGNORED, true)));
        if ($rows === []) {
            return 0;
        }
        $at = gmdate('Y-m-d H:i:s', $bucket);
        $counts = array_slice(self::aggregate($rows), 0, max(1, (int) $c['top']));
        $this->insertMany('edge_counts', ['zone_id', 'bucket', 'action', 'source', 'rule_id', 'rule', 'client_ip', 'country', 'asn', 'as_name', 'events'], array_map(
            static fn ($r) => [$zoneId, $at, $r['action'], $r['source'], $r['rule_id'], $r['rule'], $r['client_ip'], $r['country'], $r['asn'], $r['as_name'], $r['events']],
            $counts,
        ));
        $this->insertMany('edge_events', ['zone_id', 'occurred_at', 'action', 'source', 'rule', 'client_ip', 'country', 'asn', 'host', 'method', 'path', 'user_agent', 'ray'], array_map(
            static fn ($r) => [
                $zoneId, self::when($r['datetime'] ?? null, $bucket), mb_substr((string) ($r['action'] ?? ''), 0, 40), mb_substr((string) ($r['source'] ?? ''), 0, 40),
                mb_substr((string) ($r['description'] ?? ''), 0, 255), mb_substr((string) ($r['clientIP'] ?? ''), 0, 45), mb_substr((string) ($r['clientCountryName'] ?? ''), 0, 8),
                self::asn($r['clientAsn'] ?? null), mb_substr((string) ($r['clientRequestHTTPHost'] ?? ''), 0, 253), mb_substr((string) ($r['clientRequestHTTPMethodName'] ?? ''), 0, 16),
                mb_substr((string) ($r['clientRequestPath'] ?? ''), 0, 512), mb_substr((string) ($r['userAgent'] ?? ''), 0, 512), mb_substr((string) ($r['rayName'] ?? ''), 0, 32),
            ],
            self::sample($rows, max(0, (int) $c['sample'])),
        ));
        return count($rows);
    }

    /**
     * Events counted per address, action and rule, busiest first (pure; unit-tested).
     * @param list<array<string, mixed>> $rows
     * @return list<array{action: string, source: string, rule_id: string, rule: string, client_ip: string, country: string, asn: ?int, as_name: ?string, events: int}>
     */
    public static function aggregate(array $rows): array
    {
        $out = [];
        foreach ($rows as $r) {
            $ip = (string) ($r['clientIP'] ?? '');
            if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                continue;
            }
            $row = [
                'action' => mb_substr((string) ($r['action'] ?? ''), 0, 40),
                'source' => mb_substr((string) ($r['source'] ?? ''), 0, 40),
                'rule_id' => mb_substr((string) ($r['ruleId'] ?? ''), 0, 64),
                'rule' => mb_substr((string) ($r['description'] ?? ''), 0, 255),
                'client_ip' => $ip,
                'country' => mb_substr((string) ($r['clientCountryName'] ?? ''), 0, 8),
                'asn' => self::asn($r['clientAsn'] ?? null),
                'as_name' => isset($r['clientASNDescription']) && $r['clientASNDescription'] !== '' ? mb_substr((string) $r['clientASNDescription'], 0, 255) : null,
            ];
            $key = implode("\0", [$row['action'], $row['source'], $row['rule_id'], $row['rule'], $ip]);
            $out[$key] ??= $row + ['events' => 0];
            $out[$key]['events']++;
        }
        $out = array_values($out);
        usort($out, static fn ($a, $b) => $b['events'] <=> $a['events'] ?: strcmp($a['client_ip'], $b['client_ip']));
        return $out;
    }

    /**
     * Up to $n events spread evenly over the bucket (pure).
     * @param list<array<string, mixed>> $rows
     * @return list<array<string, mixed>>
     */
    public static function sample(array $rows, int $n): array
    {
        $count = count($rows);
        if ($n <= 0 || $count === 0) {
            return [];
        }
        if ($count <= $n) {
            return $rows;
        }
        $out = [];
        for ($i = 0; $i < $n; $i++) {
            $out[] = $rows[intdiv($i * $count, $n)];
        }
        return $out;
    }

    private static function asn(mixed $v): ?int
    {
        return is_numeric($v) && (int) $v > 0 ? (int) $v : null;
    }

    private static function when(mixed $iso, int $fallback): string
    {
        $t = is_string($iso) ? strtotime($iso) : false;
        return gmdate('Y-m-d H:i:s', $t !== false ? $t : $fallback);
    }

    /** @param list<list<mixed>> $rows */
    private function insertMany(string $table, array $columns, array $rows): void
    {
        foreach (array_chunk($rows, 200) as $chunk) {
            $marks = '(' . implode(',', array_fill(0, count($columns), '?')) . ')';
            $this->db->query(
                "INSERT INTO {$table} (" . implode(',', $columns) . ') VALUES ' . implode(',', array_fill(0, count($chunk), $marks)),
                array_merge(...$chunk),
            );
        }
    }

    public static function prune(Database $db, ?int $now = null): void
    {
        $before = gmdate('Y-m-d H:i:s', ($now ?? time()) - max(1, (int) self::config()['keep_days']) * 86400);
        // In slices, so a big backlog doesn't hold one long transaction.
        foreach (['edge_counts' => 'bucket', 'edge_events' => 'occurred_at'] as $table => $col) {
            for ($i = 0; $i < 50 && $db->query("DELETE FROM {$table} WHERE {$col} < ? LIMIT 20000", [$before])->rowCount() === 20000; $i++) {
            }
        }
    }

    // ------------------------------------------------------------ blocklist

    /**
     * Ban addresses the edge blocked on several zones lately.
     * @return list<string> what was banned, for the log
     */
    public function enforce(Firewall $firewall, ?int $now = null): array
    {
        if (!self::enabled()) {
            return [];
        }
        $now ??= time();
        $c = self::config();
        $window = max(15, (int) $c['ban_window_minutes']);
        $signals = $this->db->all(
            'SELECT client_ip AS ip, zone_id, action, source, rule, SUM(events) AS events FROM edge_counts WHERE bucket >= ? GROUP BY client_ip, zone_id, action, source, rule',
            [gmdate('Y-m-d H:i:s', $now - $window * 60 - self::BUCKET)],
        );
        $already = array_flip(array_column($this->db->all('SELECT ip FROM blocked_ips'), 'ip'));
        $banned = [];
        foreach (self::offenders($signals, max(2, (int) $c['ban_zones']), max(1, (int) $c['ban_min_events']), max(0, (int) $c['ban_probe_events'])) as $o) {
            if (isset($already[$o['ip']]) || isset($already["{$o['ip']}/32"]) || isset($already["{$o['ip']}/128"]) || isset($already[Correlator::range($o['ip'])])) {
                continue;
            }
            $what = $o['zones'] > 1
                ? "blocked at Cloudflare's edge on {$o['zones']} zones within {$window} minutes ({$o['events']} requests)"
                : "probing for exploits at Cloudflare's edge: {$o['events']} requests blocked on one zone within {$window} minutes";
            try {
                $cidr = $firewall->ban($o['ip'], $what, 'edge', max(5, (int) $c['ban_minutes']) * 60);
                $banned[] = "{$cidr} ({$what})";
                $already[$cidr] = true;
            } catch (ValidationException) {
                // Our own servers, Cloudflare, the allowlist: never banned.
            }
        }
        return $banned;
    }

    /**
     * Addresses blocked on enough zones (pure; unit-tested). Challenges don't
     * count (a real person on a VPN is challenged everywhere), and neither do
     * blocks by the blocklist itself or by country/network blocking. One zone is enough for an address our
     * exploit-probe rule blocked $probeEvents times or more (backup files, .env, payloads): no visitor does that.
     * @param list<array{ip: string, zone_id: int|string, action: string, source: string, rule: string, events: int|string}> $signals
     * @return list<array{ip: string, zones: int, events: int}>
     */
    public static function offenders(array $signals, int $minZones = 3, int $minEvents = 10, int $probeEvents = 0): array
    {
        $by = [];
        foreach ($signals as $s) {
            $ip = (string) $s['ip'];
            if (!filter_var($ip, FILTER_VALIDATE_IP) || self::classify((string) $s['action']) !== 'blocked') {
                continue;
            }
            $rule = (string) preg_replace('/^\[ManageHost\]\s*/', '', (string) $s['rule']);
            if (in_array($rule, self::NOT_EVIDENCE, true)) {
                continue;
            }
            $by[$ip]['zones'][(int) $s['zone_id']] = true;
            $by[$ip]['events'] = ($by[$ip]['events'] ?? 0) + (int) $s['events'];
            if (str_starts_with($rule, 'Block ') && (str_contains($rule, 'probes') || str_contains($rule, 'attack payloads'))) {
                $zone = (int) $s['zone_id'];
                $by[$ip]['probes'][$zone] = ($by[$ip]['probes'][$zone] ?? 0) + (int) $s['events'];
            }
        }
        $out = [];
        foreach ($by as $ip => $b) {
            $probing = $probeEvents > 0 && max([0, ...array_values($b['probes'] ?? [])]) >= $probeEvents;
            if ((count($b['zones']) >= $minZones && $b['events'] >= $minEvents) || $probing) {
                $out[] = ['ip' => (string) $ip, 'zones' => count($b['zones']), 'events' => (int) $b['events']];
            }
        }
        usort($out, static fn ($a, $b) => [$b['zones'], $b['events']] <=> [$a['zones'], $a['events']]);
        return $out;
    }

    // ------------------------------------------------------------ spikes

    /**
     * The zone's latest bucket against its normal one. Challenges from the
     * security level itself are left out, so "I'm Under Attack" mode doesn't
     * keep itself on.
     * @return array{events: int, baseline: float, bucket: ?string}
     */
    public function spikeSignal(int $zoneId, int $now): array
    {
        $recentFrom = gmdate('Y-m-d H:i:s', $now - 2 * self::BUCKET - (int) self::config()['delay_minutes'] * 60);
        $latest = $this->db->first(
            "SELECT bucket, SUM(events) AS events FROM edge_counts WHERE zone_id = ? AND bucket >= ? AND source <> 'securitylevel' GROUP BY bucket ORDER BY bucket DESC LIMIT 1",
            [$zoneId, $recentFrom],
        );
        if ($latest === null) {
            return ['events' => 0, 'baseline' => 0.0, 'bucket' => null];
        }
        // One address doing nearly all of it is one attacker, which the edge is already stopping and enforce()
        // bans: not a reason to put every visitor through "I'm Under Attack". Count the rest.
        $top = $this->db->first(
            "SELECT client_ip, SUM(events) AS events FROM edge_counts WHERE zone_id = ? AND bucket = ? AND source <> 'securitylevel' GROUP BY client_ip ORDER BY events DESC LIMIT 1",
            [$zoneId, $latest['bucket']],
        );
        if ($top !== null && (int) $top['events'] >= 0.8 * (int) $latest['events']) {
            $latest['events'] = (int) $latest['events'] - (int) $top['events'];
        }
        $end = strtotime($latest['bucket'] . ' UTC') - 3600;
        $total = (int) $this->db->scalar(
            "SELECT COALESCE(SUM(events), 0) FROM edge_counts WHERE zone_id = ? AND bucket >= ? AND bucket < ? AND source <> 'securitylevel'",
            [$zoneId, gmdate('Y-m-d H:i:s', $end - 86400), gmdate('Y-m-d H:i:s', $end)],
        );
        return ['events' => (int) $latest['events'], 'baseline' => round($total / 96, 1), 'bucket' => (string) $latest['bucket']];
    }

    /** Whether a bucket is a spike (pure). @param array<string, mixed>|null $c */
    public static function isSpike(int $events, float $baseline, ?array $c = null): bool
    {
        $c ??= self::config();
        return $events >= max((int) $c['spike_min_events'], (float) $c['spike_factor'] * $baseline);
    }

    /**
     * Zones whose latest bucket is a spike, for the alerts.
     * @return list<array{zone_id: int, name: string, events: int, baseline: float, bucket: string}>
     */
    public function spikes(int $now): array
    {
        if (!self::enabled()) {
            return [];
        }
        $out = [];
        $since = gmdate('Y-m-d H:i:s', $now - 2 * self::BUCKET - (int) self::config()['delay_minutes'] * 60);
        foreach ($this->db->all('SELECT DISTINCT z.id, z.name FROM edge_counts e JOIN zones z ON z.id = e.zone_id WHERE e.bucket >= ?', [$since]) as $z) {
            $s = $this->spikeSignal((int) $z['id'], $now);
            if ($s['bucket'] !== null && self::isSpike($s['events'], $s['baseline'])) {
                $out[] = ['zone_id' => (int) $z['id'], 'name' => (string) $z['name'], 'events' => $s['events'], 'baseline' => $s['baseline'], 'bucket' => $s['bucket']];
            }
        }
        return $out;
    }

    // ------------------------------------------------------------ views

    public const RANGES = ['24h' => 86400, '7d' => 604800, '30d' => 2592000, '90d' => 7776000];

    /**
     * Everything the edge views show, for one zone or all of them.
     * @return array<string, mixed>
     */
    public function overview(?int $zoneId, string $range, ?int $now = null, ?string $source = null): array
    {
        $now ??= time();
        $span = self::RANGES[$range] ?? 86400;
        $step = $span <= 604800 ? 3600 : 86400;
        $end = intdiv($now, $step) * $step + $step;
        $start = $end - (int) ceil($span / $step) * $step;
        $from = gmdate('Y-m-d H:i:s', $start);
        $zoneSql = $zoneId !== null ? ' AND e.zone_id = ' . (int) $zoneId : '';
        // Only the WILDYE edges ('wildye') or only Cloudflare ('cloudflare'); both when null.
        $zoneSql .= match ($source) {
            'wildye' => " AND e.source = '" . \ManageHost\Edge\EdgeReports::SOURCE . "'",
            'cloudflare' => " AND e.source <> '" . \ManageHost\Edge\EdgeReports::SOURCE . "'",
            default => '',
        };

        $series = ['times' => [], 'blocked' => [], 'challenged' => []];
        $slot = [];
        for ($t = $start; $t < $end; $t += $step) {
            $slot[$t] = count($series['times']);
            $series['times'][] = $t;
            $series['blocked'][] = 0;
            $series['challenged'][] = 0;
        }
        $totals = ['blocked' => 0, 'challenged' => 0, 'solved' => 0, 'failed' => 0, 'other' => 0];
        $rows = $this->db->all(
            "SELECT (UNIX_TIMESTAMP(e.bucket) DIV {$step}) * {$step} AS t, e.action, SUM(e.events) AS n
               FROM edge_counts e WHERE e.bucket >= ?{$zoneSql} GROUP BY t, e.action",
            [$from],
        );
        foreach ($rows as $r) {
            $kind = self::classify((string) $r['action']);
            $totals[$kind] += (int) $r['n'];
            $i = $slot[(int) $r['t']] ?? null;
            if ($i !== null && ($kind === 'blocked' || $kind === 'challenged')) {
                $series[$kind][$i] += (int) $r['n'];
            }
        }
        $top = fn (string $select, string $group, int $limit = 10): array => $this->db->all(
            "SELECT {$select}, SUM(e.events) AS events FROM edge_counts e WHERE e.bucket >= ?{$zoneSql} GROUP BY {$group} ORDER BY events DESC LIMIT {$limit}",
            [$from],
        );
        $sampleTop = fn (string $col, int $limit = 10): array => $this->db->all(
            "SELECT e.{$col} AS value, COUNT(*) AS events FROM edge_events e WHERE e.occurred_at >= ? AND e.{$col} <> ''{$zoneSql} GROUP BY e.{$col} ORDER BY events DESC LIMIT {$limit}",
            [$from],
        );
        $rules = [];
        foreach ($top('e.source, e.rule, e.action', 'e.source, e.rule, e.action', 40) as $r) {
            $name = self::ruleName((string) $r['rule'], (string) $r['source']);
            $kind = self::classify((string) $r['action']);
            $rules[$name] ??= ['name' => $name, 'blocked' => 0, 'challenged' => 0, 'events' => 0];
            if (isset($rules[$name][$kind])) {
                $rules[$name][$kind] += (int) $r['events'];
            }
            $rules[$name]['events'] += (int) $r['events'];
        }
        usort($rules, static fn ($a, $b) => $b['events'] <=> $a['events']);
        $ips = $top('e.client_ip, MAX(e.country) AS country, MAX(e.asn) AS asn, COUNT(DISTINCT e.zone_id) AS zones', 'e.client_ip', 15);
        $banned = $ips === [] ? [] : array_flip(array_column($this->db->all(
            'SELECT ip FROM blocked_ips WHERE ip IN (' . implode(',', array_fill(0, count($ips), '?')) . ')',
            array_column($ips, 'client_ip'),
        ), 'ip'));
        foreach ($ips as &$ip) {
            $ip['banned'] = isset($banned[$ip['client_ip']]);
        }
        unset($ip);
        $challenges = $totals['challenged'];
        return [
            'range' => $range,
            'series' => $series,
            'totals' => $totals,
            // Only meaningful when Cloudflare reports the outcomes of challenges.
            'solve_rate' => $challenges > 0 && $totals['solved'] > 0 ? round(min(1, $totals['solved'] / $challenges) * 100, 1) : null,
            'rules' => array_slice(array_values($rules), 0, 10),
            'ips' => $ips,
            'countries' => $top("e.country", 'e.country'),
            'asns' => $top('e.asn, MAX(e.as_name) AS as_name', 'e.asn'),
            'paths' => $sampleTop('path'),
            'hosts' => $sampleTop('host'),
            'agents' => $sampleTop('user_agent', 8),
            'recent' => $this->db->all("SELECT e.*, z.name AS zone FROM edge_events e JOIN zones z ON z.id = e.zone_id WHERE e.occurred_at >= ?{$zoneSql} ORDER BY e.occurred_at DESC, e.id DESC LIMIT 25", [$from]),
        ];
    }

    /**
     * The platform view's extras: every zone's totals, and how the edge
     * compares with what reached the servers.
     * @return array<string, mixed>
     */
    public function platform(string $range, ?int $now = null): array
    {
        $now ??= time();
        $from = gmdate('Y-m-d H:i:s', $now - (self::RANGES[$range] ?? 86400));
        $zones = $this->db->all(
            "SELECT z.id, z.name, z.edge_synced_until, z.edge_message, z.attack_mode_since,
                    COALESCE(SUM(CASE WHEN e.action IN ('block','drop','connection_close','force_connection_close','deny') THEN e.events END), 0) AS blocked,
                    COALESCE(SUM(CASE WHEN e.action LIKE '%challenge' THEN e.events END), 0) AS challenged
               FROM zones z LEFT JOIN edge_counts e ON e.zone_id = z.id AND e.bucket >= ?
              WHERE z.status = 'active' GROUP BY z.id ORDER BY blocked + challenged DESC, z.name",
            [$from],
        );
        $origin = [
            'waf' => (int) $this->db->scalar('SELECT COUNT(*) FROM waf_events WHERE occurred_at >= ?', [$from]),
            'probe' => (int) $this->db->scalar('SELECT COUNT(*) FROM probe_alerts WHERE occurred_at >= ?', [$from]),
            'bans' => $this->db->all('SELECT source, COUNT(*) AS n FROM blocked_ips WHERE created_at >= ? GROUP BY source ORDER BY n DESC', [$from]),
        ];
        // Addresses stopped at the edge that also reached a server and tripped something there.
        $both = $this->db->all(
            "SELECT e.client_ip, SUM(e.events) AS edge_events, COUNT(DISTINCT e.zone_id) AS zones,
                    (SELECT COUNT(*) FROM waf_events w WHERE w.client_ip = e.client_ip AND w.occurred_at >= ?) AS waf,
                    (SELECT COUNT(*) FROM probe_alerts p WHERE p.client_ip = e.client_ip AND p.occurred_at >= ?) AS probe,
                    (SELECT b.source FROM blocked_ips b WHERE b.ip = e.client_ip LIMIT 1) AS banned
               FROM edge_counts e WHERE e.bucket >= ?
              GROUP BY e.client_ip HAVING waf > 0 OR probe > 0 ORDER BY waf + probe DESC, edge_events DESC LIMIT 15",
            [$from, $from, $from],
        );
        return ['zones' => $zones, 'origin' => $origin, 'both' => $both];
    }

    /** Why collection isn't working, if it isn't: the first zone's message, and how many zones have one. @return array{message: ?string, zones: int} */
    public function problem(): array
    {
        $rows = $this->db->all("SELECT edge_message FROM zones WHERE status = 'active' AND edge_message IS NOT NULL");
        return ['message' => $rows[0]['edge_message'] ?? null, 'zones' => count($rows)];
    }
}
