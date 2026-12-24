<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Reports\AttackStats;

/**
 * The live threat map: who is attacking the platform, from where.
 *
 * Four sources, all already collected:
 *  - edge     what Cloudflare blocked or challenged (edge_counts, with country), read every
 *             15 minutes, so the map replays each batch over the following 15 minutes;
 *  - waf      requests the web application firewall blocked on a server (waf_events);
 *  - probe    scanners the probe monitor throttled or banned (probe_alerts);
 *  - ban      addresses added to the platform blocklist (blocked_ips): "ssh" for fail2ban
 *             (SSH and panel sign-in), "ban" for everything else.
 * Server-side events have no country of their own: GeoIp looks it up.
 *
 * Admins get addresses and sites (feed(), country()). The public website gets
 * publicSummary(): countries and rounded counts only, from data at least 15 minutes old.
 */
final class ThreatMap
{
    public const TYPES = ['edge' => 'Blocked at the edge', 'waf' => 'Web application firewall', 'probe' => 'Scanner stopped', 'ban' => 'Banned', 'ssh' => 'SSH or sign-in ban'];
    public const MAX_EVENTS = 400;
    public const MAX_EDGE = 300;
    public const PUBLIC_CACHE_SECONDS = 300;
    public const PUBLIC_DELAY = 900;
    private const BLOCK_ACTIONS = "'block','drop','connection_close','force_connection_close','deny'";

    public function __construct(private readonly Database $db)
    {
    }

    /** Where the lines go: our servers. @return array{lon: float, lat: float, label: string} */
    public static function home(): array
    {
        $h = (array) Config::get('security.map_home', []);
        return [
            'lon' => (float) ($h['lon'] ?? -0.13),
            'lat' => (float) ($h['lat'] ?? 51.51),
            'label' => (string) ($h['label'] ?? 'London'),
        ];
    }

    /**
     * What's new since $since (unix time), for the admin page, which asks every 10 seconds.
     * $edgeAfter is the newest Cloudflare batch the page already has (unix time of its bucket).
     * @return array<string, mixed>
     */
    public function feed(int $since, int $edgeAfter = 0, ?int $now = null): array
    {
        $now ??= time();
        $since = max($since, $now - 3600);
        $from = gmdate('Y-m-d H:i:s', $since);
        $to = gmdate('Y-m-d H:i:s', $now);
        $events = [];

        foreach ($this->db->all(
            "SELECT e.occurred_at AS at, e.client_ip AS ip, s.domain AS site, e.method, e.uri, e.rule_ids
               FROM waf_events e LEFT JOIN sites s ON s.id = e.site_id
              WHERE e.action = 'blocked' AND e.occurred_at > ? AND e.occurred_at <= ?
              ORDER BY e.occurred_at DESC LIMIT " . self::MAX_EVENTS,
            [$from, $to],
        ) as $r) {
            $events[] = $this->event('waf', $r, mb_strimwidth($r['method'] . ' ' . $r['uri'], 0, 90, '…'));
        }
        foreach ($this->db->all(
            "SELECT p.occurred_at AS at, p.client_ip AS ip, s.domain AS site, p.action, p.events
               FROM probe_alerts p LEFT JOIN sites s ON s.id = p.site_id
              WHERE p.action IN ('throttled','banned') AND p.occurred_at > ? AND p.occurred_at <= ?
              ORDER BY p.occurred_at DESC LIMIT " . self::MAX_EVENTS,
            [$from, $to],
        ) as $r) {
            $events[] = $this->event('probe', $r, $r['action'] . ', ' . (int) $r['events'] . ' requests');
        }
        foreach ($this->db->all(
            'SELECT created_at AS at, ip, source, reason FROM blocked_ips WHERE created_at > ? AND created_at <= ? ORDER BY created_at DESC LIMIT ' . self::MAX_EVENTS,
            [$from, $to],
        ) as $r) {
            if (filter_var($r['ip'], FILTER_VALIDATE_IP) === false) {
                continue;   // a range: no one place to draw it from
            }
            $r['site'] = null;
            $events[] = $this->event($r['source'] === 'fail2ban' ? 'ssh' : 'ban', $r, mb_strimwidth((string) $r['reason'], 0, 90, '…'));
        }
        usort($events, static fn ($a, $b) => $a['t'] <=> $b['t']);
        $events = array_slice($events, -self::MAX_EVENTS);

        return [
            'now' => $now,
            'home' => self::home(),
            'events' => $events,
            'edge' => $this->edgeBatch($edgeAfter),
            'totals' => $this->totals($now),
        ];
    }

    /** @param array<string, mixed> $r @return array<string, mixed> */
    private function event(string $type, array $r, string $detail): array
    {
        return [
            't' => (int) strtotime($r['at'] . ' UTC'),
            'type' => $type,
            'cc' => GeoIp::country((string) $r['ip']),
            'ip' => (string) $r['ip'],
            'site' => $r['site'] ?? null,
            'detail' => $detail,
            'n' => 1,
        ];
    }

    /**
     * The newest complete Cloudflare batch after $after: its busiest addresses, to be replayed
     * over the next 15 minutes. Null when there's nothing newer.
     * @return array{bucket: int, total: int, items: list<array<string, mixed>>}|null
     */
    public function edgeBatch(int $after = 0): ?array
    {
        $bucket = $this->db->scalar('SELECT MAX(bucket) FROM edge_counts WHERE bucket > ?', [gmdate('Y-m-d H:i:s', max(0, $after))]);
        if ($bucket === null) {
            return null;
        }
        $where = "c.bucket = ? AND (c.action IN (" . self::BLOCK_ACTIONS . ") OR (c.source <> 'securitylevel' AND c.action LIKE '%challenge'))";
        $total = (int) $this->db->scalar("SELECT COALESCE(SUM(c.events), 0) FROM edge_counts c WHERE {$where}", [$bucket]);
        $items = [];
        foreach ($this->db->all(
            "SELECT c.client_ip AS ip, c.country, c.action, c.rule, c.source, c.as_name, z.name AS zone, SUM(c.events) AS n
               FROM edge_counts c LEFT JOIN zones z ON z.id = c.zone_id
              WHERE {$where}
              GROUP BY c.client_ip, c.country, c.action, c.rule, c.source, c.as_name, z.name
              ORDER BY n DESC LIMIT " . self::MAX_EDGE,
            [$bucket],
        ) as $r) {
            $cc = strtoupper((string) $r['country']);
            $items[] = [
                'type' => 'edge',
                'cc' => preg_match('/^[A-Z]{2}$/', $cc) && !in_array($cc, ['XX', 'T1', 'ZZ'], true) ? $cc : GeoIp::country((string) $r['ip']),
                'ip' => (string) $r['ip'],
                'site' => $r['zone'],
                'detail' => trim($r['action'] . ($r['rule'] !== '' ? ': ' . $r['rule'] : ' (' . $r['source'] . ')')) . ($r['as_name'] ? ' · ' . $r['as_name'] : ''),
                'n' => (int) $r['n'],
            ];
        }
        return ['bucket' => (int) strtotime($bucket . ' UTC'), 'total' => $total, 'items' => $items];
    }

    /**
     * Counts for the last hour and day, by type, and the busiest countries over the day.
     * @return array{hour: array<string, int>, day: array<string, int>, countries: list<array{cc: string, n: int}>}
     */
    public function totals(?int $now = null): array
    {
        $now ??= time();
        $out = ['hour' => [], 'day' => []];
        $countries = [];
        foreach (['hour' => 3600, 'day' => 86400] as $k => $secs) {
            $byCountry = $this->byCountry($now - $secs, $now);
            $sum = array_fill_keys(array_keys(self::TYPES), 0);
            foreach ($byCountry as $cc => $types) {
                foreach ($types as $t => $n) {
                    $sum[$t] += $n;
                }
                if ($k === 'day' && $cc !== '') {
                    $countries[$cc] = array_sum($types);
                }
            }
            $out[$k] = $sum;
        }
        arsort($countries);
        $out['countries'] = [];
        foreach (array_slice($countries, 0, 10, true) as $cc => $n) {
            $out['countries'][] = ['cc' => (string) $cc, 'n' => $n];
        }
        return $out;
    }

    /**
     * Events per country and type between two times ('' = unknown country).
     * Server-side sources are grouped by address first, so the country lookup runs once per address.
     * @return array<string, array<string, int>>
     */
    public function byCountry(int $from, int $to): array
    {
        $f = gmdate('Y-m-d H:i:s', $from);
        $t = gmdate('Y-m-d H:i:s', $to);
        $out = [];
        $add = static function (string $cc, string $type, int $n) use (&$out): void {
            $out[$cc][$type] = ($out[$cc][$type] ?? 0) + $n;
        };
        foreach ($this->db->all(
            "SELECT country, SUM(events) AS n FROM edge_counts
              WHERE bucket >= ? AND bucket < ? AND (action IN (" . self::BLOCK_ACTIONS . ") OR (source <> 'securitylevel' AND action LIKE '%challenge'))
              GROUP BY country",
            [$f, $t],
        ) as $r) {
            $cc = strtoupper((string) $r['country']);
            $add(preg_match('/^[A-Z]{2}$/', $cc) && !in_array($cc, ['XX', 'T1', 'ZZ'], true) ? $cc : '', 'edge', (int) $r['n']);
        }
        $server = [
            'waf' => ["SELECT client_ip AS ip, COUNT(*) AS n FROM waf_events WHERE action = 'blocked' AND occurred_at >= ? AND occurred_at < ? GROUP BY client_ip ORDER BY n DESC LIMIT 20000", 'ip'],
            'probe' => ["SELECT client_ip AS ip, COUNT(*) AS n FROM probe_alerts WHERE action IN ('throttled','banned') AND occurred_at >= ? AND occurred_at < ? GROUP BY client_ip ORDER BY n DESC LIMIT 20000", 'ip'],
            'ban' => ["SELECT ip, CASE WHEN source = 'fail2ban' THEN 'ssh' ELSE 'ban' END AS type, COUNT(*) AS n FROM blocked_ips WHERE created_at >= ? AND created_at < ? GROUP BY ip, type LIMIT 20000", 'ip'],
        ];
        foreach ($server as $type => [$sql]) {
            foreach ($this->db->all($sql, [$f, $t]) as $r) {
                $add(GeoIp::country((string) $r['ip']) ?? '', (string) ($r['type'] ?? $type), (int) $r['n']);
            }
        }
        return $out;
    }

    /**
     * One country over the last day, for the side panel: counts by type, and its busiest addresses
     * with their network (from Cloudflare, when it saw them).
     * @return array{cc: string, types: array<string, int>, addresses: list<array{ip: string, n: int, network: ?string, banned: bool}>}
     */
    public function country(string $cc, ?int $now = null): array
    {
        $cc = strtoupper($cc);
        $now ??= time();
        $f = gmdate('Y-m-d H:i:s', $now - 86400);
        $types = $this->byCountry($now - 86400, $now)[$cc] ?? [];
        $ips = [];
        $net = [];
        foreach ($this->db->all(
            "SELECT client_ip AS ip, MAX(as_name) AS network, SUM(events) AS n FROM edge_counts
              WHERE bucket >= ? AND country = ? AND (action IN (" . self::BLOCK_ACTIONS . ") OR (source <> 'securitylevel' AND action LIKE '%challenge'))
              GROUP BY client_ip ORDER BY n DESC LIMIT 50",
            [$f, $cc],
        ) as $r) {
            $ips[$r['ip']] = (int) $r['n'];
            $net[$r['ip']] = $r['network'];
        }
        foreach ([
            "SELECT client_ip AS ip, COUNT(*) AS n FROM waf_events WHERE action = 'blocked' AND occurred_at >= ? GROUP BY client_ip ORDER BY n DESC LIMIT 5000",
            "SELECT client_ip AS ip, COUNT(*) AS n FROM probe_alerts WHERE action IN ('throttled','banned') AND occurred_at >= ? GROUP BY client_ip ORDER BY n DESC LIMIT 5000",
            'SELECT ip, COUNT(*) AS n FROM blocked_ips WHERE created_at >= ? GROUP BY ip LIMIT 5000',
        ] as $sql) {
            foreach ($this->db->all($sql, [$f]) as $r) {
                if (GeoIp::country((string) $r['ip']) === $cc) {
                    $ips[$r['ip']] = ($ips[$r['ip']] ?? 0) + (int) $r['n'];
                }
            }
        }
        arsort($ips);
        $ips = array_slice($ips, 0, 15, true);
        $banned = $ips === [] ? [] : array_flip(array_column($this->db->all(
            'SELECT ip FROM blocked_ips WHERE ip IN (' . implode(',', array_fill(0, count($ips), '?')) . ') AND (expires_at IS NULL OR expires_at > ?)',
            [...array_map('strval', array_keys($ips)), gmdate('Y-m-d H:i:s', $now)],
        ), 'ip'));
        $addresses = [];
        foreach ($ips as $ip => $n) {
            $addresses[] = ['ip' => (string) $ip, 'n' => $n, 'network' => $net[$ip] ?? null, 'banned' => isset($banned[(string) $ip])];
        }
        return ['cc' => $cc, 'types' => $types, 'addresses' => $addresses];
    }

    /**
     * For the public website: the hour of attacks ending 15 minutes ago, by country, as two
     * rounded counts (edge, firewall). No address, site, customer or network.
     * @return array{window: int, from: string, to: string, total: int, countries: list<array{cc: string, edge: int, firewall: int}>, home: array{lon: float, lat: float, label: string}, updated: string}
     */
    public function publicSummary(?int $now = null): array
    {
        $now ??= time();
        $to = $now - self::PUBLIC_DELAY;
        $from = $to - 3600;
        $rows = [];
        foreach ($this->byCountry($from, $to) as $cc => $types) {
            if ($cc === '') {
                continue;
            }
            $edge = AttackStats::round($types['edge'] ?? 0);
            $fw = AttackStats::round(($types['waf'] ?? 0) + ($types['probe'] ?? 0) + ($types['ban'] ?? 0) + ($types['ssh'] ?? 0));
            if ($edge + $fw > 0) {
                $rows[] = ['cc' => $cc, 'edge' => $edge, 'firewall' => $fw];
            }
        }
        usort($rows, static fn ($a, $b) => ($b['edge'] + $b['firewall']) <=> ($a['edge'] + $a['firewall']) ?: strcmp($a['cc'], $b['cc']));
        $rows = array_slice($rows, 0, 60);
        $home = self::home();
        return [
            'window' => 3600,
            'from' => gmdate('Y-m-d\TH:i:s\Z', $from),
            'to' => gmdate('Y-m-d\TH:i:s\Z', $to),
            'total' => array_sum(array_map(static fn ($r) => $r['edge'] + $r['firewall'], $rows)),
            'countries' => $rows,
            'home' => ['lon' => round($home['lon'], 1), 'lat' => round($home['lat'], 1), 'label' => $home['label']],
            'updated' => gmdate('Y-m-d\TH:i:s\Z', $now),
        ];
    }

    /** publicSummary(), worked out at most every 5 minutes. @return array<string, mixed> */
    public function publicCached(?string $file = null, ?int $now = null): array
    {
        $now ??= time();
        $file ??= sys_get_temp_dir() . '/managehost-attack-map.json';
        $data = is_file($file) ? json_decode((string) @file_get_contents($file), true) : null;
        if (is_array($data) && isset($data['countries'], $data['updated']) && $now - (int) strtotime((string) $data['updated']) < self::PUBLIC_CACHE_SECONDS) {
            return $data;
        }
        $data = $this->publicSummary($now);
        $tmp = $file . '.' . getmypid();
        if (@file_put_contents($tmp, json_encode($data)) !== false) {
            @rename($tmp, $file);
        }
        return $data;
    }
}
