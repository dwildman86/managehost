<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * The platform-wide view (control server, every minute). Each server scores
 * the addresses probing each of its sites separately, so an attack spread
 * across many sites stays under every one of their thresholds. This adds the
 * signals up across every site and server: probe-monitor notices and alerts,
 * and WAF matches. An address that probes correlation.sites sites (default
 * 20) within correlation.window_minutes (10) is banned at the edge on every
 * site; so is a /24 (IPv4) or /64 (IPv6) whose addresses together do, once
 * correlation.range_addresses (3) of them take part. Bans double each time
 * an address comes back (Firewall::escalate).
 */
final class Correlator
{
    public function __construct(private readonly Database $db)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('correlation.enabled', true);
    }

    /** @return list<string> what was banned, for the log */
    public function run(Firewall $firewall, ?int $now = null): array
    {
        if (!self::enabled()) {
            return [];
        }
        $now ??= time();
        $since = gmdate('Y-m-d H:i:s', $now - max(1, (int) Config::get('correlation.window_minutes', 10)) * 60);
        $signals = [
            ...$this->db->all('SELECT client_ip AS ip, site_id, score FROM probe_touches WHERE occurred_at >= ?', [$since]),
            ...$this->db->all('SELECT client_ip AS ip, site_id, score FROM probe_alerts WHERE occurred_at >= ?', [$since]),
            ...$this->db->all('SELECT client_ip AS ip, site_id, LEAST(COUNT(*), 5) AS score FROM waf_events WHERE occurred_at >= ? GROUP BY client_ip, site_id', [$since]),
        ];
        $banned = [];
        $already = array_flip(array_column($this->db->all('SELECT ip FROM blocked_ips'), 'ip'));
        foreach (self::findings($signals, max(2, (int) Config::get('correlation.sites', 20)), max(2, (int) Config::get('correlation.range_addresses', 3))) as $f) {
            if (isset($already[$f['target']]) || isset($already["{$f['target']}/32"]) || isset($already["{$f['target']}/128"])) {
                continue;
            }
            $what = $f['range']
                ? "{$f['addresses']} addresses in {$f['target']} probed {$f['sites']} sites within " . (int) Config::get('correlation.window_minutes', 10) . ' minutes'
                : "probed {$f['sites']} sites within " . (int) Config::get('correlation.window_minutes', 10) . ' minutes (score ' . round($f['score'], 1) . ')';
            $ttl = max(5, (int) Config::get($f['range'] ? 'correlation.range_ban_minutes' : 'correlation.ban_minutes', $f['range'] ? 360 : 1440)) * 60;
            try {
                $cidr = $firewall->ban($f['target'], "across the platform: {$what}", 'correlation', $ttl);
                $banned[] = "{$cidr} ({$what})";
                $already[$cidr] = true;
            } catch (ValidationException) {
                // Our own servers, Cloudflare, the allowlist: never banned.
            }
        }
        return $banned;
    }

    /**
     * Addresses and ranges to ban (pure; unit-tested).
     * @param list<array{ip: string, site_id: int|string, score: float|string}> $signals
     * @return list<array{target: string, range: bool, sites: int, addresses: int, score: float}>
     */
    public static function findings(array $signals, int $minSites = 20, int $minAddresses = 3): array
    {
        $byIp = [];
        $byRange = [];
        foreach ($signals as $s) {
            $ip = (string) $s['ip'];
            if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                continue;
            }
            $site = (int) $s['site_id'];
            $score = (float) $s['score'];
            $byIp[$ip]['sites'][$site] = true;
            $byIp[$ip]['score'] = ($byIp[$ip]['score'] ?? 0.0) + $score;
            $range = self::range($ip);
            $byRange[$range]['sites'][$site] = true;
            $byRange[$range]['ips'][$ip] = true;
            $byRange[$range]['score'] = ($byRange[$range]['score'] ?? 0.0) + $score;
        }
        $out = [];
        $covered = [];
        foreach ($byRange as $range => $r) {
            if (count($r['ips']) >= $minAddresses && count($r['sites']) >= $minSites) {
                $out[] = ['target' => $range, 'range' => true, 'sites' => count($r['sites']), 'addresses' => count($r['ips']), 'score' => $r['score']];
                $covered[$range] = true;
            }
        }
        foreach ($byIp as $ip => $r) {
            if (count($r['sites']) >= $minSites && !isset($covered[self::range($ip)])) {
                $out[] = ['target' => $ip, 'range' => false, 'sites' => count($r['sites']), 'addresses' => 1, 'score' => $r['score']];
            }
        }
        usort($out, static fn ($a, $b) => $b['sites'] <=> $a['sites']);
        return $out;
    }

    /** The /24 (IPv4) or /64 (IPv6) an address is in. */
    public static function range(string $ip): string
    {
        $bin = (string) inet_pton($ip);
        if (strlen($bin) === 4) {
            return inet_ntop(substr($bin, 0, 3) . "\0") . '/24';
        }
        return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
    }
}
