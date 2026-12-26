<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Alerts\WatchState;
use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\Placements;

/**
 * Watching the Cloudflare account. Whoever controls it is past the firewall,
 * DNS and certificates, whatever the servers do. Two checks on the control
 * server:
 *
 *  - drift, hourly: each zone the panel manages still has the settings the
 *    panel set (Full (strict) SSL, HTTPS only, TLS 1.2+, TLS 1.3, origin
 *    pulls), and no DNS record points at one of our servers unproxied, which
 *    publishes its address and bypasses the edge;
 *  - the account's audit log, every five minutes: changes and sign-ins that
 *    didn't come from the control server or one of our servers (an IPv6
 *    address counts by its /64), someone in the dashboard, or a token used
 *    from elsewhere. New members and API tokens, SSL, firewall, Workers and
 *    deleted zones are critical; the rest are warnings. Someone who only
 *    blocked or unblocked addresses (fail2ban elsewhere) is one warning a day.
 *
 * The audit log needs "Account · Account Settings : Read" on the API token
 * (docs/CLOUDFLARE.md). Without it, drift is still checked.
 */
final class CloudflareWatch
{
    /** Changes to these are critical: account access, or ways to bypass or rewrite the sites. */
    /**
     * Blocking and unblocking addresses (zone IP Access Rules, IP list items): what fail2ban and blocklist
     * integrations do all day, on other servers too (GhostParse's fail2ban, for one). Reported once a day per
     * person and address, as a warning, when that's all they did.
     */
    private const BLOCKING = '/firewall.?access.?rule|access_rule|ip_access|list.?items?\b|rules_lists?_items?/i';

    private const CRITICAL = '/member|token|api.?key|role|user|tfa|two.?factor|password|ssl|certificate|firewall|ruleset|waf|worker|access|tunnel|load.?balanc|page.?rule|transform|redirect/i';

    public function __construct(private readonly Database $db, private readonly Client $cf)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('cloudflare.watch', true) && (string) Config::get('cloudflare.api_token', '') !== '' && (string) Config::get('cloudflare.account_id', '') !== '';
    }

    // ------------------------------------------------------------ drift

    /**
     * Compare every zone with what the panel set. Saves the problems found
     * (Alerts raises each as a condition) and returns them.
     * @return list<array{key: string, severity: string, subject: string, detail: string, url: string}>
     */
    public function drift(?int $now = null): array
    {
        $now ??= time();
        $ours = $this->serverAddresses($now);
        $problems = [];
        $errors = [];
        $zones = $this->db->all(
            "SELECT z.* FROM zones z WHERE z.cf_zone_id IS NOT NULL AND z.cf_zone_id <> '' AND z.dns_provider = 'cloudflare' AND EXISTS (SELECT 1 FROM sites s WHERE s.zone_id = z.id AND s.status IN ('active','suspended')) ORDER BY z.id",
        );
        foreach ($zones as $z) {
            $zid = (string) $z['cf_zone_id'];
            $name = (string) $z['name'];
            $url = "/dns/{$z['id']}";
            try {
                $settings = [];
                foreach ((array) $this->cf->request('GET', "/zones/{$zid}/settings") as $s) {
                    if (is_array($s) && isset($s['id'])) {
                        $settings[(string) $s['id']] = $s['value'] ?? null;
                    }
                }
                $wrong = [];
                $critical = false;
                if ((int) ($z['managed_settings'] ?? 1) === 1) {
                    $ssl = (string) ($settings['ssl'] ?? '');
                    if (in_array($ssl, ['off', 'flexible'], true)) {
                        $wrong[] = "SSL is \"{$ssl}\": traffic between Cloudflare and the server " . ($ssl === 'off' ? 'and to visitors is not encrypted' : 'is not encrypted');
                        $critical = true;
                    } elseif ($ssl === 'full') {
                        $wrong[] = 'SSL is "Full", not "Full (strict)": Cloudflare no longer checks the server\'s certificate';
                    }
                    if (($settings['always_use_https'] ?? 'on') !== 'on') {
                        $wrong[] = 'Always Use HTTPS is off';
                    }
                    if (in_array((string) ($settings['min_tls_version'] ?? '1.2'), ['1.0', '1.1'], true)) {
                        $wrong[] = 'the minimum TLS version is ' . $settings['min_tls_version'];
                    }
                }
                if (!empty($z['tls13_at']) && !in_array((string) ($settings['tls_1_3'] ?? 'on'), ['on', 'zrt'], true)) {
                    $wrong[] = 'TLS 1.3 is off, so visitors no longer get post-quantum key agreement';
                }
                if ((int) $z['aop_enabled'] === 1 && ($settings['tls_client_auth'] ?? 'on') !== 'on') {
                    $wrong[] = 'Authenticated Origin Pulls is off: the servers refuse Cloudflare without its certificate, so the sites stop loading';
                    $critical = true;
                }
                if ($wrong !== []) {
                    $problems[] = ['key' => "cloudflare.drift:{$z['id']}", 'severity' => $critical ? 'critical' : 'warning', 'subject' => "{$name}'s Cloudflare settings were changed",
                        'detail' => ucfirst(implode('; ', $wrong)) . '. The panel set these; someone changed them in Cloudflare. If nobody meant to, treat it as an incident. "Apply recommended settings" on the zone\'s DNS page puts them back.', 'url' => $url];
                }
                $exposed = [];
                // Sites set to "direct" point at their servers on purpose.
                $direct = [];
                foreach ($this->db->all("SELECT domain, include_www FROM sites WHERE edge = 'direct' OR edge_target = 'direct'") as $d) {
                    $direct[strtolower((string) $d['domain'])] = true;
                    $direct['www.' . strtolower((string) $d['domain'])] = true;
                }
                foreach ($this->cf->listDnsRecords($zid) as $r) {
                    if (isset($direct[strtolower((string) ($r['name'] ?? ''))])) {
                        continue;
                    }
                    if (in_array($r['type'] ?? '', ['A', 'AAAA'], true) && empty($r['proxied']) && isset($ours[(string) ($r['content'] ?? '')])) {
                        $exposed[] = "{$r['name']} → {$r['content']} ({$ours[(string) $r['content']]})";
                    }
                }
                if ($exposed !== []) {
                    $problems[] = ['key' => "cloudflare.exposed:{$z['id']}", 'severity' => 'critical', 'subject' => "{$name} has DNS records that bypass Cloudflare",
                        'detail' => implode('; ', array_slice($exposed, 0, 10)) . '. These point straight at our servers unproxied: the address is public and visitors skip the edge firewall (and, with origin pulls, can\'t load the site). Turn the proxy (orange cloud) back on.', 'url' => $url];
                }
            } catch (CloudflareException $e) {
                $errors[] = "{$name}: " . mb_substr($e->getMessage(), 0, 200);
            }
        }
        $state = WatchState::get($this->db, 'cloudflare') ?? [];
        WatchState::set($this->db, 'cloudflare', [
            'drift' => $problems, 'drift_at' => gmdate('Y-m-d H:i:s', $now), 'drift_errors' => $errors, 'zones' => count($zones),
        ] + $state, $now);
        return $problems;
    }

    /** @var (\Closure(): ?string)|null tests replace the trace lookup */
    public static ?\Closure $trace = null;

    /**
     * The address Cloudflare's API sees the control server calling from: the
     * trace page on the API's own host, so the same route and address family.
     */
    public static function egressIp(int $resolve = CURL_IPRESOLVE_WHATEVER): ?string
    {
        if (self::$trace !== null) {
            return $resolve === CURL_IPRESOLVE_WHATEVER ? (self::$trace)() : null;
        }
        $ch = curl_init('https://api.cloudflare.com/cdn-cgi/trace');
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_IPRESOLVE => $resolve]);
        $out = curl_exec($ch);
        curl_close($ch);
        return is_string($out) && preg_match('/^ip=([0-9A-Fa-f:.]+)$/m', $out, $m) && filter_var($m[1], FILTER_VALIDATE_IP) ? $m[1] : null;
    }

    /**
     * Our servers' addresses, plus the addresses the control server has been
     * seen calling Cloudflare from in the last 30 days.
     * @return array<string, string> address => server name
     */
    private function serverAddresses(?int $now = null): array
    {
        $now ??= time();
        $state = WatchState::get($this->db, 'cloudflare') ?? [];
        $egress = array_filter((array) ($state['egress'] ?? []), static fn ($at) => is_int($at) && $at > $now - 30 * 86400);
        // Its calls may leave over IPv4 or IPv6, so both (where it has them).
        foreach (self::$trace !== null ? [CURL_IPRESOLVE_WHATEVER] : [CURL_IPRESOLVE_V4, CURL_IPRESOLVE_V6] as $resolve) {
            if (($ip = self::egressIp($resolve)) !== null) {
                $egress[$ip] = $now;
            }
        }
        WatchState::set($this->db, 'cloudflare', ['egress' => $egress] + $state, $now);
        $out = [];
        foreach (array_keys($egress) as $ip) {
            $out[(string) $ip] = 'the control server';
        }
        foreach ($this->db->all("SELECT name, public_ipv4, public_ipv6 FROM servers WHERE status <> 'retired'") as $s) {
            foreach ([$s['public_ipv4'], $s['public_ipv6']] as $ip) {
                if ($ip !== null && $ip !== '') {
                    $out[(string) $ip] = (string) $s['name'];
                }
            }
        }
        return $out;
    }

    // ------------------------------------------------------------ audit log

    /**
     * Read the account's audit log since last time and record what didn't come
     * from our servers as security events (one per person and address).
     * @return int events recorded
     */
    public function audit(?int $now = null): int
    {
        $now ??= time();
        $state = WatchState::get($this->db, 'cloudflare') ?? [];
        $since = (string) ($state['audit_since'] ?? '');
        if ($since === '') {
            // First run: start from now, so the account's history isn't reported.
            WatchState::set($this->db, 'cloudflare', ['audit_since' => gmdate('Y-m-d\TH:i:s\Z', $now), 'audit_seen' => [], 'audit_error' => null, 'audit_at' => gmdate('Y-m-d H:i:s', $now)] + $state, $now);
            return 0;
        }
        $seen = array_flip(array_map('strval', (array) ($state['audit_seen'] ?? [])));
        $entries = [];
        try {
            for ($page = 1; $page <= 10; $page++) {
                $batch = (array) $this->cf->request('GET', "/accounts/{$this->cf->accountId()}/audit_logs", null, [
                    'since' => $since, 'direction' => 'asc', 'per_page' => 100, 'page' => $page,
                ]);
                $entries = [...$entries, ...$batch];
                if (count($batch) < 100) {
                    break;
                }
            }
        } catch (CloudflareException $e) {
            $error = in_array($e->httpStatus, [401, 403], true)
                ? 'The API token can\'t read the account\'s audit log: add "Account · Account Settings : Read" to it'
                : mb_substr($e->getMessage(), 0, 300);
            WatchState::set($this->db, 'cloudflare', ['audit_error' => $error, 'audit_at' => gmdate('Y-m-d H:i:s', $now)] + $state, $now);
            return 0;
        }
        $ours = $this->serverAddresses($now);
        $state = WatchState::get($this->db, 'cloudflare') ?? $state;
        foreach ((array) Config::get('cloudflare.watch_ignore_ips', []) as $ip) {
            $ours[(string) $ip] = 'ignored';
        }
        $groups = [];
        $latest = $since;
        $latestIds = [];
        foreach ($entries as $e) {
            if (!is_array($e) || !isset($e['id'], $e['when'])) {
                continue;
            }
            $id = (string) $e['id'];
            $when = (string) $e['when'];
            if ($when > $latest) {
                $latest = $when;
                $latestIds = [];
            }
            if ($when === $latest) {
                $latestIds[] = $id;
            }
            if (isset($seen[$id])) {
                continue;
            }
            $actor = (array) ($e['actor'] ?? []);
            $ip = (string) ($actor['ip'] ?? '');
            if (strcasecmp((string) ($actor['type'] ?? ''), 'cloudflare') === 0 || self::ours($ip, $ours)) {
                continue; // Cloudflare itself, or the panel
            }
            $action = (array) ($e['action'] ?? []);
            $resource = (array) ($e['resource'] ?? []);
            $type = (string) ($action['type'] ?? '?');
            $what = trim($type . ' ' . (string) ($resource['type'] ?? ''));
            $critical = preg_match(self::CRITICAL, $what) === 1 || preg_match('/^delete/i', $type) && stripos((string) ($resource['type'] ?? ''), 'zone') !== false;
            if (strcasecmp($type, 'login') === 0) {
                $critical = false;
            }
            $who = (string) ($actor['email'] ?? $actor['id'] ?? 'someone');
            $k = $who . '|' . $ip;
            $groups[$k] ??= ['who' => $who, 'ip' => $ip, 'critical' => false, 'lines' => [], 'first' => $id, 'logins' => 0, 'changes' => 0, 'blocking' => true];
            $groups[$k]['blocking'] = $groups[$k]['blocking'] && strcasecmp($type, 'login') !== 0 && preg_match(self::BLOCKING, $what) === 1;
            $groups[$k]['critical'] = $groups[$k]['critical'] || $critical;
            strcasecmp($type, 'login') === 0 ? $groups[$k]['logins']++ : $groups[$k]['changes']++;
            $ok = ($action['result'] ?? true) ? '' : ' (failed)';
            $groups[$k]['lines'][] = substr(str_replace('T', ' ', $when), 0, 16) . " UTC · {$what}{$ok}" . (isset($resource['id']) ? " · {$resource['id']}" : '');
        }
        $events = new SecurityEvents($this->db);
        $server = Placements::localServerId();
        $recorded = 0;
        foreach ($groups as $g) {
            $parts = [];
            if ($g['changes'] > 0) {
                $parts[] = $g['changes'] . ' change' . ($g['changes'] === 1 ? '' : 's');
            }
            if ($g['logins'] > 0) {
                $parts[] = $g['logins'] . ' sign-in' . ($g['logins'] === 1 ? '' : 's');
            }
            $from = $g['ip'] !== '' ? " from {$g['ip']}" : '';
            $lines = implode("\n", array_slice($g['lines'], 0, 20)) . (count($g['lines']) > 20 ? "\n…and " . (count($g['lines']) - 20) . ' more' : '');
            if ($g['blocking']) {
                // Only addresses blocked or unblocked: one warning a day for this person and address.
                $summary = "Cloudflare: addresses blocked or unblocked by {$g['who']}{$from}, not through the panel";
                $detail = $lines . "\nOnly IP blocks were added or removed, as fail2ban or a blocklist on another server does (GhostParse's fail2ban, for one). You'll hear about this address once a day at most. If it's one of yours, add it (or its range) to cloudflare.watch_ignore_ips to stop these; if not, someone has a Cloudflare token: revoke the ones you don't recognise.";
                $severity = 'warning';
                $key = 'cf-audit-blocks:' . substr(sha1(strtolower($g['who']) . '|' . self::network($g['ip'])), 0, 16) . ':' . gmdate('Y-m-d', $now);
            } else {
                $summary = 'Cloudflare: ' . implode(' and ', $parts) . " by {$g['who']}{$from}, not through the panel";
                $detail = $lines . "\nIf this was you or your team, nothing to do. If not, someone has access to the Cloudflare account: change its password and two-factor, revoke API tokens you don't recognise, and check its members.";
                $severity = $g['critical'] ? 'critical' : 'warning';
                $key = 'cf-audit:' . $g['first'];
            }
            if ($events->record($server, null, 'cloudflare_change', $severity, $summary, $detail, $key, $g['ip'] !== '' ? $g['ip'] : null, $now, mb_substr($g['who'], 0, 64))) {
                $recorded++;
            }
        }
        WatchState::set($this->db, 'cloudflare', [
            'audit_since' => $latest, 'audit_seen' => array_slice($latestIds, -200), 'audit_error' => null, 'audit_at' => gmdate('Y-m-d H:i:s', $now),
        ] + $state, $now);
        return $recorded;
    }

    /** @param array<string, string> $ours */
    private static function ours(string $ip, array $ours): bool
    {
        if ($ip === '') {
            return false;
        }
        if (isset($ours[$ip])) {
            return true;
        }
        $net = self::network($ip);
        foreach (array_keys($ours) as $entry) {
            if (str_contains($entry, '/') ? DataWatch::inCidr($ip, $entry) : ($net !== $ip && self::network($entry) === $net)) {
                return true;
            }
        }
        return false;
    }

    /**
     * An IPv6 address's /64 (one server's, whichever of its addresses it calls from: they change), an IPv4 address
     * as it is.
     */
    public static function network(string $ip): string
    {
        if (!str_contains($ip, ':') || ($bin = @inet_pton($ip)) === false || strlen($bin) !== 16) {
            return $ip;
        }
        return (string) inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
    }
}
