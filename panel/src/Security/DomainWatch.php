<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\Placements;

/**
 * Domain hijacks and lapses, for every domain the platform serves:
 *
 *  - Registration, from the registry's RDAP (via the rdap.org bootstrap),
 *    daily: the expiry date, the nameservers, the registrar and the status
 *    (redemption, pending delete). Nameservers that aren't the zone's
 *    Cloudflare ones, or a new registrar, mean the domain was moved; an
 *    expiry coming up is emailed to the customer too, at 30 and 7 days.
 *  - Certificates, from Certificate Transparency logs (Cert Spotter), every
 *    six hours. Everything public in front of our sites comes from
 *    Cloudflare's edge, whose certificates cover the zone and its wildcard
 *    and come from its CAs; any other certificate issued for a customer's
 *    names (often the first sign of a hijack or a phishing copy) is a
 *    security event.
 *
 * DNS records changed in Cloudflare outside the panel are already reported
 * by the Cloudflare account watch.
 */
final class DomainWatch
{
    /** Cloudflare's edge certificate authorities (Universal and Advanced SSL). */
    private const CLOUDFLARE_CAS = '/Google Trust Services|\bGTS\b|Let\'?s Encrypt|\bISRG\b|SSL\.com|Sectigo|COMODO|DigiCert|Baltimore|Cloudflare/i';

    /** @var (\Closure(string): array{0: int, 1: string})|null tests: url → [status, body] */
    public static ?\Closure $fake = null;

    public function __construct(private readonly Database $db)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('domains.watch', true);
    }

    /** Make the list match the zones and the sites without one. */
    public function sync(): void
    {
        $want = [];
        foreach ($this->db->all("SELECT id, name, user_id FROM zones WHERE status <> 'deleted'") as $z) {
            $want[strtolower((string) $z['name'])] = ['zone_id' => (int) $z['id'], 'user_id' => (int) $z['user_id']];
        }
        foreach ($this->db->all("SELECT domain, user_id FROM sites WHERE zone_id IS NULL AND status NOT IN ('deleting','deleted')") as $s) {
            $d = self::registrable((string) $s['domain']);
            if ($d !== null && !isset($want[$d])) {
                $want[$d] = ['zone_id' => null, 'user_id' => (int) $s['user_id']];
            }
        }
        $have = array_flip(array_map('strval', array_column($this->db->all('SELECT domain FROM domain_watch'), 'domain')));
        foreach ($want as $domain => $row) {
            if (isset($have[$domain])) {
                $this->db->update('domain_watch', $row, 'domain = ?', [$domain]);
            } else {
                $this->db->insert('domain_watch', ['domain' => $domain] + $row);
            }
            unset($have[$domain]);
        }
        foreach (array_keys($have) as $gone) {
            $this->db->query('DELETE FROM domain_watch WHERE domain = ?', [$gone]);
        }
    }

    /** The registered domain for a hostname, near enough without the public suffix list. */
    public static function registrable(string $host): ?string
    {
        $host = strtolower(trim($host, ". \t"));
        if ($host === '' || filter_var($host, FILTER_VALIDATE_IP) || !str_contains($host, '.')) {
            return null;
        }
        $labels = explode('.', $host);
        $n = count($labels);
        $second = $labels[$n - 2];
        $take = strlen($labels[$n - 1]) === 2 && in_array($second, ['co', 'com', 'org', 'net', 'ac', 'gov', 'ltd', 'plc', 'me', 'sch', 'nhs', 'edu', 'gen', 'nom'], true) ? 3 : 2;
        return $n >= $take ? implode('.', array_slice($labels, -$take)) : null;
    }

    /**
     * Registration checks for domains not checked in a day.
     * @return int domains checked
     */
    public function checkRegistrations(?int $now = null, int $limit = 20): int
    {
        $now ??= time();
        $done = 0;
        foreach ($this->db->all(
            'SELECT w.*, IF(z.dns_provider = \'katapult\', z.katapult_ns, z.name_servers) AS name_servers, z.dns_provider, z.dns_target, z.dns_target_ns, z.status AS zone_status FROM domain_watch w LEFT JOIN zones z ON z.id = w.zone_id
              WHERE w.checked_at IS NULL OR w.checked_at < ? ORDER BY w.checked_at IS NOT NULL, w.checked_at LIMIT ' . max(1, $limit),
            [gmdate('Y-m-d H:i:s', $now - 86400)],
        ) as $w) {
            $this->checkOne($w, $now);
            $done++;
        }
        return $done;
    }

    /** @param array<string, mixed> $w */
    private function checkOne(array $w, int $now): void
    {
        $at = gmdate('Y-m-d H:i:s', $now);
        [$status, $body] = self::get('https://rdap.org/domain/' . rawurlencode((string) $w['domain']), ['Accept: application/rdap+json, application/json']);
        $data = json_decode($body, true);
        if ($status !== 200 || !is_array($data)) {
            $this->db->update('domain_watch', ['checked_at' => $at, 'error' => mb_substr($status === 404 ? 'The registry has no RDAP record for it (some country domains don\'t publish one)' : "RDAP answered {$status}", 0, 500)], 'domain = ?', [$w['domain']]);
            return;
        }
        $r = self::parseRdap($data);
        $before = ['registrar' => $w['registrar'], 'nameservers' => json_decode((string) ($w['nameservers'] ?? ''), true)];
        $expected = array_map('strtolower', (array) json_decode((string) ($w['name_servers'] ?? ''), true));
        sort($expected);
        $this->db->update('domain_watch', [
            'ns_matched' => (int) $w['ns_matched'] === 1 || ($expected !== [] && $expected === $r['nameservers']) ? 1 : 0,
            'expires_at' => $r['expires_at'], 'registrar' => $r['registrar'] !== null ? mb_substr($r['registrar'], 0, 255) : null,
            'nameservers' => json_encode($r['nameservers']), 'statuses' => json_encode($r['statuses']),
            'checked_at' => $at, 'error' => null,
        ], 'domain = ?', [$w['domain']]);

        $events = new SecurityEvents($this->db);
        $server = Placements::localServerId();
        if ($w['checked_at'] !== null && $before['registrar'] !== null && $r['registrar'] !== null && strcasecmp((string) $before['registrar'], $r['registrar']) !== 0) {
            $events->record($server, null, 'domain_change', 'critical', "{$w['domain']} moved to another registrar: {$r['registrar']}",
                "It was at {$before['registrar']}. If the customer didn't transfer it, the domain may have been stolen: they should contact both registrars now, and lock it (clientTransferProhibited) once it's back.",
                'registrar:' . $w['domain'] . ':' . sha1($r['registrar']), null, $now);
        }
        if ($w['checked_at'] !== null && is_array($before['nameservers']) && $before['nameservers'] !== [] && $r['nameservers'] !== [] && $before['nameservers'] !== $r['nameservers']) {
            $events->record($server, null, 'domain_change', $w['zone_id'] !== null ? 'critical' : 'warning', "{$w['domain']}'s nameservers changed",
                'From ' . implode(', ', $before['nameservers']) . ' to ' . implode(', ', $r['nameservers']) . '. Whoever runs those nameservers now answers for the domain: its sites, its email and new certificates.',
                'ns:' . $w['domain'] . ':' . sha1(implode(',', $r['nameservers'])), null, $now);
        }
        $this->tellCustomer($w, $r, $now);
    }

    /**
     * @param array<string, mixed> $data an RDAP domain object
     * @return array{expires_at: ?string, registrar: ?string, nameservers: list<string>, statuses: list<string>}
     */
    public static function parseRdap(array $data): array
    {
        $expires = null;
        foreach ((array) ($data['events'] ?? []) as $e) {
            if (strtolower((string) ($e['eventAction'] ?? '')) === 'expiration' && ($t = strtotime((string) ($e['eventDate'] ?? ''))) !== false) {
                $expires = gmdate('Y-m-d H:i:s', $t);
            }
        }
        $ns = [];
        foreach ((array) ($data['nameservers'] ?? []) as $n) {
            if (is_array($n) && ($name = strtolower(rtrim((string) ($n['ldhName'] ?? ''), '.'))) !== '') {
                $ns[] = $name;
            }
        }
        sort($ns);
        $registrar = null;
        foreach ((array) ($data['entities'] ?? []) as $ent) {
            if (in_array('registrar', (array) ($ent['roles'] ?? []), true)) {
                foreach ((array) ($ent['vcardArray'][1] ?? []) as $prop) {
                    if (is_array($prop) && ($prop[0] ?? '') === 'fn' && is_string($prop[3] ?? null)) {
                        $registrar = trim($prop[3]);
                    }
                }
                $registrar ??= isset($ent['handle']) ? 'IANA #' . $ent['handle'] : null;
            }
        }
        return ['expires_at' => $expires, 'registrar' => $registrar, 'nameservers' => array_values(array_unique($ns)), 'statuses' => array_values(array_map('strtolower', array_map('strval', (array) ($data['status'] ?? []))))];
    }

    /** Email the customer as the expiry nears (30 and 7 days, and once lapsed). @param array<string, mixed> $w @param array<string, mixed> $r */
    private function tellCustomer(array $w, array $r, int $now): void
    {
        if ($r['expires_at'] === null || empty($w['user_id'])) {
            return;
        }
        $days = (int) floor((strtotime($r['expires_at'] . ' UTC') - $now) / 86400);
        $step = $days < 0 ? 0 : ($days <= 7 ? 7 : ($days <= 30 ? 30 : null));
        if ($step === null) {
            if ($w['notified_days'] !== null) {
                $this->db->update('domain_watch', ['notified_days' => null], 'domain = ?', [$w['domain']]); // renewed
            }
            return;
        }
        if ($w['notified_days'] !== null && (int) $w['notified_days'] <= $step) {
            return;
        }
        $notices = new AccountNotices($this->db);
        $holder = $notices->holder((int) $w['user_id']);
        if ($holder !== null) {
            $when = gmdate('j F Y', (int) strtotime($r['expires_at'] . ' UTC'));
            $notices->queue((int) $holder['id'], 'domain_expiry',
                $days < 0 ? "{$w['domain']} has expired" : "{$w['domain']} expires " . ($days === 0 ? 'today' : "in {$days} day" . ($days === 1 ? '' : 's')),
                ($days < 0 ? "The registration of {$w['domain']} ran out on {$when}. Its sites and email stop working once the registrar takes it down, and after that someone else can register it." : "The registration of {$w['domain']} runs out on {$when}.")
                    . "\nRenew it with your registrar" . ($r['registrar'] ? " ({$r['registrar']})" : '') . ', and switch on auto-renew so it can\'t lapse. If it has already been renewed, nothing to do.',
                null, $now);
        }
        $this->db->update('domain_watch', ['notified_days' => $step], 'domain = ?', [$w['domain']]);
    }

    /**
     * Certificates issued since the last look, for zones not looked at in six hours.
     * @return int security events recorded
     */
    public function checkCertificates(?int $now = null, int $limit = 10): int
    {
        $now ??= time();
        if (!(bool) Config::get('domains.ct', true)) {
            return 0;
        }
        $recorded = 0;
        foreach ($this->db->all(
            'SELECT * FROM domain_watch WHERE zone_id IS NOT NULL AND (ct_checked_at IS NULL OR ct_checked_at < ?) ORDER BY ct_checked_at IS NOT NULL, ct_checked_at LIMIT ' . max(1, $limit),
            [gmdate('Y-m-d H:i:s', $now - 6 * 3600)],
        ) as $w) {
            $recorded += $this->certificatesFor($w, $now);
        }
        return $recorded;
    }

    /** @param array<string, mixed> $w */
    private function certificatesFor(array $w, int $now): int
    {
        $domain = (string) $w['domain'];
        $first = $w['ct_after'] === null;
        $after = $w['ct_after'];
        $ours = $this->ownNames($w['zone_id'] !== null ? (int) $w['zone_id'] : null);
        $unexpected = [];
        for ($page = 0; $page < 10; $page++) {
            $url = 'https://api.certspotter.com/v1/issuances?domain=' . rawurlencode($domain) . '&include_subdomains=true&expand=dns_names&expand=issuer'
                . ($after !== null ? '&after=' . rawurlencode((string) $after) : '');
            $token = (string) Config::get('domains.certspotter_token', '');
            [$status, $body] = self::get($url, $token !== '' ? ['Authorization: Bearer ' . $token] : []);
            $list = json_decode($body, true);
            if ($status !== 200 || !is_array($list)) {
                $this->db->update('domain_watch', ['ct_checked_at' => gmdate('Y-m-d H:i:s', $now), 'ct_error' => $status === 429 ? 'Cert Spotter rate limit: set domains.certspotter_token' : "Cert Spotter answered {$status}", 'ct_after' => $after], 'domain = ?', [$domain]);
                return 0;
            }
            if ($list === []) {
                break;
            }
            foreach ($list as $c) {
                $after = (string) ($c['id'] ?? $after);
                if (!$first && !self::expected($c, $domain, $ours)) {
                    $unexpected[] = $c;
                }
            }
            if (count($list) < 100) {
                break;
            }
        }
        $this->db->update('domain_watch', ['ct_checked_at' => gmdate('Y-m-d H:i:s', $now), 'ct_error' => null, 'ct_after' => $after], 'domain = ?', [$domain]);
        $events = new SecurityEvents($this->db);
        $recorded = 0;
        foreach (array_slice($unexpected, 0, 10) as $c) {
            $issuer = self::issuer($c);
            $names = array_slice(array_map('strval', (array) ($c['dns_names'] ?? [])), 0, 8);
            $cf = preg_match(self::CLOUDFLARE_CAS, $issuer) === 1;
            if ($events->record(Placements::localServerId(), null, 'certificate_issued', $cf ? 'warning' : 'critical',
                "A certificate for " . ($names[0] ?? $domain) . " was issued outside Cloudflare (by {$issuer})",
                'Names: ' . implode(', ', $names) . "\nValid " . substr((string) ($c['not_before'] ?? ''), 0, 10) . ' to ' . substr((string) ($c['not_after'] ?? ''), 0, 10)
                    . "\nThe platform didn't ask for it (it isn't Cloudflare's, or one of ours for a site on the WILDYE edge), so someone else proved control of this name: a DNS record pointing elsewhere, a hijacked domain, or the customer using another service (a mail host, a SaaS on a subdomain). If it isn't one of theirs, check the zone's DNS and the domain's registration, and revoke it with the CA. Details: https://crt.sh/?q=" . rawurlencode($names[0] ?? $domain),
                'ct:' . ($c['id'] ?? sha1(json_encode($c))), null, $now)) {
                $recorded++;
            }
        }
        return $recorded;
    }

    /**
     * Names the platform gets Let's Encrypt certificates for itself: sites on the
     * WILDYE edge (or moving to it, or on Cloudflare while the edges are down),
     * whose edges and servers ask Let's Encrypt for their names.
     * @return list<string>
     */
    private function ownNames(?int $zoneId): array
    {
        if ($zoneId === null) {
            return [];
        }
        $names = [];
        foreach ($this->db->all(
            "SELECT * FROM sites WHERE zone_id = ?
                AND (edge = 'wildye' OR edge_target = 'wildye' OR edge_fallback_at IS NOT NULL OR cert_issuer IN ('letsencrypt','platform'))",
            [$zoneId],
        ) as $site) {
            $names[] = strtolower((string) $site['domain']);
            $names[] = 'www.' . strtolower((string) $site['domain']);
            foreach (\ManageHost\Provisioning\AppPresets::wildcardNames($site) as $n) {
                $names[] = strtolower($n);
            }
        }
        return array_values(array_unique($names));
    }

    /**
     * Cloudflare's own certificate (from its CAs, covering the zone's wildcard), or
     * one from Let's Encrypt for names the platform serves itself on the WILDYE edge.
     * @param array<string, mixed> $c @param list<string> $ours
     */
    public static function expected(array $c, string $zone, array $ours = []): bool
    {
        $names = array_map(static fn ($n) => strtolower((string) $n), (array) ($c['dns_names'] ?? []));
        foreach ((array) Config::get('domains.ct_ignore', []) as $pattern) {
            foreach ($names as $n) {
                if ($pattern !== '' && fnmatch(strtolower((string) $pattern), $n)) {
                    return true;
                }
            }
        }
        if ($ours !== [] && $names !== [] && preg_match('/Let\'?s Encrypt|\bISRG\b/i', self::issuer($c)) === 1 && array_diff($names, $ours) === []) {
            return true;
        }
        return preg_match(self::CLOUDFLARE_CAS, self::issuer($c)) === 1 && in_array('*.' . strtolower($zone), $names, true);
    }

    /** @param array<string, mixed> $c */
    private static function issuer(array $c): string
    {
        $i = $c['issuer'] ?? null;
        return is_array($i) ? (string) ($i['friendly_name'] ?? $i['name'] ?? 'an unknown CA') : 'an unknown CA';
    }

    /**
     * Lasting problems for the alerts: expiring or lapsed registrations, a
     * domain in redemption, nameservers that aren't Cloudflare's.
     * @return list<array{key: string, severity: string, subject: string, detail: string}>
     */
    public function problems(int $now): array
    {
        $out = [];
        foreach ($this->db->all('SELECT w.*, IF(z.dns_provider = \'katapult\', z.katapult_ns, z.name_servers) AS name_servers, z.dns_provider, z.dns_target, z.dns_target_ns, z.status AS zone_status, u.name AS customer FROM domain_watch w LEFT JOIN zones z ON z.id = w.zone_id LEFT JOIN users u ON u.id = w.user_id WHERE w.checked_at IS NOT NULL AND w.error IS NULL') as $w) {
            $d = (string) $w['domain'];
            $who = $w['customer'] ? " ({$w['customer']})" : '';
            $statuses = (array) json_decode((string) $w['statuses'], true);
            if (array_intersect($statuses, ['redemption period', 'pending delete', 'pending restore'])) {
                $out[] = ['key' => "domain.lapsed:{$d}", 'severity' => 'critical', 'subject' => "{$d} is being deleted by its registry{$who}", 'detail' => 'Status: ' . implode(', ', $statuses) . '. It has expired and will be released for anyone to register: the customer must restore it with their registrar now.'];
            } elseif ($w['expires_at'] !== null) {
                $days = (int) floor((strtotime($w['expires_at'] . ' UTC') - $now) / 86400);
                $warn = (int) Config::get('domains.expiry_days', 30);
                if ($days <= $warn) {
                    $out[] = ['key' => "domain.expiry:{$d}", 'severity' => $days <= 7 ? 'critical' : 'warning',
                        'subject' => $days < 0 ? "{$d} has expired{$who}" : "{$d} expires in {$days} day" . ($days === 1 ? '' : 's') . $who,
                        'detail' => 'Registered with ' . ($w['registrar'] ?: 'an unknown registrar') . ' until ' . $w['expires_at'] . ' UTC. The customer has been emailed (if they have a login). Auto-renew stops this happening.'];
                }
            }
            $expected = array_map('strtolower', (array) json_decode((string) ($w['name_servers'] ?? ''), true));
            $actual = (array) json_decode((string) $w['nameservers'], true);
            sort($expected);
            // A DNS move under way: the new provider's nameservers are expected too.
            $moving = array_map('strtolower', (array) json_decode((string) ($w['dns_target_ns'] ?? ''), true));
            sort($moving);
            $provider = \ManageHost\Dns\DnsMove::label((string) ($w['dns_provider'] ?? 'cloudflare'));
            if ($w['zone_id'] !== null && ((int) $w['ns_matched'] === 1 || $w['zone_status'] === 'active') && $expected !== [] && $actual !== [] && $expected !== $actual && ($moving === [] || $moving !== $actual)) {
                $out[] = ['key' => "domain.ns:{$d}", 'severity' => 'critical', 'subject' => "{$d} doesn't point at its {$provider} nameservers{$who}",
                    'detail' => 'The registry lists ' . implode(', ', $actual) . "; {$provider} expects " . implode(', ', $expected) . '. Until that changes back, someone else answers for the domain' . ($provider === 'Cloudflare' ? ', and Cloudflare will drop the zone after a while.' : '.')];
            }
        }
        return $out;
    }

    /** @param list<string> $headers @return array{0: int, 1: string} */
    private static function get(string $url, array $headers = []): array
    {
        if (self::$fake !== null) {
            return (self::$fake)($url);
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER => ['User-Agent: ManageHost', ...$headers],
        ]);
        $out = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $out === false ? [0, ''] : [$code, mb_substr((string) $out, 0, 4_000_000)];
    }
}
