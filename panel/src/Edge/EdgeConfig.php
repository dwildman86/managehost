<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Services\Placements;

/**
 * The config an edge server runs, in wildye-firewall's format
 * (deploy/config.example.json there): every site on the WILDYE firewall, with
 * its servers, rules and mode, the platform's bans and allowlist, and the
 * shared secrets.
 */
final class EdgeConfig
{
    /** Bans sent to each edge, newest first (the rest wait at Cloudflare and the servers). */
    public const MAX_BANS = 50000;

    public function __construct(private readonly Database $db)
    {
    }

    /** Sites the edges serve: on the WILDYE firewall, or moving to it. @return list<array<string, mixed>> */
    public function sites(): array
    {
        return $this->db->all(
            "SELECT s.*, z.dns_provider AS zone_dns FROM sites s LEFT JOIN zones z ON z.id = s.zone_id WHERE (s.edge = 'wildye' OR s.edge_target = 'wildye' OR s.edge_fallback_at IS NOT NULL)
                AND s.status IN ('active','pending','suspended','error') AND s.cert_issuer IN ('letsencrypt','platform') ORDER BY s.id",
        );
    }

    /**
     * @param array<string, mixed> $node
     * @return array<string, mixed>
     */
    public function build(array $node, ?int $now = null): array
    {
        $now ??= time();
        $c = EdgeNodes::config();
        $nodes = new EdgeNodes($this->db);
        $secrets = $nodes->settings();
        $peers = [];
        foreach ($nodes->all() as $other) {
            if ((int) $other['id'] !== (int) $node['id'] && $other['status'] !== 'retired') {
                $peers[] = (string) $other['ipv4'];
            }
        }
        $cfg = [
            'node' => (string) $node['name'],
            'origin_key' => $secrets['origin_key'],
            'challenge_secret' => $secrets['challenge_secret'],
            'acme' => array_filter(['email' => (string) $c['acme_email'], 'directory' => (string) ($c['acme_directory'] ?? '')]),
            'peers' => $peers,
            'control' => ['url' => EdgeNodes::controlUrl(), 'interval_seconds' => max(10, (int) $c['interval_seconds'])],
            'allow' => array_values(array_filter(array_map('strval', (array) Config::get('firewall.allowlist', [])), static fn ($a) => self::cidr($a))),
            'bans' => $this->bans($now),
            'sites' => [],
        ];
        $lists = [];
        foreach ($this->sites() as $site) {
            $s = $this->site($site, (float) $c['attack_rps']);
            if ($s !== null && ($site['zone_dns'] ?? '') !== 'external' && EdgeCerts::supported($node) && ($m = EdgeCerts::load((int) $site['id'])) !== null) {
                // The site's certificate from the panel (a DNS check): every edge serves the same one from the
                // start, without asking Let's Encrypt itself. A wildcard (Desk cloud) it couldn't get at all.
                $s['cert_pem'] = $m['certificate'];
                $s['key_pem'] = $m['private_key'];
            }
            if ($s !== null && ($extra = \ManageHost\Services\ExtraDomains::edgeHosts($this->db, (int) $site['id'])) !== []
                && (!isset($s['cert_pem']) || in_array(\ManageHost\Services\ExtraDomains::EDGE_FEATURE, self::features($node), true))) {
                // Extra domains: the edge gets their certificates from Let's Encrypt itself. One that serves the
                // site's own certificate needs to know not to use it for them (host_acme).
                $s['hosts'] = array_values(array_unique([...$s['hosts'], ...$extra]));
            }
            if ($s !== null && ($site['zone_dns'] ?? '') === 'external') {
                // The customer's own DNS: the site's servers hold a certificate from the platform's CA.
                if (!OwnDns::edgeSupports($node)) {
                    continue; // this edge can't check those servers yet: update it
                }
                $s['origin_ca_pem'] = OriginCa::certificateIfExists() ?? '';
            }
            if ($s !== null) {
                $cfg['sites'][] = $s;
                foreach ($s['rules'] as $rule) {
                    array_push($lists, ...($rule['list'] ?? []));
                }
            }
        }
        // Objects, not arrays, even when empty: the edge reads them as maps.
        $cfg['lists'] = (object) (new EdgeSecurity($this->db))->lists(array_values(array_unique($lists)), $now);
        $cfg['data'] = (object) EdgeData::sums();
        // An update in place, once the edge is out of DNS (EdgeUpdates).
        if (($update = EdgeUpdates::configFor($node)) !== null) {
            $cfg['update'] = $update;
        }
        return $cfg;
    }

    /**
     * One site, or null when none of its servers can take traffic.
     * @param array<string, mixed> $site
     * @return array<string, mixed>|null
     */
    public function site(array $site, float $attackRps = 400): ?array
    {
        $origins = [];
        foreach ((new Placements($this->db))->forSite((int) $site['id']) as $p) {
            if ((int) $p['in_rotation'] !== 1) {
                continue;
            }
            $a = Placements::addresses($p);
            if ($a['ipv4']) {
                $origins[] = $a['ipv4'] . ':443';
            } elseif ($a['ipv6']) {
                $origins[] = '[' . $a['ipv6'] . ']:443';
            }
        }
        if ($origins === []) {
            return null;
        }
        $hosts = [(string) $site['domain']];
        if ((int) $site['include_www']) {
            $hosts[] = 'www.' . $site['domain'];
        }
        // Desk cloud: every organisation's address, under the site's wildcard certificate.
        $hosts = [...$hosts, ...AppPresets::wildcardNames($site)];
        $security = (new EdgeSecurity($this->db))->settingsFor($site);
        $mode = (string) $site['edge_mode'];
        if ($mode === 'normal' && EdgeSecurity::underAttack($security)) {
            $mode = 'under_attack'; // the zone's security level is "I'm Under Attack!"
        }
        $out = [
            'id' => (int) $site['id'],
            'hosts' => $hosts,
            'origins' => $origins,
            'origin_scheme' => 'https',
            'origin_server_name' => (string) $site['domain'],
            'mode' => $mode,
            'managed' => ['enabled' => true, 'paranoia' => max(1, min(3, (int) $site['edge_paranoia']))],
            'attack_auto' => ['rps' => $attackRps],
            'hsts' => true,
            'robots_ai' => EdgeSecurity::robotsAi($security),
            // The site's own rules first (an allow there exempts it from the rest), then the
            // learned ones, then the zone's security settings.
            'rules' => array_merge($this->rules((int) $site['id']), (new EdgeLearn($this->db))->rules((int) $site['id']), EdgeSecurity::rules($security)),
        ];
        if ($site['edge_rps']) {
            $out['rate'] = ['requests_per_second' => (float) $site['edge_rps'], 'burst' => (int) $site['edge_rps'] * 4];
        }
        if (($site['app_type'] ?? 'website') === 'api') {
            // Programs can't solve the browser check: an API is never challenged (rules and limits still apply).
            $out['challenge_skip'] = ['/'];
        }
        return $out;
    }

    /** What an edge's build says it understands. @param array<string, mixed> $node @return list<string> */
    public static function features(array $node): array
    {
        $r = json_decode((string) ($node['report'] ?? ''), true);
        return is_array($r) ? array_values(array_map('strval', (array) ($r['features'] ?? []))) : [];
    }

    /** @return list<array<string, mixed>> */
    public function rules(int $siteId): array
    {
        $out = [];
        foreach ($this->db->all('SELECT * FROM edge_rules WHERE site_id = ? ORDER BY position, id', [$siteId]) as $r) {
            $rule = ['id' => 'r' . $r['id'], 'description' => (string) $r['description'], 'action' => (string) $r['action']];
            if ($paths = self::lines((string) $r['paths'])) {
                $rule['path_prefix'] = $paths;
            }
            if ($ips = self::lines((string) $r['ips'])) {
                $rule['ip'] = $ips;
            }
            if ($methods = preg_split('/[\s,]+/', strtoupper(trim((string) $r['methods'])), -1, PREG_SPLIT_NO_EMPTY)) {
                $rule['method'] = $methods;
            }
            if (trim((string) $r['user_agent']) !== '') {
                $rule['user_agent_regex'] = (string) $r['user_agent'];
            }
            if ($r['action'] === 'rate') {
                $rule['rate'] = ['requests_per_second' => (float) $r['rate_rps'], 'burst' => (int) ($r['rate_burst'] ?: max(1, (int) ceil((float) $r['rate_rps'] * 4)))];
            }
            $out[] = $rule;
        }
        return $out;
    }

    /** @return list<array{cidr: string, until?: string, reason: string}> */
    private function bans(int $now): array
    {
        $out = [];
        foreach ($this->db->all(
            'SELECT ip, expires_at, reason FROM blocked_ips WHERE expires_at IS NULL OR expires_at > ? ORDER BY id DESC LIMIT ' . self::MAX_BANS,
            [gmdate('Y-m-d H:i:s', $now)],
        ) as $b) {
            if (!self::cidr((string) $b['ip'])) {
                continue;
            }
            $ban = ['cidr' => (string) $b['ip'], 'reason' => mb_substr((string) $b['reason'], 0, 100)];
            if ($b['expires_at']) {
                $ban['until'] = gmdate('Y-m-d\TH:i:s\Z', (int) strtotime($b['expires_at'] . ' UTC'));
            }
            $out[] = $ban;
        }
        return $out;
    }

    /** @return list<string> */
    public static function lines(string $text): array
    {
        return array_values(array_unique(array_filter(array_map('trim', preg_split('/[\r\n]+/', $text) ?: []), static fn ($l) => $l !== '')));
    }

    public static function cidr(string $v): bool
    {
        [$addr, $bits] = str_contains($v, '/') ? explode('/', $v, 2) : [$v, null];
        if (!filter_var($addr, FILTER_VALIDATE_IP)) {
            return false;
        }
        return $bits === null || (ctype_digit($bits) && (int) $bits <= (str_contains($addr, ':') ? 128 : 32));
    }

    /** The body the edge gets, and its ETag. @param array<string, mixed> $cfg @return array{0: string, 1: string} */
    public static function encode(array $cfg): array
    {
        $body = json_encode($cfg, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) . "\n";
        return [$body, hash('sha256', $body)];
    }

    /** Sites whose preset can't go behind the WILDYE edge, and why. @param array<string, mixed> $site */
    public static function unsupported(array $site, string $edge, ?Database $db = null): ?string
    {
        if (isset($site['id']) && ($why = \ManageHost\Services\ExtraDomains::blocksMove($db ?? Database::connection(), $site, $edge)) !== null) {
            return $why;
        }
        if ($edge === 'cloudflare') {
            return null;
        }
        if (AppPresets::of($site) === AppPresets::DESK_CLOUD && isset($site['id'])) {
            // Its own names ({slug}.{domain}) are served under a wildcard certificate; organisations' own
            // domains still need Cloudflare for SaaS, so a site with any can't leave Cloudflare yet.
            $n = (int) ($db ?? Database::connection())->scalar('SELECT COUNT(*) FROM site_hostnames WHERE site_id = ?', [$site['id']]);
            if ($n > 0) {
                return "Desk cloud has {$n} organisation domain" . ($n === 1 ? '' : 's') . ' of their own, which only work through Cloudflare for SaaS so far: remove '
                    . ($n === 1 ? 'it' : 'them') . ' (Domains tab) to move it, or keep it on Cloudflare.';
            }
        }
        return null;
    }
}
