<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Security\AsnDb;
use ManageHost\Security\SecurityManager;

/**
 * Rules learned from what was stopped, hourly on the control server.
 *
 * Applied by themselves (narrow and easy to undo), platform-wide:
 *  - a user agent that isn't a browser, seen attacking several sites from
 *    several addresses;
 *  - a path that only attack tools ask for (a file type or hidden folder a
 *    site wouldn't serve), asked for on several sites from several addresses.
 * Each starts as a log-only trial (trial_hours). If, during the trial, it
 * matched only addresses with a history of attacks, or nothing at all, it
 * starts blocking; if it also matched addresses we know nothing bad about, it
 * waits for an administrator instead. A blocking rule lapses expire_days after
 * its last match.
 *
 * Suggested, for an administrator to apply (they could turn away real
 * visitors): a country or network that most of a zone's stopped traffic comes
 * from. Applying one adds it to the zone's security settings, at Cloudflare
 * and on the WILDYE firewall alike.
 */
final class EdgeLearn
{
    private const DEFAULTS = [
        'enabled' => true,
        'trial_hours' => 24,
        'expire_days' => 30,
        'ua_min_ips' => 5, 'ua_min_zones' => 2, 'ua_min_events' => 30,
        'path_min_ips' => 5, 'path_min_zones' => 3,
        'country_share' => 0.5, 'country_min_events' => 300, 'country_min_ips' => 20,
        'asn_share' => 0.3, 'asn_min_events' => 200, 'asn_min_ips' => 10,
        'max_rules' => 500,
    ];

    /** User agents never learned: link previews, monitors, payment providers, mobile app frameworks. */
    private const NEVER_UA = [
        'dalvik/', 'cfnetwork/', 'darwin/', 'facebookexternalhit', 'facebookcatalog', 'twitterbot', 'slackbot', 'whatsapp', 'linkedinbot',
        'discordbot', 'telegrambot', 'skypeuripreview', 'pinterest', 'uptimerobot', 'pingdom', 'statuscake', 'site24x7', 'betteruptime',
        'better uptime', 'freshping', 'hetrixtools', 'stripe', 'paypal', 'gocardless', 'truelayer', 'letsencrypt', 'certbot', 'googlebot',
        'bingbot', 'applebot', 'duckduckbot', 'yandex', 'baiduspider', 'google', 'microsoft', 'apple', 'ghostparse', 'wildye', 'managehost',
    ];

    /** File types and folders a probe asks for and a site doesn't serve at an unknown address. */
    private const PROBE_PATH = '~(?:\.(?:php\d?|phtml|env|bak|backup|old|orig|save|swp|sql|db|sqlite|zip|tar|tgz|gz|7z|rar|asp|aspx|ashx|jsp|jspx|cgi|pl|ini|conf|cfg|config|yml|yaml|log|pem|key|htaccess|htpasswd|ds_store)$|/\.[a-z0-9_-]+(?:/|$))~i';

    /** Paths never learned (a site may serve them). */
    private const NEVER_PATH = ['/', '/index.php', '/favicon.ico', '/robots.txt', '/sitemap.xml', '/ads.txt', '/security.txt', '/humans.txt', '/manifest.json'];

    public function __construct(private readonly Database $db)
    {
    }

    /** @return array<string, mixed> */
    public static function settings(): array
    {
        return array_replace(self::DEFAULTS, (array) Config::get('edge_firewall.learn', []));
    }

    /**
     * The learned rules the edges run for a site: the platform's (and the site's zone's, should
     * there ever be any). A trial rule only logs.
     * @return list<array<string, mixed>>
     */
    public function rules(int $siteId): array
    {
        try {
            $rows = $this->db->all(
                "SELECT * FROM edge_learned WHERE status IN ('trial','active') AND kind IN ('ua','path')
                   AND (zone_id = 0 OR zone_id = (SELECT COALESCE(zone_id, 0) FROM sites WHERE id = ?)) ORDER BY id",
                [$siteId],
            );
        } catch (\PDOException) {
            return []; // before the migration
        }
        $out = [];
        foreach ($rows as $r) {
            $rule = [
                'id' => 'l' . $r['id'],
                'description' => 'Learned: ' . ($r['kind'] === 'ua' ? 'user agent' : 'path') . ' ' . $r['value'],
                'action' => $r['status'] === 'trial' ? 'log' : $r['action'],
            ];
            if ($r['kind'] === 'ua') {
                $rule['ua_contains'] = [(string) $r['value']];
                $rule['not_verified_bot'] = true;
            } else {
                $rule['path'] = [(string) $r['value']];
            }
            $out[] = $rule;
        }
        return $out;
    }

    /** User agents learned and blocking, for Cloudflare's bot rule too. @return list<string> */
    public function activeUserAgents(): array
    {
        try {
            return array_map('strval', array_column($this->db->all("SELECT value FROM edge_learned WHERE zone_id = 0 AND kind = 'ua' AND status = 'active' ORDER BY value LIMIT 50"), 'value'));
        } catch (\PDOException) {
            return [];
        }
    }

    /** The product name a user agent starts with ("Python-Requests/2.31" → "python-requests/"), or null for browsers. */
    public static function token(string $ua): ?string
    {
        $ua = strtolower(trim($ua));
        if ($ua === '' || str_starts_with($ua, 'mozilla/') || str_starts_with($ua, 'opera/')) {
            return null;
        }
        $first = (string) preg_split('/[\s;(]+/', $ua, 2)[0];
        $name = preg_replace('~/.*$~', '/', $first) ?? '';
        $name = rtrim($name, '/') === '' ? '' : $name;
        if (strlen(rtrim($name, '/')) < 4 || !preg_match('~^[a-z][a-z0-9._+-]*/?$~', $name)) {
            return null;
        }
        foreach (self::NEVER_UA as $n) {
            if (str_contains($name, $n) || str_contains($n, rtrim($name, '/'))) {
                return null;
            }
        }
        foreach (array_merge(SecurityManager::SCANNER_USER_AGENTS, SecurityManager::AI_USER_AGENTS, EdgeSecurity::AUTOMATION_USER_AGENTS) as $known) {
            if (str_contains($name, $known) || str_contains($known, rtrim($name, '/'))) {
                return null; // already blocked or challenged by name
            }
        }
        return $name;
    }

    /** The path of a probe worth learning, or null. */
    public static function probePath(string $uri): ?string
    {
        $path = strtolower((string) parse_url('http://x' . (str_starts_with($uri, '/') ? $uri : '/' . $uri), PHP_URL_PATH));
        if ($path === '' || strlen($path) > 200 || in_array($path, self::NEVER_PATH, true) || str_starts_with($path, '/.well-known/') || str_starts_with($path, '/.wfw/')) {
            return null;
        }
        if (!preg_match(self::PROBE_PATH, $path)) {
            return null;
        }
        if (str_ends_with($path, '.sql') || str_ends_with($path, '.bak')) {
            return null; // every .sql and .bak is blocked already (EdgeSecurity)
        }
        foreach (array_merge(SecurityManager::PROBE_PATHS, SecurityManager::CMS_PROBE_PATHS) as $known) {
            if (str_contains($path, $known)) {
                return null; // blocked already
            }
        }
        return $path;
    }

    /**
     * Hourly: end trials, lapse quiet rules, count hits, and look for new ones.
     * @return list<string> what happened
     */
    public function run(?int $now = null): array
    {
        $now ??= time();
        $c = self::settings();
        if (!$c['enabled']) {
            return [];
        }
        $log = [];
        $this->countHits($now);
        foreach ($this->endTrials($now) as $line) {
            $log[] = $line;
        }
        $n = $this->db->query("UPDATE edge_learned SET status = 'expired' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < ?", [gmdate('Y-m-d H:i:s', $now)])->rowCount();
        if ($n > 0) {
            $log[] = "{$n} learned rule(s) lapsed after " . (int) $c['expire_days'] . ' quiet days';
        }
        // Dismissed suggestions may come back after 30 days.
        $this->db->query("DELETE FROM edge_learned WHERE status IN ('dismissed','expired','removed') AND COALESCE(IF(status = 'expired', expires_at, NULL), decided_at, created_at) < ?", [gmdate('Y-m-d H:i:s', $now - 30 * 86400)]);
        $since = gmdate('Y-m-d H:i:s', $now - 86400);
        $open = (int) $this->db->scalar("SELECT COUNT(*) FROM edge_learned WHERE zone_id = 0 AND status IN ('trial','active','suggested')");
        foreach ($this->userAgentCandidates($since, $c) as $token => $ev) {
            if ($open >= (int) $c['max_rules']) {
                break;
            }
            if ($this->propose(0, 'ua', $token, 'block', "user agent seen attacking {$ev['zones']} sites from {$ev['ips']} addresses", $ev, $now)) {
                $log[] = "learning: user agent {$token} on trial";
                $open++;
            }
        }
        foreach ($this->pathCandidates($since, $c) as $path => $ev) {
            if ($open >= (int) $c['max_rules']) {
                break;
            }
            if ($this->propose(0, 'path', $path, 'block', "asked for on {$ev['zones']} sites by {$ev['ips']} addresses", $ev, $now)) {
                $log[] = "learning: path {$path} on trial";
                $open++;
            }
        }
        foreach ($this->zoneSuggestions($since, $c, $now) as $line) {
            $log[] = $line;
        }
        return $log;
    }

    /**
     * Non-browser user agents in what was stopped in the last day, by how widely they attacked.
     * @param array<string, mixed> $c
     * @return array<string, array{ips: int, zones: int, events: int, sample: string}>
     */
    public function userAgentCandidates(string $since, array $c): array
    {
        $seen = [];
        foreach ($this->db->all(
            "SELECT user_agent, client_ip, zone_id FROM edge_events WHERE occurred_at >= ? AND user_agent <> '' AND user_agent NOT LIKE 'Mozilla/%' LIMIT 200000",
            [$since],
        ) as $e) {
            $t = self::token((string) $e['user_agent']);
            if ($t === null) {
                continue;
            }
            $seen[$t]['ips'][(string) $e['client_ip']] = true;
            $seen[$t]['zones'][(int) $e['zone_id']] = true;
            $seen[$t]['events'] = ($seen[$t]['events'] ?? 0) + 1;
            $seen[$t]['sample'] ??= mb_substr((string) $e['user_agent'], 0, 200);
        }
        return $this->wide($seen, (int) $c['ua_min_ips'], (int) $c['ua_min_zones'], (int) $c['ua_min_events']);
    }

    /**
     * Probe paths in what was stopped in the last day, by how widely they were asked for.
     * @param array<string, mixed> $c
     * @return array<string, array{ips: int, zones: int, events: int, sample: string}>
     */
    public function pathCandidates(string $since, array $c): array
    {
        $seen = [];
        foreach ($this->db->all("SELECT path, client_ip, zone_id FROM edge_events WHERE occurred_at >= ? AND path <> '' LIMIT 200000", [$since]) as $e) {
            $p = self::probePath((string) $e['path']);
            if ($p === null) {
                continue;
            }
            $seen[$p]['ips'][(string) $e['client_ip']] = true;
            $seen[$p]['zones'][(int) $e['zone_id']] = true;
            $seen[$p]['events'] = ($seen[$p]['events'] ?? 0) + 1;
            $seen[$p]['sample'] ??= mb_substr((string) $e['path'], 0, 200);
        }
        return $this->wide($seen, (int) $c['path_min_ips'], (int) $c['path_min_zones'], 0);
    }

    /**
     * @param array<string, array{ips: array<string, bool>, zones: array<int, bool>, events: int, sample: string}> $seen
     * @return array<string, array{ips: int, zones: int, events: int, sample: string}>
     */
    private function wide(array $seen, int $minIps, int $minZones, int $minEvents): array
    {
        $out = [];
        foreach ($seen as $k => $v) {
            $ev = ['ips' => count($v['ips']), 'zones' => count($v['zones']), 'events' => $v['events'], 'sample' => $v['sample']];
            if ($ev['ips'] >= $minIps && $ev['zones'] >= $minZones && $ev['events'] >= $minEvents) {
                $out[(string) $k] = $ev;
            }
        }
        uasort($out, static fn ($a, $b) => $b['events'] <=> $a['events']);
        return $out;
    }

    /** A new trial rule, unless this one is known already (in any state). @param array<string, mixed> $evidence */
    private function propose(int $zoneId, string $kind, string $value, string $action, string $reason, array $evidence, int $now): bool
    {
        if ($this->db->scalar('SELECT 1 FROM edge_learned WHERE zone_id = ? AND kind = ? AND value = ?', [$zoneId, $kind, $value])) {
            return false;
        }
        $trial = in_array($kind, ['ua', 'path'], true);
        $this->db->insert('edge_learned', [
            'zone_id' => $zoneId, 'kind' => $kind, 'value' => mb_substr($value, 0, 255), 'action' => $action,
            'status' => $trial ? 'trial' : 'suggested', 'reason' => mb_substr($reason, 0, 255),
            'evidence' => json_encode($evidence, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'created_at' => gmdate('Y-m-d H:i:s', $now),
            'trial_until' => $trial ? gmdate('Y-m-d H:i:s', $now + (int) self::settings()['trial_hours'] * 3600) : null,
        ]);
        return true;
    }

    /**
     * Trials that are over: blocking if what they matched (and was let through) came only from
     * addresses with a history of attacks; waiting for an administrator if not.
     * @return list<string>
     */
    private function endTrials(int $now): array
    {
        $log = [];
        $c = self::settings();
        foreach ($this->db->all("SELECT * FROM edge_learned WHERE status = 'trial' AND trial_until <= ?", [gmdate('Y-m-d H:i:s', $now)]) as $r) {
            $ips = array_map('strval', array_column($this->db->all(
                'SELECT DISTINCT client_ip FROM edge_monitor WHERE rule = ? AND occurred_at >= ? LIMIT 1000',
                ['l' . $r['id'], $r['created_at']],
            ), 'client_ip'));
            $clean = array_values(array_filter($ips, fn ($ip) => !$this->hasHistory($ip, $now)));
            $evidence = json_decode((string) $r['evidence'], true) ?: [];
            $evidence['trial'] = ['let_through' => count($ips), 'no_history' => count($clean), 'examples' => array_slice($clean, 0, 5)];
            $label = ($r['kind'] === 'ua' ? 'user agent ' : 'path ') . $r['value'];
            if ($clean === []) {
                $this->db->update('edge_learned', [
                    'status' => 'active', 'evidence' => json_encode($evidence, JSON_UNESCAPED_SLASHES),
                    'expires_at' => gmdate('Y-m-d H:i:s', $now + (int) $c['expire_days'] * 86400),
                    'decided_by' => 'automatically', 'decided_at' => gmdate('Y-m-d H:i:s', $now),
                ], 'id = ?', [$r['id']]);
                $log[] = "learning: now blocking {$label} on every site";
            } else {
                $this->db->update('edge_learned', [
                    'status' => 'suggested', 'evidence' => json_encode($evidence, JSON_UNESCAPED_SLASHES), 'trial_until' => gmdate('Y-m-d H:i:s', $now),
                    'reason' => mb_substr($r['reason'] . '; ' . count($clean) . ' address(es) with no history of attacks sent it too', 0, 255),
                ], 'id = ?', [$r['id']]);
                $log[] = "learning: {$label} needs a look (" . count($clean) . ' address(es) with no history of attacks)';
            }
        }
        return $log;
    }

    /** Whether an address was banned, or stopped at an edge, in the last week. */
    private function hasHistory(string $ip, int $now): bool
    {
        $week = gmdate('Y-m-d H:i:s', $now - 7 * 86400);
        return (bool) ($this->db->scalar('SELECT 1 FROM ban_strikes WHERE ip = ? AND last_at >= ?', [$ip, $week])
            ?: $this->db->scalar('SELECT 1 FROM blocked_ips WHERE ip = ?', [$ip])
            ?: $this->db->scalar("SELECT 1 FROM edge_events WHERE client_ip = ? AND occurred_at >= ? AND rule NOT REGEXP '^l[0-9]+' LIMIT 1", [$ip, $week]));
    }

    /** Matches of blocking rules: renew them while they keep matching. */
    private function countHits(int $now): void
    {
        $c = self::settings();
        $rows = $this->db->all("SELECT id, last_hit_at FROM edge_learned WHERE status = 'active' AND kind IN ('ua','path')");
        foreach ($rows as $r) {
            $from = $r['last_hit_at'] ?? gmdate('Y-m-d H:i:s', $now - 3600);
            $hit = $this->db->first(
                'SELECT SUM(events) AS n, MAX(bucket) AS last FROM edge_counts WHERE rule_id = ? AND bucket > ?',
                ['l' . $r['id'], $from],
            );
            if ($hit !== null && (int) $hit['n'] > 0) {
                $this->db->query(
                    'UPDATE edge_learned SET hits = hits + ?, last_hit_at = ?, expires_at = ? WHERE id = ?',
                    [(int) $hit['n'], $hit['last'], gmdate('Y-m-d H:i:s', $now + (int) $c['expire_days'] * 86400), $r['id']],
                );
            }
        }
    }

    /**
     * A country or network most of a zone's stopped traffic comes from, not already in its settings.
     * @param array<string, mixed> $c
     * @return list<string>
     */
    private function zoneSuggestions(string $since, array $c, int $now): array
    {
        $log = [];
        foreach ($this->db->all('SELECT zone_id, SUM(events) AS total FROM edge_counts WHERE bucket >= ? GROUP BY zone_id', [$since]) as $z) {
            $total = (int) $z['total'];
            $zone = $this->db->first('SELECT * FROM zones WHERE id = ?', [$z['zone_id']]);
            if ($zone === null || $total <= 0) {
                continue;
            }
            $s = SecurityManager::settingsFor($zone);
            $api = ($s['profile'] ?? 'website') === 'api';
            $action = $api ? 'block' : 'challenge';
            foreach (['country' => 'country', 'asn' => 'asn'] as $kind => $col) {
                $top = $this->db->first(
                    "SELECT {$col} AS value, SUM(events) AS events, COUNT(DISTINCT client_ip) AS ips FROM edge_counts
                      WHERE zone_id = ? AND bucket >= ? AND {$col} IS NOT NULL AND {$col} <> '' AND {$col} <> '0'
                      GROUP BY {$col} ORDER BY events DESC LIMIT 1",
                    [$z['zone_id'], $since],
                );
                if ($top === null) {
                    continue;
                }
                $events = (int) $top['events'];
                $share = $events / $total;
                $value = $kind === 'country' ? strtoupper((string) $top['value']) : (string) (int) $top['value'];
                if ($share < (float) $c["{$kind}_share"] || $events < (int) $c["{$kind}_min_events"] || (int) $top['ips'] < (int) $c["{$kind}_min_ips"]) {
                    continue;
                }
                if ($kind === 'country' && (in_array($value, (array) $s['block_countries'], true) || in_array($value, (array) $s['challenge_countries'], true) || $value === 'T1')) {
                    continue;
                }
                if ($kind === 'asn' && (in_array((int) $value, array_map('intval', (array) ($s['block_asns'] ?? [])), true) || in_array((int) $value, array_map('intval', (array) ($s['challenge_asns'] ?? [])), true))) {
                    continue;
                }
                $name = $kind === 'asn' ? AsnDb::name((int) $value) : null;
                $what = $kind === 'country' ? $value : 'AS' . $value . ($name ? " ({$name})" : '');
                $reason = sprintf('%d%% of what was stopped on %s in the last day came from %s (%s requests, %d addresses)', (int) round($share * 100), $zone['name'], $what, number_format($events), (int) $top['ips']);
                if ($this->propose((int) $zone['id'], $kind, $value, $action, $reason, ['share' => round($share, 3), 'events' => $events, 'ips' => (int) $top['ips'], 'total' => $total, 'name' => $name], $now)) {
                    $log[] = "learning: suggest {$action} {$what} on {$zone['name']}";
                }
            }
        }
        return $log;
    }

    /**
     * An administrator's decision on one rule.
     * approve: a suggested rule starts (platform rules) or is added to the zone's settings (countries, networks).
     * remove: a trial or active rule stops. dismiss: a suggestion goes away for 30 days.
     * @return array<string, mixed> the row
     */
    public function decide(int $id, string $decision, string $actor, ?int $now = null): array
    {
        $now ??= time();
        $r = $this->db->first('SELECT * FROM edge_learned WHERE id = ?', [$id]);
        if ($r === null) {
            throw new \RuntimeException('No such rule.');
        }
        $at = gmdate('Y-m-d H:i:s', $now);
        switch ($decision) {
            case 'approve':
                if ($r['status'] !== 'suggested') {
                    throw new \RuntimeException('Only a suggested rule can be applied.');
                }
                if (in_array($r['kind'], ['country', 'asn'], true)) {
                    $this->applyToZone($r);
                    $this->db->update('edge_learned', ['status' => 'active', 'decided_by' => $actor, 'decided_at' => $at], 'id = ?', [$id]);
                } else {
                    $this->db->update('edge_learned', [
                        'status' => 'active', 'decided_by' => $actor, 'decided_at' => $at,
                        'expires_at' => gmdate('Y-m-d H:i:s', $now + (int) self::settings()['expire_days'] * 86400),
                    ], 'id = ?', [$id]);
                }
                break;
            case 'remove':
                if (!in_array($r['status'], ['trial', 'active'], true)) {
                    throw new \RuntimeException('That rule isn\'t running.');
                }
                $this->db->update('edge_learned', ['status' => 'removed', 'decided_by' => $actor, 'decided_at' => $at], 'id = ?', [$id]);
                break;
            case 'dismiss':
                if ($r['status'] !== 'suggested') {
                    throw new \RuntimeException('Only a suggestion can be dismissed.');
                }
                $this->db->update('edge_learned', ['status' => 'dismissed', 'decided_by' => $actor, 'decided_at' => $at], 'id = ?', [$id]);
                break;
            default:
                throw new \InvalidArgumentException('Unknown decision.');
        }
        return (array) $this->db->first('SELECT * FROM edge_learned WHERE id = ?', [$id]);
    }

    /**
     * Adds a suggested country or network to its zone's settings, and applies them (at Cloudflare
     * when the zone is there; the edges read them with their next config).
     * @param array<string, mixed> $r
     */
    private function applyToZone(array $r): void
    {
        $zone = $this->db->first('SELECT * FROM zones WHERE id = ?', [$r['zone_id']]);
        if ($zone === null) {
            throw new \RuntimeException('The zone has gone.');
        }
        $s = SecurityManager::settingsFor($zone);
        $verb = $r['action'] === 'block' ? 'block' : 'challenge';
        if ($r['kind'] === 'country') {
            $key = "{$verb}_countries";
            $s[$key] = array_values(array_unique(array_merge((array) $s[$key], [strtoupper((string) $r['value'])])));
        } else {
            $key = "{$verb}_asns";
            $s[$key] = array_values(array_unique(array_merge(array_map('intval', (array) ($s[$key] ?? [])), [(int) $r['value']])));
        }
        $atCloudflare = ($zone['dns_provider'] ?? 'cloudflare') !== 'katapult' && !empty($zone['cf_zone_id']);
        (new SecurityManager($this->db, $atCloudflare ? \ManageHost\Cloudflare\Client::fromConfig() : new \ManageHost\Cloudflare\Client('', '')))->sync($zone, $s);
    }

    /** What the learned-rules page and the alert show. @return array<string, int> */
    public function counts(): array
    {
        $out = ['trial' => 0, 'active' => 0, 'suggested' => 0];
        try {
            foreach ($this->db->all("SELECT status, COUNT(*) AS n FROM edge_learned WHERE status IN ('trial','active','suggested') GROUP BY status") as $r) {
                $out[(string) $r['status']] = (int) $r['n'];
            }
        } catch (\PDOException) {
        }
        return $out;
    }
}
