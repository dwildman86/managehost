<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Security\SecurityManager;

/**
 * The zone's security settings (the same ones SecurityManager applies at
 * Cloudflare) as WILDYE firewall rules, so a site keeps its protection when it
 * moves to our own edge: exploit probes and attack payloads, AI crawlers,
 * scanners and fake search engines, blocked, challenged and allowed-only
 * countries and networks, Tor and VPNs, fake browsers, empty user agents,
 * Bot Fight Mode, the security level (addresses with a history of attacks),
 * login and API rate limits, and the app's webhooks let through first.
 *
 * Search engines whose address checks out are never challenged or blocked by
 * the country, network and bot rules (as with Cloudflare's verified bots).
 */
final class EdgeSecurity
{
    /**
     * Automation libraries and headless browsers: what Bot Fight Mode challenges on the website profile.
     * A webhook or monitor using one of these is let through by an allow rule on the site's Edge page.
     */
    public const AUTOMATION_USER_AGENTS = [
        'python-requests', 'python-urllib', 'aiohttp', 'python-httpx', 'go-http-client', 'curl/', 'wget/', 'libwww-perl',
        'java/', 'okhttp', 'axios/', 'node-fetch', 'undici', 'scrapy', 'headlesschrome', 'phantomjs', 'puppeteer',
        'playwright', 'selenium', 'httpclient', 'mechanize', 'colly', 'zgrab',
    ];

    /** Bans before an address is challenged, by security level ("I'm Under Attack" challenges everyone). */
    public const LEVEL_STRIKES = ['low' => 3, 'medium' => 2, 'high' => 1];

    /** The webhooks of APP_WEBHOOKS, as edge conditions. */
    private const WEBHOOKS = [
        'GhostParse email deliveries' => ['method' => ['POST'], 'path' => ['/webhook.php']],
        'GhostParse phone calls' => ['method' => ['POST'], 'path' => ['/call.php'], 'query_regex' => '(^|&)a=phone(&|$)'],
        'Stripe billing events' => ['method' => ['POST'], 'path' => ['/stripe-webhook.php']],
    ];

    /** Bots the edge can't verify by name, so it doesn't call them fake (DuckDuckBot publishes addresses only). */
    private const UNVERIFIABLE = ['duckduckbot'];

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * The settings for a site: its zone's, adjusted for the apps in that zone; the defaults for its
     * profile when it has no zone.
     * @param array<string, mixed> $site
     * @return array<string, mixed>
     */
    public function settingsFor(array $site): array
    {
        $zone = !empty($site['zone_id']) ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        if ($zone === null) {
            $s = SecurityManager::defaults(($site['app_type'] ?? 'website') === 'api' ? 'api' : 'website');
            $presets = !empty($site['app_preset']) ? [(string) $site['app_preset']] : [];
            return SecurityManager::forApps($s, $presets);
        }
        $presets = array_map('strval', array_column($this->db->all(
            "SELECT DISTINCT app_preset FROM sites WHERE zone_id = ? AND app_preset IS NOT NULL AND app_preset <> '' AND status <> 'deleting'",
            [$zone['id']],
        ), 'app_preset'));
        return SecurityManager::forApps(SecurityManager::settingsFor($zone), $presets);
    }

    /**
     * The rules, in order. The site's own rules and the learned ones go before these (EdgeConfig).
     * @param array<string, mixed> $s settings
     * @return list<array<string, mixed>>
     */
    public static function rules(array $s): array
    {
        $api = ($s['profile'] ?? 'website') === 'api';
        $rules = [];
        $add = static function (string $id, string $description, string $action, array $match) use (&$rules): void {
            $rules[] = ['id' => 'wfw-' . $id, 'description' => $description, 'action' => $action] + $match;
        };

        foreach ((array) ($s['webhooks'] ?? []) as $i => $name) {
            if (isset(self::WEBHOOKS[$name])) {
                $add('webhook-' . ($i + 1), "Let {$name} through (signed by the sender, checked by the app)", 'allow', self::WEBHOOKS[$name]);
            }
        }
        if (($s['blocklist'] ?? true) && ($networks = SecurityManager::platformBlockedNetworks()) !== []) {
            $add('platform-networks', 'Networks blocked platform-wide', 'block', ['asn' => $networks]);
        }

        // Paths and URL payloads.
        if ($s['block_probes'] ?? true) {
            $add('probes', 'Exploit probes: secrets and common exploit paths', 'block', ['path_contains' => SecurityManager::PROBE_PATHS]);
            $add('dumps', 'Exploit probes: database dumps and backups', 'block', ['path_suffix' => ['.sql', '.bak']]);
        }
        if ($s['block_cms_probes'] ?? true) {
            $add('cms', 'WordPress and Joomla probes (this site is neither)', 'block', ['path_contains' => SecurityManager::CMS_PROBE_PATHS]);
            $add('cms-query', 'Joomla probes (this site isn\'t Joomla)', 'block', ['query_contains' => SecurityManager::CMS_PROBE_QUERIES]);
        }
        if ($s['block_attacks'] ?? true) {
            $add('payloads', 'Attack payloads in the URL', 'block', ['uri_contains' => SecurityManager::ATTACK_PATTERNS]);
        }

        // User agents.
        if ($s['block_ai_bots'] ?? true) {
            $add('ai', 'AI crawlers', 'block', ['ua_contains' => SecurityManager::AI_USER_AGENTS]);
        } elseif (!$api && ($s['ai_labyrinth'] ?? false)) {
            $add('ai', 'AI crawlers: a maze of decoy pages', 'maze', ['ua_contains' => SecurityManager::AI_USER_AGENTS]);
        }
        if ($s['block_scanners'] ?? true) {
            $add('scanners', 'Scanners and attack tools that name themselves', 'block', ['ua_contains' => SecurityManager::SCANNER_USER_AGENTS]);
        }
        if ($s['block_fake_bots'] ?? true) {
            $add('fake-bots', 'Fake search-engine bots', 'block', [
                'ua_contains' => array_values(array_diff(SecurityManager::IMPERSONATED_BOTS, self::UNVERIFIABLE)),
                'not_verified_bot' => true,
            ]);
        }

        // Countries and networks.
        $tor = (string) ($s['tor'] ?? 'off');
        $vpn = (string) ($s['vpn_networks'] ?? 'off');
        if ($s['block_countries'] ?? []) {
            $add('countries', 'Blocked countries', 'block', ['country' => array_values($s['block_countries']), 'not_verified_bot' => true]);
        }
        if ($s['allow_countries'] ?? []) {
            $add('only-countries', 'Only these countries: ' . implode(', ', $s['allow_countries']), 'block', ['not_country' => array_values($s['allow_countries']), 'not_verified_bot' => true]);
        }
        if ($s['block_asns'] ?? []) {
            $add('networks', 'Blocked networks', 'block', ['asn' => array_map('intval', $s['block_asns']), 'not_verified_bot' => true]);
        }
        if ($tor === 'block') {
            $add('tor', 'Tor', 'block', ['country' => [SecurityManager::TOR_COUNTRY]]);
        }
        if ($vpn === 'block') {
            $add('vpn', 'VPN and hosting networks', 'block', ['asn' => array_keys(SecurityManager::VPN_ASNS), 'not_verified_bot' => true]);
        }

        // Challenges: never on the API profile (API clients can't solve them).
        if (!$api) {
            $challenge = static fn (string $id, string $d, array $m) => $add($id, $d, 'challenge', $m + ['not_verified_bot' => true]);
            if ($s['challenge_countries'] ?? []) {
                $challenge('challenge-countries', 'Challenged countries', ['country' => array_values($s['challenge_countries'])]);
            }
            if ($s['challenge_asns'] ?? []) {
                $challenge('challenge-networks', 'Challenged networks', ['asn' => array_map('intval', $s['challenge_asns'])]);
            }
            if ($tor === 'challenge') {
                $challenge('challenge-tor', 'Tor', ['country' => [SecurityManager::TOR_COUNTRY]]);
            }
            if ($vpn === 'challenge') {
                $challenge('challenge-vpn', 'VPN and hosting networks', ['asn' => array_keys(SecurityManager::VPN_ASNS)]);
            }
            if (($s['challenge_empty_ua'] ?? false) || ($s['browser_check'] ?? false)) {
                $challenge('empty-ua', 'No user agent', ['user_agent_regex' => '^\s*$']);
            }
            if ($s['challenge_fake_browsers'] ?? false) {
                // Chromium browsers send Sec-Fetch-Mode with every request; scripts wearing Chrome's name don't.
                $challenge('fake-browsers', 'Claims to be Chrome without the headers Chrome sends', ['ua_contains' => ['chrome/'], 'header_missing' => ['Sec-Fetch-Mode']]);
            }
            if ($s['bot_fight_mode'] ?? false) {
                $challenge('bot-fight', 'Bot Fight Mode: automation tools and headless browsers', ['ua_contains' => self::AUTOMATION_USER_AGENTS]);
            }
            $level = (string) ($s['security_level'] ?? 'medium');
            if (isset(self::LEVEL_STRIKES[$level])) {
                $challenge('reputation', 'Security level: addresses that attacked us recently', ['list' => [self::reputationList($level)]]);
            }
        }

        // Rate limits (per address, per edge).
        if ($api && ($s['api_rate_limit'] ?? false)) {
            $n = max(1, (int) ($s['api_requests'] ?? 200));
            $add('api-rate', 'API rate limit', 'rate', ['path_prefix' => [(string) ($s['api_path'] ?? '/')], 'rate' => ['requests_per_second' => $n / 10, 'burst' => $n]]);
        } elseif (!$api && ($s['login_rate_limit'] ?? false)) {
            $n = max(1, (int) ($s['login_requests'] ?? 10));
            $add('login-rate', 'Login rate limit', 'rate', ['path' => SecurityManager::LOGIN_PATHS, 'rate' => ['requests_per_second' => $n / 10, 'burst' => $n]]);
        }
        return $rules;
    }

    /** The name of the address list a security level challenges. */
    public static function reputationList(string $level): string
    {
        return 'reputation-' . $level;
    }

    /**
     * The lists the rules refer to: addresses banned automatically in the last 30 days, at least
     * as many times as each level asks. Currently banned ones are on the ban list already.
     * @param list<string> $names
     * @return array<string, list<string>>
     */
    public function lists(array $names, int $now): array
    {
        $out = [];
        foreach (self::LEVEL_STRIKES as $level => $strikes) {
            $name = self::reputationList($level);
            if (!in_array($name, $names, true)) {
                continue;
            }
            $ips = array_column($this->db->all(
                'SELECT ip FROM ban_strikes WHERE strikes >= ? AND last_at > ? ORDER BY last_at DESC LIMIT 5000',
                [$strikes, gmdate('Y-m-d H:i:s', $now - 30 * 86400)],
            ), 'ip');
            $out[$name] = array_values(array_filter(array_map('strval', $ips), static fn ($a) => EdgeConfig::cidr($a)));
        }
        return $out;
    }

    /** Whether a security level puts the site in Under Attack mode. @param array<string, mixed> $s */
    public static function underAttack(array $s): bool
    {
        return ($s['profile'] ?? 'website') !== 'api' && ($s['security_level'] ?? '') === 'under_attack';
    }

    /** Whether the AI rules go in front of robots.txt. @param array<string, mixed> $s */
    public static function robotsAi(array $s): bool
    {
        return (bool) ($s['ai_robots_txt'] ?? true);
    }
}
