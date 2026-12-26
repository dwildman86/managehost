<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * Cloudflare edge security for a zone, applied through the Rulesets API so
 * malicious traffic is stopped at Cloudflare before it reaches the server:
 *
 *  - platform IP blocklist (account-level list fed by fail2ban and admins)
 *  - block probes for secrets and common exploit paths (.env, .git, phpunit…)
 *    and requests carrying common attack payloads in the URL (SQL injection,
 *    XSS, path traversal, Log4Shell, PHP code injection)
 *  - rate-limit login endpoints (wp-login.php, xmlrpc.php, …)
 *  - block self-identified scanners (sqlmap, Nuclei, Palo Alto Xpanse, Censys…)
 *    and WordPress/Joomla probes on sites that aren't WordPress or Joomla
 *  - optional: challenge empty user agents, block/challenge countries and
 *    networks (ASNs)
 *  - zone settings: security level, Browser Integrity Check, Bot Fight Mode
 *
 * Rules owned by ManageHost carry refs starting with "managehost_"; any other
 * rules a customer created in the Cloudflare dashboard are preserved.
 *
 * Two profiles:
 *  - website: browser-oriented protection (challenges, Bot Fight Mode,
 *    Browser Integrity Check, login rate limiting)
 *  - api: for APIs and app backends, whose clients (servers, mobile apps,
 *    webhooks) can't solve a challenge page. No challenges, Bot Fight Mode or
 *    Browser Integrity Check; an API rate limit instead of the login one.
 */
final class SecurityManager
{
    public const LIST_NAME = 'managehost_blocklist';
    public const REF_PREFIX = 'managehost_';
    public const LEVELS = ['essentially_off', 'low', 'medium', 'high', 'under_attack'];
    public const PROFILES = ['website', 'api'];

    public const PROBE_PATHS = [
        '/.env', '/.git/', '/.svn/', '/.hg/', '/.aws/', '/.ssh/', '/.ds_store', '/.htpasswd',
        '/wp-config.php.', '/phpinfo.php', '/eval-stdin.php', '/vendor/phpunit/', '/server-status',
        '/.docker', '/config.json.bak', '/backup.sql', '/dump.sql', '/db.sql', '/.vscode/', '/cgi-bin/',
    ];
    /**
     * Attack payloads matched anywhere in the URL (path and query), after
     * URL-decoding and lower-casing. Matched at the edge, so they never reach
     * a server; the origin WAF catches the rest (request bodies, encodings).
     */
    public const ATTACK_PATTERNS = [
        'union select', 'union all select', 'information_schema', 'sleep(', 'benchmark(', 'load_file(',
        'into outfile', "' or '1'='1", '<script', 'javascript:', 'onerror=', '/etc/passwd', '${jndi:',
        'base64_decode(', 'eval(', 'onload=', '<svg', '{{7*7}}', '${7*7}', '<%= 7*7',
    ];
    /**
     * AI crawlers and fetchers that identify themselves (training, AI search
     * and assistants). Cloudflare's own AI-bot blocking catches more, including
     * ones that hide; this list also stops the honest ones on any plan.
     */
    public const AI_USER_AGENTS = [
        'gptbot', 'oai-searchbot', 'chatgpt-user', 'claudebot', 'claude-user', 'claude-searchbot', 'anthropic-ai',
        'perplexitybot', 'perplexity-user', 'ccbot', 'bytespider', 'amazonbot', 'meta-externalagent',
        'meta-externalfetcher', 'google-cloudvertexbot', 'applebot-extended', 'cohere-ai', 'diffbot', 'youbot',
        'duckassistbot', 'mistralai-user', 'ai2bot', 'timpibot', 'omgili', 'img2dataset',
    ];
    /**
     * WordPress and Joomla paths. Most of our sites are neither, so these are
     * scanners looking for an old plugin; switch it off for a zone that is.
     */
    public const CMS_PROBE_PATHS = ['/wp-admin', '/wp-includes/', '/wp-content/', '/wp-login.php', '/xmlrpc.php', '/wlwmanifest.xml', '/wp-json/', '/wp-cron.php'];
    public const CMS_PROBE_QUERIES = ['option=com_'];
    /**
     * Internet-wide scanners and attack tools that say who they are. Some are
     * research or attack-surface services (Palo Alto Xpanse, Censys), none
     * are visitors, and their findings are what others scan for next.
     */
    public const SCANNER_USER_AGENTS = [
        'palo alto networks', 'expanse, a palo alto', 'censysinspect', 'zgrab', 'masscan', 'nmap scripting engine',
        'nuclei', 'l9explore', 'l9tcpid', 'leakix', 'internet-measurement', 'modatscanner', 'nx-zdhub', 'sqlmap',
        'nikto', 'wpscan', 'fuzz faster u fool', 'gobuster', 'dirbuster', 'netsystemsresearch', 'webprosbot',
        // AI attack agents (ARTEX and similar) when they announce themselves.
        'artex', 'norma/', 'scopeweaver', 'spa-api-recon', 'reconprobe', 'hexstrike', 'cyberstrikeai',
    ];
    /** Search-engine crawlers scrapers like to pretend to be: blocked unless Cloudflare verifies them. */
    public const IMPERSONATED_BOTS = ['googlebot', 'bingbot', 'applebot', 'duckduckbot', 'yandexbot', 'baiduspider', 'slurp'];
    /**
     * Networks where commercial VPNs and most rented servers live: VPN exits, proxies and
     * scripted traffic come from here, people at home or on their phones almost never do.
     * The big clouds (AWS, Google, Azure) are left out on purpose: payment providers, uptime
     * monitors and webhooks send from them. Chosen per zone: off, challenge or block.
     */
    public const VPN_ASNS = [
        9009 => 'M247 (used by many VPNs)', 60068 => 'Datacamp / CDN77', 212238 => 'Datacamp', 136787 => 'Tefincom (NordVPN)',
        207137 => 'PacketHub (NordVPN)', 39351 => '31173 Services (Mullvad)', 62371 => 'Proton', 137409 => 'GSL Networks',
        62240 => 'Clouvider', 16276 => 'OVHcloud', 24940 => 'Hetzner', 213230 => 'Hetzner Cloud', 14061 => 'DigitalOcean',
        63949 => 'Akamai Connected Cloud (Linode)', 20473 => 'Vultr', 60781 => 'Leaseweb', 51167 => 'Contabo',
        12876 => 'Scaleway', 49981 => 'WorldStream', 202425 => 'IP Volume',
    ];
    /** Cloudflare's country code for Tor exit nodes. */
    public const TOR_COUNTRY = 'T1';
    public const NETWORK_ACTIONS = ['off', 'challenge', 'block'];

    /**
     * Requests an application receives from other servers, signed by the sender and checked by the app, which
     * Cloudflare's bot and visitor checks would refuse or challenge (a server can't solve a challenge). Per preset:
     * [description, Cloudflare expression]. GhostParse Desk: email deliveries, and phone calls from GhostParse's
     * voice gateway; Desk cloud adds Stripe's billing events.
     */
    public const APP_WEBHOOKS = [
        \ManageHost\Provisioning\AppPresets::DESK => [
            'GhostParse email deliveries' => '(http.request.method eq "POST" and http.request.uri.path eq "/webhook.php")',
            'GhostParse phone calls' => '(http.request.method eq "POST" and http.request.uri.path eq "/call.php" and any(http.request.uri.args["a"][*] eq "phone"))',
        ],
        // Desk cloud: Desk's own, and Stripe's billing events (to billing.{domain}).
        \ManageHost\Provisioning\AppPresets::DESK_CLOUD => [
            'GhostParse email deliveries' => '(http.request.method eq "POST" and http.request.uri.path eq "/webhook.php")',
            'GhostParse phone calls' => '(http.request.method eq "POST" and http.request.uri.path eq "/call.php" and any(http.request.uri.args["a"][*] eq "phone"))',
            'Stripe billing events' => '(http.request.method eq "POST" and http.request.uri.path eq "/stripe-webhook.php")',
        ],
    ];

    /** A request claiming to be Chrome (or Edge, Opera, Brave) over HTTPS without the Sec-Fetch-Mode header they all send. */
    public const FAKE_BROWSER_EXPRESSION = '(ssl and lower(http.user_agent) contains "chrome/" and not any(lower(http.request.headers.names[*])[*] eq "sec-fetch-mode"))';

    public const LOGIN_PATHS = ['/wp-login.php', '/xmlrpc.php', '/administrator/index.php', '/user/login', '/admin/login', '/login'];

    private const DEFAULTS = [
        'profile' => 'website',
        'blocklist' => true,
        'block_probes' => true,
        'block_attacks' => true,
        'login_rate_limit' => true,
        'login_requests' => 10,      // per 10 seconds per IP (Free plan period)
        'challenge_empty_ua' => false,
        'challenge_fake_browsers' => true, // "Chrome" without the headers Chrome always sends: a script in disguise
        'block_countries' => [],
        'allow_countries' => [],     // when set, every other country is blocked (search engines that check out still get in)
        'challenge_countries' => [],
        'security_level' => 'medium',
        'browser_check' => true,
        'bot_fight_mode' => true,
        'api_rate_limit' => false,
        'api_requests' => 200,       // per 10 seconds per IP
        'api_path' => '/',
        'block_ai_bots' => true,     // AI training, search and assistant crawlers
        'ai_labyrinth' => true,      // feed AI crawlers that ignore the rules a maze of decoy pages
        'ai_robots_txt' => true,     // Cloudflare-managed robots.txt: no AI use
        'block_fake_bots' => true,   // "Googlebot" etc. that Cloudflare can't verify
        'block_scanners' => true,    // self-identified scanners and attack tools
        'block_cms_probes' => true,  // WordPress/Joomla paths: off for zones that run them
        'block_asns' => [],          // networks (AS numbers) to block
        'challenge_asns' => [132203], // networks to challenge (website profile): Tencent Cloud, a steady source of disguised bots
        'auto_under_attack' => true, // switch to "I'm Under Attack" automatically when the zone's sites look attacked (AttackMode)
        'tor' => 'challenge',          // Tor exit nodes: off, challenge or block
        'vpn_networks' => 'challenge', // VPN and hosting networks (VPN_ASNS): off, challenge or block
    ];

    /** What the API profile changes from the website defaults. */
    private const API_OVERRIDES = [
        'profile' => 'api',
        'login_rate_limit' => false,
        'api_rate_limit' => true,
        'challenge_empty_ua' => false,
        'challenge_fake_browsers' => false,
        'challenge_countries' => [],
        'security_level' => 'essentially_off',
        'browser_check' => false,
        'bot_fight_mode' => false,
        'ai_labyrinth' => false,     // API responses aren't HTML pages
        'challenge_asns' => [],
        'auto_under_attack' => false, // a challenge page would break API clients
        'tor' => 'off',
        'vpn_networks' => 'off',     // API clients and webhooks often run on these networks
    ];

    public function __construct(private readonly Database $db, private readonly Client $cf)
    {
    }

    /** @return array<string, mixed> */
    public static function defaults(string $profile = 'website'): array
    {
        $base = array_replace(self::DEFAULTS, (array) Config::get('cloudflare.security_defaults', []));
        return $profile === 'api' ? array_replace($base, self::API_OVERRIDES) : $base;
    }

    /** @param array<string, mixed> $zone @return array<string, mixed> */
    public static function settingsFor(array $zone): array
    {
        $stored = json_decode((string) ($zone['security'] ?? ''), true);
        $stored = is_array($stored) ? $stored : [];
        $profile = in_array($stored['profile'] ?? null, self::PROFILES, true) ? $stored['profile'] : 'website';
        if ($stored !== [] && !array_key_exists('block_cms_probes', $stored)) {
            // Zones saved before this option may run WordPress or Joomla, which it would break:
            // they keep it off until someone ticks it on the zone's DNS page.
            $stored['block_cms_probes'] = false;
        }
        return array_replace(self::defaults($profile), $stored);
    }

    /**
     * Validate settings submitted from the panel.
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public static function normalize(array $input): array
    {
        $bool = static fn (string $k): bool => in_array($input[$k] ?? null, ['1', 'on', 'true', true, 1], true);
        $countries = static function (string $k) use ($input): array {
            $raw = is_array($input[$k] ?? null) ? implode(',', $input[$k]) : (string) ($input[$k] ?? '');
            $codes = array_values(array_unique(array_filter(array_map(static fn ($c) => strtoupper(trim($c)), preg_split('/[\s,]+/', $raw) ?: []))));
            foreach ($codes as $c) {
                if (!preg_match('/^[A-Z]{2}$/', $c) || $c === 'XX') {
                    throw new ValidationException([$k => "“{$c}” is not a two-letter country code."]);
                }
            }
            if (count($codes) > 60) {
                throw new ValidationException([$k => 'List at most 60 countries.']);
            }
            return $codes;
        };
        $asns = static function (string $k) use ($input): array {
            $raw = is_array($input[$k] ?? null) ? implode(',', $input[$k]) : (string) ($input[$k] ?? '');
            $out = [];
            foreach (array_filter(array_map('trim', preg_split('/[\s,]+/', $raw) ?: [])) as $a) {
                if (!preg_match('/^(?:AS)?([1-9][0-9]{0,9})$/i', $a, $m) || (int) $m[1] > 4294967295) {
                    throw new ValidationException([$k => "“{$a}” is not a network number (for example AS132203)."]);
                }
                $out[(int) $m[1]] = (int) $m[1];
            }
            if (count($out) > 100) {
                throw new ValidationException([$k => 'List at most 100 networks.']);
            }
            return array_values($out);
        };
        $profile = in_array($input['profile'] ?? 'website', self::PROFILES, true) ? (string) ($input['profile'] ?? 'website') : 'website';
        $network = static function (string $k) use ($input, $profile): string {
            $v = (string) ($input[$k] ?? 'off');
            if (!in_array($v, self::NETWORK_ACTIONS, true)) {
                throw new ValidationException([$k => 'Choose off, challenge or block.']);
            }
            return $profile === 'api' && $v === 'challenge' ? 'off' : $v; // API clients can't solve a challenge
        };
        $only = $countries('allow_countries');
        if ($only !== [] && array_intersect($only, $countries('block_countries')) !== []) {
            throw new ValidationException(['allow_countries' => 'A country can\'t be both allowed only and blocked.']);
        }
        $level = (string) ($input['security_level'] ?? ($profile === 'api' ? 'essentially_off' : 'medium'));
        if (!in_array($level, self::LEVELS, true)) {
            throw new ValidationException(['security_level' => 'Choose a security level.']);
        }
        $requests = (int) ($input['login_requests'] ?? 10);
        if ($requests < 2 || $requests > 1000) {
            throw new ValidationException(['login_requests' => 'Use between 2 and 1000 requests per 10 seconds.']);
        }
        $apiRequests = (int) ($input['api_requests'] ?? 200);
        if ($apiRequests < 10 || $apiRequests > 100000) {
            throw new ValidationException(['api_requests' => 'Use between 10 and 100,000 requests per 10 seconds.']);
        }
        $apiPath = trim((string) ($input['api_path'] ?? '/')) ?: '/';
        if (!preg_match('#^/[A-Za-z0-9._~/-]{0,99}$#', $apiPath)) {
            throw new ValidationException(['api_path' => 'Enter a path such as / or /api/ (letters, digits, - _ . ~ and /).']);
        }

        if ($profile === 'api') {
            // API clients can't solve challenge pages, so nothing in this profile may challenge.
            if ($countries('challenge_countries') !== []) {
                throw new ValidationException(['challenge_countries' => 'API clients can\'t solve challenges. Block those countries instead, or switch to the website profile.']);
            }
            if ($asns('challenge_asns') !== []) {
                throw new ValidationException(['challenge_asns' => 'API clients can\'t solve challenges. Block those networks instead, or switch to the website profile.']);
            }
            return [
                'profile' => 'api',
                'blocklist' => true,
                'block_probes' => $bool('block_probes'),
                'block_attacks' => $bool('block_attacks'),
                'login_rate_limit' => false,
                'login_requests' => $requests,
                'challenge_empty_ua' => false,
                'challenge_fake_browsers' => false,
                'block_countries' => $countries('block_countries'),
                'allow_countries' => $only,
                'challenge_countries' => [],
                // Every other level challenges low-reputation IPs, which API clients can't pass.
                'security_level' => 'essentially_off',
                'browser_check' => false,
                'bot_fight_mode' => false,
                'api_rate_limit' => $bool('api_rate_limit'),
                'api_requests' => $apiRequests,
                'api_path' => $apiPath,
                'block_ai_bots' => $bool('block_ai_bots'),
                'ai_labyrinth' => false,
                'ai_robots_txt' => $bool('ai_robots_txt'),
                'block_fake_bots' => $bool('block_fake_bots'),
                'block_scanners' => $bool('block_scanners'),
                'block_cms_probes' => $bool('block_cms_probes'),
                'block_asns' => $asns('block_asns'),
                'challenge_asns' => [],
                'auto_under_attack' => false,
                'tor' => $network('tor'),
                'vpn_networks' => $network('vpn_networks'),
            ];
        }

        return [
            'profile' => 'website',
            'blocklist' => true, // always on: it is how fail2ban bans reach the edge
            'block_probes' => $bool('block_probes'),
            'block_attacks' => $bool('block_attacks'),
            'login_rate_limit' => $bool('login_rate_limit'),
            'login_requests' => $requests,
            'challenge_empty_ua' => $bool('challenge_empty_ua'),
            'challenge_fake_browsers' => $bool('challenge_fake_browsers'),
            'block_countries' => $countries('block_countries'),
            'allow_countries' => $only,
            'challenge_countries' => $countries('challenge_countries'),
            'security_level' => $level,
            'browser_check' => $bool('browser_check'),
            'bot_fight_mode' => $bool('bot_fight_mode'),
            'api_rate_limit' => false,
            'api_requests' => $apiRequests,
            'api_path' => $apiPath,
            'block_ai_bots' => $bool('block_ai_bots'),
            'ai_labyrinth' => $bool('ai_labyrinth'),
            'ai_robots_txt' => $bool('ai_robots_txt'),
            'block_fake_bots' => $bool('block_fake_bots'),
            'block_scanners' => $bool('block_scanners'),
            'block_cms_probes' => $bool('block_cms_probes'),
            'block_asns' => $asns('block_asns'),
            'challenge_asns' => $asns('challenge_asns'),
            'auto_under_attack' => $bool('auto_under_attack'),
            'tor' => $network('tor'),
            'vpn_networks' => $network('vpn_networks'),
        ];
    }

    /**
     * What the applications on a zone need from its settings, whatever was saved: Desk's webhooks get past the
     * edge's bot and visitor checks, and Bot Fight Mode and AI Labyrinth are off, because neither can be
     * skipped for one path (Cloudflare applies them to the whole zone) and both refuse or misroute GhostParse's
     * deliveries ("link_maze_injected").
     * @param array<string, mixed> $s
     * @param list<string> $presets the app presets of the zone's sites
     * @return array<string, mixed>
     */
    public static function forApps(array $s, array $presets): array
    {
        $webhooks = [];
        foreach (array_unique($presets) as $preset) {
            $webhooks += self::APP_WEBHOOKS[$preset] ?? [];
        }
        $s['webhooks'] = array_keys($webhooks);
        if ($webhooks !== []) {
            $s['bot_fight_mode'] = false;
            $s['ai_labyrinth'] = false;
        }
        return $s;
    }

    /** @param list<string> $names @return string the expression matching those webhooks, '' for none */
    private static function webhookExpression(array $names): string
    {
        $all = array_merge(...array_values(self::APP_WEBHOOKS));
        $parts = array_values(array_filter(array_map(static fn ($n) => $all[$n] ?? null, $names)));
        return $parts === [] ? '' : (count($parts) === 1 ? $parts[0] : '(' . implode(' or ', $parts) . ')');
    }

    /**
     * The app presets of a zone's sites.
     * @param array<string, mixed> $zone
     * @return list<string>
     */
    public function presetsOn(array $zone): array
    {
        try {
            return array_map('strval', array_column($this->db->all(
                "SELECT DISTINCT app_preset FROM sites WHERE zone_id = ? AND app_preset IS NOT NULL AND app_preset <> '' AND status <> 'deleting'",
                [$zone['id'] ?? 0],
            ), 'app_preset'));
        } catch (\PDOException) {
            return []; // a database without sites (tests with a partial schema)
        }
    }

    /**
     * Zones whose applications need something their last sync didn't give them (a Desk site added, or zones
     * synced before this existed): sync them again. Hourly, from the worker.
     * @return int zones synced
     */
    public function syncAppNeeds(): int
    {
        $n = 0;
        foreach ($this->db->all("SELECT * FROM zones WHERE cf_zone_id IS NOT NULL AND cf_zone_id <> '' AND security_synced_at IS NOT NULL ORDER BY id") as $zone) {
            $stored = json_decode((string) ($zone['security'] ?? ''), true);
            $stored = is_array($stored) ? $stored : [];
            $want = self::forApps(self::settingsFor($zone), $this->presetsOn($zone))['webhooks'];
            if (($stored['webhooks'] ?? []) == $want) {
                continue;
            }
            $this->sync($zone);
            $n++;
        }
        return $n;
    }

    /**
     * At most five rules (the Free plan's limit) whatever is switched on:
     * blocklist, probes (paths and payloads), bots (user agents), blocked
     * countries and networks, and one challenge rule. Each expression stays
     * under Cloudflare's 4,096-character limit (a test checks it).
     * @param array<string, mixed> $s
     * @return list<array<string, mixed>>
     */
    public static function customRules(array $s, bool $verifiedBotField = true): array
    {
        $contains = static fn (string $field, array $needles): array => array_map(static fn ($n) => "{$field} contains \"{$n}\"", $needles);
        $rules = [];
        if ($s['blocklist']) {
            $expr = '(ip.src in $' . self::LIST_NAME . ')';
            $networks = self::platformBlockedNetworks();
            if ($networks !== []) {
                // Networks blocked on every zone, whatever its own settings (allowlisted addresses excepted).
                $allow = array_values(array_filter(array_map(static fn ($a) => \ManageHost\Security\Firewall::normalize((string) $a), (array) Config::get('firewall.allowlist', []))));
                $expr .= ' or (ip.src.asnum in {' . implode(' ', $networks) . '}' . ($allow !== [] ? ' and not ip.src in {' . implode(' ', $allow) . '}' : '') . ')';
            }
            $rules[] = self::rule('blocklist', $networks !== [] ? 'Platform IP blocklist (fail2ban + admins) and networks blocked platform-wide' : 'Platform IP blocklist (fail2ban + admins)', $expr, 'block');
        }

        // Paths and URL payloads.
        $parts = [];
        $what = [];
        if ($s['block_probes']) {
            $what[] = 'exploit probes';
            $parts = $contains('lower(http.request.uri.path)', self::PROBE_PATHS);
            $parts[] = 'ends_with(lower(http.request.uri.path), ".sql")';
            $parts[] = 'ends_with(lower(http.request.uri.path), ".bak")';
        }
        if ($s['block_cms_probes'] ?? true) {
            $what[] = 'WordPress/Joomla probes';
            array_push($parts, ...$contains('lower(http.request.uri.path)', self::CMS_PROBE_PATHS), ...$contains('lower(http.request.uri.query)', self::CMS_PROBE_QUERIES));
        }
        if ($s['block_attacks'] ?? true) {
            $what[] = 'attack payloads';
            array_push($parts, ...$contains('lower(url_decode(http.request.uri))', self::ATTACK_PATTERNS));
        }
        if ($parts !== []) {
            $rules[] = self::rule('probes', 'Block ' . self::listing($what), implode(' or ', $parts), 'block');
        }

        // User agents.
        $parts = [];
        $what = [];
        if ($s['block_ai_bots'] ?? true) {
            $what[] = 'AI crawlers';
            array_push($parts, ...$contains('lower(http.user_agent)', self::AI_USER_AGENTS));
        }
        if ($s['block_scanners'] ?? true) {
            $what[] = 'scanners';
            array_push($parts, ...$contains('lower(http.user_agent)', self::SCANNER_USER_AGENTS));
        }
        if (($s['block_fake_bots'] ?? true) && $verifiedBotField) {
            $what[] = 'fake search-engine bots';
            $parts[] = '((' . implode(' or ', $contains('lower(http.user_agent)', self::IMPERSONATED_BOTS)) . ') and not cf.client.bot)';
        }
        if ($parts !== []) {
            $rules[] = self::rule('bots', 'Block ' . self::listing($what), implode(' or ', $parts), 'block');
        }

        // Countries and networks.
        $block = [];
        if ($s['block_countries']) {
            $block[] = '(ip.src.country in {"' . implode('" "', $s['block_countries']) . '"})';
        }
        if ($s['allow_countries'] ?? []) {
            // Unknown addresses (XX) aren't turned away; verified search engines get in wherever they crawl from.
            $block[] = '(not ip.src.country in {"' . implode('" "', array_merge($s['allow_countries'], ['XX'])) . '"}' . ($verifiedBotField ? ' and not cf.client.bot' : '') . ')';
        }
        if ($s['block_asns'] ?? []) {
            $block[] = '(ip.src.asnum in {' . implode(' ', array_map('intval', $s['block_asns'])) . '})';
        }
        $tor = (string) ($s['tor'] ?? 'off');
        $vpn = (string) ($s['vpn_networks'] ?? 'off');
        $vpnExpr = '(ip.src.asnum in {' . implode(' ', array_keys(self::VPN_ASNS)) . '})';
        if ($tor === 'block') {
            $block[] = '(ip.src.country eq "' . self::TOR_COUNTRY . '")';
        }
        if ($vpn === 'block') {
            $block[] = $vpnExpr;
        }
        if ($block) {
            $rules[] = self::rule('geo_block', 'Blocked countries and networks', implode(' or ', $block), 'block');
        }

        // Challenges (never on the API profile: API clients can't solve them).
        $challenge = [];
        if (($s['profile'] ?? 'website') !== 'api') {
            if ($s['challenge_countries']) {
                $challenge[] = '(ip.src.country in {"' . implode('" "', $s['challenge_countries']) . '"})';
            }
            if ($s['challenge_asns'] ?? []) {
                $challenge[] = '(ip.src.asnum in {' . implode(' ', array_map('intval', $s['challenge_asns'])) . '})';
            }
            if ($s['challenge_empty_ua']) {
                $challenge[] = '(http.user_agent eq "")';
            }
            // Only where Cloudflare can exempt verified bots: Googlebot's user agent says Chrome too.
            if (($s['challenge_fake_browsers'] ?? false) && $verifiedBotField) {
                // Chromium browsers send Sec-Fetch-Mode with every HTTPS request; curl, Python and scanners wearing
                // a copied Chrome name don't. A real browser passes the challenge without noticing.
                $challenge[] = self::FAKE_BROWSER_EXPRESSION;
            }
            if ($tor === 'challenge') {
                $challenge[] = '(ip.src.country eq "' . self::TOR_COUNTRY . '")';
            }
            if ($vpn === 'challenge') {
                $challenge[] = $vpnExpr;
            }
        }
        if ($challenge) {
            // Verified bots (search engines) are let through, where the plan can tell them apart.
            $expr = '(' . implode(' or ', $challenge) . ')' . ($verifiedBotField ? ' and not cf.client.bot' : '');
            $rules[] = self::rule('challenge', 'Challenged countries, networks, Tor, VPNs, fake browsers and empty user agents', $expr, 'managed_challenge');
        }
        return self::withWebhooks($rules, (array) ($s['webhooks'] ?? []));
    }

    /**
     * Let an application's webhooks past everything after the blocklist (banned addresses stay banned). Where
     * there's room under the Free plan's five rules, one skip rule straight after the blocklist: it skips our
     * other rules, the security level ("I'm Under Attack" included) and the Browser Integrity Check. Where there
     * isn't, each later rule leaves the webhooks out instead (the security level then still applies).
     * @param list<array<string, mixed>> $rules
     * @param list<string> $webhooks
     * @return list<array<string, mixed>>
     */
    private static function withWebhooks(array $rules, array $webhooks): array
    {
        $expr = self::webhookExpression($webhooks);
        if ($expr === '') {
            return $rules;
        }
        $first = ($rules[0]['ref'] ?? '') === self::REF_PREFIX . 'blocklist' ? 1 : 0;
        if (count($rules) < 5) {
            $skip = self::rule('webhooks', 'Let ' . self::listing($webhooks) . ' through (signed by the sender, checked by the app)', $expr, 'skip');
            $skip['action_parameters'] = ['ruleset' => 'current', 'products' => ['securityLevel', 'bic']];
            $skip['logging'] = ['enabled' => true];
            array_splice($rules, $first, 0, [$skip]);
            return $rules;
        }
        foreach ($rules as $i => $rule) {
            if ($i >= $first) {
                $rules[$i]['expression'] = "({$rule['expression']}) and not {$expr}";
            }
        }
        return $rules;
    }

    /**
     * AS numbers blocked on every zone (cloudflare.block_networks): networks that attacked the platform.
     * @return list<int>
     */
    public static function platformBlockedNetworks(): array
    {
        $out = [];
        foreach ((array) Config::get('cloudflare.block_networks', []) as $a) {
            if (preg_match('/^(?:AS)?([1-9][0-9]{0,9})$/i', trim((string) $a), $m) && (int) $m[1] <= 4294967295) {
                $out[(int) $m[1]] = (int) $m[1];
            }
        }
        return array_slice(array_values($out), 0, 100);
    }

    /** @param list<string> $items */
    private static function listing(array $items): string
    {
        $last = array_pop($items);
        return $items ? implode(', ', $items) . ' and ' . $last : (string) $last;
    }

    /** @param array<string, mixed> $s @return list<array<string, mixed>> */
    public static function rateLimitRules(array $s): array
    {
        if (($s['profile'] ?? 'website') === 'api') {
            if (!($s['api_rate_limit'] ?? false)) {
                return [];
            }
            $path = (string) ($s['api_path'] ?? '/');
            $expression = $path === '/' ? 'true' : '(starts_with(http.request.uri.path, "' . $path . '"))';
            $rule = self::rule('api_ratelimit', 'Rate-limit API requests per client IP', $expression, 'block');
            $rule['ratelimit'] = [
                'characteristics' => ['cf.colo.id', 'ip.src'],
                'period' => (int) Config::get('cloudflare.ratelimit_period', 10),
                'requests_per_period' => (int) ($s['api_requests'] ?? 200),
                'mitigation_timeout' => (int) Config::get('cloudflare.ratelimit_timeout', 10),
            ];
            return [$rule];
        }
        if (!$s['login_rate_limit']) {
            return [];
        }
        $rule = self::rule('login_ratelimit', 'Rate-limit login endpoints', '(http.request.uri.path in {"' . implode('" "', self::LOGIN_PATHS) . '"})', 'block');
        $rule['ratelimit'] = [
            'characteristics' => ['cf.colo.id', 'ip.src'],
            'period' => (int) Config::get('cloudflare.ratelimit_period', 10),
            'requests_per_period' => (int) $s['login_requests'],
            'mitigation_timeout' => (int) Config::get('cloudflare.ratelimit_timeout', 10),
        ];
        return [$rule];
    }

    /**
     * Keep the customer's own rules, replace ours, and put ours first so the
     * blocklist is evaluated before anything else.
     * @param list<array<string, mixed>>|null $existing
     * @param list<array<string, mixed>> $ours
     * @return list<array<string, mixed>>
     */
    public static function merge(?array $existing, array $ours): array
    {
        $keep = [];
        foreach ($existing ?? [] as $rule) {
            if (str_starts_with((string) ($rule['ref'] ?? ''), self::REF_PREFIX)) {
                continue;
            }
            // Only send writable fields back.
            $keep[] = array_intersect_key($rule, array_flip(['id', 'ref', 'action', 'action_parameters', 'expression', 'description', 'enabled', 'logging', 'ratelimit', 'exposed_credential_check']));
        }
        return [...$ours, ...$keep];
    }

    /**
     * Apply a zone's settings to Cloudflare. Each part is applied independently
     * so one plan limitation doesn't stop the rest; problems are returned.
     * @param array<string, mixed> $zone
     * @return list<string> warnings
     */
    public function sync(array $zone, ?array $settings = null): array
    {
        $s = self::forApps($settings ?? self::settingsFor($zone), $this->presetsOn($zone));
        $zoneId = (string) ($zone['cf_zone_id'] ?? '');
        if ($zoneId === '' || ($zone['dns_provider'] ?? 'cloudflare') === 'katapult') {
            // Not at Cloudflare: the WILDYE firewall reads the settings with its next config (EdgeSecurity).
            $this->db->update('zones', ['security' => json_encode($s), 'security_synced_at' => gmdate('Y-m-d H:i:s'), 'security_message' => null], 'id = ?', [$zone['id']]);
            return [];
        }
        $warnings = [];
        $attempt = static function (string $what, callable $fn) use (&$warnings): void {
            try {
                $fn();
            } catch (\Throwable $e) {
                $warnings[] = "{$what}: {$e->getMessage()}";
            }
        };

        if ($s['blocklist']) {
            $attempt('IP blocklist', fn () => $this->cf->ensureIpList(self::LIST_NAME, 'Managed by ManageHost: IPs banned by fail2ban, the WAF and administrators'));
        }
        $attempt('Custom rules', function () use ($zoneId, $s, &$warnings): void {
            $existing = $this->cf->getPhaseRules($zoneId, 'http_request_firewall_custom');
            try {
                $this->cf->putPhaseRules($zoneId, 'http_request_firewall_custom', self::merge($existing, self::customRules($s)));
            } catch (\Throwable $e) {
                // Verified-bot detection (cf.client.bot) may not be on this plan: apply everything else.
                if (self::customRules($s, false) === self::customRules($s)) {
                    throw $e;
                }
                $this->cf->putPhaseRules($zoneId, 'http_request_firewall_custom', self::merge($existing, self::customRules($s, false)));
                $warnings[] = 'Fake search-engine bot blocking (and letting verified bots past challenges) needs Cloudflare\'s verified-bot detection, which this zone\'s plan refused (' . $e->getMessage() . '); everything else was applied';
            }
        });
        $attempt('Rate limiting', function () use ($zoneId, $s): void {
            $existing = $this->cf->getPhaseRules($zoneId, 'http_ratelimit');
            if ($existing === null && self::rateLimitRules($s) === []) {
                return;
            }
            $this->cf->putPhaseRules($zoneId, 'http_ratelimit', self::merge($existing, self::rateLimitRules($s)));
        });
        // While AttackMode holds the zone in "I'm Under Attack", saving settings keeps it there;
        // the saved level comes back when the attack is over.
        $level = !empty($zone['attack_mode_since']) ? 'under_attack' : $s['security_level'];
        $attempt('Security level', fn () => $this->cf->setZoneSetting($zoneId, 'security_level', $level));
        $attempt('Browser Integrity Check', fn () => $this->cf->setZoneSetting($zoneId, 'browser_check', $s['browser_check'] ? 'on' : 'off'));
        $attempt('Bot Fight Mode', fn () => $this->cf->setBotFightMode($zoneId, (bool) $s['bot_fight_mode']));
        $attempt('AI crawlers', function () use ($zoneId, $s, &$warnings): void {
            $note = $this->cf->setAiCrawlers($zoneId, (bool) ($s['block_ai_bots'] ?? true), (bool) ($s['ai_labyrinth'] ?? true), (bool) ($s['ai_robots_txt'] ?? true));
            if ($note !== null) {
                $warnings[] = "AI crawlers: {$note}";
            }
        });

        $this->db->update('zones', [
            'security' => json_encode($s),
            'security_synced_at' => gmdate('Y-m-d H:i:s'),
            'security_message' => $warnings ? mb_substr(implode(' | ', $warnings), 0, 1000) : null,
        ], 'id = ?', [$zone['id']]);
        return $warnings;
    }

    /**
     * Take ManageHost's rules out of a zone (its last site is gone), keeping
     * any rules the customer added. The zone itself stays in Cloudflare.
     * @param array<string, mixed> $zone
     * @return list<string> warnings
     */
    public function removeFromZone(array $zone): array
    {
        $zoneId = (string) $zone['cf_zone_id'];
        $warnings = [];
        foreach (['http_request_firewall_custom' => 'Custom rules', 'http_ratelimit' => 'Rate limiting', 'http_config_settings' => 'Configuration rules'] as $phase => $what) {
            try {
                $existing = $this->cf->getPhaseRules($zoneId, $phase);
                if ($existing === null) {
                    continue;
                }
                $kept = self::merge($existing, []);
                if (count($kept) !== count($existing)) {
                    $this->cf->putPhaseRules($zoneId, $phase, $kept);
                }
            } catch (\Throwable $e) {
                $warnings[] = "{$what}: {$e->getMessage()}";
            }
        }
        return $warnings;
    }

    /** @return array<string, mixed> */
    private static function rule(string $ref, string $description, string $expression, string $action): array
    {
        return ['ref' => self::REF_PREFIX . $ref, 'description' => "[ManageHost] {$description}", 'expression' => $expression, 'action' => $action, 'enabled' => true];
    }
}
