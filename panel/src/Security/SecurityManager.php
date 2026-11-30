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
 *  - optional: challenge empty user agents, block/challenge countries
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
        'base64_decode(', 'eval(',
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
    /** Search-engine crawlers scrapers like to pretend to be: blocked unless Cloudflare verifies them. */
    public const IMPERSONATED_BOTS = ['googlebot', 'bingbot', 'applebot', 'duckduckbot', 'yandexbot', 'baiduspider', 'slurp'];
    public const LOGIN_PATHS = ['/wp-login.php', '/xmlrpc.php', '/administrator/index.php', '/user/login', '/admin/login', '/login'];

    private const DEFAULTS = [
        'profile' => 'website',
        'blocklist' => true,
        'block_probes' => true,
        'block_attacks' => true,
        'login_rate_limit' => true,
        'login_requests' => 10,      // per 10 seconds per IP (Free plan period)
        'challenge_empty_ua' => false,
        'block_countries' => [],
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
    ];

    /** What the API profile changes from the website defaults. */
    private const API_OVERRIDES = [
        'profile' => 'api',
        'login_rate_limit' => false,
        'api_rate_limit' => true,
        'challenge_empty_ua' => false,
        'challenge_countries' => [],
        'security_level' => 'essentially_off',
        'browser_check' => false,
        'bot_fight_mode' => false,
        'ai_labyrinth' => false,     // API responses aren't HTML pages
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
        $profile = in_array($input['profile'] ?? 'website', self::PROFILES, true) ? (string) ($input['profile'] ?? 'website') : 'website';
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
            return [
                'profile' => 'api',
                'blocklist' => true,
                'block_probes' => $bool('block_probes'),
                'block_attacks' => $bool('block_attacks'),
                'login_rate_limit' => false,
                'login_requests' => $requests,
                'challenge_empty_ua' => false,
                'block_countries' => $countries('block_countries'),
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
            'block_countries' => $countries('block_countries'),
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
        ];
    }

    /** @param array<string, mixed> $s @return list<array<string, mixed>> */
    public static function customRules(array $s, bool $verifiedBotField = true): array
    {
        $rules = [];
        if ($s['blocklist']) {
            $rules[] = self::rule('blocklist', 'Platform IP blocklist (fail2ban + admins)', '(ip.src in $' . self::LIST_NAME . ')', 'block');
        }
        // Probes and attack payloads share one rule (both block), so a Free-plan zone,
        // which allows five custom rules, still has room for every other option.
        $parts = [];
        if ($s['block_probes']) {
            $parts = array_map(static fn ($p) => '(lower(http.request.uri.path) contains "' . $p . '")', self::PROBE_PATHS);
            $parts[] = '(ends_with(lower(http.request.uri.path), ".sql"))';
            $parts[] = '(ends_with(lower(http.request.uri.path), ".bak"))';
        }
        if ($s['block_attacks'] ?? true) {
            foreach (self::ATTACK_PATTERNS as $p) {
                $parts[] = '(lower(url_decode(http.request.uri)) contains "' . $p . '")';
            }
        }
        $extra = [];
        if ($s['block_ai_bots'] ?? true) {
            $extra[] = 'AI crawlers';
            foreach (self::AI_USER_AGENTS as $ua) {
                $parts[] = '(lower(http.user_agent) contains "' . $ua . '")';
            }
        }
        if (($s['block_fake_bots'] ?? true) && $verifiedBotField) {
            $extra[] = 'fake search-engine bots';
            $claims = implode(' or ', array_map(static fn ($b) => '(lower(http.user_agent) contains "' . $b . '")', self::IMPERSONATED_BOTS));
            $parts[] = "(({$claims}) and not cf.client.bot)";
        }
        if ($parts !== []) {
            $label = match (true) {
                $s['block_probes'] && ($s['block_attacks'] ?? true) => 'Block exploit probes and attack payloads',
                (bool) $s['block_probes'] => 'Block probes for secrets and exploit paths',
                ($s['block_attacks'] ?? true) => 'Block attack payloads in URLs',
                default => 'Block unwanted bots',
            };
            $label .= $extra ? ', ' . implode(' and ', $extra) : '';
            // All blocks share one rule: the Free plan allows five custom rules.
            $rules[] = self::rule('probes', $label, implode(' or ', $parts), 'block');
        }
        if ($s['block_countries']) {
            $rules[] = self::rule('geo_block', 'Blocked countries', '(ip.src.country in {"' . implode('" "', $s['block_countries']) . '"})', 'block');
        }
        $api = ($s['profile'] ?? 'website') === 'api';
        if ($s['challenge_countries'] && !$api) {
            $rules[] = self::rule('geo_challenge', 'Challenged countries', '(ip.src.country in {"' . implode('" "', $s['challenge_countries']) . '"}) and not cf.client.bot', 'managed_challenge');
        }
        if ($s['challenge_empty_ua'] && !$api) {
            $rules[] = self::rule('empty_ua', 'Challenge requests without a user agent', '(http.user_agent eq "") and not cf.client.bot', 'managed_challenge');
        }
        return $rules;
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
        $s = $settings ?? self::settingsFor($zone);
        $zoneId = (string) $zone['cf_zone_id'];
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
                if (!($s['block_fake_bots'] ?? true) || self::customRules($s, false) === self::customRules($s)) {
                    throw $e;
                }
                $this->cf->putPhaseRules($zoneId, 'http_request_firewall_custom', self::merge($existing, self::customRules($s, false)));
                $warnings[] = 'Fake search-engine bot blocking needs Cloudflare\'s verified-bot detection, which this zone\'s plan refused (' . $e->getMessage() . '); everything else was applied';
            }
        });
        $attempt('Rate limiting', function () use ($zoneId, $s): void {
            $existing = $this->cf->getPhaseRules($zoneId, 'http_ratelimit');
            if ($existing === null && self::rateLimitRules($s) === []) {
                return;
            }
            $this->cf->putPhaseRules($zoneId, 'http_ratelimit', self::merge($existing, self::rateLimitRules($s)));
        });
        $attempt('Security level', fn () => $this->cf->setZoneSetting($zoneId, 'security_level', $s['security_level']));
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
        foreach (['http_request_firewall_custom' => 'Custom rules', 'http_ratelimit' => 'Rate limiting'] as $phase => $what) {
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
