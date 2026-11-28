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
 *  - rate-limit login endpoints (wp-login.php, xmlrpc.php, …)
 *  - optional: challenge empty user agents, block/challenge countries
 *  - zone settings: security level, Browser Integrity Check, Bot Fight Mode
 *
 * Rules owned by ManageHost carry refs starting with "managehost_"; any other
 * rules a customer created in the Cloudflare dashboard are preserved.
 */
final class SecurityManager
{
    public const LIST_NAME = 'managehost_blocklist';
    public const REF_PREFIX = 'managehost_';
    public const LEVELS = ['essentially_off', 'low', 'medium', 'high', 'under_attack'];

    public const PROBE_PATHS = [
        '/.env', '/.git/', '/.svn/', '/.hg/', '/.aws/', '/.ssh/', '/.ds_store', '/.htpasswd',
        '/wp-config.php.', '/phpinfo.php', '/eval-stdin.php', '/vendor/phpunit/', '/server-status',
        '/.docker', '/config.json.bak', '/backup.sql', '/dump.sql', '/db.sql', '/.vscode/', '/cgi-bin/',
    ];
    public const LOGIN_PATHS = ['/wp-login.php', '/xmlrpc.php', '/administrator/index.php', '/user/login', '/admin/login', '/login'];

    private const DEFAULTS = [
        'blocklist' => true,
        'block_probes' => true,
        'login_rate_limit' => true,
        'login_requests' => 10,      // per 10 seconds per IP (Free plan period)
        'challenge_empty_ua' => false,
        'block_countries' => [],
        'challenge_countries' => [],
        'security_level' => 'medium',
        'browser_check' => true,
        'bot_fight_mode' => true,
    ];

    public function __construct(private readonly Database $db, private readonly Client $cf)
    {
    }

    /** @return array<string, mixed> */
    public static function defaults(): array
    {
        return array_replace(self::DEFAULTS, (array) Config::get('cloudflare.security_defaults', []));
    }

    /** @param array<string, mixed> $zone @return array<string, mixed> */
    public static function settingsFor(array $zone): array
    {
        $stored = json_decode((string) ($zone['security'] ?? ''), true);
        return array_replace(self::defaults(), is_array($stored) ? $stored : []);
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
        $level = (string) ($input['security_level'] ?? 'medium');
        if (!in_array($level, self::LEVELS, true)) {
            throw new ValidationException(['security_level' => 'Choose a security level.']);
        }
        $requests = (int) ($input['login_requests'] ?? 10);
        if ($requests < 2 || $requests > 1000) {
            throw new ValidationException(['login_requests' => 'Use between 2 and 1000 requests per 10 seconds.']);
        }
        return [
            'blocklist' => true, // always on: it is how fail2ban bans reach the edge
            'block_probes' => $bool('block_probes'),
            'login_rate_limit' => $bool('login_rate_limit'),
            'login_requests' => $requests,
            'challenge_empty_ua' => $bool('challenge_empty_ua'),
            'block_countries' => $countries('block_countries'),
            'challenge_countries' => $countries('challenge_countries'),
            'security_level' => $level,
            'browser_check' => $bool('browser_check'),
            'bot_fight_mode' => $bool('bot_fight_mode'),
        ];
    }

    /** @param array<string, mixed> $s @return list<array<string, mixed>> */
    public static function customRules(array $s): array
    {
        $rules = [];
        if ($s['blocklist']) {
            $rules[] = self::rule('blocklist', 'Platform IP blocklist (fail2ban + admins)', '(ip.src in $' . self::LIST_NAME . ')', 'block');
        }
        if ($s['block_probes']) {
            $parts = array_map(static fn ($p) => '(lower(http.request.uri.path) contains "' . $p . '")', self::PROBE_PATHS);
            $parts[] = '(ends_with(lower(http.request.uri.path), ".sql"))';
            $parts[] = '(ends_with(lower(http.request.uri.path), ".bak"))';
            $rules[] = self::rule('probes', 'Block probes for secrets and exploit paths', implode(' or ', $parts), 'block');
        }
        if ($s['block_countries']) {
            $rules[] = self::rule('geo_block', 'Blocked countries', '(ip.src.country in {"' . implode('" "', $s['block_countries']) . '"})', 'block');
        }
        if ($s['challenge_countries']) {
            $rules[] = self::rule('geo_challenge', 'Challenged countries', '(ip.src.country in {"' . implode('" "', $s['challenge_countries']) . '"}) and not cf.client.bot', 'managed_challenge');
        }
        if ($s['challenge_empty_ua']) {
            $rules[] = self::rule('empty_ua', 'Challenge requests without a user agent', '(http.user_agent eq "") and not cf.client.bot', 'managed_challenge');
        }
        return $rules;
    }

    /** @param array<string, mixed> $s @return list<array<string, mixed>> */
    public static function rateLimitRules(array $s): array
    {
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
            $attempt('IP blocklist', fn () => $this->cf->ensureIpList(self::LIST_NAME, 'Managed by ManageHost: IPs banned by fail2ban and administrators'));
        }
        $attempt('Custom rules', function () use ($zoneId, $s): void {
            $existing = $this->cf->getPhaseRules($zoneId, 'http_request_firewall_custom');
            $this->cf->putPhaseRules($zoneId, 'http_request_firewall_custom', self::merge($existing, self::customRules($s)));
        });
        $attempt('Rate limiting', function () use ($zoneId, $s): void {
            $existing = $this->cf->getPhaseRules($zoneId, 'http_ratelimit');
            if ($existing === null && !$s['login_rate_limit']) {
                return;
            }
            $this->cf->putPhaseRules($zoneId, 'http_ratelimit', self::merge($existing, self::rateLimitRules($s)));
        });
        $attempt('Security level', fn () => $this->cf->setZoneSetting($zoneId, 'security_level', $s['security_level']));
        $attempt('Browser Integrity Check', fn () => $this->cf->setZoneSetting($zoneId, 'browser_check', $s['browser_check'] ? 'on' : 'off'));
        $attempt('Bot Fight Mode', fn () => $this->cf->setBotFightMode($zoneId, (bool) $s['bot_fight_mode']));

        $this->db->update('zones', [
            'security' => json_encode($s),
            'security_synced_at' => gmdate('Y-m-d H:i:s'),
            'security_message' => $warnings ? mb_substr(implode(' | ', $warnings), 0, 1000) : null,
        ], 'id = ?', [$zone['id']]);
        return $warnings;
    }

    /** @return array<string, mixed> */
    private static function rule(string $ref, string $description, string $expression, string $action): array
    {
        return ['ref' => self::REF_PREFIX . $ref, 'description' => "[ManageHost] {$description}", 'expression' => $expression, 'action' => $action, 'enabled' => true];
    }
}
