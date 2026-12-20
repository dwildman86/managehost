<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Session;
use ManageHost\Services\Placements;

/**
 * Who signs in from where. Each browser gets a long-lived random cookie
 * (stored hashed); a sign-in from a browser this person hasn't used before
 * emails them, and so does one from a country they haven't signed in from.
 * An administrator in a new country is also a security event for the team.
 *
 * The first sign-in after this arrives only learns the browser, so nobody
 * gets an email for the browser they've always used.
 */
final class SignIns
{
    public const COOKIE = 'mh_device';
    private const COOKIE_DAYS = 400;

    /** @var (\Closure(string): void)|null tests capture the cookie here */
    public static ?\Closure $setCookie = null;

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * Called once a person is fully signed in (after any second factor). Never
     * throws: a problem here must not stop anyone signing in.
     * @param array<string, mixed> $user
     */
    public static function signedIn(array $user, string $how, string $ip): void
    {
        try {
            Session::put('_sign_in_ip', $ip);
            (new self(Database::connection()))->record($user, $how, $ip, $_SERVER, $_COOKIE);
        } catch (\Throwable $e) {
            error_log('sign-in record: ' . $e->getMessage());
        }
    }

    /**
     * @param array<string, mixed> $user
     * @param array<string, mixed> $server
     * @param array<string, mixed> $cookies
     * @return array{new_device: bool, new_country: bool, first: bool}
     */
    public function record(array $user, string $how, string $ip, array $server, array $cookies, ?int $now = null): array
    {
        $now ??= time();
        $at = gmdate('Y-m-d H:i:s', $now);
        $uid = (int) $user['id'];
        $ua = mb_substr((string) ($server['HTTP_USER_AGENT'] ?? ''), 0, 255);
        $first = !$this->db->scalar('SELECT 1 FROM user_devices WHERE user_id = ? LIMIT 1', [$uid])
            && !$this->db->scalar('SELECT 1 FROM user_countries WHERE user_id = ? LIMIT 1', [$uid]);

        $token = (string) ($cookies[self::COOKIE] ?? '');
        $device = preg_match('/^[a-f0-9]{64}$/', $token)
            ? $this->db->first('SELECT * FROM user_devices WHERE user_id = ? AND token_hash = ?', [$uid, hash('sha256', $token)])
            : null;
        $country = self::country($server);
        if ($device !== null) {
            $this->db->update('user_devices', ['last_ip' => mb_substr($ip, 0, 45), 'last_seen_at' => $at, 'user_agent' => $ua ?: $device['user_agent']], 'id = ?', [$device['id']]);
        } else {
            if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
                $token = bin2hex(random_bytes(32));
            }
            $this->db->insert('user_devices', [
                'user_id' => $uid, 'token_hash' => hash('sha256', $token), 'user_agent' => $ua ?: null,
                'first_ip' => mb_substr($ip, 0, 45), 'last_ip' => mb_substr($ip, 0, 45), 'country' => $country,
                'first_seen_at' => $at, 'last_seen_at' => $at,
            ]);
            self::sendCookie($token);
        }
        $newCountry = false;
        if ($country !== null) {
            $known = (bool) $this->db->scalar('SELECT 1 FROM user_countries WHERE user_id = ? AND country = ?', [$uid, $country]);
            $hasAny = (bool) $this->db->scalar('SELECT 1 FROM user_countries WHERE user_id = ? LIMIT 1', [$uid]);
            $this->db->query(
                'INSERT INTO user_countries (user_id, country, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE last_seen_at = VALUES(last_seen_at)',
                [$uid, $country, $at, $at],
            );
            $newCountry = !$known && $hasAny;
        }
        $newDevice = $device === null;
        if ($first) {
            return ['new_device' => false, 'new_country' => false, 'first' => true];
        }

        $where = $ip . ($country !== null ? ' (' . self::countryName($country) . ')' : '');
        if ($newDevice || $newCountry) {
            $subject = $newCountry ? 'Sign-in from a new country: ' . self::countryName((string) $country) : 'New sign-in to your account';
            $body = ($newDevice ? 'Someone signed in to your account from a browser it hasn\'t been used from before.' : 'Someone signed in to your account from a country it hasn\'t been used from before.')
                . "\nBrowser: " . self::describe($ua)
                . "\nWhere: {$where}"
                . "\nHow: {$how}"
                . "\nIf this was you, there's nothing to do.";
            (new AccountNotices($this->db))->queue($uid, $newCountry ? 'sign_in_country' : 'sign_in_device', $subject, $body, $ip, $now);
        }
        if ($newCountry && ($user['role'] ?? '') === 'admin') {
            (new SecurityEvents($this->db))->record(
                Placements::localServerId(), null, 'admin_sign_in', 'warning',
                "Administrator {$user['email']} signed in from a new country: " . self::countryName((string) $country),
                "From {$where} using " . self::describe($ua) . " ({$how}).\nIf they aren't travelling, end their sessions (Team → reset their password and two-factor) and check the audit log for what they did.",
                'admin-country:' . $uid . ':' . $country . ':' . gmdate('Ymd', $now), $ip, $now, mb_substr((string) $user['email'], 0, 64),
            );
        }
        return ['new_device' => $newDevice, 'new_country' => $newCountry, 'first' => false];
    }

    /**
     * Whether a sensitive change comes from an address this person didn't sign
     * in from and has never signed in from (a session used somewhere else).
     */
    public static function unusualAddress(int $userId, string $ip): bool
    {
        if ($userId <= 0 || $ip === '' || $ip === (string) Session::get('_sign_in_ip', '')) {
            return false;
        }
        try {
            return !Database::connection()->scalar('SELECT 1 FROM user_devices WHERE user_id = ? AND (last_ip = ? OR first_ip = ?) LIMIT 1', [$userId, $ip, $ip]);
        } catch (\Throwable) {
            return false;
        }
    }

    /** The visitor's country from Cloudflare (CF-IPCountry), when it's a real one. @param array<string, mixed> $server */
    public static function country(array $server): ?string
    {
        $c = strtoupper(trim((string) ($server['HTTP_CF_IPCOUNTRY'] ?? '')));
        return preg_match('/^[A-Z]{2}$/', $c) && !in_array($c, ['XX', 'T1'], true) ? $c : null;
    }

    public static function countryName(string $code): string
    {
        if (class_exists(\Locale::class)) {
            $name = \Locale::getDisplayRegion('-' . $code, 'en');
            if (is_string($name) && $name !== '' && $name !== $code) {
                return "{$name} ({$code})";
            }
        }
        return $code;
    }

    /** "Safari on iPhone", "Chrome on Windows"; good enough to recognise your own. */
    public static function describe(string $ua): string
    {
        if ($ua === '') {
            return 'an unknown browser';
        }
        $browser = match (true) {
            str_contains($ua, 'Edg/') => 'Edge',
            str_contains($ua, 'OPR/') => 'Opera',
            str_contains($ua, 'Firefox/') || str_contains($ua, 'FxiOS') => 'Firefox',
            str_contains($ua, 'CriOS') || str_contains($ua, 'Chrome/') => 'Chrome',
            str_contains($ua, 'Safari/') => 'Safari',
            default => 'a browser',
        };
        $os = match (true) {
            str_contains($ua, 'iPhone') => 'iPhone',
            str_contains($ua, 'iPad') => 'iPad',
            str_contains($ua, 'Android') => 'Android',
            str_contains($ua, 'Mac OS X') || str_contains($ua, 'Macintosh') => 'Mac',
            str_contains($ua, 'Windows') => 'Windows',
            str_contains($ua, 'CrOS') => 'ChromeOS',
            str_contains($ua, 'Linux') => 'Linux',
            default => null,
        };
        return $browser . ($os !== null ? " on {$os}" : '');
    }

    private static function sendCookie(string $token): void
    {
        if (self::$setCookie !== null) {
            (self::$setCookie)($token);
            return;
        }
        if (PHP_SAPI === 'cli' || headers_sent()) {
            return;
        }
        setcookie(self::COOKIE, $token, [
            'expires' => time() + self::COOKIE_DAYS * 86400, 'path' => '/',
            'secure' => (bool) Config::get('app.secure_cookies', true), 'httponly' => true, 'samesite' => 'Lax',
        ]);
    }

    /** @return list<array<string, mixed>> */
    public function devices(int $userId): array
    {
        return $this->db->all('SELECT * FROM user_devices WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT 20', [$userId]);
    }
}
