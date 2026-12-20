<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Passwords that appear in known data breaches, from Have I Been Pwned's
 * Pwned Passwords range API. Only the first five characters of the
 * password's SHA-1 leave the server (k-anonymity), with padding on, so
 * neither the password nor its hash is ever sent.
 *
 * A new password that's in a breach is refused. At sign-in (at most weekly
 * per person) the password is checked again, because breaches keep being
 * published; a hit asks them to change it. If the service can't be reached
 * nothing is refused: it fails open.
 */
final class BreachedPasswords
{
    /** @var (\Closure(string): ?string)|null tests: prefix → the range body, or null for unreachable */
    public static ?\Closure $fake = null;

    public static function enabled(): bool
    {
        return (bool) Config::get('security.breached_passwords', true);
    }

    /** How many times the password appears in breaches; null when the check couldn't be made. */
    public static function count(string $password): ?int
    {
        $sha = strtoupper(sha1($password));
        $prefix = substr($sha, 0, 5);
        $suffix = substr($sha, 5);
        $body = self::$fake !== null ? (self::$fake)($prefix) : self::fetch($prefix);
        if ($body === null) {
            return null;
        }
        foreach (preg_split('/\r?\n/', $body) ?: [] as $line) {
            [$s, $n] = array_pad(explode(':', trim($line), 2), 2, '0');
            if (strtoupper($s) === $suffix) {
                return (int) $n; // padding entries have a count of 0
            }
        }
        return 0;
    }

    /** The error to show when a new password is in a breach, or null. */
    public static function refuse(string $password): ?string
    {
        if (!self::enabled() || $password === '') {
            return null;
        }
        $n = self::count($password);
        if ($n === null || $n <= 0) {
            return null;
        }
        return 'This password has appeared in ' . ($n === 1 ? 'a known data breach' : number_format($n) . ' known data breaches')
            . ', so attackers try it first. Choose a different one (a password manager can make one for you).';
    }

    /**
     * At sign-in: check again if it's been a week, and record the answer.
     * @param array<string, mixed> $user
     */
    public static function checkAtSignIn(Database $db, array $user, string $password, ?int $now = null): void
    {
        $now ??= time();
        if (!self::enabled()) {
            return;
        }
        $checked = $user['password_checked_at'] ?? null;
        if ($checked !== null && strtotime($checked . ' UTC') > $now - 7 * 86400) {
            return;
        }
        try {
            $n = self::count($password);
            if ($n === null) {
                return;
            }
            $at = gmdate('Y-m-d H:i:s', $now);
            $db->update('users', [
                'password_breached_at' => $n > 0 ? ($user['password_breached_at'] ?? $at) : null,
                'password_checked_at' => $at,
            ], 'id = ?', [$user['id']]);
        } catch (\Throwable $e) {
            error_log('breached password check: ' . $e->getMessage());
        }
    }

    private static function fetch(string $prefix): ?string
    {
        $url = rtrim((string) Config::get('security.breached_passwords_url', 'https://api.pwnedpasswords.com/range/'), '/') . '/' . $prefix;
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_HTTPHEADER => ['User-Agent: ManageHost', 'Add-Padding: true'],
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP, CURLOPT_FOLLOWLOCATION => false,
        ]);
        $out = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $out === false || $code !== 200 ? null : (string) $out;
    }
}
