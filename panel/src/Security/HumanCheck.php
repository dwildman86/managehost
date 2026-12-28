<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Our own check that a person, not a script, is sending a public form (sign-in, sign-up):
 * no third party, nothing to load from anyone else, no cookies.
 *
 * The page carries a puzzle: find a number that, after the puzzle's random salt, gives a
 * SHA-256 hash starting with `bits` zero bits. A browser solves it in the background in well
 * under a second (assets/human-check-worker.js); a script sending thousands of requests has to
 * do that work for every one. Each puzzle is stored until it is used once or expires, so an
 * answer can't be replayed. An address with recent failed sign-ins gets harder puzzles.
 */
final class HumanCheck
{
    public const TTL = 1800;

    /** Puzzles one address can hold at once: reloading the sign-in page in a loop can't fill the table. */
    public const PER_IP = 20;

    public static ?int $now = null;

    public static function enabled(): bool
    {
        return (bool) Config::get('human_check.enabled', true);
    }

    /** How hard a puzzle is for this address: harder after recent failed sign-ins. */
    public static function bits(Database $db, string $ip): int
    {
        $bits = max(8, min(24, (int) Config::get('human_check.bits', 18)));
        $since = gmdate('Y-m-d H:i:s', self::now() - 900);
        $failed = (int) $db->scalar('SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND attempted_at >= ?', [$ip, $since]);
        if ($failed >= 10) {
            return min(24, $bits + 4);
        }
        return $failed >= 3 ? min(24, $bits + 2) : $bits;
    }

    /** @return array{salt: string, bits: int}|null A new puzzle for a form, or null when the check is off. */
    public static function issue(Database $db, string $form, string $ip): ?array
    {
        if (!self::enabled()) {
            return null;
        }
        if (random_int(1, 50) === 1) {
            $db->query('DELETE FROM human_checks WHERE expires_at < ? LIMIT 1000', [gmdate('Y-m-d H:i:s', self::now())]);
        }
        $ip = substr($ip, 0, 45);
        $held = (int) $db->scalar('SELECT COUNT(*) FROM human_checks WHERE ip = ?', [$ip]);
        if ($held >= self::PER_IP) {
            $db->query('DELETE FROM human_checks WHERE ip = ? ORDER BY expires_at LIMIT ' . ($held - self::PER_IP + 1), [$ip]);
        }
        $salt = bin2hex(random_bytes(16));
        $bits = self::bits($db, $ip);
        $db->insert('human_checks', ['salt' => $salt, 'form' => $form, 'bits' => $bits, 'ip' => $ip, 'expires_at' => gmdate('Y-m-d H:i:s', self::now() + self::TTL)]);
        return ['salt' => $salt, 'bits' => $bits];
    }

    /** True when the answer solves a puzzle this panel handed out for this form; the puzzle is used up either way. */
    public static function verify(Database $db, string $form, string $salt, string $nonce): bool
    {
        if (!self::enabled()) {
            return true;
        }
        if (!preg_match('/^[0-9a-f]{32}$/', $salt) || !preg_match('/^[0-9]{1,12}$/', $nonce)) {
            return false;
        }
        $row = $db->first('SELECT bits, form, expires_at FROM human_checks WHERE salt = ?', [$salt]);
        if ($row === null) {
            return false;
        }
        // Used up here: two requests racing with one answer can't both get through.
        if ($db->query('DELETE FROM human_checks WHERE salt = ?', [$salt])->rowCount() !== 1) {
            return false;
        }
        if ($row['form'] !== $form || strtotime($row['expires_at'] . ' UTC') < self::now()) {
            return false;
        }
        return self::leadingZeroBits(hash('sha256', $salt . ':' . $nonce, true)) >= (int) $row['bits'];
    }

    public static function leadingZeroBits(string $raw): int
    {
        $n = 0;
        foreach (str_split($raw) as $c) {
            $b = ord($c);
            if ($b === 0) {
                $n += 8;
                continue;
            }
            for ($m = 0x80; ($b & $m) === 0; $m >>= 1) {
                $n++;
            }
            break;
        }
        return $n;
    }

    /** Solve a puzzle (for tests and command-line checks). */
    public static function solve(string $salt, int $bits): string
    {
        for ($i = 0;; $i++) {
            if (self::leadingZeroBits(hash('sha256', $salt . ':' . $i, true)) >= $bits) {
                return (string) $i;
            }
        }
    }

    private static function now(): int
    {
        return self::$now ?? time();
    }
}
