<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class Auth
{
    private const MAX_ATTEMPTS = 5;
    private const LOCKOUT_MINUTES = 15;

    /** @var array<string, mixed>|null */
    private static ?array $user = null;

    /** @return array<string, mixed>|null */
    public static function user(): ?array
    {
        if (self::$user !== null) {
            return self::$user;
        }
        $id = Session::get('user_id');
        if (!is_int($id) || Session::get('2fa_pending')) {
            return null;
        }
        self::$user = Database::connection()->first(
            'SELECT id, name, email, role, max_sites, max_databases, totp_secret IS NOT NULL AS has_2fa FROM users WHERE id = ? AND is_active = 1',
            [$id],
        );
        return self::$user;
    }

    public static function id(): int
    {
        return (int) (self::user()['id'] ?? 0);
    }

    public static function isAdmin(): bool
    {
        return (self::user()['role'] ?? null) === 'admin';
    }

    public static function check(): bool
    {
        return self::user() !== null;
    }

    public static function tooManyAttempts(string $email, string $ip): bool
    {
        $count = (int) Database::connection()->scalar(
            'SELECT COUNT(*) FROM login_attempts WHERE (email = ? OR ip = ?) AND attempted_at > (UTC_TIMESTAMP() - INTERVAL ? MINUTE)',
            [$email, $ip, self::LOCKOUT_MINUTES],
        );
        return $count >= self::MAX_ATTEMPTS * 2;
    }

    /**
     * Verify credentials. Returns the user row on success.
     * @return array<string, mixed>|null
     */
    public static function attempt(string $email, string $password, string $ip): ?array
    {
        $db = Database::connection();
        $user = $db->first('SELECT * FROM users WHERE email = ? AND is_active = 1', [strtolower($email)]);

        // Always run a hash verification to keep timing consistent.
        $hash = $user['password_hash'] ?? '$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFy';
        $ok = password_verify($password, $hash) && $user !== null;

        if (!$ok) {
            $db->insert('login_attempts', ['email' => strtolower($email), 'ip' => $ip, 'attempted_at' => gmdate('Y-m-d H:i:s')]);
            return null;
        }

        if (password_needs_rehash($user['password_hash'], PASSWORD_ARGON2ID)) {
            $db->update('users', ['password_hash' => self::hash($password)], 'id = ?', [$user['id']]);
        }
        $db->query('DELETE FROM login_attempts WHERE email = ?', [strtolower($email)]);
        return $user;
    }

    /** @param array<string, mixed> $user */
    public static function login(array $user, bool $needs2fa): void
    {
        Session::regenerate();
        Session::put('user_id', (int) $user['id']);
        Session::put('2fa_pending', $needs2fa);
        self::$user = null;
        if (!$needs2fa) {
            Database::connection()->update('users', ['last_login_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$user['id']]);
        }
    }

    public static function complete2fa(): void
    {
        Session::regenerate();
        Session::put('2fa_pending', false);
        self::$user = null;
        Database::connection()->update('users', ['last_login_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [Session::get('user_id')]);
    }

    public static function logout(): void
    {
        self::$user = null;
        Session::destroy();
    }

    public static function hash(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID);
    }

    public static function audit(string $action, string $details = '', ?string $ip = null): void
    {
        Database::connection()->insert('audit_log', [
            'user_id' => self::id() ?: null,
            'action' => $action,
            'details' => mb_substr($details, 0, 1000),
            'ip' => $ip ?? ($_SERVER['REMOTE_ADDR'] ?? 'cli'),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }
}
