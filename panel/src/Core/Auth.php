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
        $row = Database::connection()->first(
            "SELECT id, name, email, role, account_id, view_only, session_epoch, max_sites, max_databases, alert_emails, billing_past_due_since, signup_status, password_breached_at, totp_secret IS NOT NULL AS has_totp,
                    (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = users.id) AS passkey_count
               FROM users WHERE id = ? AND is_active = 1 AND (role = 'admin' OR portal_access = 1)",
            [$id],
        );
        // A password or second-factor change elsewhere ends this session.
        if ($row !== null && (int) $row['session_epoch'] !== (int) (Session::get('epoch') ?? 0)) {
            $row = null;
        }
        // Sessions end after app.session_max whatever happens, and only work in the browser that started them.
        if ($row !== null && !self::sessionHolds()) {
            $row = null;
            Session::destroy();
        }
        if ($row !== null && $row['role'] === 'member') {
            $row = self::asMember($row);
        }
        if ($row !== null) {
            $row['has_2fa'] = (bool) $row['has_totp'] || (int) $row['passkey_count'] > 0;
        }
        self::$user = $row;
        return self::$user;
    }

    /**
     * A member signs in as themselves but works as their customer account:
     * the account's limits and billing state apply, and the member is
     * treated as a customer everywhere. An inactive account signs them out.
     * @param array<string, mixed> $row
     * @return array<string, mixed>|null
     */
    private static function asMember(array $row): ?array
    {
        $account = Database::connection()->first(
            "SELECT id, company, name, max_sites, max_databases, billing_past_due_since, signup_status FROM users WHERE id = ? AND role = 'customer' AND is_active = 1",
            [(int) $row['account_id']],
        );
        if ($account === null) {
            return null;
        }
        return [
            ...$row,
            'role' => 'customer',
            'member' => true,
            'account_name' => $account['company'] ?: $account['name'],
            'max_sites' => $account['max_sites'],
            'max_databases' => $account['max_databases'],
            'billing_past_due_since' => $account['billing_past_due_since'],
            'signup_status' => $account['signup_status'],
        ];
    }

    /**
     * The customer account whose sites, databases and DNS the signed-in
     * person works on: their own for a customer, their account's for a
     * member. Admins: their own id (they see everything anyway).
     */
    public static function accountId(): int
    {
        $u = self::user();
        if ($u === null) {
            return 0;
        }
        return (int) ($u['account_id'] ?? 0) ?: (int) $u['id'];
    }

    /** Does policy require this account to have a second factor? */
    public static function requires2fa(?array $user = null): bool
    {
        $user ??= self::user();
        if ($user === null) {
            return false;
        }
        return $user['role'] === 'admin'
            ? (bool) Config::get('security.require_2fa_for_admins', true)
            : (bool) Config::get('security.require_2fa_for_customers', false);
    }

    /** Signed in, but must enrol a second factor before using anything else. */
    public static function needs2faSetup(): bool
    {
        $user = self::user();
        return $user !== null && !$user['has_2fa'] && self::requires2fa($user);
    }

    public static function forget(): void
    {
        self::$user = null;
    }

    public static function id(): int
    {
        return (int) (self::user()['id'] ?? 0);
    }

    public static function isAdmin(): bool
    {
        return (self::user()['role'] ?? null) === 'admin';
    }

    /** A customer who may look but not change anything (a transparency login). Never an admin. */
    public static function viewOnly(): bool
    {
        $u = self::user();
        return $u !== null && $u['role'] !== 'admin' && (int) ($u['view_only'] ?? 0) === 1;
    }

    /** Signed up online and the first payment hasn't cleared: only Billing and their own account until it does. */
    public static function awaitingPayment(): bool
    {
        $u = self::user();
        return $u !== null && $u['role'] !== 'admin' && ($u['signup_status'] ?? null) === 'awaiting_payment';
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
        // Admins always sign in; customers only when portal access is switched on for them.
        // Members only while their customer account is active.
        $user = $db->first(
            "SELECT * FROM users WHERE email = ? AND is_active = 1 AND (role = 'admin' OR portal_access = 1)
                AND (account_id IS NULL OR EXISTS (SELECT 1 FROM users a WHERE a.id = users.account_id AND a.is_active = 1))",
            [strtolower($email)],
        );

        // Always run a hash verification to keep timing consistent.
        $hash = $user['password_hash'] ?? '$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFy';
        $ok = password_verify($password, $hash) && $user !== null;

        if (!$ok) {
            $db->insert('login_attempts', ['email' => strtolower($email), 'ip' => $ip, 'attempted_at' => gmdate('Y-m-d H:i:s')]);
            self::logFailure($ip, 'password', $email);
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
        Session::put('epoch', (int) ($user['session_epoch'] ?? 0));
        Session::put('2fa_pending', $needs2fa);
        Session::put('_signed_in_at', time());
        Session::put('_browser', self::browser());
        if (!$needs2fa) {
            Session::put('_confirmed_at', time());
        }
        self::$user = null;
        if (!$needs2fa) {
            Database::connection()->update('users', ['last_login_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$user['id']]);
        }
    }

    public static function complete2fa(): void
    {
        Session::regenerate();
        Session::put('2fa_pending', false);
        Session::put('_confirmed_at', time());
        self::$user = null;
        Database::connection()->update('users', ['last_login_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [Session::get('user_id')]);
    }

    /**
     * Sign out every other session of this account (after a password or
     * second-factor change); the current session, if it's theirs, carries on.
     */
    public static function endOtherSessions(int $userId): void
    {
        $db = Database::connection();
        $db->query('UPDATE users SET session_epoch = session_epoch + 1 WHERE id = ?', [$userId]);
        if ((int) Session::get('user_id') === $userId) {
            Session::put('epoch', (int) $db->scalar('SELECT session_epoch FROM users WHERE id = ?', [$userId]));
        }
        self::$user = null;
    }

    /**
     * Accept an authenticator code once: the step must be newer than the last
     * one accepted, claimed atomically so two requests can't both use it.
     */
    public static function useTotp(int $userId, string $secret, string $code): bool
    {
        $step = Totp::match($secret, $code);
        if ($step === null) {
            return false;
        }
        return Database::connection()->query(
            'UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)',
            [$step, $userId, $step],
        )->rowCount() === 1;
    }

    /** Signed in within app.session_max, from the same browser. */
    public static function sessionHolds(?int $now = null): bool
    {
        $now ??= time();
        $started = Session::get('_signed_in_at');
        $max = (int) Config::get('app.session_max', 43200);
        if (!is_int($started) || ($max > 0 && $now - $started > $max)) {
            return false;
        }
        return hash_equals((string) Session::get('_browser', ''), self::browser());
    }

    /** A fingerprint of the browser a session belongs to (a stolen cookie used elsewhere stops working). */
    public static function browser(): string
    {
        return hash('sha256', (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''));
    }

    /** Whether the person confirmed it's them (sign-in, passkey or code) in the last security.confirm_minutes. */
    public static function confirmedRecently(?int $now = null): bool
    {
        $at = Session::get('_confirmed_at');
        return is_int($at) && ($now ?? time()) - $at <= 60 * max(1, (int) Config::get('security.confirm_minutes', 10));
    }

    public static function confirmed(): void
    {
        Session::regenerate();
        Session::put('_confirmed_at', time());
    }

    public static function logout(): void
    {
        self::$user = null;
        Session::destroy();
    }

    /**
     * Record a failed sign-in for fail2ban (jail "managehost-panel"). The IP
     * comes first and user-supplied text is sanitised so it can't forge lines.
     */
    public static function logFailure(string $ip, string $kind, string $user = ''): void
    {
        $file = (string) Config::get('app.auth_log', '/var/log/managehost/panel-auth.log');
        if (!filter_var($ip, FILTER_VALIDATE_IP) || $file === '') {
            return;
        }
        $user = substr((string) preg_replace('/[^A-Za-z0-9@._+\-]/', '', $user), 0, 100);
        $line = sprintf("%s managehost-auth failure ip=%s kind=%s user=%s\n", gmdate('Y-m-d\TH:i:s\Z'), $ip, $kind, $user);
        @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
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
