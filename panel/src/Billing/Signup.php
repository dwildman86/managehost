<?php
declare(strict_types=1);

namespace ManageHost\Billing;

use ManageHost\Core\Auth;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Core\ValidationException;
use ManageHost\Mail\GhostParse;

/**
 * Self-service sign-up (billing.signup). Someone picks a plan on the website,
 * gives their details and confirms their email address. With review on (the
 * default) the sign-up then waits for an admin to approve it; only then is a
 * customer account made. The account stays closed (Billing page only) until
 * the first payment clears: at once by card, a few working days later by
 * Bacs Direct Debit. Nobody gets servers before we've been paid.
 */
final class Signup
{
    private const TOKEN_HOURS = 24;

    /** @var callable fn(string $to, string $subject, string $text, string $key): void */
    private $mail;

    public function __construct(private readonly Database $db, ?callable $mail = null)
    {
        $this->mail = $mail ?? static function (string $to, string $subject, string $text, string $key): void {
            $name = (string) Config::get('app.name', 'ManageHost');
            $html = '<p>' . nl2br(htmlspecialchars($text, ENT_QUOTES)) . '</p>';
            GhostParse::fromConfig()->send((string) Config::get('alerts.from'), $name, [$to], $subject, $text, $html, $key);
        };
    }

    /** On only with billing on, sign-up switched on, and a way to send the confirmation email. */
    public static function enabled(): bool
    {
        return Billing::enabled() && (bool) Config::get('billing.signup.enabled', false) && GhostParse::configured() && self::plans() !== [];
    }

    /** Each confirmed sign-up waits for an admin before an account is made. */
    public static function reviewed(): bool
    {
        return (bool) Config::get('billing.signup.review', true);
    }

    /** @return list<string> the plans people can buy online */
    public static function plans(): array
    {
        $plans = (array) Config::get('billing.signup.plans', ['app', 'essential', 'production']);
        return array_values(array_filter(array_keys(Catalogue::PLANS), static fn ($p) => in_array($p, $plans, true)));
    }

    /**
     * Check the form, then email a confirmation link. An address that already
     * has an account gets a "you already have an account" email instead, and
     * the page says the same thing either way, so the form can't be used to
     * find out who our customers are.
     * @param array<string, mixed> $in name, company, email, password, plan, terms
     */
    public function start(array $in, string $ip, ?int $now = null): void
    {
        $now ??= time();
        $errors = [];
        $email = Validator::email((string) ($in['email'] ?? ''));
        if ($email === null) {
            $errors['email'] = 'Enter a valid email address.';
        }
        $name = trim((string) ($in['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 120) {
            $errors['name'] = 'Enter your name.';
        }
        $company = mb_substr(trim((string) ($in['company'] ?? '')), 0, 190);
        $password = (string) ($in['password'] ?? '');
        if (strlen($password) < 12) {
            $errors['password'] = 'Use at least 12 characters.';
        } elseif (strlen($password) > 1024) {
            $errors['password'] = 'That password is too long.';
        } elseif (($breached = \ManageHost\Security\BreachedPasswords::refuse($password)) !== null) {
            $errors['password'] = $breached;
        }
        $plan = (string) ($in['plan'] ?? '');
        if (!in_array($plan, self::plans(), true)) {
            $errors['plan'] = 'Choose a plan.';
        }
        if (empty($in['terms'])) {
            $errors['terms'] = 'Please accept the terms to continue.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $day = gmdate('Y-m-d H:i:s', $now - 86400);
        $perIp = max(1, (int) Config::get('billing.signup.per_ip_per_day', 5));
        if ((int) $this->db->scalar('SELECT COUNT(*) FROM signups WHERE ip = ? AND created_at > ?', [$ip, $day]) >= $perIp) {
            throw new ValidationException(['email' => 'Too many sign-ups from your network today. Please try again tomorrow, or get in touch.']);
        }
        // A few emails a day to one address at most, whoever asks.
        $quiet = (int) $this->db->scalar('SELECT COUNT(*) FROM signups WHERE email = ? AND created_at > ?', [$email, $day]) >= 3;
        $exists = (bool) $this->db->scalar('SELECT 1 FROM users WHERE email = ?', [$email]);
        $token = bin2hex(random_bytes(32));
        $this->db->insert('signups', [
            'email' => $email, 'name' => $name, 'company' => $company ?: null,
            'password_hash' => Auth::hash($password), 'plan' => $plan,
            'token_hash' => $exists ? null : hash('sha256', $token),
            'ip' => mb_substr($ip, 0, 45), 'created_at' => gmdate('Y-m-d H:i:s', $now),
            'country' => preg_match('/^[A-Z]{2}$/D', (string) ($in['country'] ?? '')) ? (string) $in['country'] : null,
        ]);
        if ($quiet) {
            return;
        }
        try {
            $this->sendStart($email, $name, $plan, $token, $exists, $now);
        } catch (\Throwable $e) {
            error_log('signup: confirmation email: ' . $e->getMessage());
            throw new ValidationException(['email' => 'We couldn\'t send the confirmation email just now. Please try again in a few minutes.']);
        }
    }

    private function sendStart(string $email, string $name, string $plan, string $token, bool $exists, int $now): void
    {
        $app = (string) Config::get('app.name', 'ManageHost');
        if ($exists) {
            ($this->mail)($email, "You already have a {$app} account",
                "Hello,\n\nSomeone (probably you) tried to sign up with this email address, but it already has an account.\n\n"
                . "Sign in here instead:\n" . Billing::panelUrl('/login') . "\n\nIf it wasn't you, you can ignore this email.\n\n{$app}",
                'mh-signup-exists-' . hash('sha256', $email . gmdate('Y-m-d-H', $now)));
            return;
        }
        $planName = Catalogue::PLANS[$plan]['name'];
        ($this->mail)($email, "Confirm your email to start {$planName}",
            "Hello {$name},\n\nConfirm your email address to create your {$app} account ({$planName} plan):\n"
            . Billing::panelUrl('/signup/verify?t=' . $token) . "\n\nThe link works for " . self::TOKEN_HOURS . " hours. "
            . "If you didn't sign up, ignore this email and nothing will be created.\n\n{$app}",
            'mh-signup-' . substr(hash('sha256', $token), 0, 32));
    }

    /** @return array<string, mixed>|null the sign-up a link belongs to, while it still works */
    public function pending(string $token, ?int $now = null): ?array
    {
        if (!preg_match('/^[0-9a-f]{64}$/D', $token)) {
            return null;
        }
        return $this->db->first(
            'SELECT * FROM signups WHERE token_hash = ? AND used_at IS NULL AND created_at > ?',
            [hash('sha256', $token), gmdate('Y-m-d H:i:s', ($now ?? time()) - self::TOKEN_HOURS * 3600)],
        );
    }

    /**
     * The email is confirmed. With review on, the sign-up waits for an admin
     * and this returns null; otherwise the account is made now.
     * @return array<string, mixed>|null the new customer, or null while it waits for review
     */
    public function confirm(string $token, ?Billing $billing = null, ?int $now = null): ?array
    {
        $now ??= time();
        $s = $this->pending($token, $now) ?? throw new ValidationException(['token' => 'That link has expired or was already used. Please sign up again.']);
        $at = gmdate('Y-m-d H:i:s', $now);
        if (self::reviewed()) {
            $this->db->transaction(function (Database $db) use ($s, $at): void {
                $db->query('UPDATE signups SET used_at = ? WHERE email = ? AND used_at IS NULL', [$at, $s['email']]);
                if ($db->scalar('SELECT 1 FROM users WHERE email = ?', [$s['email']])) {
                    throw new ValidationException(['token' => 'This email address already has an account. Please sign in.']);
                }
                // One request per address waits at a time: the newest.
                $db->query('UPDATE signups SET confirmed_at = NULL WHERE email = ? AND confirmed_at IS NOT NULL AND decision IS NULL', [$s['email']]);
                $db->query('UPDATE signups SET confirmed_at = ? WHERE id = ?', [$at, $s['id']]);
            });
            return null;
        }
        $this->db->query('UPDATE signups SET used_at = ? WHERE email = ? AND used_at IS NULL', [$at, $s['email']]);
        return $this->createAccount($s, $billing, $at);
    }

    /**
     * Make the customer account from a sign-up, closed until the first
     * payment clears. Their Stripe customer is made now when Stripe answers,
     * otherwise when they go to pay.
     * @param array<string, mixed> $s
     * @return array<string, mixed>
     */
    private function createAccount(array $s, ?Billing $billing, string $at): array
    {
        $id = $this->db->transaction(function (Database $db) use ($s, $at): int {
            if ($db->scalar('SELECT 1 FROM users WHERE email = ?', [$s['email']])) {
                throw new ValidationException(['token' => 'This email address already has an account. Please sign in.']);
            }
            return $db->insert('users', [
                'name' => $s['name'], 'company' => $s['company'], 'email' => $s['email'],
                'password_hash' => $s['password_hash'], 'role' => 'customer', 'portal_access' => 1, 'is_active' => 1,
                'max_sites' => max(0, (int) Config::get('billing.signup.max_sites', 5)),
                'max_databases' => max(0, (int) Config::get('billing.signup.max_databases', 10)),
                'billing_plan' => $s['plan'], 'signup_status' => 'awaiting_payment', 'signed_up_at' => $at, 'created_at' => $at,
            ]);
        });
        $user = $this->db->first('SELECT * FROM users WHERE id = ?', [$id]);
        try {
            $billing ??= new Billing($this->db);
            $billing->ensureCustomer($user);
        } catch (\Throwable $e) {
            error_log('signup: Stripe customer for #' . $id . ': ' . $e->getMessage());
        }
        return $this->db->first('SELECT * FROM users WHERE id = ?', [$id]);
    }

    // ------------------------------------------------------------ review

    /**
     * Confirmed sign-ups waiting for an admin, oldest first, each with the
     * things worth a second look.
     * @return list<array<string, mixed>>
     */
    public function waiting(?int $now = null): array
    {
        $now ??= time();
        $rows = $this->db->all('SELECT * FROM signups WHERE confirmed_at IS NOT NULL AND decision IS NULL ORDER BY confirmed_at');
        $week = gmdate('Y-m-d H:i:s', $now - 7 * 86400);
        $season = gmdate('Y-m-d H:i:s', $now - 90 * 86400);
        foreach ($rows as &$r) {
            $notes = [];
            if ($this->db->scalar('SELECT 1 FROM users WHERE email = ?', [$r['email']])) {
                $notes[] = 'This email address has an account already.';
            }
            $declined = (int) $this->db->scalar("SELECT COUNT(*) FROM signups WHERE decision = 'declined' AND reviewed_at > ? AND (email = ? OR ip = ?)", [$season, $r['email'], $r['ip']]);
            if ($declined > 0) {
                $notes[] = "Declined before from this email or network address ({$declined} in 90 days).";
            }
            $others = (int) $this->db->scalar('SELECT COUNT(DISTINCT email) FROM signups WHERE ip = ? AND email <> ? AND created_at > ?', [$r['ip'], $r['email'], $week]);
            if ($others > 0) {
                $notes[] = "{$others} other email address" . ($others === 1 ? '' : 'es') . ' signed up from the same network address this week.';
            }
            $domain = strtolower((string) substr(strrchr((string) $r['email'], '@') ?: '', 1));
            if (in_array($domain, self::FREE_MAIL, true) && trim((string) $r['company']) !== '') {
                $notes[] = "A company, but a personal email address ({$domain}).";
            }
            if (trim((string) $r['company']) === '') {
                $notes[] = 'No company given.';
            }
            $r['notes'] = $notes;
        }
        return $rows;
    }

    private const FREE_MAIL = ['gmail.com', 'googlemail.com', 'hotmail.com', 'hotmail.co.uk', 'outlook.com', 'live.com', 'live.co.uk', 'yahoo.com', 'yahoo.co.uk', 'icloud.com', 'me.com', 'aol.com', 'proton.me', 'protonmail.com', 'gmx.com', 'mail.com'];

    /** @return array<string, mixed> a sign-up still waiting for review */
    private function waitingOne(int $id): array
    {
        return $this->db->first('SELECT * FROM signups WHERE id = ? AND confirmed_at IS NOT NULL AND decision IS NULL', [$id])
            ?? throw new ValidationException(['signup' => 'That sign-up has already been dealt with.']);
    }

    /**
     * Approve: make the account (closed until the first payment clears) and
     * email them a link to sign in and set up payment.
     * @param array<string, mixed> $admin
     * @return array<string, mixed> the new customer
     */
    public function approve(int $id, array $admin, ?Billing $billing = null, ?int $now = null): array
    {
        $s = $this->waitingOne($id);
        $at = gmdate('Y-m-d H:i:s', $now ?? time());
        $claimed = $this->db->query("UPDATE signups SET decision = 'approved', reviewed_at = ?, reviewed_by = ? WHERE id = ? AND decision IS NULL", [$at, $admin['id'] ?? null, $id])->rowCount();
        if ($claimed === 0) {
            throw new ValidationException(['signup' => 'That sign-up has already been dealt with.']);
        }
        try {
            $user = $this->createAccount($s, $billing, $at);
        } catch (\Throwable $e) {
            $this->db->query('UPDATE signups SET decision = NULL, reviewed_at = NULL, reviewed_by = NULL WHERE id = ?', [$id]);
            throw $e;
        }
        // The password now lives with the account only.
        $this->db->query("UPDATE signups SET user_id = ?, password_hash = '' WHERE id = ?", [$user['id'], $id]);
        $app = (string) Config::get('app.name', 'ManageHost');
        $planName = Catalogue::PLANS[$s['plan']]['name'] ?? $s['plan'];
        try {
            ($this->mail)((string) $user['email'], "Your {$app} account is ready",
                "Hello {$user['name']},\n\nThank you for choosing {$app}. Your account ({$planName} plan) is ready.\n\n"
                . "Sign in with the email address and password you chose, then set up payment to open it:\n" . Billing::panelUrl('/login') . "\n\n"
                . "We'll set up your servers once the first payment clears. If you have any questions, just reply to this email.\n\n{$app}",
                'mh-signup-approved-' . $id);
        } catch (\Throwable $e) {
            error_log('signup: approval email for #' . $user['id'] . ': ' . $e->getMessage());
        }
        return $user;
    }

    /**
     * Decline: tell them politely and forget the password. The request is kept
     * for 90 days so a repeat shows up in review.
     * @param array<string, mixed> $admin
     */
    public function decline(int $id, array $admin, ?int $now = null): void
    {
        $s = $this->waitingOne($id);
        $declined = $this->db->query(
            "UPDATE signups SET decision = 'declined', reviewed_at = ?, reviewed_by = ?, password_hash = '' WHERE id = ? AND decision IS NULL",
            [gmdate('Y-m-d H:i:s', $now ?? time()), $admin['id'] ?? null, $id],
        )->rowCount();
        if ($declined === 0) {
            return;
        }
        $app = (string) Config::get('app.name', 'ManageHost');
        try {
            ($this->mail)((string) $s['email'], "Your {$app} sign-up",
                "Hello {$s['name']},\n\nThank you for your interest in {$app}. We've looked at your sign-up and we aren't able to open an account for you online.\n\n"
                . "If you think we've got this wrong, or you'd like to talk it through, just reply to this email.\n\n{$app}",
                'mh-signup-declined-' . $id);
        } catch (\Throwable $e) {
            error_log('signup: decline email for sign-up #' . $id . ': ' . $e->getMessage());
        }
    }

    /**
     * The first payment has cleared: open the account and say welcome.
     * Admin-made accounts (no signup_status) and open ones are left alone.
     * @param array<string, mixed> $user
     */
    public function open(array $user, ?int $now = null): bool
    {
        if (($user['signup_status'] ?? null) !== 'awaiting_payment') {
            return false;
        }
        $opened = $this->db->query(
            "UPDATE users SET signup_status = 'open', opened_at = ? WHERE id = ? AND signup_status = 'awaiting_payment'",
            [gmdate('Y-m-d H:i:s', $now ?? time()), $user['id']],
        )->rowCount();
        if ($opened === 0) {
            return false;
        }
        $app = (string) Config::get('app.name', 'ManageHost');
        try {
            ($this->mail)((string) $user['email'], "Your {$app} account is open",
                "Hello {$user['name']},\n\nThank you: your first payment has cleared and your account is open.\n\n"
                . "Sign in to add your first site:\n" . Billing::panelUrl('/sites/new') . "\n\n"
                . "We'll be in touch to welcome you. If you need anything before then, just reply to this email.\n\n{$app}",
                'mh-signup-open-' . $user['id']);
        } catch (\Throwable $e) {
            error_log('signup: welcome email for #' . $user['id'] . ': ' . $e->getMessage());
        }
        return true;
    }

    /**
     * Sign-ups are kept a week, for the daily limits and to look into abuse.
     * Ones waiting for review stay until an admin decides; decided ones are
     * kept 90 days, so a repeat shows up in review.
     */
    public static function prune(Database $db, ?int $now = null): int
    {
        $now ??= time();
        return $db->query(
            'DELETE FROM signups WHERE (decision IS NULL AND confirmed_at IS NULL AND created_at < ?) OR (decision IS NOT NULL AND reviewed_at < ?)',
            [gmdate('Y-m-d H:i:s', $now - 7 * 86400), gmdate('Y-m-d H:i:s', $now - 90 * 86400)],
        )->rowCount();
    }
}
