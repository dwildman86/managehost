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
 * gives their details and confirms their email address; only then is a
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
     * The email is confirmed: make the customer account, closed until the
     * first payment clears. Their Stripe customer is made now when Stripe
     * answers, otherwise when they go to pay.
     * @return array<string, mixed> the new customer
     */
    public function confirm(string $token, ?Billing $billing = null, ?int $now = null): array
    {
        $now ??= time();
        $s = $this->pending($token, $now) ?? throw new ValidationException(['token' => 'That link has expired or was already used. Please sign up again.']);
        $at = gmdate('Y-m-d H:i:s', $now);
        $id = $this->db->transaction(function (Database $db) use ($s, $at): int {
            $db->query('UPDATE signups SET used_at = ? WHERE email = ? AND used_at IS NULL', [$at, $s['email']]);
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

    /** Sign-ups are kept a week, for the daily limits and to look into abuse. */
    public static function prune(Database $db, ?int $now = null): int
    {
        return $db->query('DELETE FROM signups WHERE created_at < ?', [gmdate('Y-m-d H:i:s', ($now ?? time()) - 7 * 86400)])->rowCount();
    }
}
