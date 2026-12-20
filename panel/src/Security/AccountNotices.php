<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Mail\GhostParse;
use ManageHost\Mail\MailException;

/**
 * Emails to a person about their own account: a sign-in from a new browser
 * or country, a changed password or second factor, an SSH key added to one
 * of their sites, an export of their data.
 *
 * The web process can't read the GhostParse key, so it queues the notice
 * here and the control worker sends it within a minute. A person's waiting
 * notices go in one email. Each is also listed on their Account page, so a
 * notice that can't be emailed is still seen.
 */
final class AccountNotices
{
    /** Queued notices older than this are dropped rather than sent late. */
    private const MAX_AGE = 3 * 86400;

    public function __construct(private readonly Database $db)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('security.account_notices', true);
    }

    public function queue(int $userId, string $kind, string $subject, string $body, ?string $ip = null, ?int $now = null, ?string $email = null): int
    {
        if (!self::enabled() || $userId <= 0) {
            return 0;
        }
        return $this->db->insert('account_notices', [
            'user_id' => $userId, 'kind' => mb_substr($kind, 0, 40), 'subject' => mb_substr($subject, 0, 255),
            'body' => mb_substr($body, 0, 8000), 'ip' => $ip !== null ? mb_substr($ip, 0, 45) : null, 'email' => $email,
            'created_at' => gmdate('Y-m-d H:i:s', $now ?? time()),
        ]);
    }

    /**
     * Queue without ever breaking the request that triggered it (a notice is
     * a courtesy; the change itself already happened and is in the audit log).
     */
    public static function tell(int $userId, string $kind, string $subject, string $body, ?string $ip = null, ?string $email = null): void
    {
        try {
            (new self(Database::connection()))->queue($userId, $kind, $subject, $body, $ip ?? ($_SERVER['REMOTE_ADDR'] ?? null), null, $email);
        } catch (\Throwable $e) {
            error_log("account notice ({$kind}): " . $e->getMessage());
        }
    }

    /**
     * The person who holds a customer account: the customer login itself,
     * when it can sign in. Admin-owned things (no customer) have no holder.
     */
    public function holder(?int $customerId): ?array
    {
        if ($customerId === null || $customerId <= 0) {
            return null;
        }
        return $this->db->first("SELECT id, name, email FROM users WHERE id = ? AND role = 'customer' AND is_active = 1 AND portal_access = 1", [$customerId]);
    }

    /**
     * Control worker: email what's waiting, one email per person.
     * @param callable|null $transport for GhostParse (tests)
     * @return int notices sent
     */
    public function send(?int $now = null, ?callable $transport = null): int
    {
        $now ??= time();
        $this->db->query(
            "UPDATE account_notices SET status = 'skipped', error = 'Not sent within 3 days' WHERE status = 'queued' AND created_at < ?",
            [gmdate('Y-m-d H:i:s', $now - self::MAX_AGE)],
        );
        if (!self::enabled() || !GhostParse::configured()) {
            return 0;
        }
        $rows = $this->db->all(
            "SELECT n.*, COALESCE(n.email, u.email) AS email, u.name, u.is_active FROM account_notices n JOIN users u ON u.id = n.user_id WHERE n.status = 'queued' ORDER BY n.id LIMIT 200",
        );
        if ($rows === []) {
            return 0;
        }
        $byUser = [];
        foreach ($rows as $r) {
            $byUser[$r['user_id'] . '|' . strtolower((string) $r['email'])][] = $r;
        }
        $mailer = GhostParse::fromConfig($transport);
        $sent = 0;
        $at = gmdate('Y-m-d H:i:s', $now);
        foreach ($byUser as $notices) {
            $ids = array_map(static fn ($n) => (int) $n['id'], $notices);
            $mark = fn (string $status, ?string $error = null) => $this->db->query(
                'UPDATE account_notices SET status = ?, sent_at = ?, error = ? WHERE id IN (' . implode(',', $ids) . ')',
                [$status, $status === 'sent' ? $at : null, $error],
            );
            $person = $notices[0];
            if (!(int) $person['is_active'] || filter_var($person['email'], FILTER_VALIDATE_EMAIL) === false) {
                $mark('skipped', 'The account is switched off or has no email address');
                continue;
            }
            [$subject, $text, $html] = self::compose($notices, (string) $person['name']);
            try {
                $mailer->send(
                    (string) Config::get('alerts.from'),
                    (string) Config::get('security.notice_from_name', Config::get('app.name', 'ManageHost')),
                    [(string) $person['email']],
                    $subject, $text, $html,
                    'notice-' . implode('-', $ids),
                );
            } catch (MailException $e) {
                // Leave it queued (until MAX_AGE) and stop: GhostParse is likely down for everyone.
                $this->db->query('UPDATE account_notices SET error = ? WHERE id IN (' . implode(',', $ids) . ')', [mb_substr($e->getMessage(), 0, 500)]);
                break;
            }
            $mark('sent');
            $sent += count($ids);
        }
        return $sent;
    }

    /**
     * @param list<array<string, mixed>> $notices
     * @return array{0: string, 1: string, 2: string} subject, text, html
     */
    public static function compose(array $notices, string $name): array
    {
        $app = (string) Config::get('app.name', 'ManageHost');
        $subject = count($notices) === 1 ? (string) $notices[0]['subject'] : count($notices) . ' notices about your ' . $app . ' account';
        $url = rtrim((string) Config::get('app.url', ''), '/');
        $first = trim(explode(' ', trim($name))[0] ?? '');
        $text = ($first !== '' ? "Hi {$first},\n\n" : '');
        $html = '<div style="font-family:system-ui,sans-serif;font-size:15px;line-height:1.5;color:#1a1a1a;max-width:620px">' . ($first !== '' ? '<p>Hi ' . htmlspecialchars($first) . ',</p>' : '');
        foreach ($notices as $n) {
            $when = gmdate('j M Y, H:i', (int) strtotime($n['created_at'] . ' UTC')) . ' UTC';
            $text .= "== {$n['subject']} ==\n{$when}" . ($n['ip'] ? " · from {$n['ip']}" : '') . "\n{$n['body']}\n\n";
            $html .= '<h3 style="font-size:16px;margin:20px 0 4px">' . htmlspecialchars((string) $n['subject']) . '</h3>'
                . '<p style="margin:0 0 6px;color:#666;font-size:13px">' . htmlspecialchars($when . ($n['ip'] ? " · from {$n['ip']}" : '')) . '</p>'
                . '<p style="margin:0;white-space:pre-line">' . htmlspecialchars((string) $n['body']) . '</p>';
        }
        $foot = "If any of this wasn't you or someone you work with, change your password and check your passkeys"
            . ($url !== '' ? " at {$url}/account" : ' on your Account page') . ', then tell us straight away.';
        $text .= $foot . "\n\nYou get these emails for every sign-in from a new browser and every change to your account's security, so you always know.\n";
        $html .= '<p style="margin-top:24px">' . htmlspecialchars($foot) . '</p><p style="color:#666;font-size:13px">You get these emails for every sign-in from a new browser and every change to your account\'s security, so you always know.</p></div>';
        return [$subject, $text, $html];
    }

    /** @return list<array<string, mixed>> */
    public function recent(int $userId, int $limit = 10): array
    {
        return $this->db->all('SELECT * FROM account_notices WHERE user_id = ? ORDER BY id DESC LIMIT ' . max(1, min(50, $limit)), [$userId]);
    }

    public static function prune(Database $db): void
    {
        $db->query('DELETE FROM account_notices WHERE created_at < (UTC_TIMESTAMP() - INTERVAL 180 DAY)');
    }
}
