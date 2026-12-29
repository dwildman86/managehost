<?php
declare(strict_types=1);

namespace ManageHost\Mail;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Email the panel's web process wants sent. It can't read the GhostParse key
 * (it lives in the root-only secrets.php), so GhostParse::fromConfig() there
 * queues each email here, and the control worker sends it within a minute.
 * One that can't be sent within 3 days is dropped rather than sent late.
 */
final class Outbox
{
    private const MAX_AGE = 3 * 86400;

    /** @param list<string> $to @return string "queued:<id>" */
    public static function queue(string $from, string $fromName, array $to, string $subject, string $text, string $html, ?string $key = null, ?Database $db = null): string
    {
        $db ??= Database::connection();
        $key = $key !== null ? mb_substr($key, 0, 190) : null;
        if ($key !== null && ($id = $db->scalar('SELECT id FROM mail_outbox WHERE idem_key = ?', [$key]))) {
            return 'queued:' . $id;
        }
        $id = $db->insert('mail_outbox', [
            'from_email' => mb_substr($from, 0, 190), 'from_name' => mb_substr($fromName, 0, 190),
            'recipients' => json_encode(array_values($to), JSON_THROW_ON_ERROR),
            'subject' => mb_substr($subject, 0, 998), 'text_body' => $text, 'html_body' => $html,
            'idem_key' => $key, 'status' => 'queued', 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        return 'queued:' . $id;
    }

    /**
     * Control worker: send what's waiting.
     * @param callable|null $transport for GhostParse (tests)
     * @return int emails sent
     */
    public static function flush(Database $db, ?callable $transport = null, ?int $now = null): int
    {
        $now ??= time();
        $db->query(
            "UPDATE mail_outbox SET status = 'failed', error = 'Not sent within 3 days' WHERE status = 'queued' AND created_at < ?",
            [gmdate('Y-m-d H:i:s', $now - self::MAX_AGE)],
        );
        $rows = $db->all("SELECT * FROM mail_outbox WHERE status = 'queued' ORDER BY id LIMIT 100");
        if ($rows === [] || (string) Config::get('mail.ghostparse.api_key', '') === '') {
            return 0;
        }
        $mailer = new GhostParse((string) Config::get('mail.ghostparse.api_key'), rtrim((string) Config::get('mail.ghostparse.api_url', 'https://ghostparse.com'), '/'), $transport);
        $sent = 0;
        foreach ($rows as $r) {
            try {
                $mailer->send((string) $r['from_email'], (string) $r['from_name'], (array) json_decode((string) $r['recipients'], true),
                    (string) $r['subject'], (string) $r['text_body'], (string) $r['html_body'], $r['idem_key'] ?? ('outbox-' . $r['id']));
            } catch (MailException $e) {
                $refused = $e->status >= 400 && $e->status < 500 && $e->status !== 429;
                $db->query('UPDATE mail_outbox SET status = ?, error = ?, attempts = attempts + 1 WHERE id = ?', [$refused ? 'failed' : 'queued', mb_substr($e->getMessage(), 0, 500), $r['id']]);
                if (!$refused) {
                    break; // GhostParse is likely down for everyone: try again next minute.
                }
                error_log("mail outbox #{$r['id']}: {$e->getMessage()}");
                continue;
            }
            $db->query("UPDATE mail_outbox SET status = 'sent', sent_at = ?, error = NULL, attempts = attempts + 1, text_body = '', html_body = '' WHERE id = ?", [gmdate('Y-m-d H:i:s', $now), $r['id']]);
            $sent++;
        }
        return $sent;
    }

    /** Sent and failed emails are kept 30 days (without their bodies once sent). */
    public static function prune(Database $db, ?int $now = null): int
    {
        return $db->query("DELETE FROM mail_outbox WHERE status <> 'queued' AND created_at < ?", [gmdate('Y-m-d H:i:s', ($now ?? time()) - 30 * 86400)])->rowCount();
    }
}
