<?php
declare(strict_types=1);

namespace ManageHost\Alerts;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * A second way for alerts to reach you, independent of email: a phone
 * notification through ntfy, a Slack (or Discord, Mattermost) channel, or any
 * webhook. New alerts at alerts.push_severity or above go out as one message a
 * run, and their resolution follows. Events go once.
 */
final class Push
{
    public function __construct(private readonly Database $db)
    {
    }

    public static function url(): string
    {
        return trim((string) Config::get('alerts.push_url', ''));
    }

    public static function configured(): bool
    {
        return Config::get('alerts.enabled', true) && self::url() !== '';
    }

    public static function format(): string
    {
        $f = (string) Config::get('alerts.push_format', '');
        if (in_array($f, ['ntfy', 'slack', 'json'], true)) {
            return $f;
        }
        $host = strtolower((string) parse_url(self::url(), PHP_URL_HOST));
        return match (true) {
            $host === 'ntfy.sh' || str_starts_with($host, 'ntfy.') => 'ntfy',
            $host === 'hooks.slack.com' => 'slack',
            default => 'json',
        };
    }

    /** @return list<string> */
    private static function severities(): array
    {
        return Config::get('alerts.push_severity', 'critical') === 'warning' ? ['critical', 'warning'] : ['critical'];
    }

    /** Push what's waiting. Returns the number of alerts in the message. */
    public function send(int $now): int
    {
        if (!self::configured()) {
            return 0;
        }
        $levels = self::severities();
        $marks = implode(',', array_fill(0, count($levels), '?'));
        $new = $this->db->all(
            "SELECT * FROM alerts WHERE pushed_at IS NULL AND (status = 'open' OR one_shot = 1) AND opened_at >= ? AND severity IN ({$marks})
              ORDER BY FIELD(severity, 'critical', 'warning', 'info'), id LIMIT 50",
            [gmdate('Y-m-d H:i:s', $now - 3600), ...$levels],
        );
        $resolved = $this->db->all("SELECT * FROM alerts WHERE status = 'resolved' AND one_shot = 0 AND pushed_at IS NOT NULL AND push_resolved = 0 ORDER BY id LIMIT 50");
        if ($new === [] && $resolved === []) {
            return 0;
        }
        if ((int) $this->db->scalar("SELECT COUNT(*) FROM alert_deliveries WHERE channel = 'push' AND status = 'sent' AND sent_at > ?", [gmdate('Y-m-d H:i:s', $now - 3600)]) >= max(1, (int) Config::get('alerts.max_per_hour', 12))) {
            return 0;
        }
        $lastFail = $this->db->scalar("SELECT MAX(sent_at) FROM alert_deliveries WHERE channel = 'push' AND status = 'failed'");
        $lastSent = $this->db->scalar("SELECT MAX(sent_at) FROM alert_deliveries WHERE channel = 'push' AND status = 'sent'");
        if ($lastFail !== null && ($lastSent === null || $lastFail > $lastSent) && strtotime("{$lastFail} UTC") > $now - 300) {
            return 0; // failed a moment ago: try again shortly
        }
        [$title, $error] = $this->deliver($new, $resolved);
        $at = gmdate('Y-m-d H:i:s', $now);
        $count = count($new) + count($resolved);
        $this->db->insert('alert_deliveries', [
            'channel' => 'push', 'sent_at' => $at, 'recipients' => mb_substr(self::where(), 0, 1000), 'subject' => mb_substr($title, 0, 255),
            'alerts' => $count, 'status' => $error === null ? 'sent' : 'failed', 'error' => $error === null ? null : mb_substr($error, 0, 1000),
        ]);
        if ($error !== null) {
            fwrite(STDERR, "push alerts: {$error}\n");
            return 0;
        }
        foreach ($new as $a) {
            $this->db->update('alerts', ['pushed_at' => $at, 'push_resolved' => (int) $a['one_shot'] ? 1 : 0], 'id = ?', [$a['id']]);
        }
        foreach ($resolved as $a) {
            $this->db->update('alerts', ['push_resolved' => 1], 'id = ?', [$a['id']]);
        }
        return $count;
    }

    /** A test message. Throws with the reason when it doesn't arrive. */
    public function test(): void
    {
        if (self::url() === '') {
            throw new \RuntimeException('alerts.push_url is not set');
        }
        $test = ['id' => 0, 'alert_key' => 'test', 'severity' => 'warning', 'subject' => 'Test alert: push alerts reach you', 'detail' => 'Sent from the panel. Nothing is wrong.', 'url' => '/alerts', 'status' => 'open'];
        [$title, $error] = $this->deliver([$test], []);
        $this->db->insert('alert_deliveries', [
            'channel' => 'push', 'sent_at' => gmdate('Y-m-d H:i:s'), 'recipients' => mb_substr(self::where(), 0, 1000), 'subject' => $title,
            'alerts' => 0, 'status' => $error === null ? 'sent' : 'failed', 'error' => $error,
        ]);
        if ($error !== null) {
            throw new \RuntimeException($error);
        }
    }

    /** Where messages go, without any secret in the URL's path or query. */
    public static function where(): string
    {
        $p = parse_url(self::url());
        return self::format() . ' · ' . ($p['host'] ?? '?');
    }

    /**
     * @param list<array<string, mixed>> $new
     * @param list<array<string, mixed>> $resolved
     * @return array{0: string, 1: ?string} title, error
     */
    private function deliver(array $new, array $resolved): array
    {
        $critical = count(array_filter($new, static fn ($a) => $a['severity'] === 'critical'));
        if ($new === []) {
            $title = count($resolved) === 1 ? "Resolved: {$resolved[0]['subject']}" : count($resolved) . ' alerts resolved';
        } else {
            $title = ($critical ? 'CRITICAL: ' : '') . (count($new) === 1 ? (string) $new[0]['subject'] : count($new) . " alerts: {$new[0]['subject']}, +" . (count($new) - 1) . ' more');
        }
        $title = mb_substr('[ManageHost] ' . $title, 0, 250);
        $panel = ($d = (string) Config::get('app.panel_domain', '')) !== '' ? "https://{$d}" : '';
        $lines = [];
        foreach ($new as $a) {
            $lines[] = '[' . strtoupper((string) $a['severity']) . '] ' . $a['subject']
                . ($a['detail'] ? "\n  " . mb_substr(trim((string) $a['detail']), 0, 300) : '')
                . ($a['url'] && $panel ? "\n  {$panel}{$a['url']}" : '');
        }
        foreach ($resolved as $a) {
            $lines[] = '[RESOLVED] ' . $a['subject'];
        }
        $text = mb_substr(implode("\n", $lines), 0, 3800);
        $token = trim((string) Config::get('alerts.push_token', ''));
        $headers = [];
        switch (self::format()) {
            case 'ntfy':
                $headers = [
                    'Title' => $title, 'Priority' => $critical ? 'urgent' : ($new === [] ? 'low' : 'default'),
                    'Tags' => $critical ? 'rotating_light' : ($new === [] ? 'white_check_mark' : 'warning'),
                    'Content-Type' => 'text/plain; charset=utf-8',
                ] + ($panel ? ['Click' => "{$panel}/alerts"] : []);
                $body = $text;
                break;
            case 'slack':
                $headers = ['Content-Type' => 'application/json'];
                $body = (string) json_encode(['text' => "*{$title}*\n{$text}"], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                break;
            default:
                $headers = ['Content-Type' => 'application/json'];
                $body = (string) json_encode([
                    'title' => $title, 'text' => $text, 'panel' => $panel,
                    'alerts' => array_map(static fn ($a) => ['key' => $a['alert_key'], 'severity' => $a['severity'], 'subject' => $a['subject'], 'detail' => $a['detail'], 'url' => $a['url'] ? $panel . $a['url'] : null, 'status' => 'open'], $new),
                    'resolved' => array_map(static fn ($a) => ['key' => $a['alert_key'], 'subject' => $a['subject']], $resolved),
                ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }
        if ($token !== '') {
            $headers['Authorization'] = 'Bearer ' . $token;
        }
        [$code, $answer] = Http::post(self::url(), $body, $headers);
        if ($code >= 200 && $code < 300) {
            return [$title, null];
        }
        return [$title, $code === 0 ? "unreachable: {$answer}" : "HTTP {$code}: " . trim(mb_substr($answer, 0, 200))];
    }
}
