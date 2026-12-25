<?php
declare(strict_types=1);

namespace ManageHost\Alerts;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Alerts on administrators' phones and computers, as notifications from the
 * installed panel app (or the browser): Web Push, with no service of ours in
 * between. Each device that says yes gets the alerts at the level it chose:
 *
 *  - critical only (a site under attack, a server offline, a failed backup…);
 *  - critical and warnings (the default);
 *  - everything, including new customers and shared hosting growing.
 *
 * Resolutions replace the notification they clear. More than three at once
 * become one summary. A device gets at most alerts.webpush_per_hour
 * notifications an hour; past that, one summary says how many more are on
 * the Alerts page.
 *
 * An administrator's own account notices (a sign-in from a new device or
 * country, a changed password, second factor or passkey) go to their own
 * devices too, whatever level they chose.
 *
 * Messages are encrypted to each device and signed with the control server's
 * VAPID key (/etc/managehost/vapid.key, root only), so the push service that
 * carries them (Apple, Google, Mozilla, Microsoft) can't read them, and only
 * accepts them from us. Devices only subscribe through those services.
 */
final class WebPush
{
    /** Push services that devices subscribe through. The control server sends nowhere else. */
    public const SERVICES = ['push.apple.com', 'googleapis.com', 'push.services.mozilla.com', 'notify.windows.com'];

    private const RANK = ['info' => 0, 'warning' => 1, 'critical' => 2];

    /** At most this many notifications per device and run before they become one summary. */
    private const SINGLES = 3;

    /** @var (\Closure(): string)|null tests: the VAPID private key */
    public static ?\Closure $keySource = null;

    public function __construct(private readonly Database $db)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('alerts.enabled', true) && (bool) Config::get('alerts.webpush', true);
    }

    public static function keyPath(): string
    {
        return (string) Config::get('paths.vapid_key', '/etc/managehost/vapid.key');
    }

    public static function publicPath(): string
    {
        return (string) Config::get('paths.vapid_pub', '/etc/managehost/vapid.pub');
    }

    /** The control worker (root): create the VAPID key if missing. Returns the public key (base64url). */
    public static function ensureKeys(): string
    {
        $path = self::keyPath();
        if (!is_file($path)) {
            if (!is_dir(dirname($path))) {
                mkdir(dirname($path), 0750, true);
            }
            $old = umask(0077);
            file_put_contents($path, WebPushCrypto::newKey());
            umask($old);
            chmod($path, 0600);
        }
        $public = WebPushCrypto::b64u(WebPushCrypto::publicRaw((string) file_get_contents($path)));
        $pub = self::publicPath();
        if (@file_get_contents($pub) !== $public) {
            file_put_contents($pub, $public);
            chmod($pub, 0640);
            @chgrp($pub, 'managehost');
        }
        return $public;
    }

    /** The public key browsers subscribe with; null until the control worker has made it. */
    public static function publicKey(): ?string
    {
        if (self::$keySource !== null) {
            return WebPushCrypto::b64u(WebPushCrypto::publicRaw((self::$keySource)()));
        }
        $k = trim((string) @file_get_contents(self::publicPath()));
        return $k !== '' ? $k : null;
    }

    private static function privateKey(): ?string
    {
        if (self::$keySource !== null) {
            return (self::$keySource)();
        }
        if (!is_readable(self::keyPath())) {
            if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
                self::ensureKeys();
            } else {
                return null;
            }
        }
        $pem = (string) @file_get_contents(self::keyPath());
        return $pem !== '' ? $pem : null;
    }

    public static function allowedEndpoint(string $endpoint): bool
    {
        $p = parse_url($endpoint);
        if (($p['scheme'] ?? '') !== 'https' || !isset($p['host']) || isset($p['user']) || isset($p['port']) || strlen($endpoint) > 1000) {
            return false;
        }
        $host = strtolower($p['host']);
        foreach (self::SERVICES as $s) {
            if ($host === $s || str_ends_with($host, '.' . $s)) {
                return true;
            }
        }
        return false;
    }

    /** A short name for a device from its browser's user agent. */
    public static function label(string $ua): string
    {
        $device = match (true) {
            str_contains($ua, 'iPhone') => 'iPhone',
            str_contains($ua, 'iPad') => 'iPad',
            str_contains($ua, 'Android') => 'Android',
            str_contains($ua, 'Macintosh') => 'Mac',
            str_contains($ua, 'Windows') => 'Windows',
            str_contains($ua, 'CrOS') => 'Chromebook',
            str_contains($ua, 'Linux') => 'Linux',
            default => 'Device',
        };
        $browser = match (true) {
            str_contains($ua, 'Edg/') => 'Edge',
            str_contains($ua, 'Firefox/') => 'Firefox',
            str_contains($ua, 'SamsungBrowser') => 'Samsung Internet',
            str_contains($ua, 'Chrome/') => 'Chrome',
            str_contains($ua, 'Safari/') => 'Safari',
            default => '',
        };
        return $browser !== '' ? "{$device} · {$browser}" : $device;
    }

    /**
     * Save a device's subscription for an administrator. A device that was
     * subscribed by someone else (a shared computer) moves to this person.
     */
    public function subscribe(int $userId, string $endpoint, string $p256dh, string $auth, string $label, string $severity = 'warning', ?int $now = null): int
    {
        if (!self::allowedEndpoint($endpoint)) {
            throw new \InvalidArgumentException('That push service is not one the panel sends to.');
        }
        try {
            $ok = WebPushCrypto::validPublic(WebPushCrypto::unb64u($p256dh)) && strlen(WebPushCrypto::unb64u($auth)) === 16;
        } catch (\InvalidArgumentException) {
            $ok = false;
        }
        if (!$ok) {
            throw new \InvalidArgumentException('The browser sent keys the panel can\'t use.');
        }
        $severity = isset(self::RANK[$severity]) ? $severity : 'warning';
        $hash = hash('sha256', $endpoint);
        $at = gmdate('Y-m-d H:i:s', $now ?? time());
        $existing = $this->db->scalar('SELECT id FROM push_subscriptions WHERE endpoint_hash = ?', [$hash]);
        $row = [
            'user_id' => $userId, 'endpoint' => $endpoint, 'p256dh' => $p256dh, 'auth' => $auth,
            'label' => mb_substr($label !== '' ? $label : 'Device', 0, 120), 'min_severity' => $severity,
            'last_error' => null, 'failures' => 0,
        ];
        if ($existing !== null) {
            $this->db->update('push_subscriptions', $row, 'id = ?', [(int) $existing]);
            return (int) $existing;
        }
        return $this->db->insert('push_subscriptions', $row + ['endpoint_hash' => $hash, 'created_at' => $at]);
    }

    /**
     * The control worker, every minute after the alerts are evaluated.
     * Returns the number of notifications that reached a push service.
     */
    public function send(int $now): int
    {
        $at = gmdate('Y-m-d H:i:s', $now);
        $hourAgo = gmdate('Y-m-d H:i:s', $now - 3600);
        // Too old to be news on a lock screen: it's on the Alerts page and was emailed.
        $this->db->query('UPDATE alerts SET webpushed_at = ? WHERE webpushed_at IS NULL AND opened_at < ?', [$at, $hourAgo]);
        $this->db->query('UPDATE account_notices SET webpushed_at = ? WHERE webpushed_at IS NULL AND created_at < ?', [$at, $hourAgo]);

        $new = $this->db->all(
            "SELECT * FROM alerts WHERE webpushed_at IS NULL AND (status = 'open' OR one_shot = 1)
              ORDER BY FIELD(severity, 'critical', 'warning', 'info'), id LIMIT 100",
        );
        $resolved = $this->db->all("SELECT * FROM alerts WHERE status = 'resolved' AND one_shot = 0 AND webpushed_at IS NOT NULL AND webpush_resolved = 0 ORDER BY id LIMIT 100");
        $notices = $this->db->all(
            "SELECT n.id, n.user_id, n.subject, n.body FROM account_notices n JOIN users u ON u.id = n.user_id
              WHERE n.webpushed_at IS NULL AND u.role = 'admin' ORDER BY n.id LIMIT 100",
        );
        $done = function () use ($new, $resolved, $notices, $at): void {
            foreach (array_chunk(array_column($new, 'id'), 200) as $ids) {
                $this->db->query('UPDATE alerts SET webpushed_at = ?, webpush_resolved = one_shot WHERE id IN (' . implode(',', array_map('intval', $ids)) . ')', [$at]);
            }
            foreach (array_chunk(array_column($resolved, 'id'), 200) as $ids) {
                $this->db->query('UPDATE alerts SET webpush_resolved = 1 WHERE id IN (' . implode(',', array_map('intval', $ids)) . ')');
            }
            foreach (array_chunk(array_column($notices, 'id'), 200) as $ids) {
                $this->db->query('UPDATE account_notices SET webpushed_at = ? WHERE id IN (' . implode(',', array_map('intval', $ids)) . ')', [$at]);
            }
        };
        if ($new === [] && $resolved === [] && $notices === []) {
            return 0;
        }
        if (!self::enabled() || ($key = self::privateKey()) === null) {
            $done();
            return 0;
        }
        $subs = $this->db->all(
            "SELECT s.* FROM push_subscriptions s JOIN users u ON u.id = s.user_id WHERE u.role = 'admin' AND u.is_active = 1 ORDER BY s.id",
        );
        $sent = 0;
        $errors = [];
        $messages = 0;
        foreach ($subs as $sub) {
            $batch = $this->messagesFor($sub, $new, $resolved, $notices);
            if ($batch === []) {
                continue;
            }
            $batch = $this->limit($sub, $batch, $now);
            foreach ($batch as $m) {
                $messages++;
                $error = $this->deliver($sub, $m, $key, $now);
                if ($error === null) {
                    $sent++;
                } elseif ($error === 'gone') {
                    break; // the device unsubscribed: its row is gone
                } else {
                    $errors[] = "{$sub['label']}: {$error}";
                    break; // don't hammer a failing service this run
                }
            }
        }
        $done();
        if ($messages > 0) {
            $this->db->insert('alert_deliveries', [
                'channel' => 'webpush', 'sent_at' => $at,
                'recipients' => mb_substr(count($subs) . ' device(s)', 0, 1000),
                'subject' => mb_substr($this->headline($new, $resolved, $notices), 0, 255),
                'alerts' => count($new) + count($resolved),
                'status' => $errors === [] ? 'sent' : ($sent > 0 ? 'sent' : 'failed'),
                'error' => $errors === [] ? null : mb_substr(implode('; ', $errors), 0, 1000),
            ]);
        }
        return $sent;
    }

    /**
     * What one device should get this run.
     * @param array<string, mixed> $sub
     * @param list<array<string, mixed>> $new
     * @param list<array<string, mixed>> $resolved
     * @param list<array<string, mixed>> $notices
     * @return list<array<string, mixed>>
     */
    public function messagesFor(array $sub, array $new, array $resolved, array $notices): array
    {
        $min = self::RANK[(string) $sub['min_severity']] ?? 1;
        $wanted = static fn (array $a): bool => (self::RANK[(string) $a['severity']] ?? 0) >= $min;
        $out = [];
        $fresh = array_values(array_filter($new, $wanted));
        if (count($fresh) > self::SINGLES) {
            $out[] = self::summary($fresh);
        } else {
            foreach ($fresh as $a) {
                $out[] = self::forAlert($a);
            }
        }
        $cleared = array_values(array_filter($resolved, $wanted));
        if (count($cleared) > self::SINGLES) {
            $out[] = [
                'title' => count($cleared) . ' alerts resolved', 'body' => self::lines(array_column($cleared, 'subject')),
                'url' => '/alerts', 'tag' => 'resolved', 'severity' => 'info', 'quiet' => true,
            ];
        } else {
            foreach ($cleared as $a) {
                $out[] = [
                    'title' => 'Resolved: ' . $a['subject'], 'body' => 'Cleared at ' . gmdate('H:i', strtotime((string) ($a['resolved_at'] ?? 'now') . ' UTC')) . ' UTC.',
                    'url' => (string) ($a['url'] ?: '/alerts'), 'tag' => 'alert-' . $a['alert_key'], 'severity' => 'info', 'quiet' => true,
                ];
            }
        }
        foreach ($notices as $n) {
            if ((int) $n['user_id'] === (int) $sub['user_id']) {
                $out[] = [
                    'title' => (string) $n['subject'], 'body' => self::clip((string) $n['body'], 220),
                    'url' => '/account#devices', 'tag' => 'notice-' . $n['id'], 'severity' => 'warning', 'quiet' => false,
                ];
            }
        }
        return $out;
    }

    /** @param array<string, mixed> $a */
    public static function forAlert(array $a): array
    {
        $critical = $a['severity'] === 'critical';
        return [
            'title' => (string) $a['subject'],
            'body' => self::clip((string) ($a['detail'] ?? ''), 220) ?: ($critical ? 'Critical. Open the panel to see what is wrong.' : 'Open the panel for details.'),
            'url' => (string) ($a['url'] ?: '/alerts'),
            'tag' => 'alert-' . $a['alert_key'],
            'severity' => (string) $a['severity'],
            'quiet' => false,
            'topic' => !(int) $a['one_shot'],
        ];
    }

    /** @param list<array<string, mixed>> $alerts */
    private static function summary(array $alerts, ?string $title = null): array
    {
        $critical = count(array_filter($alerts, static fn ($a) => $a['severity'] === 'critical'));
        $n = count($alerts);
        return [
            'title' => $title ?? ("{$n} new alerts" . ($critical ? " · {$critical} critical" : '')),
            'body' => self::lines(array_column($alerts, 'subject')),
            'url' => '/alerts', 'tag' => 'summary', 'severity' => $critical ? 'critical' : 'warning', 'quiet' => false,
        ];
    }

    /** @param list<string> $subjects */
    private static function lines(array $subjects): string
    {
        $shown = array_slice($subjects, 0, 4);
        return implode("\n", $shown) . (count($subjects) > 4 ? "\n…and " . (count($subjects) - 4) . ' more' : '');
    }

    private static function clip(string $s, int $max): string
    {
        $s = trim(preg_replace('/\s+/', ' ', $s) ?? '');
        return mb_strlen($s) > $max ? rtrim(mb_substr($s, 0, $max - 1)) . '…' : $s;
    }

    /**
     * Keep a device within alerts.webpush_per_hour: what doesn't fit becomes
     * one summary (if there's room for one).
     * @param array<string, mixed> $sub
     * @param list<array<string, mixed>> $batch
     * @return list<array<string, mixed>>
     */
    private function limit(array $sub, array $batch, int $now): array
    {
        $cap = max(1, (int) Config::get('alerts.webpush_per_hour', 20));
        $start = $sub['window_start'] !== null ? strtotime($sub['window_start'] . ' UTC') : 0;
        $used = $start > $now - 3600 ? (int) $sub['window_count'] : 0;
        if ($start <= $now - 3600) {
            $this->db->update('push_subscriptions', ['window_start' => gmdate('Y-m-d H:i:s', $now), 'window_count' => 0], 'id = ?', [$sub['id']]);
        }
        $room = $cap - $used;
        if ($room >= count($batch)) {
            return $batch;
        }
        if ($room <= 0) {
            return [];
        }
        $keep = array_slice($batch, 0, $room - 1);
        $rest = array_slice($batch, $room - 1);
        $keep[] = [
            'title' => count($rest) . ' more alert(s)', 'body' => 'This device has had ' . $cap . ' notifications this hour, so the rest are on the Alerts page.',
            'url' => '/alerts', 'tag' => 'summary', 'severity' => 'warning', 'quiet' => false,
        ];
        return $keep;
    }

    /** @param list<array<string, mixed>> $new */
    private function headline(array $new, array $resolved, array $notices): string
    {
        return match (true) {
            count($new) === 1 => (string) $new[0]['subject'],
            $new !== [] => count($new) . ' alerts: ' . $new[0]['subject'] . ', +' . (count($new) - 1) . ' more',
            $resolved !== [] => count($resolved) . ' resolved',
            default => count($notices) . ' account notice(s)',
        };
    }

    /**
     * One notification to one device. Returns null when the push service took
     * it, 'gone' when the device has unsubscribed (its row is deleted), or why not.
     * @param array<string, mixed> $sub
     * @param array<string, mixed> $m
     */
    public function deliver(array $sub, array $m, string $key, int $now): ?string
    {
        $critical = ($m['severity'] ?? '') === 'critical';
        $payload = (string) json_encode([
            'title' => mb_substr((string) $m['title'], 0, 120),
            'body' => mb_substr((string) $m['body'], 0, 600),
            'url' => str_starts_with((string) $m['url'], '/') ? (string) $m['url'] : '/alerts',
            'tag' => mb_substr((string) $m['tag'], 0, 100),
            'severity' => (string) $m['severity'],
            'quiet' => (bool) ($m['quiet'] ?? false),
            'ts' => $now * 1000,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        try {
            $body = WebPushCrypto::encrypt($payload, WebPushCrypto::unb64u((string) $sub['p256dh']), WebPushCrypto::unb64u((string) $sub['auth']));
            $auth = WebPushCrypto::vapid((string) $sub['endpoint'], $key, self::subject(), $now);
        } catch (\Throwable $e) {
            return $this->failed($sub, $e->getMessage(), $now);
        }
        $headers = [
            'Content-Type' => 'application/octet-stream',
            'Content-Encoding' => 'aes128gcm',
            'TTL' => (string) ($critical ? 4 * 3600 : 12 * 3600),
            'Urgency' => $critical ? 'high' : (($m['quiet'] ?? false) ? 'low' : 'normal'),
            'Authorization' => $auth,
        ];
        if (!empty($m['topic'])) {
            // A newer message about the same condition replaces one not yet delivered.
            $headers['Topic'] = substr(WebPushCrypto::b64u(hash('sha256', (string) $m['tag'], true)), 0, 32);
        }
        if (!self::allowedEndpoint((string) $sub['endpoint'])) {
            return $this->failed($sub, 'not a push service the panel sends to', $now);
        }
        [$code, $answer] = Http::post((string) $sub['endpoint'], $body, $headers, 10);
        if ($code >= 200 && $code < 300) {
            $this->db->query(
                'UPDATE push_subscriptions SET last_sent_at = ?, last_ok_at = ?, last_error = NULL, failures = 0, window_count = window_count + 1 WHERE id = ?',
                [gmdate('Y-m-d H:i:s', $now), gmdate('Y-m-d H:i:s', $now), $sub['id']],
            );
            return null;
        }
        if ($code === 404 || $code === 410) {
            $this->db->query('DELETE FROM push_subscriptions WHERE id = ?', [$sub['id']]);
            return 'gone';
        }
        return $this->failed($sub, $code === 0 ? "unreachable: {$answer}" : "HTTP {$code}: " . trim(mb_substr($answer, 0, 200)), $now);
    }

    /** @param array<string, mixed> $sub */
    private function failed(array $sub, string $error, int $now): string
    {
        $this->db->query(
            'UPDATE push_subscriptions SET last_sent_at = ?, last_error = ?, failures = failures + 1 WHERE id = ?',
            [gmdate('Y-m-d H:i:s', $now), mb_substr($error, 0, 500), $sub['id']],
        );
        // A device that has failed for a week is gone: the person turns notifications on again.
        $this->db->query(
            'DELETE FROM push_subscriptions WHERE id = ? AND failures >= 50 AND COALESCE(last_ok_at, created_at) < ?',
            [$sub['id'], gmdate('Y-m-d H:i:s', $now - 7 * 86400)],
        );
        return $error;
    }

    /** Who the push services can contact about our messages (RFC 8292 "sub"). */
    private static function subject(): string
    {
        $from = (string) Config::get('alerts.from', '');
        if (filter_var($from, FILTER_VALIDATE_EMAIL)) {
            return 'mailto:' . $from;
        }
        $domain = (string) Config::get('app.panel_domain', '');
        return $domain !== '' ? "https://{$domain}" : 'mailto:alerts@localhost';
    }

    /** A test notification to one device. Throws with the reason when it isn't accepted. */
    public function test(int $subscriptionId): void
    {
        $sub = $this->db->first('SELECT * FROM push_subscriptions WHERE id = ?', [$subscriptionId]) ?? throw new \RuntimeException('That device is no longer subscribed');
        $key = self::privateKey() ?? throw new \RuntimeException('The VAPID key is missing (the control worker creates it as root)');
        $error = $this->deliver($sub, [
            'title' => 'Test: notifications reach this device', 'body' => 'Sent from the panel. Nothing is wrong.',
            'url' => '/account#notifications', 'tag' => 'test', 'severity' => 'warning', 'quiet' => false,
        ], $key, time());
        if ($error !== null) {
            throw new \RuntimeException($error === 'gone' ? 'The device has unsubscribed: turn notifications on again there' : $error);
        }
    }
}
