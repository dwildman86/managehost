<?php
declare(strict_types=1);

namespace ManageHost\Alerts;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * The dead-man's switch: every minute the control server's heartbeat tells an
 * outside check (healthchecks.io, Better Stack, Cronitor…) that the platform's
 * own alerting works. When the pings stop (the control server is down, its
 * network is cut, the heartbeat is stopped) or turn into failures (the worker
 * has stopped, the control database doesn't answer, alerts can't be
 * delivered), that service tells you, by whatever means you set up there.
 *
 * alerts.deadman_url is pinged when all is well; alerts.deadman_fail_url (or,
 * for healthchecks.io, the same URL with /fail) is pinged with what is wrong.
 */
final class Deadman
{
    /** How long alert deliveries may keep failing before it counts. */
    private const FAILING_MINUTES = 15;

    public static function url(): string
    {
        return trim((string) Config::get('alerts.deadman_url', ''));
    }

    public static function configured(): bool
    {
        return self::url() !== '';
    }

    public static function failUrl(): ?string
    {
        $fail = trim((string) Config::get('alerts.deadman_fail_url', ''));
        if ($fail !== '') {
            return $fail;
        }
        $host = strtolower((string) parse_url(self::url(), PHP_URL_HOST));
        // healthchecks.io and Better Stack heartbeats take <url>/fail.
        if ($host === 'hc-ping.com' || str_ends_with($host, '.hc-ping.com') || $host === 'uptime.betterstack.com') {
            return rtrim(self::url(), '/') . '/fail';
        }
        return null;
    }

    /**
     * What stops alerts from reaching anyone right now.
     * @return list<string>
     */
    public static function problems(?Database $db, int $now, ?string $dbError = null): array
    {
        $out = [];
        if ($db === null || $dbError !== null) {
            return ['The control database is not answering' . ($dbError !== null ? ': ' . mb_substr($dbError, 0, 200) : '') . '. Nothing is evaluated or sent.'];
        }
        $file = Alerts::aliveFile();
        clearstatcache(true, $file);
        if (is_file($file) && filemtime($file) < $now - 300) {
            $out[] = 'The control worker has stopped (no job processed for ' . intdiv($now - (int) filemtime($file), 60) . ' minutes): check managehost-worker on the control server.';
        }
        foreach (['email' => 'Alert emails', 'push' => 'Push alerts'] as $channel => $label) {
            if (($since = self::failingSince($db, $channel)) !== null && strtotime("{$since[0]} UTC") <= $now - self::FAILING_MINUTES * 60) {
                $out[] = "{$label} have failed since {$since[0]} UTC: {$since[1]}";
            }
        }
        return $out;
    }

    /**
     * The first failure since the last success on a channel, if it is failing.
     * @return array{0: string, 1: string}|null [when, last error]
     */
    public static function failingSince(Database $db, string $channel): ?array
    {
        $lastSent = $db->scalar("SELECT MAX(sent_at) FROM alert_deliveries WHERE channel = ? AND status = 'sent'", [$channel]);
        $first = $db->first(
            "SELECT MIN(sent_at) AS since, COUNT(*) AS n FROM alert_deliveries WHERE channel = ? AND status = 'failed'" . ($lastSent !== null ? ' AND sent_at >= ?' : ''),
            $lastSent !== null ? [$channel, $lastSent] : [$channel],
        );
        if ($first === null || (int) $first['n'] === 0 || $first['since'] === null) {
            return null;
        }
        $error = (string) $db->scalar("SELECT error FROM alert_deliveries WHERE channel = ? AND status = 'failed' ORDER BY id DESC LIMIT 1", [$channel]);
        return [(string) $first['since'], $error];
    }

    /**
     * Ping the outside check. Returns null when it isn't set up, else whether all is well.
     */
    public static function tick(?Database $db, int $now, ?string $dbError = null): ?bool
    {
        if (!self::configured()) {
            return null;
        }
        $problems = self::problems($db, $now, $dbError);
        $ok = $problems === [];
        $url = $ok ? self::url() : self::failUrl();
        $code = 0;
        $answer = 'no failure URL: the ping was left out, so the check goes late';
        if ($url !== null) {
            [$code, $answer] = Http::post($url, $ok ? "ok\n" : implode("\n", $problems) . "\n", ['Content-Type' => 'text/plain'], 10);
        }
        if ($db !== null && $dbError === null) {
            try {
                WatchState::set($db, 'deadman', [
                    'ok' => $ok, 'problems' => $problems, 'at' => gmdate('Y-m-d H:i:s', $now),
                    'http' => $code, 'error' => $code >= 200 && $code < 300 ? null : mb_substr($answer, 0, 300),
                ], $now);
            } catch (\Throwable) {
                // the ping matters more than the record of it
            }
        }
        return $ok;
    }

    /** @return array<string, mixed>|null */
    public static function state(Database $db): ?array
    {
        return WatchState::get($db, 'deadman');
    }
}
