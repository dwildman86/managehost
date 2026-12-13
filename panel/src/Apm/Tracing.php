<?php
declare(strict_types=1);

namespace ManageHost\Apm;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * OpenTelemetry traces, on each server (docs/TRACING.md).
 *
 * A site with tracing on gets the standard OTEL_* variables in its PHP pool,
 * queue workers and scheduler, so the OpenTelemetry SDK in the app exports to
 * this server's receiver (127.0.0.1:4318, nginx-managehost.conf) with a token
 * that says which site it is. The token is an HMAC of the site's id with a key
 * only this server holds, so no table stores it and one site can't send traces
 * as another.
 *
 * nginx logs each export as a JSON line; collect() reads the new lines every
 * minute, decodes them (Otlp), groups spans by trace and keeps:
 *  - every trace with an error (a span with error status, or a 5xx response),
 *  - every trace slower than the site's threshold,
 *  - the site's chosen share of the rest, picked by trace id so every part of a
 *    trace (across servers and processes) gets the same answer,
 * up to tracing.max_per_site_hour, errors first. Kept traces go to the control
 * server through the node's restricted view (insert only), their spans packed
 * into one compressed column with secrets taken out of attributes and URLs.
 */
final class Tracing
{
    public const ENDPOINT = 'http://127.0.0.1:4318/v1/traces';
    public const KINDS = ['request', 'job', 'other'];
    public const REASONS = ['error', 'slow', 'sample'];
    public const MAX_SPANS = 1000;
    private const MAX_BYTES_PER_RUN = 100_000_000;
    private const MAX_ATTRS = 64;
    private const MAX_EVENTS = 20;
    /** Attribute keys (and URL parameters) whose values are never kept. */
    public const SECRET = '/(^|[._-])(pass(word|wd|phrase)?|secret|token|auth(orization)?|cookie|set-cookie|session(id)?|api[._-]?key|private[._-]?key|credentials?|signature|otp|csrf)($|[._-])/i';
    private const URL_KEYS = ['url.full', 'url.query', 'http.url', 'http.target', 'url.original'];
    /** What a PHP app needs besides the SDK and exporter: an HTTP client to send traces with (PSR-18, with PSR-17 factories). */
    public const HTTP_CLIENT = 'php-http/guzzle7-adapter';

    public function __construct(private readonly Database $db)
    {
    }

    public static function log(): string
    {
        return (string) Config::get('paths.otel_log', '/var/log/managehost-otel/traces.log');
    }

    /** This server's nginx has the receiver (installer, nginx-managehost.conf). */
    public static function ready(): bool
    {
        $conf = (string) Config::get('paths.nginx_http_conf', '/etc/nginx/conf.d/managehost.conf');
        return str_contains((string) @file_get_contents($conf), 'managehost_otel');
    }

    /** The token a site's app sends from this server. */
    public static function token(int $siteId): string
    {
        return substr(hash_hmac('sha256', "otel-site:{$siteId}", self::key()), 0, 48);
    }

    private static function key(): string
    {
        $path = (string) Config::get('paths.otel_key', '/var/lib/managehost-agent/otel.key');
        $key = is_link($path) ? '' : trim((string) @file_get_contents($path));
        if (preg_match('/^[0-9a-f]{64}$/', $key) !== 1) {
            $key = bin2hex(random_bytes(32));
            if (!is_dir(dirname($path))) {
                @mkdir(dirname($path), 0755, true);
            }
            $tmp = $path . '.' . bin2hex(random_bytes(4));
            if (@file_put_contents($tmp, $key . "\n") === false || !@chmod($tmp, 0600) || !@rename($tmp, $path)) {
                @unlink($tmp);
                throw new \RuntimeException("Can't write the tracing key {$path}");
            }
        }
        return $key;
    }

    /**
     * When an error message is the SDK saying the app can't send traces (tracing is on, but no HTTP client
     * is installed, so it warns on every request), what to do about it; null for any other message.
     */
    public static function setupAdvice(string $message): ?string
    {
        if (!preg_match('/No PSR-1[78]\b|PSR-18 client|psr\/http-(client|factory)-implementation/i', $message)) {
            return null;
        }
        return 'Tracing is on for this site, but the app has no HTTP client to send traces with, so the OpenTelemetry SDK warns on every request. '
            . 'Run composer require ' . self::HTTP_CLIENT . ', commit the lockfile and deploy, or have tracing switched off until then.';
    }

    /**
     * The OTEL_* variables for a site's PHP pool, workers and scheduler; none when tracing is off
     * or this server has no receiver yet (an app exporting to nothing logs an error on every request).
     * @param array<string, mixed> $site
     * @return array<string, string>
     */
    public static function env(array $site, ?bool $ready = null): array
    {
        if (empty($site['tracing_enabled']) || !($ready ?? self::ready())) {
            return [];
        }
        $sample = max(1, min(100, (int) ($site['tracing_sample'] ?? 100)));
        return [
            'OTEL_PHP_AUTOLOAD_ENABLED' => 'true',
            'OTEL_SERVICE_NAME' => (string) $site['domain'],
            'OTEL_RESOURCE_ATTRIBUTES' => 'deployment.environment.name=' . (($site['environment'] ?? 'production') === 'staging' ? 'staging' : 'production'),
            'OTEL_TRACES_EXPORTER' => 'otlp',
            'OTEL_METRICS_EXPORTER' => 'none',
            'OTEL_LOGS_EXPORTER' => 'none',
            'OTEL_EXPORTER_OTLP_TRACES_ENDPOINT' => self::ENDPOINT,
            'OTEL_EXPORTER_OTLP_TRACES_PROTOCOL' => 'http/protobuf',
            'OTEL_EXPORTER_OTLP_TRACES_HEADERS' => 'x-mh-token=' . self::token((int) $site['id']),
            'OTEL_TRACES_SAMPLER' => $sample === 100 ? 'parentbased_always_on' : 'parentbased_traceidratio',
            'OTEL_TRACES_SAMPLER_ARG' => rtrim(rtrim(sprintf('%.2f', $sample / 100), '0'), '.'),
        ];
    }

    /** Read new exports from the receiver's log and send the traces worth keeping. Returns how many were kept. */
    public function collect(int $serverId, ?string $logPath = null, ?string $statePath = null, ?int $now = null): int
    {
        $now ??= time();
        $logPath ??= self::log();
        $statePath ??= rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/otel.json';
        clearstatcache(true, $logPath);
        $stat = is_link($logPath) ? false : @stat($logPath);
        if ($stat === false) {
            return 0;
        }
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];
        $offset = (int) ($state['offset'] ?? 0);
        if (($state['inode'] ?? null) !== $stat['ino'] || $offset > $stat['size']) {
            $offset = 0;
        }
        if ($stat['size'] - $offset > self::MAX_BYTES_PER_RUN) {
            $offset = $stat['size'] - self::MAX_BYTES_PER_RUN; // far behind: the newest exports matter most
        }

        $sites = [];
        $tokens = [];
        foreach ($this->db->all(
            'SELECT s.* FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE s.tracing_enabled = 1',
            [$serverId],
        ) as $s) {
            $sites[(int) $s['id']] = $s;
            $tokens[self::token((int) $s['id'])] = (int) $s['id'];
        }

        $fh = @fopen($logPath, 'rb');
        if ($fh === false) {
            return 0;
        }
        fseek($fh, $offset);
        if ($offset > 0 && ($state['offset'] ?? null) !== $offset) {
            fgets($fh); // skipped ahead into the middle of a line
        }
        $bySite = [];
        while (($line = fgets($fh)) !== false && str_ends_with($line, "\n")) {
            $offset = ftell($fh);
            $entry = self::line($line);
            if ($entry === null || !isset($tokens[$entry['token']])) {
                continue;
            }
            $body = $entry['body'];
            if (str_contains(strtolower($entry['enc']), 'gzip')) {
                $body = @gzdecode($body, 32_000_000);
                if ($body === false) {
                    continue;
                }
            }
            foreach (Otlp::decode($body, str_contains(strtolower($entry['type']), 'json')) as $span) {
                $bySite[$tokens[$entry['token']]][$span['trace_id']][] = $span;
            }
        }
        fclose($fh);

        $hour = gmdate('YmdH', $now);
        $quota = ($state['hour'] ?? '') === $hour ? (array) ($state['kept'] ?? []) : [];
        $max = max(1, (int) Config::get('tracing.max_per_site_hour', 200));
        $kept = 0;
        foreach ($bySite as $siteId => $traces) {
            $site = $sites[$siteId];
            $candidates = [];
            foreach ($traces as $traceId => $spans) {
                $summary = self::summarise($spans);
                $reason = self::decide($summary, (string) $traceId, (int) ($site['tracing_keep'] ?? 10), (int) ($site['tracing_slow_ms'] ?? 1000));
                if ($reason !== null) {
                    $candidates[] = [$reason, (string) $traceId, $summary, $spans];
                }
            }
            // Errors first, then the slowest, then the sample.
            usort($candidates, static fn ($a, $b) => [array_search($a[0], self::REASONS, true), -$a[2]['duration_ms']] <=> [array_search($b[0], self::REASONS, true), -$b[2]['duration_ms']]);
            $deployment = null;
            foreach ($candidates as [$reason, $traceId, $summary, $spans]) {
                if (($quota[$siteId] ?? 0) >= $max) {
                    break;
                }
                $deployment ??= (int) $this->db->scalar("SELECT id FROM deployments WHERE site_id = ? AND status = 'active' ORDER BY finished_at DESC, id DESC LIMIT 1", [$siteId]);
                [$packed, $count, $dropped] = self::pack($spans);
                $this->db->insert('traces', [
                    'site_id' => $siteId,
                    'server_id' => $serverId,
                    'trace_id' => $traceId,
                    'has_root' => $summary['has_root'] ? 1 : 0,
                    'started_at' => $summary['started_at'],
                    'duration_ms' => $summary['duration_ms'],
                    'name' => mb_substr($summary['name'], 0, 255),
                    'kind' => $summary['kind'],
                    'method' => $summary['method'],
                    'route' => $summary['route'],
                    'http_status' => $summary['http_status'],
                    'error' => $summary['error'] ? 1 : 0,
                    'error_type' => $summary['error_type'] !== null ? mb_substr($summary['error_type'], 0, 255) : null,
                    'error_message' => $summary['error_message'] !== null ? mb_substr($summary['error_message'], 0, 500) : null,
                    'span_count' => $count,
                    'dropped_spans' => $dropped,
                    'service' => mb_substr($summary['service'], 0, 100),
                    'reason' => $reason,
                    'deployment_id' => $deployment ?: null,
                    'spans' => $packed,
                    'created_at' => gmdate('Y-m-d H:i:s', $now),
                ]);
                $quota[$siteId] = ($quota[$siteId] ?? 0) + 1;
                $kept++;
            }
        }

        $state = ['inode' => $stat['ino'], 'offset' => $offset, 'hour' => $hour, 'kept' => $quota];
        if (!is_dir(dirname($statePath))) {
            @mkdir(dirname($statePath), 0755, true);
        }
        @file_put_contents($statePath, json_encode($state));
        return $kept;
    }

    /**
     * One line of the receiver's log (log_format managehost_otel).
     * @return ?array{ts: float, token: string, type: string, enc: string, body: string}
     */
    public static function line(string $line): ?array
    {
        if (preg_match('/^\{"ts":([0-9.]+),"token":"([0-9a-f]{48})","type":"((?:[^"\\\\]|\\\\.){0,200})","enc":"((?:[^"\\\\]|\\\\.){0,100})","body":"/s', $line, $m) !== 1) {
            return null;
        }
        $rest = rtrim(substr($line, strlen($m[0])), "\r\n");
        if (!str_ends_with($rest, '"}')) {
            return null;
        }
        return ['ts' => (float) $m[1], 'token' => $m[2], 'type' => self::unescape($m[3]), 'enc' => self::unescape($m[4]), 'body' => self::unescape(substr($rest, 0, -2))];
    }

    /**
     * Undo nginx's escape=json: \" \\ and control bytes (\n, \u001B...) are escaped,
     * every other byte (protobuf's binary included) is written as it is.
     */
    public static function unescape(string $s): string
    {
        if (!str_contains($s, '\\')) {
            return $s;
        }
        return (string) preg_replace_callback('/\\\\(?:u([0-9a-fA-F]{4})|(.))/s', static function (array $m): string {
            if (($m[1] ?? '') !== '') {
                $code = hexdec($m[1]);
                return $code < 0x100 ? chr($code) : mb_chr($code, 'UTF-8');
            }
            return match ($m[2]) {
                'n' => "\n", 'r' => "\r", 't' => "\t", 'b' => "\x08", 'f' => "\x0c",
                default => $m[2], // \" \\ \/
            };
        }, $s);
    }

    /**
     * What a group of spans of one trace was: its root, timing, route and any error.
     * @param list<array<string, mixed>> $spans
     * @return array{has_root: bool, started_at: string, start_ns: int, duration_ms: int, name: string, kind: string, method: ?string, route: ?string, http_status: ?int, error: bool, error_type: ?string, error_message: ?string, service: string}
     */
    public static function summarise(array $spans): array
    {
        $ids = array_flip(array_column($spans, 'span_id'));
        $start = min(array_column($spans, 'start'));
        $end = max(array_column($spans, 'end'));
        $root = null;
        foreach ($spans as $s) {
            if ($s['parent_id'] === '' && ($root === null || $s['start'] < $root['start'])) {
                $root = $s;
            }
        }
        $hasRoot = $root !== null;
        if ($root === null) { // a later part of a trace: its topmost span here stands in
            foreach ($spans as $s) {
                if (!isset($ids[$s['parent_id']]) && ($root === null || $s['start'] < $root['start'])) {
                    $root = $s;
                }
            }
            $root ??= $spans[0];
        }
        $a = $root['attrs'];
        $method = $a['http.request.method'] ?? $a['http.method'] ?? null;
        $path = $a['url.path'] ?? null;
        if ($path === null) {
            $target = $a['http.target'] ?? (isset($a['url.full']) || isset($a['http.url']) ? (string) parse_url((string) ($a['url.full'] ?? $a['http.url']), PHP_URL_PATH) : null);
            $path = $target !== null ? (string) $target : null;
        }
        $status = $a['http.response.status_code'] ?? $a['http.status_code'] ?? null;
        $status = is_numeric($status) ? (int) $status : null;
        $kind = match (true) {
            $method !== null || ($root['kind'] === 2 && $path !== null) => 'request',
            $root['kind'] === 5 || isset($a['messaging.system']) || isset($a['messaging.operation']) || isset($a['messaging.operation.type']) => 'job',
            default => 'other',
        };

        $error = $status !== null && $status >= 500;
        $type = null;
        $message = null;
        // The root's exception first: it is what the request failed with.
        $ordered = $spans;
        usort($ordered, static fn ($x, $y) => [$x['span_id'] !== $root['span_id'], $x['start']] <=> [$y['span_id'] !== $root['span_id'], $y['start']]);
        foreach ($ordered as $s) {
            if ((int) $s['status'] === 2) {
                $error = true;
                $message ??= $s['status_message'] !== '' ? $s['status_message'] : null;
            }
            foreach ($s['events'] as [$name, , $attrs]) {
                if ($name === 'exception' && $type === null && ((int) $s['status'] === 2 || $s['span_id'] === $root['span_id'])) {
                    $type = isset($attrs['exception.type']) ? (string) $attrs['exception.type'] : null;
                    $message = isset($attrs['exception.message']) ? (string) $attrs['exception.message'] : $message;
                }
            }
        }
        return [
            'has_root' => $hasRoot,
            'started_at' => self::datetime($start),
            'start_ns' => $start,
            'duration_ms' => (int) round((($hasRoot ? $root['end'] - $root['start'] : $end - $start)) / 1e6),
            'name' => (string) $root['name'],
            'kind' => $kind,
            'method' => $method !== null ? Routes::method((string) $method) : null,
            'route' => $path !== null ? Routes::normalise((string) $path) : null,
            'http_status' => $status,
            'error' => $error,
            'error_type' => $type,
            'error_message' => $message,
            'service' => (string) $root['service'],
        ];
    }

    /** Why a trace is kept, or null when it isn't. @param array<string, mixed> $summary */
    public static function decide(array $summary, string $traceId, int $keepPct, int $slowMs): ?string
    {
        if ($summary['error']) {
            return 'error';
        }
        if ($slowMs > 0 && $summary['duration_ms'] >= $slowMs) {
            return 'slow';
        }
        // The last 8 hex digits of a W3C trace id are random: the same trace gets the same answer everywhere.
        $keepPct = max(0, min(100, $keepPct));
        return $keepPct > 0 && hexdec(substr($traceId, -8)) / 0xffffffff * 100 < $keepPct ? 'sample' : null;
    }

    /**
     * Spans, packed for storage: compact, with secrets removed and long values cut, gzipped.
     * Times are microseconds from the earliest span.
     * @param list<array<string, mixed>> $spans
     * @return array{0: string, 1: int, 2: int} packed, spans kept, spans dropped
     */
    public static function pack(array $spans): array
    {
        usort($spans, static fn ($a, $b) => $a['start'] <=> $b['start']);
        $dropped = 0;
        if (count($spans) > self::MAX_SPANS) {
            // Keep spans with errors, then the earliest.
            $errors = array_filter($spans, static fn ($s) => (int) $s['status'] === 2);
            $rest = array_filter($spans, static fn ($s) => (int) $s['status'] !== 2);
            $keep = array_slice($errors, 0, self::MAX_SPANS) + [];
            $keep = array_merge($keep, array_slice(array_values($rest), 0, self::MAX_SPANS - count($keep)));
            usort($keep, static fn ($a, $b) => $a['start'] <=> $b['start']);
            $dropped = count($spans) - count($keep);
            $spans = $keep;
        }
        $t0 = $spans[0]['start'];
        $out = [];
        foreach ($spans as $s) {
            $events = [];
            foreach (array_slice($s['events'], 0, self::MAX_EVENTS) as [$name, $time, $attrs]) {
                $events[] = ['n' => mb_substr((string) $name, 0, 100), 't' => intdiv(max(0, $time - $t0), 1000), 'a' => self::clean($attrs, 16)];
            }
            $out[] = [
                'id' => $s['span_id'], 'p' => $s['parent_id'], 'n' => mb_substr((string) $s['name'], 0, 255), 'k' => (int) $s['kind'],
                's' => intdiv($s['start'] - $t0, 1000), 'd' => intdiv($s['end'] - $s['start'], 1000),
                'st' => (int) $s['status'], 'sm' => mb_substr((string) $s['status_message'], 0, 500),
                'svc' => mb_substr((string) $s['service'], 0, 100), 'sc' => mb_substr((string) $s['scope'], 0, 100),
                'a' => self::clean($s['attrs'], self::MAX_ATTRS), 'e' => $events,
                'l' => array_slice($s['links'], 0, 8),
            ];
        }
        return [(string) gzcompress((string) json_encode($out, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), 6), count($out), $dropped];
    }

    /** @return list<array<string, mixed>> */
    public static function unpack(string $packed): array
    {
        $json = @gzuncompress($packed, 64_000_000);
        $spans = $json !== false ? json_decode($json, true) : null;
        return is_array($spans) ? $spans : [];
    }

    /**
     * Attributes as kept: secrets replaced, URLs' secret parameters replaced, long values cut.
     * @param array<string, mixed> $attrs
     * @return array<string, mixed>
     */
    public static function clean(array $attrs, int $max): array
    {
        $out = [];
        foreach ($attrs as $k => $v) {
            if (count($out) >= $max) {
                break;
            }
            $k = mb_substr((string) $k, 0, 128);
            if (preg_match(self::SECRET, $k) === 1) {
                $out[$k] = '[redacted]';
                continue;
            }
            if (is_array($v)) {
                $v = mb_substr((string) json_encode($v, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES), 0, 1000);
            }
            if (is_string($v)) {
                if (in_array($k, self::URL_KEYS, true)) {
                    $v = self::cleanUrl($v);
                }
                $limit = match (true) {
                    $k === 'exception.stacktrace' => 8000,
                    str_starts_with($k, 'db.') => 2000,
                    default => 1000,
                };
                $v = mb_strlen($v) > $limit ? mb_substr($v, 0, $limit) . '…' : $v;
            }
            $out[$k] = $v;
        }
        return $out;
    }

    /** A URL or query string with the values of secret-looking parameters replaced. */
    public static function cleanUrl(string $url): string
    {
        return (string) preg_replace_callback('#(^|[?&;])([^=&;\#?/]+)=([^&;\#]*)#', static function (array $m): string {
            return preg_match(self::SECRET, rawurldecode($m[2])) === 1 ? "{$m[1]}{$m[2]}=[redacted]" : $m[0];
        }, $url);
    }

    private static function datetime(int $ns): string
    {
        $sec = intdiv($ns, 1_000_000_000);
        return gmdate('Y-m-d H:i:s', $sec) . sprintf('.%03d', intdiv($ns % 1_000_000_000, 1_000_000));
    }
}
