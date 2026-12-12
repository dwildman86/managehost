<?php
declare(strict_types=1);

namespace ManageHost\Apm;

/**
 * Reads PHP and Laravel error logs into entries and groups repeats.
 *
 * PHP (error_log in the site's pool):
 *   [12-Dec-2026 10:00:00 UTC] PHP Fatal error:  Uncaught RuntimeException: Boom in /home/sites/u/current/app/x.php:12
 *   Stack trace:
 *   #0 /home/sites/u/current/index.php(5): run()
 *   #1 {main}
 *     thrown in /home/sites/u/current/app/x.php on line 12
 *   [12-Dec-2026 10:00:01 UTC] PHP Warning:  Undefined variable $x in /home/sites/u/current/a.php on line 5
 *
 * Laravel (storage/logs/laravel*.log):
 *   [2026-12-12 10:00:00] production.ERROR: Boom {"exception":"[object] (RuntimeException(code: 0): Boom at /path/x.php:12)
 *   [stacktrace]
 *   #0 /path/y.php(3): ...
 *   "}
 *
 * Repeats of the same problem share a fingerprint: the level, the exception
 * class, the message with its variable parts taken out, and the file (without
 * the release directory, so a new deploy doesn't make every error "new"). The
 * line number is left out so editing the file above it doesn't split an issue.
 */
final class ErrorLog
{
    public const LEVELS = ['fatal', 'error', 'warning', 'notice', 'deprecated'];
    private const PHP_HEAD = '/^\[(\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2})(?: ([^\]]+))?\] (.*)$/';
    private const LARAVEL_HEAD = '/^\[(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})[^\]]*\] [\w-]+\.([A-Z]+): (.*)$/';
    private const MAX_FRAMES = 40;
    private const MAX_TRACE = 8000;

    /**
     * Split a PHP error log chunk into entries.
     * @param list<string> $lines complete lines (with or without newlines)
     * @return list<array{at: int, level: string, class: ?string, message: string, file: ?string, line: ?int, trace: ?string}>
     */
    public static function parsePhp(array $lines, string $home = ''): array
    {
        $out = [];
        foreach (self::group($lines, self::PHP_HEAD) as [$head, $rest]) {
            preg_match(self::PHP_HEAD, $head, $m);
            $at = self::time($m[1], 'd-M-Y H:i:s', $m[2] ?? 'UTC');
            $text = $m[3];
            $level = 'notice';
            $class = null;
            if (preg_match('/^PHP ((?:Recoverable |Catchable )?[Ff]atal error|Parse error|Warning|Notice|Deprecated|Strict Standards|User Error|User Warning|User Notice|User Deprecated|[A-Za-z ]+?):\s+(.*)$/', $text, $p)) {
                $kind = strtolower($p[1]);
                $text = $p[2];
                $level = match (true) {
                    str_contains($kind, 'recoverable') || str_contains($kind, 'catchable') || $kind === 'user error' => 'error',
                    str_contains($kind, 'fatal') || str_contains($kind, 'parse') => 'fatal',
                    str_contains($kind, 'warning') => 'warning',
                    str_contains($kind, 'deprecated') => 'deprecated',
                    default => 'notice',
                };
            } else {
                $level = 'notice'; // the application's own error_log() lines
            }
            $file = null;
            $line = null;
            if (preg_match('/^Uncaught ([\w\\\\]+)(?::\s*(.*?))? in (\S+?):(\d+)$/s', $text, $u)) {
                $class = ltrim($u[1], '\\');
                $text = trim($u[2] ?? '') !== '' ? trim($u[2]) : $class;
                [$file, $line] = [$u[3], (int) $u[4]];
            } elseif (preg_match('/^(.*) in (\S+) on line (\d+)$/s', $text, $w)) {
                [$text, $file, $line] = [$w[1], $w[2], (int) $w[3]];
            }
            $trace = null;
            $frames = [];
            foreach ($rest as $r) {
                if (preg_match('/^#\d+ /', $r)) {
                    $frames[] = $r;
                }
            }
            if ($frames) {
                $trace = self::trace($frames, $home);
            }
            $out[] = self::entry($at, $level, $class, $text, $file, $line, $trace, $home);
        }
        return $out;
    }

    /**
     * Laravel's log lines at WARNING and above (DEBUG, INFO and NOTICE are the application's own logging).
     * @param list<string> $lines
     * @return list<array{at: int, level: string, class: ?string, message: string, file: ?string, line: ?int, trace: ?string}>
     */
    public static function parseLaravel(array $lines, string $home = ''): array
    {
        $out = [];
        foreach (self::group($lines, self::LARAVEL_HEAD) as [$head, $rest]) {
            preg_match(self::LARAVEL_HEAD, $head, $m);
            $level = match ($m[2]) {
                'EMERGENCY', 'ALERT', 'CRITICAL' => 'fatal',
                'ERROR' => 'error',
                'WARNING' => 'warning',
                default => null,
            };
            if ($level === null) {
                continue;
            }
            $at = self::time($m[1], 'Y-m-d H:i:s', 'UTC');
            $text = $m[3];
            $class = null;
            $file = null;
            $line = null;
            if (preg_match('/"exception":"\[object\] \(([\w\\\\]+)\(code: [^)]*\): (.*) at (\S+?):(\d+)\)/s', $text, $x)) {
                $class = stripslashes($x[1]);
                [$file, $line] = [stripslashes($x[3]), (int) $x[4]];
            }
            // The message is what comes before the context: " {json}" or " [] []".
            $text = preg_replace('/ (\{".*|\[\] \[\]|\{\} \{\}|\[\])\s*$/s', '', $text) ?? $text;
            $frames = [];
            foreach ($rest as $r) {
                if (str_starts_with($r, '[previous exception]')) {
                    break;
                }
                if (preg_match('/^#\d+ /', $r)) {
                    $frames[] = $r;
                }
            }
            $out[] = self::entry($at, $level, $class, $text, $file, $line, $frames ? self::trace($frames, $home) : null, $home);
        }
        return $out;
    }

    /**
     * Lines into entries: a line matching the head starts one, the lines after it belong to it.
     * @param list<string> $lines
     * @return list<array{0: string, 1: list<string>}>
     */
    private static function group(array $lines, string $head): array
    {
        $groups = [];
        $current = null;
        foreach ($lines as $raw) {
            $l = rtrim($raw, "\r\n");
            if (preg_match($head, $l)) {
                if ($current !== null) {
                    $groups[] = $current;
                }
                $current = [$l, []];
            } elseif ($current !== null && count($current[1]) < 200) {
                $current[1][] = trim($l);
            }
        }
        if ($current !== null) {
            $groups[] = $current;
        }
        return $groups;
    }

    /**
     * Add up entries by fingerprint.
     * @param list<array{at: int, level: string, class: ?string, message: string, file: ?string, line: ?int, trace: ?string}> $entries
     * @param array<int, string> $failures unix second => "GET /path" of 5xx answers, to name the page an error broke
     * @return array<string, array{fingerprint: string, level: string, message: string, file: ?string, line: ?int, trace: ?string, url: ?string, occurrences: int, first_at: int, last_at: int}>
     */
    public static function aggregate(array $entries, array $failures = []): array
    {
        $out = [];
        foreach ($entries as $e) {
            $fp = self::fingerprint($e['level'], $e['class'], $e['message'], $e['file']);
            $url = null;
            if ($failures && in_array($e['level'], ['fatal', 'error'], true)) {
                // nginx logs a request when it ends, PHP an error when it happens: look a moment later.
                for ($t = $e['at']; $t <= $e['at'] + 2 && $url === null; $t++) {
                    $url = $failures[$t] ?? null;
                }
            }
            if (!isset($out[$fp])) {
                $out[$fp] = [
                    'fingerprint' => $fp, 'level' => $e['level'],
                    'message' => mb_substr(($e['class'] !== null && !str_contains($e['message'], $e['class']) ? "{$e['class']}: " : '') . $e['message'], 0, 1000),
                    'file' => $e['file'], 'line' => $e['line'], 'trace' => $e['trace'], 'url' => $url,
                    'occurrences' => 0, 'first_at' => $e['at'], 'last_at' => $e['at'],
                ];
            }
            $g = &$out[$fp];
            $g['occurrences']++;
            $g['first_at'] = min($g['first_at'], $e['at']);
            if ($e['at'] >= $g['last_at']) {
                $g['last_at'] = $e['at'];
                $g['url'] = $url ?? $g['url'];
                $g['line'] = $e['line'] ?? $g['line'];
            }
            $g['trace'] ??= $e['trace'];
            unset($g);
        }
        return $out;
    }

    public static function fingerprint(string $level, ?string $class, string $message, ?string $file): string
    {
        return sha1(implode("\0", [$level === 'fatal' || $level === 'error' ? 'error' : $level, (string) $class, self::normalise($message), (string) $file]));
    }

    /** The message with what changes from one occurrence to the next taken out. */
    public static function normalise(string $message): string
    {
        $m = mb_substr($message, 0, 2000);
        $m = preg_replace('/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i', '{uuid}', $m) ?? $m;
        $m = preg_replace('/\b0x[0-9a-f]+\b|\b[0-9a-f]{16,}\b/i', '{hex}', $m) ?? $m;
        $m = preg_replace('/[\w.+-]+@[\w-]+(\.[\w-]+)+/', '{email}', $m) ?? $m;
        // Quoted values: keep short identifiers ("Undefined array key "email"" names the bug), drop data.
        $m = preg_replace_callback('/(["\'`])((?:(?!\1).){0,500})\1/u', static fn ($q) => preg_match('/^[A-Za-z_][\w.\-\\\\:]{0,40}$/', $q[2]) ? $q[0] : '?', $m) ?? $m;
        $m = preg_replace('/(?<![\w$])-?\d+(\.\d+)?(?![\w])/', '{n}', $m) ?? $m;
        $m = preg_replace('/\s+/', ' ', $m) ?? $m;
        return trim($m);
    }

    /** A path as the developer knows it: relative to the release, never naming the release directory. */
    public static function relative(?string $path, string $home = ''): ?string
    {
        if ($path === null || $path === '') {
            return null;
        }
        $p = preg_replace('#^.*?/releases/[^/]+/#', '', $path) ?? $path;
        if ($home !== '') {
            $p = preg_replace('#^' . preg_quote(rtrim($home, '/'), '#') . '/(current/|shared/)?#', '', $p) ?? $p;
        }
        $p = preg_replace('#^/home/sites/[^/]+/(current/|shared/)?#', '', $p) ?? $p;
        return mb_substr($p, 0, 500);
    }

    /** @param list<string> $frames */
    private static function trace(array $frames, string $home): string
    {
        $out = [];
        foreach (array_slice($frames, 0, self::MAX_FRAMES) as $f) {
            $out[] = preg_replace_callback('#(/[^\s(:]+)#', static fn ($p) => (string) self::relative($p[1], $home), $f) ?? $f;
        }
        if (count($frames) > self::MAX_FRAMES) {
            $out[] = '… ' . (count($frames) - self::MAX_FRAMES) . ' more';
        }
        return mb_substr(implode("\n", $out), 0, self::MAX_TRACE);
    }

    /** @return array{at: int, level: string, class: ?string, message: string, file: ?string, line: ?int, trace: ?string} */
    private static function entry(int $at, string $level, ?string $class, string $message, ?string $file, ?int $line, ?string $trace, string $home): array
    {
        $message = trim(preg_replace('/\s+/', ' ', $message) ?? $message);
        // Paths in messages ("failed to open stream: /home/sites/u/releases/…") read like the trace.
        $message = preg_replace_callback('#(/home/sites/[^\s:\'"]+)#', static fn ($p) => (string) self::relative($p[1], $home), $message) ?? $message;
        return [
            'at' => $at, 'level' => $level, 'class' => $class, 'message' => $message !== '' ? $message : '(no message)',
            'file' => self::relative($file, $home), 'line' => $line, 'trace' => $trace,
        ];
    }

    private static function time(string $text, string $format, string $zone): int
    {
        try {
            $tz = new \DateTimeZone($zone);
        } catch (\Throwable) {
            $tz = new \DateTimeZone('UTC');
        }
        $d = \DateTimeImmutable::createFromFormat($format, $text, $tz);
        return $d !== false ? $d->getTimestamp() : time();
    }
}
