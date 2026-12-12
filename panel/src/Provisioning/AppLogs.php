<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Apm\ErrorLog;
use ManageHost\Core\Database;

/**
 * Node side of error tracking: new lines of a site's error logs, grouped and
 * added to error_events (insert only) for the control server to fold into issues.
 *
 *  - logs/php-error.log: the pool's error_log. logs/ is root's, so the site
 *    can't swap the file for a link; it is still opened only when it is a
 *    plain file the site user owns.
 *  - Laravel's storage/logs/*.log under shared/, current/ or the home. Those
 *    directories are the site's own, so they are read as the site user, with a
 *    time limit: a link to someone else's file reads nothing, a pipe can't hang
 *    the agent.
 *
 * Like the access log, the first look at a site starts at the end of each log
 * (no backfill); a log that appears later is read from the top.
 */
final class AppLogs
{
    private const MAX_BYTES = 5_000_000;
    private const MAX_ISSUES = 200;
    private const LARAVEL_DIRS = ['shared/storage/logs', 'current/storage/logs', 'storage/logs'];

    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    /**
     * @param array<string, mixed> $state the site's metrics state, updated in place (key "errlogs")
     * @param array<int, string> $failures 5xx answers by second, from the access log
     * @return int issues written
     */
    public function collectSite(int $siteId, string $user, int $serverId, array &$state, array $failures = []): int
    {
        $home = Paths::siteHome($user);
        $first = !isset($state['errlogs']);
        $logs = is_array($state['errlogs'] ?? null) ? $state['errlogs'] : [];
        $next = [];
        $entries = ['php' => [], 'laravel' => []];

        $php = "{$home}/logs/php-error.log";
        $chunk = $this->readOwn($php, $user, $logs[$php] ?? null, $first, $next[$php]);
        if ($chunk !== '') {
            array_push($entries['php'], ...ErrorLog::parsePhp(self::lines($chunk), $home));
        }
        foreach ($this->laravelLogs($home) as $path) {
            $chunk = $this->readAsUser($path, $user, $logs[$path] ?? null, $first, $next[$path]);
            if ($chunk !== '') {
                array_push($entries['laravel'], ...ErrorLog::parseLaravel(self::lines($chunk), $home));
            }
        }
        $state['errlogs'] = array_filter($next);
        $written = 0;
        foreach ($entries as $source => $list) {
            foreach (array_slice(ErrorLog::aggregate($list, $failures), 0, self::MAX_ISSUES) as $i) {
                $this->db->insert('error_events', [
                    'site_id' => $siteId, 'server_id' => $serverId, 'fingerprint' => $i['fingerprint'], 'source' => $source,
                    'level' => $i['level'], 'message' => $i['message'], 'file' => $i['file'], 'line' => $i['line'],
                    'trace' => $i['trace'], 'url' => $i['url'] !== null ? mb_substr($i['url'], 0, 500) : null,
                    'occurrences' => $i['occurrences'],
                    'first_at' => gmdate('Y-m-d H:i:s', $i['first_at']), 'last_at' => gmdate('Y-m-d H:i:s', $i['last_at']),
                ]);
                $written++;
            }
        }
        return $written;
    }

    /** @return list<string> the newest few *.log files in the places Laravel keeps them */
    private function laravelLogs(string $home): array
    {
        $files = [];
        $dirs = [];
        foreach (self::LARAVEL_DIRS as $d) {
            $real = realpath("{$home}/{$d}");
            if ($real === false || isset($dirs[$real]) || !str_starts_with($real, rtrim($home, '/') . '/')) {
                continue; // missing, the same directory reached twice (current/storage → shared/storage), or outside the site
            }
            $dirs[$real] = true;
            $found = [];
            foreach (glob("{$real}/*.log") ?: [] as $f) {
                $st = @lstat($f);
                if ($st !== false && ($st['mode'] & 0170000) === 0100000 && $st['mtime'] > time() - 2 * 86400) {
                    $found[$f] = $st['mtime'];
                }
            }
            arsort($found);
            array_push($files, ...array_slice(array_keys($found), 0, 3));
        }
        return $files;
    }

    /**
     * Where to start reading a log, given its saved position.
     * @param array{0?: int, 1?: int}|null $saved [inode, offset]
     * @param array{0: int, 1: int}|null $next set to [inode, offset after this read]
     * @return array{0: int, 1: int} [offset, bytes to read]
     */
    private static function window(array $stat, ?array $saved, bool $first): array
    {
        $size = (int) $stat['size'];
        if ($saved !== null && (int) ($saved[0] ?? -1) === (int) $stat['ino'] && (int) ($saved[1] ?? 0) <= $size) {
            $offset = (int) $saved[1];
        } elseif ($saved === null && $first) {
            $offset = $size; // the first look at this site: no backfill
        } else {
            $offset = 0; // new or rotated
        }
        return [$offset, min(self::MAX_BYTES, $size - $offset)];
    }

    /** Read a log in the root-owned logs/ directory, only when it is a plain file of the site user's. */
    private function readOwn(string $path, string $user, ?array $saved, bool $first, ?array &$next): string
    {
        $next = null;
        clearstatcache(true, $path);
        $st = @lstat($path);
        $pw = posix_getpwnam($user);
        if ($st === false || $pw === false || ($st['mode'] & 0170000) !== 0100000) {
            return '';
        }
        [$offset, $length] = self::window($st, $saved, $first);
        $next = [(int) $st['ino'], $offset];
        if ($length <= 0) {
            return '';
        }
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return '';
        }
        $f = fstat($fh);
        if ($f === false || $f['ino'] !== $st['ino'] || $f['dev'] !== $st['dev'] || (int) $f['uid'] !== (int) $pw['uid']) {
            fclose($fh);
            return '';
        }
        fseek($fh, $offset);
        $data = (string) fread($fh, $length);
        fclose($fh);
        return $this->complete($data, $offset, $next);
    }

    /** Read a log in a directory the site owns, as the site user, with a time limit. */
    private function readAsUser(string $path, string $user, ?array $saved, bool $first, ?array &$next): string
    {
        $next = null;
        clearstatcache(true, $path);
        $st = @lstat($path);
        if ($st === false || ($st['mode'] & 0170000) !== 0100000) {
            return '';
        }
        [$offset, $length] = self::window($st, $saved, $first);
        $next = [(int) $st['ino'], $offset];
        if ($length <= 0) {
            return '';
        }
        [$code, $out] = $this->system->run([
            'timeout', '10', 'runuser', '-u', $user, '--',
            'dd', "if={$path}", 'bs=65536', 'iflag=skip_bytes,count_bytes,nofollow', "skip={$offset}", "count={$length}", 'status=none',
        ], false);
        if ($code !== 0) {
            return '';
        }
        return $this->complete((string) $out, $offset, $next);
    }

    /** Keep whole lines only; the rest is read next time. */
    private function complete(string $data, int $offset, ?array &$next): string
    {
        $end = strrpos($data, "\n");
        if ($end === false) {
            return '';
        }
        $next[1] = $offset + $end + 1;
        return substr($data, 0, $end + 1);
    }

    /** @return list<string> */
    private static function lines(string $chunk): array
    {
        return explode("\n", rtrim($chunk, "\n"));
    }
}
