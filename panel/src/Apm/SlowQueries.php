<?php
declare(strict_types=1);

namespace ManageHost\Apm;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Slow database queries, grouped by shape.
 *
 * MySQL writes every query slower than long_query_time (1 second) to its slow
 * log. The agent on each database server reads new entries, works out the site
 * from the database user or schema, replaces every literal with ? (so no data
 * leaves the server, and "WHERE id = 5" and "WHERE id = 6" are the same query),
 * and adds them up an hour at a time in slow_queries.
 */
final class SlowQueries
{
    private const MAX_BYTES = 20_000_000;
    private const MAX_PER_SITE = 100;

    public function __construct(private readonly Database $db)
    {
    }

    public static function log(): string
    {
        return (string) Config::get('paths.mysql_slow_log', '/var/log/mysql/slow.log');
    }

    /**
     * Entries of a slow log chunk.
     * @param list<string> $lines
     * @return list<array{at: int, user: string, schema: string, seconds: float, lock: float, rows_sent: int, rows_examined: int, sql: string}>
     */
    public static function parse(array $lines): array
    {
        $out = [];
        $cur = null;
        $schema = '';
        $at = null;
        $flush = static function () use (&$cur, &$out): void {
            if ($cur !== null && trim($cur['sql']) !== '') {
                $cur['sql'] = trim($cur['sql']);
                $out[] = $cur;
            }
            $cur = null;
        };
        foreach ($lines as $raw) {
            $l = rtrim($raw, "\r\n");
            if (preg_match('/^# Time: (\S+)/', $l, $m)) {
                $flush();
                $t = strtotime($m[1]);
                $at = $t !== false ? $t : $at;
            } elseif (preg_match('/^# User@Host: (\S+?)\[/', $l, $m)) {
                $flush();
                $cur = ['at' => $at ?? time(), 'user' => $m[1], 'schema' => $schema, 'seconds' => 0.0, 'lock' => 0.0, 'rows_sent' => 0, 'rows_examined' => 0, 'sql' => ''];
            } elseif ($cur === null) {
                continue; // the log's header after a restart, or a partial entry
            } elseif (preg_match('/^# Query_time: ([\d.]+)\s+Lock_time: ([\d.]+)\s+Rows_sent: (\d+)\s+Rows_examined: (\d+)/', $l, $m)) {
                [$cur['seconds'], $cur['lock'], $cur['rows_sent'], $cur['rows_examined']] = [(float) $m[1], (float) $m[2], (int) $m[3], (int) $m[4]];
            } elseif (preg_match('/^# Schema: (\S+)/', $l, $m)) {
                $cur['schema'] = $m[1];
            } elseif (str_starts_with($l, '#')) {
                continue;
            } elseif (preg_match('/^use `?([^`;]+)`?;$/i', $l, $m) && $cur['sql'] === '') {
                $cur['schema'] = $schema = $m[1];
            } elseif (preg_match('/^SET timestamp=(\d+);$/', $l, $m) && $cur['sql'] === '') {
                $cur['at'] = (int) $m[1];
            } elseif (strlen($cur['sql']) < 20000) {
                $cur['sql'] .= $l . "\n";
            }
        }
        $flush();
        return $out;
    }

    /** The query's shape: literals become ?, lists collapse, comments and spacing go. */
    public static function normalise(string $sql): string
    {
        $s = mb_substr($sql, 0, 20000);
        $s = preg_replace('#/\*.*?\*/#s', '', $s) ?? $s;
        $s = preg_replace('/(?:--|#)[^\n]*/', '', $s) ?? $s;
        $s = preg_replace("/'(?:[^'\\\\]|\\\\.|'')*'/s", '?', $s) ?? $s;
        $s = preg_replace('/"(?:[^"\\\\]|\\\\.|"")*"/s', '?', $s) ?? $s;
        $s = preg_replace('/\b0x[0-9a-f]+\b/i', '?', $s) ?? $s;
        $s = preg_replace('/(?<![\w`$.])-?\d+(?:\.\d+)?(?:e[+-]?\d+)?(?![\w`])/i', '?', $s) ?? $s;
        $s = preg_replace('/\s+/', ' ', $s) ?? $s;
        $s = preg_replace('/\(\s*\?(?:\s*,\s*\?)*\s*\)/', '(?)', $s) ?? $s;           // IN (?, ?, ?)
        $s = preg_replace('/(VALUES|VALUE)\s*\(\?\)(?:\s*,\s*\(\?\))+/i', '$1 (?)', $s) ?? $s; // multi-row VALUES
        $s = preg_replace('/(VALUES|VALUE)\s*\((?:\?\s*,\s*)*\?\)(?:\s*,\s*\((?:\?\s*,\s*)*\?\))+/i', '$1 (…)', $s) ?? $s;
        return mb_substr(rtrim(trim($s), ';'), 0, 4000);
    }

    /**
     * Read new slow log entries on this server and add them up.
     * @return int queries recorded
     */
    public function collect(int $serverId, ?string $logPath = null, ?string $statePath = null): int
    {
        $logPath ??= self::log();
        $statePath ??= rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/mysql-slow.json';
        clearstatcache(true, $logPath);
        $stat = @lstat($logPath);
        if ($stat === false || ($stat['mode'] & 0170000) !== 0100000) {
            return 0;
        }
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];
        $offset = (int) ($state['offset'] ?? -1);
        if (($state['inode'] ?? null) !== $stat['ino'] || $offset > $stat['size']) {
            $offset = isset($state['inode']) ? 0 : (int) $stat['size']; // rotated: from the top; first look: from the end
        }
        $length = min(self::MAX_BYTES, (int) $stat['size'] - $offset);
        $fh = $length > 0 ? @fopen($logPath, 'rb') : false;
        $data = '';
        if ($fh !== false) {
            fseek($fh, $offset);
            $data = (string) fread($fh, $length);
            fclose($fh);
        }
        // Whole lines only: MySQL writes each entry in one go, so anything after the last newline is still coming.
        $nl = strrpos($data, "\n");
        $end = $nl === false ? 0 : $nl + 1;
        if ($end > 0 && ($end < strlen($data) || time() - (int) $stat['mtime'] < 5)) {
            // Being written to: the newest entry may be incomplete, so leave all of it for next time.
            $last = strrpos(substr($data, 0, $end), "# Time:");
            $end = $last === false ? $end : $last;
        }
        file_put_contents($statePath, json_encode(['inode' => $stat['ino'], 'offset' => $offset + $end]));
        if ($end === 0) {
            return 0;
        }

        $byUser = [];
        $bySchema = [];
        foreach ($this->db->all("SELECT site_id, name, db_user FROM `databases` WHERE server_id = ? AND site_id IS NOT NULL", [$serverId]) as $d) {
            $byUser[(string) $d['db_user']] = (int) $d['site_id'];
            $bySchema[(string) $d['name']] = (int) $d['site_id'];
        }
        $tally = [];
        $perSite = [];
        foreach (self::parse(explode("\n", substr($data, 0, $end))) as $e) {
            // By the database user; by the schema only for users that aren't the platform's own.
            $siteId = $byUser[$e['user']] ?? (in_array($e['user'], ['root', 'debian-sys-maint', 'mysql.sys', 'mysql.session'], true) ? null : ($bySchema[$e['schema']] ?? null));
            if ($siteId === null) {
                continue; // the platform's own queries, or a database no site uses
            }
            $sql = self::normalise($e['sql']);
            if ($sql === '' || preg_match('/^(SET|SHOW|USE|COMMIT|ROLLBACK|BEGIN|START TRANSACTION)\b/i', $sql)) {
                continue;
            }
            $fp = sha1($sql);
            $key = $siteId . '|' . gmdate('Y-m-d H:00:00', $e['at']) . '|' . $fp;
            if (!isset($tally[$key])) {
                if (($perSite[$siteId] ?? 0) >= self::MAX_PER_SITE) {
                    continue;
                }
                $perSite[$siteId] = ($perSite[$siteId] ?? 0) + 1;
            }
            $t = &$tally[$key];
            $t ??= ['site_id' => $siteId, 'hour' => gmdate('Y-m-d H:00:00', $e['at']), 'fingerprint' => $fp, 'query' => $sql, 'calls' => 0, 'total_ms' => 0, 'max_ms' => 0, 'lock_ms' => 0, 'rows_examined' => 0, 'rows_sent' => 0];
            $ms = (int) round($e['seconds'] * 1000);
            $t['calls']++;
            $t['total_ms'] += $ms;
            $t['max_ms'] = max($t['max_ms'], $ms);
            $t['lock_ms'] += (int) round($e['lock'] * 1000);
            $t['rows_examined'] += $e['rows_examined'];
            $t['rows_sent'] += $e['rows_sent'];
            unset($t);
        }
        foreach ($tally as $t) {
            $this->db->query(
                'INSERT INTO slow_queries (site_id, server_id, hour, fingerprint, query, calls, total_ms, max_ms, lock_ms, rows_examined, rows_sent)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE calls = calls + VALUES(calls), total_ms = total_ms + VALUES(total_ms), max_ms = GREATEST(max_ms, VALUES(max_ms)),
                    lock_ms = lock_ms + VALUES(lock_ms), rows_examined = rows_examined + VALUES(rows_examined), rows_sent = rows_sent + VALUES(rows_sent)',
                [$t['site_id'], $serverId, $t['hour'], $t['fingerprint'], $t['query'], $t['calls'], $t['total_ms'], $t['max_ms'], $t['lock_ms'], $t['rows_examined'], $t['rows_sent']],
            );
        }
        return count($tally);
    }

    /**
     * A site's slowest query shapes over the last $seconds, by total time.
     * @return list<array<string, mixed>>
     */
    public function top(int $siteId, int $seconds, ?int $now = null, int $limit = 10): array
    {
        $now ??= time();
        $rows = $this->db->all(
            'SELECT fingerprint, MAX(query) AS query, SUM(calls) AS calls, SUM(total_ms) AS total_ms, MAX(max_ms) AS max_ms,
                    SUM(lock_ms) AS lock_ms, SUM(rows_examined) AS rows_examined, SUM(rows_sent) AS rows_sent, MAX(hour) AS last_hour
               FROM slow_queries WHERE site_id = ? AND hour >= ?
              GROUP BY fingerprint ORDER BY SUM(total_ms) DESC LIMIT ' . max(1, $limit),
            [$siteId, gmdate('Y-m-d H:00:00', $now - $seconds)],
        );
        foreach ($rows as &$r) {
            $calls = max(1, (int) $r['calls']);
            $r['avg_ms'] = (int) round((int) $r['total_ms'] / $calls);
            $r['examined_per_call'] = (int) round((int) $r['rows_examined'] / $calls);
            $r['hint'] = self::hint($r);
        }
        unset($r);
        return $rows;
    }

    /** A plain pointer at the likely fix, when the numbers make one obvious. */
    public static function hint(array $r): ?string
    {
        $calls = max(1, (int) $r['calls']);
        $examined = (int) $r['rows_examined'] / $calls;
        $sent = max(1, (int) $r['rows_sent'] / $calls);
        if ((int) $r['lock_ms'] > (int) $r['total_ms'] / 2) {
            return 'Mostly waiting for locks held by other queries.';
        }
        if ($examined >= 10000 && $examined / $sent >= 100) {
            return 'Reads ' . number_format($examined) . ' rows to return ' . number_format((int) round($sent)) . ': likely a missing index on the columns in WHERE or ORDER BY.';
        }
        if (stripos((string) $r['query'], 'LIKE ?') !== false && $examined >= 10000) {
            return 'A LIKE search scans the table; a full-text index or a search service helps.';
        }
        return null;
    }
}
