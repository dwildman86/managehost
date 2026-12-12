<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use PDO;

/**
 * Background work of each site on this server, checked every minute:
 *
 *  - the scheduler: when cron last ran it and how it ended (logs/scheduler.state,
 *    written by the cron line after each run);
 *  - queue workers: how many Supervisor processes are running of those configured;
 *  - Laravel's queue tables, on the server holding the site's database:
 *    failed_jobs (in the last hour and day, and the latest failure) and, with the
 *    database queue driver, how many jobs are waiting and for how long.
 *
 * Results go to app_health through the node's restricted view, one row per
 * site and server; the control server alerts and the Application tab shows them.
 */
final class AppHealth
{
    /** @param ?\Closure(): PDO $mysql root access to this server's MySQL, when it holds databases */
    public function __construct(private readonly Database $db, private readonly System $system, private readonly ?\Closure $mysql = null)
    {
    }

    public function collect(int $serverId, ?int $now = null): void
    {
        $now ??= time();
        $rows = [];
        $sites = $this->db->all(
            "SELECT s.id, s.system_user, s.scheduler_command FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE p.status = 'active'",
            [$serverId],
        );
        $status = null;
        foreach ($sites as $s) {
            $user = (string) $s['system_user'];
            if (!\ManageHost\Core\Validator::systemUser($user)) {
                continue;
            }
            $row = ['scheduler_here' => 0, 'scheduler_last_run' => null, 'scheduler_exit' => null, 'workers_expected' => 0, 'workers_running' => 0, 'workers_failing' => null];
            if (is_file(Paths::cronFile($user))) {
                $row['scheduler_here'] = 1;
                [$row['scheduler_last_run'], $row['scheduler_exit']] = self::schedulerState(Paths::siteHome($user) . '/logs/scheduler.state');
            }
            $expected = (int) $this->db->scalar('SELECT COALESCE(SUM(processes), 0) FROM site_workers WHERE site_id = ?', [$s['id']]);
            if ($expected > 0) {
                $status ??= $this->supervisorStatus();
                [$running, $failing] = self::workerCounts($status, Paths::programPrefix($user));
                $row['workers_expected'] = $expected;
                $row['workers_running'] = $running;
                $row['workers_failing'] = $failing === [] ? null : mb_substr(implode(', ', $failing), 0, 500);
            }
            $rows[(int) $s['id']] = $row;
        }
        foreach ($this->queues($serverId) as $siteId => $q) {
            $rows[$siteId] = ($rows[$siteId] ?? []) + $q;
        }
        $at = gmdate('Y-m-d H:i:s', $now);
        foreach ($rows as $siteId => $row) {
            if (isset($row['workers_expected'])) {
                // When workers first fell short (kept while they stay short), so a restart in progress isn't an alert.
                $row['workers_short_since'] = $row['workers_running'] < $row['workers_expected'] ? $at : null;
            }
            $cols = array_keys($row);
            $updates = array_map(static fn ($c) => $c === 'workers_short_since'
                ? 'workers_short_since = IF(VALUES(workers_short_since) IS NULL, NULL, COALESCE(workers_short_since, VALUES(workers_short_since)))'
                : "{$c} = VALUES({$c})", $cols);
            $this->db->query(
                'INSERT INTO app_health (site_id, server_id, checked_at, ' . implode(', ', $cols) . ') VALUES (?, ?, ?' . str_repeat(', ?', count($cols)) . ')
                 ON DUPLICATE KEY UPDATE checked_at = VALUES(checked_at), ' . implode(', ', $updates),
                [$siteId, $serverId, $at, ...array_values($row)],
            );
        }
    }

    /**
     * A site's background work as last seen on each server (fresh rows only), with what's wrong.
     * @return list<array<string, mixed>> rows with server_name and a 'problems' list
     */
    public static function site(Database $db, int $siteId, int $now): array
    {
        $rows = $db->all(
            'SELECT h.*, v.name AS server_name FROM app_health h JOIN servers v ON v.id = h.server_id WHERE h.site_id = ? AND h.checked_at >= ? ORDER BY v.name',
            [$siteId, gmdate('Y-m-d H:i:s', $now - 600)],
        );
        foreach ($rows as &$r) {
            $r['problems'] = self::problems($r, $now);
        }
        return $rows;
    }

    /**
     * What's wrong in one app_health row, as [key, sentence] pairs.
     * @param array<string, mixed> $r
     * @return list<array{0: string, 1: string}>
     */
    public static function problems(array $r, int $now): array
    {
        $out = [];
        $c = (array) \ManageHost\Core\Config::get('app_health', []);
        $stale = (int) ($c['scheduler_minutes'] ?? 10) * 60;
        if ((int) $r['scheduler_here'] && $r['scheduler_last_run'] !== null && strtotime($r['scheduler_last_run'] . ' UTC') < $now - $stale) {
            $out[] = ['scheduler', 'The scheduler last ran ' . self::ago($now - (int) strtotime($r['scheduler_last_run'] . ' UTC')) . ' ago; cron runs it every minute.'];
        }
        $grace = (int) ($c['worker_grace_minutes'] ?? 3) * 60;
        if ($r['workers_short_since'] !== null && strtotime($r['workers_short_since'] . ' UTC') <= $now - $grace) {
            $out[] = ['workers', "{$r['workers_running']} of {$r['workers_expected']} worker processes running" . ($r['workers_failing'] ? " ({$r['workers_failing']})" : '') . '.'];
        }
        $wait = (int) ($c['queue_wait_minutes'] ?? 15) * 60;
        if ($r['queue_oldest_seconds'] !== null && (int) $r['queue_oldest_seconds'] >= $wait) {
            $out[] = ['queue', number_format((int) $r['queue_waiting']) . ' job(s) waiting; the oldest for ' . self::ago((int) $r['queue_oldest_seconds']) . '.'];
        }
        $failed = (int) ($c['failed_per_hour'] ?? 10);
        if ($r['failed_1h'] !== null && (int) $r['failed_1h'] >= $failed) {
            $out[] = ['failed', number_format((int) $r['failed_1h']) . ' job(s) failed in the last hour' . ($r['failed_last'] ? ": {$r['failed_last']}" : '.')];
        }
        return $out;
    }

    /**
     * Every active site's problems, for alerts.
     * @return list<array{site_id: int, server_id: int, domain: string, server_name: string, key: string, detail: string}>
     */
    public static function all(Database $db, int $now): array
    {
        $out = [];
        foreach ($db->all(
            "SELECT h.*, s.domain, v.name AS server_name FROM app_health h JOIN sites s ON s.id = h.site_id JOIN servers v ON v.id = h.server_id
              WHERE h.checked_at >= ? AND s.status = 'active' AND v.status = 'active'",
            [gmdate('Y-m-d H:i:s', $now - 600)],
        ) as $r) {
            foreach (self::problems($r, $now) as [$key, $detail]) {
                $out[] = ['site_id' => (int) $r['site_id'], 'server_id' => (int) $r['server_id'], 'domain' => (string) $r['domain'], 'server_name' => (string) $r['server_name'], 'key' => $key, 'detail' => $detail];
            }
        }
        return $out;
    }

    public static function prune(Database $db): void
    {
        try {
            $db->query('DELETE FROM app_health WHERE checked_at < ?', [gmdate('Y-m-d H:i:s', time() - 86400)]);
        } catch (\PDOException) {
            // not migrated yet
        }
    }

    public static function ago(int $seconds): string
    {
        return match (true) {
            $seconds < 120 => "{$seconds} seconds",
            $seconds < 7200 => intdiv($seconds, 60) . ' minutes',
            $seconds < 172800 => intdiv($seconds, 3600) . ' hours',
            default => intdiv($seconds, 86400) . ' days',
        };
    }

    /** @return array{0: ?string, 1: ?int} last run (UTC) and exit status, from "<unix time> <status>" */
    public static function schedulerState(string $path): array
    {
        clearstatcache(true, $path);
        $st = @lstat($path);
        if ($st === false || ($st['mode'] & 0170000) !== 0100000 || $st['size'] > 100) {
            return [null, null];
        }
        if (!preg_match('/^(\d{9,11})\s+(\d{1,3})/', (string) @file_get_contents($path), $m)) {
            return [null, null];
        }
        return [gmdate('Y-m-d H:i:s', (int) $m[1]), (int) $m[2]];
    }

    /**
     * Running processes of a site's workers, and those that aren't (FATAL, BACKOFF, EXITED, STOPPED).
     * @return array{0: int, 1: list<string>}
     */
    public static function workerCounts(string $status, string $prefix): array
    {
        $running = 0;
        $failing = [];
        foreach (explode("\n", $status) as $line) {
            if (!preg_match('/^' . preg_quote($prefix, '/') . '-workers:' . preg_quote($prefix, '/') . '-w-([a-z0-9-]+)_\d+\s+(\w+)/', $line, $m)) {
                continue;
            }
            if ($m[2] === 'RUNNING') {
                $running++;
            } elseif ($m[2] !== 'STARTING') {
                $failing[$m[1]] = "{$m[1]} " . strtolower($m[2]);
            }
        }
        return [$running, array_values($failing)];
    }

    private function supervisorStatus(): string
    {
        [, $out] = $this->system->run(['supervisorctl', 'status'], false);
        return $out;
    }

    /**
     * Laravel's queue tables in the databases this server holds.
     * @return array<int, array<string, mixed>>
     */
    private function queues(int $serverId): array
    {
        if ($this->mysql === null) {
            return [];
        }
        $dbs = $this->db->all("SELECT site_id, name FROM `databases` WHERE server_id = ? AND site_id IS NOT NULL AND status = 'active'", [$serverId]);
        if ($dbs === []) {
            return [];
        }
        try {
            $pdo = ($this->mysql)();
        } catch (\Throwable) {
            return [];
        }
        $names = array_column($dbs, 'name');
        $in = implode(',', array_fill(0, count($names), '?'));
        $tables = [];
        $q = $pdo->prepare("SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema IN ({$in}) AND table_name IN ('failed_jobs', 'jobs')");
        $q->execute($names);
        foreach ($q->fetchAll(PDO::FETCH_NUM) as [$schema, $table]) {
            $tables[$schema][$table] = true;
        }
        $out = [];
        foreach ($dbs as $d) {
            $schema = (string) $d['name'];
            if (!isset($tables[$schema]) || !preg_match('/^[A-Za-z0-9_]{1,64}$/', $schema)) {
                continue;
            }
            $row = ['queue_db' => 1, 'failed_1h' => null, 'failed_24h' => null, 'failed_last' => null, 'failed_last_at' => null, 'queue_waiting' => null, 'queue_oldest_seconds' => null];
            try {
                if (isset($tables[$schema]['failed_jobs'])) {
                    $f = $pdo->query("SELECT SUM(failed_at >= UTC_TIMESTAMP() - INTERVAL 1 HOUR) AS h, SUM(failed_at >= UTC_TIMESTAMP() - INTERVAL 1 DAY) AS d FROM `{$schema}`.`failed_jobs` WHERE failed_at >= UTC_TIMESTAMP() - INTERVAL 1 DAY")->fetch(PDO::FETCH_ASSOC);
                    $row['failed_1h'] = (int) ($f['h'] ?? 0);
                    $row['failed_24h'] = (int) ($f['d'] ?? 0);
                    $last = $pdo->query("SELECT LEFT(exception, 600) AS e, UNIX_TIMESTAMP(failed_at) AS t FROM `{$schema}`.`failed_jobs` ORDER BY failed_at DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
                    if ($last) {
                        $row['failed_last'] = mb_substr(trim(strtok((string) $last['e'], "\n") ?: ''), 0, 500);
                        $row['failed_last_at'] = $last['t'] !== null ? gmdate('Y-m-d H:i:s', (int) $last['t']) : null;
                    }
                }
                if (isset($tables[$schema]['jobs'])) {
                    $j = $pdo->query("SELECT COUNT(*) AS n, MIN(available_at) AS oldest FROM `{$schema}`.`jobs` WHERE reserved_at IS NULL AND available_at <= UNIX_TIMESTAMP()")->fetch(PDO::FETCH_ASSOC);
                    $row['queue_waiting'] = (int) ($j['n'] ?? 0);
                    $row['queue_oldest_seconds'] = $j['oldest'] !== null ? max(0, time() - (int) $j['oldest']) : 0;
                }
            } catch (\PDOException) {
                continue; // not Laravel's tables after all
            }
            $out[(int) $d['site_id']] = $row;
        }
        return $out;
    }
}
