<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\Paths;
use ManageHost\Core\Validator;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * Point-in-time recovery for a site's databases.
 *
 * Shipping (every few minutes, on the server holding the databases): each
 * database's changes since the last round are read from the binary log with
 * mysqlbinlog --database, encrypted with the account's key and stored like a
 * backup (kind 'binlog'). Each segment records the binary-log positions it
 * covers, from the end of the one before: a chain with no gaps.
 *
 * Restoring to a moment: the newest backup finished before it gives the dump
 * and its position (the manifest's 'binlog'); the segments from there are
 * replayed, cut at the first transaction that starts at or after the moment.
 *
 * Not covered: databases on a replicated cluster, and table changes made from
 * another database's connection (CREATE TABLE other.t while using this one).
 */
final class PointInTime
{
    public const INTERVAL = 300;

    /** @var callable(): void */
    private $wait;

    /** @param (callable(): void)|null $wait called while waiting for segments to be checked (tests run the broker here) */
    public function __construct(
        private readonly Database $db,
        private readonly System $system,
        private readonly BackupStore $store,
        private readonly BackupManager $backups,
        ?callable $wait = null,
        private readonly ?string $stateFile = null,
    ) {
        $this->wait = $wait ?? static fn () => usleep(500_000);
    }

    public static function fromConfig(Database $db, System $system): self
    {
        return new self($db, $system, BackupStores::fromConfig($db), BackupManager::fromConfig($db, $system));
    }

    // ------------------------------------------------------------- shipping

    /**
     * Ship every database on this server (or only $only) that changed since the last round.
     * @return int segments stored
     */
    public function ship(int $serverId, ?string $only = null): int
    {
        return $this->locked(fn () => $this->shipLocked($serverId, $only));
    }

    /** One round at a time on a server: the timer, a restore and `mh backup binlogs` share the state. */
    private function locked(callable $fn): mixed
    {
        if ($this->lock !== null) {
            return $fn();
        }
        $this->system->ensureDir(dirname($this->statePath()), 0700, 'root', 'root');
        $this->lock = fopen($this->statePath() . '.lock', 'c') ?: throw new ProvisioningException('Cannot open the binary log lock');
        try {
            flock($this->lock, LOCK_EX);
            return $fn();
        } finally {
            flock($this->lock, LOCK_UN);
            fclose($this->lock);
            $this->lock = null;
        }
    }

    /** @var resource|null */
    private $lock = null;

    private function shipLocked(int $serverId, ?string $only): int
    {
        $pdo = $this->backups->mysql();
        if ($this->clustered($serverId)) {
            $this->round($serverId, []);
            return 0;
        }
        if ((int) $pdo->query('SELECT @@log_bin')->fetchColumn() !== 1) {
            $this->round($serverId, ['the binary log is off in MySQL']);
            return 0;
        }
        $errors = [];
        [$curFile, $curPos] = self::status($pdo);
        $sizes = [];
        foreach ($pdo->query('SHOW BINARY LOGS')->fetchAll(\PDO::FETCH_NUM) as $row) {
            $sizes[(string) $row[0]] = (int) $row[1];
        }
        $dir = dirname((string) $pdo->query('SELECT @@log_bin_basename')->fetchColumn());
        $state = $this->loadState();
        $shipped = 0;
        $rows = $this->db->all(
            "SELECT d.id, d.name, d.site_id, d.schema_changes, d.schema_open_until, s.user_id, s.domain FROM `databases` d JOIN sites s ON s.id = d.site_id WHERE d.server_id = ? AND d.status = 'active' ORDER BY d.id",
            [$serverId],
        );
        foreach ($rows as $d) {
            $name = (string) $d['name'];
            if (!Validator::dbIdentifier($name) || ($only !== null && $name !== $only)) {
                continue;
            }
            $st = $state[$name] ?? null;
            if ($st === null || !isset($sizes[$st['scanned'][0]])) {
                // First round, or the binary log it reached was purged: a new chain starts here.
                if ($st !== null) {
                    $this->system->log("binary log {$st['scanned'][0]} is gone: point-in-time recovery for {$name} starts again from its next backup");
                }
                $state[$name] = ['anchor' => [$curFile, $curPos], 'scanned' => [$curFile, $curPos]];
                $this->saveState($state);
                continue;
            }
            try {
                $sections = [];
                foreach (array_keys($sizes) as $file) {
                    if (strcmp($file, $st['scanned'][0]) < 0 || strcmp($file, $curFile) > 0) {
                        continue;
                    }
                    $start = $file === $st['scanned'][0] ? (int) $st['scanned'][1] : 4;
                    $end = $file === $curFile ? $curPos : $sizes[$file];
                    if ($end <= $start || !preg_match('/^[A-Za-z0-9_.\-]{1,64}$/', $file)) {
                        continue;
                    }
                    $text = $this->extract("{$dir}/{$file}", $name, $start, $end);
                    if (self::touches($text, $name)) {
                        $sections[] = "-- managehost-binlog {$file} {$start} {$end}\n" . $text;
                    }
                }
                if ($sections !== []) {
                    $this->reportDrops($d, $serverId, implode("\n", $sections));
                    $this->store($d, $serverId, implode("\n", $sections), $st['anchor'], [$curFile, $curPos]);
                    $shipped++;
                    $state[$name] = ['anchor' => [$curFile, $curPos], 'scanned' => [$curFile, $curPos]];
                } else {
                    // Nothing for this database: the next segment still chains from the last one's end.
                    $state[$name]['scanned'] = [$curFile, $curPos];
                }
                $this->saveState($state);
            } catch (KeyNotReady) {
                // The account's key hasn't reached this server yet: try again next round.
            } catch (\Throwable $e) {
                $this->system->log("could not ship the binary log of {$name}: {$e->getMessage()}");
                $errors[] = "{$name}: " . mb_substr($e->getMessage(), 0, 200);
            }
        }
        $this->round($serverId, $errors);
        return $shipped;
    }

    /**
     * Every round leaves a mark, even with nothing to ship, so a timer that has
     * stopped shows on the control server (Alerts).
     * @param list<string> $errors
     */
    private function round(int $serverId, array $errors): void
    {
        try {
            $this->db->update('servers', [
                'binlog_round_at' => gmdate('Y-m-d H:i:s'),
                'binlog_errors' => $errors === [] ? null : mb_substr(implode('; ', $errors), 0, 1000),
            ], 'id = ?', [$serverId]);
        } catch (\PDOException $e) {
            $this->system->log("could not record the binary log round: {$e->getMessage()}");
        }
    }

    /**
     * Tables dropped or emptied: routine in a deploy's window or for apps that change their own
     * tables (a warning), never otherwise (critical). Restores and imports are left out.
     * @param array<string, mixed> $d
     */
    private function reportDrops(array $d, int $serverId, string $text): void
    {
        $found = self::drops($text);
        if ($found === []) {
            return;
        }
        if ($this->db->scalar(
            "SELECT 1 FROM jobs WHERE (site_id = ? OR database_id = ?) AND type IN ('site.restore','database.rewind','database.import','site.restore_test') AND (status = 'running' OR finished_at >= UTC_TIMESTAMP() - INTERVAL 1 HOUR) LIMIT 1",
            [(int) $d['site_id'], (int) $d['id']],
        )) {
            return;
        }
        // Run by someone in the panel's Data tab (they confirmed it was them): a warning that names them.
        $panel = $this->db->first(
            "SELECT r.id, r.user_id FROM db_requests r
              WHERE r.database_id = ? AND r.kind = 'query' AND r.writes = 1 AND r.status IN ('running','done')
                AND r.created_at >= UTC_TIMESTAMP() - INTERVAL 1 HOUR AND r.summary REGEXP '(^|[^A-Za-z_])(DROP|TRUNCATE)[[:space:]]'
              ORDER BY r.id DESC LIMIT 1",
            [(int) $d['id']],
        );
        if ($panel !== null) {
            (new \ManageHost\Security\SecurityEvents($this->db))->record(
                $serverId,
                (int) $d['site_id'],
                'table_dropped',
                'warning',
                "Tables dropped or emptied in {$d['name']} ({$d['domain']})",
                "Run from the panel's Data tab (request #{$panel['id']}, by user #{$panel['user_id']}), who confirmed it was them: see the database's History. "
                    . 'Point-in-time recovery can put the database back as it was before (Databases → Restore to a moment): ' . implode('; ', array_slice($found, 0, 10)),
                'drop:' . $d['name'] . ':' . md5(implode("\n", $found)) . ':' . intdiv(time(), 300),
            );
            return;
        }
        $open = $d['schema_open_until'] !== null && strtotime($d['schema_open_until'] . ' UTC') > time() - 600;
        $routine = $open || $d['schema_changes'] === 'always';
        (new \ManageHost\Security\SecurityEvents($this->db))->record(
            $serverId,
            (int) $d['site_id'],
            'table_dropped',
            $routine ? 'warning' : 'critical',
            "Tables dropped or emptied in {$d['name']} ({$d['domain']})",
            ($routine ? ($open ? 'During a deploy or console window. ' : 'The app may change its own tables. ') : 'Outside any deploy or console window, so not by the app: by someone with administrator access to MySQL. ')
                . 'Point-in-time recovery can put the database back as it was before (Databases → Restore to a moment): ' . implode('; ', array_slice($found, 0, 10)),
            'drop:' . $d['name'] . ':' . md5(implode("\n", $found)) . ':' . intdiv(time(), 300),
        );
    }

    /**
     * DROP TABLE / DROP DATABASE / TRUNCATE statements in mysqlbinlog output (pure; unit-tested).
     * @return list<string>
     */
    public static function drops(string $text): array
    {
        preg_match_all('/^\s*((?:DROP\s+(?:TEMPORARY\s+)?(?:TABLE|DATABASE|SCHEMA)|TRUNCATE)\b[^\n]{0,200})/mi', $text, $m);
        return array_values(array_filter(array_map(static fn ($s) => trim(preg_replace('#/\*.*?\*/#', '', $s) ?? $s), $m[1]), static fn ($s) => !preg_match('/^DROP\s+TEMPORARY/i', $s)));
    }

    /** Start a new chain for one database (after it was rewound: older backups can't chain across that). */
    private function restartChain(string $name): void
    {
        $state = $this->loadState();
        [$file, $pos] = self::status($this->backups->mysql());
        $state[$name] = ['anchor' => [$file, $pos], 'scanned' => [$file, $pos]];
        $this->saveState($state);
    }

    private function extract(string $path, string $name, int $start, int $end): string
    {
        $out = $this->backups->stage('binlog-extract') . '/out.sql';
        try {
            $this->system->run(['mysqlbinlog', "--database={$name}", '--skip-gtids', "--start-position={$start}", "--stop-position={$end}", "--result-file={$out}", $path]);
            return (string) file_get_contents($out);
        } finally {
            @unlink($out);
        }
    }

    /**
     * @param array<string, mixed> $d
     * @param array{string, int} $from
     * @param array{string, int} $to
     */
    private function store(array $d, int $serverId, string $text, array $from, array $to): void
    {
        $encryptor = (new BackupKeys($this->db))->encryptorFor((int) $d['user_id']);
        $id = $this->db->insert('backups', [
            'site_id' => (int) $d['site_id'],
            'scope' => 'database',
            'server_id' => $serverId,
            'kind' => 'binlog',
            'label' => (string) $d['name'],
            'status' => 'running',
            'trigger_type' => 'schedule',
            'encrypted' => 1,
            'key_id' => $encryptor->keyId,
            'started_at' => gmdate('Y-m-d H:i:s'),
            'binlog_from_file' => $from[0],
            'binlog_from_pos' => $from[1],
            'binlog_to_file' => $to[0],
            'binlog_to_pos' => $to[1],
        ]);
        $stage = $this->backups->stage("binlog-{$id}");
        try {
            file_put_contents("{$stage}/segment.sql", $text);
            $encryptor->encryptFile("{$stage}/segment.sql", "{$stage}/segment.mhenc");
            $size = (int) filesize("{$stage}/segment.mhenc");
            $this->store->put($this->db->first('SELECT * FROM backups WHERE id = ?', [$id]) ?? throw new ProvisioningException("Segment {$id} vanished"), "{$stage}/segment.mhenc");
            $this->db->update('backups', ['status' => 'done', 'size_bytes' => $size, 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$id]);
        } catch (\Throwable $e) {
            $this->db->update('backups', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$id]);
            throw $e;
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
    }

    // ------------------------------------------------------------- restoring

    /**
     * Put a database back as it was at $at (a Unix time): the current state is
     * backed up first, and a fresh backup is taken afterwards.
     * @return array{base: int, segments: int, transactions: int}
     */
    public function restore(int $databaseId, int $at): array
    {
        return $this->locked(fn () => $this->restoreLocked($databaseId, $at));
    }

    /** @return array{base: int, segments: int, transactions: int} */
    private function restoreLocked(int $databaseId, int $at): array
    {
        $d = $this->db->first("SELECT d.*, s.user_id AS site_user FROM `databases` d JOIN sites s ON s.id = d.site_id WHERE d.id = ? AND d.status = 'active'", [$databaseId])
            ?? throw new ProvisioningException('Only an active database linked to a site can be restored to a point in time');
        $name = (string) $d['name'];
        $serverId = (int) $d['server_id'];
        if (!Validator::dbIdentifier($name)) {
            throw new ProvisioningException('Database has an invalid stored name');
        }
        if ($at > time()) {
            throw new ProvisioningException('That moment has not happened yet');
        }
        // Everything up to now first, so the chain reaches the moment.
        $this->ship($serverId, $name);
        $this->awaitChecked($name, $serverId);
        // Where shipping stands: the chain must reach it, or changes would be left out without a word.
        $anchor = $this->loadState()[$name]['anchor'] ?? null;
        if (!is_array($anchor)) {
            throw new ProvisioningException("Point-in-time recovery has not started for {$name} yet (it needs the MySQL binary log, and starts with the first backup after it is on)");
        }

        $segments = $this->db->all(
            "SELECT * FROM backups WHERE kind = 'binlog' AND label = ? AND server_id = ? AND verified_at IS NOT NULL ORDER BY binlog_from_file, binlog_from_pos, id",
            [$name, $serverId],
        );
        $bases = $this->db->all(
            "SELECT * FROM backups WHERE kind = 'site' AND site_id = ? AND server_id = ? AND verified_at IS NOT NULL AND finished_at <= ? ORDER BY finished_at DESC, id DESC LIMIT 5",
            [(int) $d['site_id'], $serverId, gmdate('Y-m-d H:i:s', $at)],
        );
        if ($bases === []) {
            throw new ProvisioningException("No backup of {$name} finished before " . gmdate('Y-m-d H:i:s', $at) . ' UTC on this server');
        }

        $stage = $this->backups->stage("pitr-{$databaseId}");
        try {
            [$base, $dump, $chain, $from] = $this->choose($bases, $segments, $name, $stage, [(string) $anchor[0], (int) $anchor[1]]);
            $replay = "{$stage}/replay.sql";
            $out = fopen($replay, 'wb') ?: throw new ProvisioningException('Cannot write the replay file');
            $transactions = 0;
            $used = 0;
            try {
                foreach ($chain as $segment) {
                    $text = $this->segmentText($segment, $stage);
                    [$sql, $count, $stopped] = self::cut($text, $from, $at);
                    fwrite($out, $sql);
                    $transactions += $count;
                    $used++;
                    if ($stopped) {
                        break;
                    }
                }
            } finally {
                fclose($out);
            }

            // The state being replaced is kept, in case this was the wrong moment.
            $this->system->log("backing up {$name} as it is now before rewinding it");
            $this->backups->backupSite((int) $d['site_id'], 'manual', 'database');

            $pdo = $this->backups->mysql();
            $charset = $pdo->query("SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = " . $pdo->quote($name))->fetch(\PDO::FETCH_NUM) ?: ['utf8mb4', 'utf8mb4_0900_ai_ci'];
            if (!preg_match('/^\w+$/', (string) $charset[0]) || !preg_match('/^\w+$/', (string) $charset[1])) {
                $charset = ['utf8mb4', 'utf8mb4_0900_ai_ci'];
            }
            // Grants on the database survive dropping it.
            $pdo->exec("DROP DATABASE IF EXISTS `{$name}`");
            $pdo->exec("CREATE DATABASE `{$name}` CHARACTER SET {$charset[0]} COLLATE {$charset[1]}");
            $this->system->run(['mysql', ...$this->backups->mysqlArgs(), $name], true, $dump);
            $this->system->run(['mysql', ...$this->backups->mysqlArgs(), $name], true, $replay);
            $this->system->log(sprintf('%s is back as it was at %s UTC: backup #%d and %d transaction(s) from %d segment(s)', $name, gmdate('Y-m-d H:i:s', $at), $base['id'], $transactions, $used));
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }

        // Older backups can't chain across the rewind: start again, from a new backup.
        $this->restartChain($name);
        $this->backups->backupSite((int) $d['site_id'], 'manual', 'database');
        return ['base' => (int) $base['id'], 'segments' => $used, 'transactions' => $transactions];
    }

    /**
     * Recovery onto this server, after the server holding the database failed
     * (Recovery): the newest backup taken there, then every binary log segment
     * it shipped after that backup, up to the last one. Nothing is shipped first
     * (that server is gone) and nothing is cut: everything it shipped is replayed.
     * The database (empty, or a half-finished earlier attempt) is replaced, and
     * point-in-time recovery starts a new chain here.
     * @return array{base: int, segments: int, transactions: int, until: ?string}
     */
    public function recoverOnto(int $databaseId, int $fromServerId): array
    {
        return $this->locked(fn () => $this->recoverLocked($databaseId, $fromServerId));
    }

    /** @return array{base: int, segments: int, transactions: int, until: ?string} */
    private function recoverLocked(int $databaseId, int $fromServerId): array
    {
        $d = $this->db->first('SELECT * FROM `databases` WHERE id = ? AND site_id IS NOT NULL', [$databaseId])
            ?? throw new ProvisioningException("Database {$databaseId} is not linked to a site");
        $name = (string) $d['name'];
        if (!Validator::dbIdentifier($name)) {
            throw new ProvisioningException('Database has an invalid stored name');
        }
        $segments = $this->db->all(
            "SELECT * FROM backups WHERE kind = 'binlog' AND label = ? AND server_id = ? AND verified_at IS NOT NULL ORDER BY binlog_from_file, binlog_from_pos, id",
            [$name, $fromServerId],
        );
        $bases = $this->db->all(
            "SELECT * FROM backups WHERE kind = 'site' AND site_id = ? AND server_id = ? AND verified_at IS NOT NULL ORDER BY finished_at DESC, id DESC LIMIT 5",
            [(int) $d['site_id'], $fromServerId],
        );
        if ($bases === []) {
            throw new ProvisioningException("No stored backup of {$name} was taken on the failed server: it can't be recovered automatically");
        }

        $stage = $this->backups->stage("recover-{$databaseId}");
        try {
            [$base, $dump, $chain, $from] = self::pickBase($bases, $segments, $name, $stage, fn (array $b, string $dir) => $this->backups->fetch($b, $dir), $this->system);
            $replay = "{$stage}/replay.sql";
            $out = fopen($replay, 'wb') ?: throw new ProvisioningException('Cannot write the replay file');
            $transactions = 0;
            try {
                foreach ($chain as $segment) {
                    [$sql, $count] = self::cut($this->segmentText($segment, $stage), $from, PHP_INT_MAX);
                    fwrite($out, $sql);
                    $transactions += $count;
                }
            } finally {
                fclose($out);
            }
            $pdo = $this->backups->mysql();
            // Grants on the database survive dropping it.
            $pdo->exec("DROP DATABASE IF EXISTS `{$name}`");
            $pdo->exec("CREATE DATABASE `{$name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci");
            $this->system->run(['mysql', ...$this->backups->mysqlArgs(), $name], true, $dump);
            if ($chain !== []) {
                $this->system->run(['mysql', ...$this->backups->mysqlArgs(), $name], true, $replay);
            }
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
        $until = $chain !== [] ? (string) end($chain)['finished_at'] : (string) $base['finished_at'];
        $this->system->log(sprintf('%s recovered from backup #%d and %d transaction(s) in %d binary log segment(s): as it was at %s UTC', $name, $base['id'], $transactions, count($chain), $until));
        try {
            $this->restartChain($name);
        } catch (\Throwable $e) {
            $this->system->log("point-in-time recovery starts again with the next backup here ({$e->getMessage()})");
        }
        return ['base' => (int) $base['id'], 'segments' => count($chain), 'transactions' => $transactions, 'until' => $until];
    }

    /**
     * Recovery: the newest backup with a dump of $name, and the segments that
     * continue from it without a gap (none when its binary log position is
     * unknown, or the first one is missing: then the backup alone).
     * @param list<array<string, mixed>> $bases newest first
     * @param list<array<string, mixed>> $segments ordered by from-position
     * @param callable(array<string, mixed>, string): string $fetch downloads a backup into a folder, returns the tar
     * @return array{array<string, mixed>, string, list<array<string, mixed>>, array{string, int}}
     */
    public static function pickBase(array $bases, array $segments, string $name, string $stage, callable $fetch, System $system): array
    {
        foreach ($bases as $base) {
            $dir = "{$stage}/base-{$base['id']}";
            $system->ensureDir($dir, 0700, 'root', 'root');
            $tar = $fetch($base, $dir);
            $system->run(['tar', '-xf', $tar, '-C', $dir, '--no-same-owner', './manifest.json', "./db-{$name}.sql.gz"], false);
            @unlink($tar);
            if (!is_file("{$dir}/db-{$name}.sql.gz")) {
                continue;
            }
            $manifest = json_decode((string) @file_get_contents("{$dir}/manifest.json"), true);
            $at = is_array($manifest) ? ($manifest['binlog'][$name] ?? null) : null;
            $from = is_array($at) && count($at) === 2 ? [(string) $at[0], (int) $at[1]] : ['', 0];
            $chain = $from[0] !== '' ? (self::chain($segments, $from) ?? []) : [];
            $system->run(['gzip', '-d', "{$dir}/db-{$name}.sql.gz"]);
            return [$base, "{$dir}/db-{$name}.sql", $chain, $from];
        }
        throw new ProvisioningException("None of the failed server's last backups holds {$name}");
    }

    /**
     * The newest backup whose dump the segments continue from.
     * @param list<array<string, mixed>> $bases
     * @param list<array<string, mixed>> $segments
     * @param array{string, int} $anchor where the next segment will start
     * @return array{array<string, mixed>, string, list<array<string, mixed>>, array{string, int}}
     */
    private function choose(array $bases, array $segments, string $name, string $stage, array $anchor): array
    {
        $reason = 'none of its backups recorded a binary log position';
        foreach ($bases as $base) {
            $dir = "{$stage}/base-{$base['id']}";
            $this->system->ensureDir($dir, 0700, 'root', 'root');
            $tar = $this->backups->fetch($base, $dir);
            $this->system->run(['tar', '-xf', $tar, '-C', $dir, '--no-same-owner', './manifest.json', "./db-{$name}.sql.gz"], false);
            @unlink($tar);
            $manifest = json_decode((string) @file_get_contents("{$dir}/manifest.json"), true);
            $at = is_array($manifest) ? ($manifest['binlog'][$name] ?? null) : null;
            if (!is_array($at) || count($at) !== 2 || !is_file("{$dir}/db-{$name}.sql.gz")) {
                continue;
            }
            $from = [(string) $at[0], (int) $at[1]];
            $chain = self::chain($segments, $from);
            $end = $chain ? [(string) end($chain)['binlog_to_file'], (int) end($chain)['binlog_to_pos']] : $from;
            if ($chain === null || self::compare($end, $anchor) < 0) {
                $reason = 'the binary log was not shipped continuously since its backups';
                continue;
            }
            $this->system->run(['gzip', '-d', "{$dir}/db-{$name}.sql.gz"]);
            return [$base, "{$dir}/db-{$name}.sql", $chain, $from];
        }
        throw new ProvisioningException("Cannot restore {$name} to that moment: {$reason}");
    }

    private function segmentText(array $segment, string $stage): string
    {
        $dir = "{$stage}/segment-{$segment['id']}";
        $this->system->ensureDir($dir, 0700, 'root', 'root');
        $file = $this->backups->fetch($segment, $dir);
        $text = (string) file_get_contents($file);
        $this->system->run(['rm', '-rf', '--one-file-system', $dir], false);
        return $text;
    }

    /** Wait (a little) for the control server to check segments this server just stored. */
    private function awaitChecked(string $name, int $serverId): void
    {
        $deadline = time() + 120;
        while ($this->db->scalar("SELECT 1 FROM backups WHERE kind = 'binlog' AND label = ? AND server_id = ? AND status = 'done' AND verified_at IS NULL LIMIT 1", [$name, $serverId]) && time() < $deadline) {
            ($this->wait)();
        }
    }

    // ------------------------------------------------------------- pure helpers (unit-tested)

    /**
     * The segments that continue from a position without a gap, oldest first;
     * null when there is a gap (shipping started or restarted after it).
     * @param list<array<string, mixed>> $segments ordered by from-position
     * @param array{string, int} $from
     * @return list<array<string, mixed>>|null
     */
    public static function chain(array $segments, array $from): ?array
    {
        $chain = [];
        $reached = null;
        foreach ($segments as $s) {
            $sFrom = [(string) $s['binlog_from_file'], (int) $s['binlog_from_pos']];
            $sTo = [(string) $s['binlog_to_file'], (int) $s['binlog_to_pos']];
            if (self::compare($sTo, $from) <= 0) {
                continue; // wholly before the dump
            }
            if ($reached === null) {
                if (self::compare($sFrom, $from) > 0) {
                    return null; // the first segment after the dump starts later: changes are missing
                }
            } elseif (self::compare($sFrom, $reached) !== 0) {
                if (self::compare($sTo, $reached) <= 0) {
                    continue; // already covered
                }
                break; // a gap: replay what is continuous
            }
            $chain[] = $s;
            $reached = $sTo;
        }
        return $chain;
    }

    /** @param array{string, int} $a @param array{string, int} $b */
    public static function compare(array $a, array $b): int
    {
        return strcmp($a[0], $b[0]) <=> 0 ?: $a[1] <=> $b[1];
    }

    /** Does mysqlbinlog's output hold a change to this database? */
    public static function touches(string $text, string $name): bool
    {
        $q = preg_quote($name, '/');
        return (bool) preg_match("/Table_map: `{$q}`\\./", $text) || (bool) preg_match("/^use `{$q}`/m", $text);
    }

    /**
     * Cut a segment's text to what follows position $from and starts before $at.
     * @param array{string, int} $from
     * @return array{string, int, bool} SQL to replay, transactions kept, whether $at was reached
     */
    public static function cut(string $text, array $from, int $at): array
    {
        $out = '';
        $count = 0;
        $parts = preg_split('/^-- managehost-binlog ([A-Za-z0-9_.\-]+) (\d+) (\d+)\n/m', $text, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [];
        for ($i = 1; $i + 3 <= count($parts); $i += 4) {
            $file = $parts[$i];
            $section = $parts[$i + 3];
            $cmp = strcmp($file, $from[0]);
            if ($cmp < 0) {
                continue;
            }
            [$sql, $kept, $stopped] = self::cutSection($section, $cmp === 0 ? $from[1] : 0, $at);
            $out .= $sql;
            $count += $kept;
            if ($stopped) {
                return [$out, $count, true];
            }
        }
        return [$out, $count, false];
    }

    /** @return array{string, int, bool} */
    private static function cutSection(string $section, int $minPos, int $at): array
    {
        $footerAt = strrpos($section, "\nDELIMITER ;\n");
        $footer = $footerAt === false ? "DELIMITER ;\n" : substr($section, $footerAt + 1);
        $body = $footerAt === false ? $section : substr($section, 0, $footerAt + 1);
        $blocks = preg_split('/^(?=# at \d+\n)/m', $body) ?: [];
        $out = array_shift($blocks) ?? '';
        $count = 0;
        $inTxn = false;
        $stopped = false;
        foreach ($blocks as $block) {
            $pos = preg_match('/^# at (\d+)/', $block, $m) ? (int) $m[1] : 0;
            if ($pos === 4 || str_contains($block, "\tStart: binlog")) {
                $out .= $block; // the format description: needed to read the rest
                continue;
            }
            if ($pos < $minPos) {
                continue;
            }
            $begins = (bool) preg_match('/^BEGIN$/m', $block);
            $query = str_contains($block, "\tQuery\t");
            if (($begins || ($query && !$inTxn)) && preg_match('/SET TIMESTAMP=(\d+)/', $block, $t) && (int) $t[1] >= $at) {
                $stopped = true;
                break;
            }
            if ($begins) {
                $inTxn = true;
                $count++;
            } elseif ($query && !$inTxn) {
                $count++;
            }
            if (preg_match('/^COMMIT\/\*!\*\/;$/m', $block)) {
                $inTxn = false;
            }
            $out .= $block;
        }
        return [$out . $footer, $count, $stopped];
    }

    // ------------------------------------------------------------- internals

    /** @return array{string, int} */
    private static function status(\PDO $pdo): array
    {
        try {
            $row = $pdo->query('SHOW BINARY LOG STATUS')->fetch(\PDO::FETCH_NUM);
        } catch (\PDOException) {
            $row = $pdo->query('SHOW MASTER STATUS')->fetch(\PDO::FETCH_NUM);
        }
        if (!$row) {
            throw new ProvisioningException('The binary log is off');
        }
        return [(string) $row[0], (int) $row[1]];
    }

    private function clustered(int $serverId): bool
    {
        try {
            return $this->db->scalar('SELECT db_cluster_id FROM servers WHERE id = ?', [$serverId]) !== null;
        } catch (\Throwable) {
            return false;
        }
    }

    private function statePath(): string
    {
        return $this->stateFile ?? Paths::backups() . '/binlog-state.json';
    }

    /** @return array<string, array{anchor: array{string, int}, scanned: array{string, int}}> */
    private function loadState(): array
    {
        $state = json_decode((string) @file_get_contents($this->statePath()), true);
        return is_array($state) ? $state : [];
    }

    /** @param array<string, mixed> $state */
    private function saveState(array $state): void
    {
        $this->system->ensureDir(dirname($this->statePath()), 0700, 'root', 'root');
        $tmp = $this->statePath() . '.tmp';
        file_put_contents($tmp, json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        chmod($tmp, 0600);
        rename($tmp, $this->statePath());
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('backups.enabled', false) && (bool) Config::get('backups.point_in_time', true);
    }
}
