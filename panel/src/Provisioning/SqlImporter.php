<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\ImportService;
use PDO;

/**
 * Imports an uploaded SQL file into one database, on the server that holds it.
 *
 * - Streams: the file is read in 1 MiB blocks, gunzipped on the fly if it is
 *   gzip (by its first bytes, whatever its name), split into lines and piped
 *   to the `mysql` client. Memory stays flat however big the file is, and
 *   progress (bytes of the file read) is reported every few seconds.
 * - Least privilege: it runs as a temporary MySQL user that can only touch
 *   this database, so a dump can't reach any other customer's data. Lines
 *   that would switch or create databases (`USE`, `CREATE/DROP DATABASE`),
 *   change replication (`SQL_LOG_BIN`, `GTID_PURGED`, which would break a
 *   standby) or name another definer are dropped or stripped first.
 * - Afterwards, views, triggers, routines and events it created are given
 *   to the database's own user, and the temporary user is dropped.
 * - Stops at the first SQL error and reports it with its line number; the
 *   data imported up to then stays (tick "empty the database first" to retry
 *   cleanly).
 */
final class SqlImporter
{
    private const BLOCK = 1024 * 1024;

    /** Statements removed whole: they would act outside the target database or on replication. */
    private const SKIP = '/^\s*(?:USE\s|CREATE\s+DATABASE\b|CREATE\s+SCHEMA\b|DROP\s+DATABASE\b|DROP\s+SCHEMA\b|SET\s+@@(?:SESSION\.|GLOBAL\.)?SQL_LOG_BIN\b|SET\s+@@(?:GLOBAL\.)?GTID_PURGED\b)/i';
    private const DEFINER = '/DEFINER\s*=\s*(?:`[^`]*`|\'[^\']*\'|"[^"]*"|[A-Za-z0-9_.$-]+)\s*@\s*(?:`[^`]*`|\'[^\']*\'|"[^"]*"|[A-Za-z0-9_.%$-]+)/i';

    private bool $skipping = false;
    private int $lastReport = 0;

    public function __construct(
        private readonly Database $db,
        private readonly PDO $mysql,
        private readonly System $system,
        private readonly int $serverId,
    ) {
    }

    public function run(int $importId, ?string $sealedToken): void
    {
        $import = $this->db->first('SELECT * FROM db_imports WHERE id = ? AND server_id = ?', [$importId, $this->serverId]) ?? throw new ProvisioningException("No import #{$importId} for this server");
        if ($import['status'] === 'cancelled') {
            $this->system->log('cancelled before it started');
            return;
        }
        $database = $this->db->first('SELECT * FROM `databases` WHERE id = ?', [$import['database_id']]) ?? throw new ProvisioningException('The database is gone');
        $name = (string) $database['name'];
        if (!preg_match('/^[A-Za-z0-9_]{1,64}$/', $name) || !preg_match('/^[A-Za-z0-9_]{1,32}$/', (string) $database['db_user'])) {
            throw new ProvisioningException('Invalid database or user name');
        }
        $local = null;
        $user = 'mh_imp_' . $importId;
        try {
            [$path, $local] = $this->fetch($import, $sealedToken);
            $this->mark($importId, ['status' => 'importing', 'started_at' => gmdate('Y-m-d H:i:s'), 'processed_bytes' => 0]);
            if ((int) $import['drop_existing']) {
                $this->emptyDatabase($name);
            }
            $password = bin2hex(random_bytes(16));
            $this->mysql->exec("DROP USER IF EXISTS '{$user}'@'localhost'");
            $this->mysql->exec("CREATE USER '{$user}'@'localhost' IDENTIFIED BY " . $this->mysql->quote($password));
            $this->mysql->exec("GRANT ALL PRIVILEGES ON `{$name}`.* TO '{$user}'@'localhost'");
            // Functions in a dump need this while binary logging is on (replication); restored afterwards.
            $trust = (int) $this->mysql->query('SELECT @@GLOBAL.log_bin_trust_function_creators')->fetchColumn();
            $this->mysql->exec('SET GLOBAL log_bin_trust_function_creators = 1');
            try {
                [$statements, $bytes] = $this->pipe($importId, $path, $name, $user, $password);
            } finally {
                $this->mysql->exec('SET GLOBAL log_bin_trust_function_creators = ' . $trust);
            }
            $this->rehome($name, $user, (string) $database['db_user']);
            $this->mark($importId, ['status' => 'done', 'processed_bytes' => $bytes, 'statements' => $statements, 'finished_at' => gmdate('Y-m-d H:i:s')]);
            $this->system->log("imported {$import['filename']} into {$name}: about {$statements} statements, " . ImportService::human((int) $import['size_bytes']));
        } catch (\Throwable $e) {
            $this->mark($importId, ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 2000), 'finished_at' => gmdate('Y-m-d H:i:s')]);
            throw $e;
        } finally {
            try {
                $this->mysql->exec("DROP USER IF EXISTS '{$user}'@'localhost'");
            } catch (\Throwable) {
            }
            if ($local !== null) {
                @unlink($local);
            }
        }
    }

    /**
     * The file to read: the upload itself on the control server, otherwise a
     * copy downloaded from the panel. @return array{0: string, 1: ?string} path, temp copy to delete
     */
    private function fetch(array $import, ?string $sealedToken): array
    {
        $upload = ImportService::path((int) $import['id']);
        if ($sealedToken === null) {
            clearstatcache(true, $upload);
            if (!is_file($upload) || filesize($upload) !== (int) $import['size_bytes']) {
                throw new ProvisioningException('The uploaded file is missing or incomplete on this server');
            }
            return [$upload, null];
        }
        $dir = rtrim((string) Config::get('paths.import_staging', '/var/lib/managehost-agent/imports'), '/');
        $this->system->ensureDir($dir, 0700, 'root', 'root');
        $free = @disk_free_space($dir);
        if ($free !== false && $free < (int) $import['size_bytes'] + 512 * 1024 ** 2) {
            throw new ProvisioningException('Not enough free disk on this server to download the file (' . ImportService::human((int) $free) . ' free)');
        }
        $this->mark((int) $import['id'], ['status' => 'downloading']);
        $token = Sealer::fromNode($sealedToken);
        $url = 'https://' . Config::get('app.panel_domain') . "/imports/{$import['id']}/download?token={$token}";
        $local = "{$dir}/{$import['id']}.sql";
        @unlink($local);
        $size = (int) $import['size_bytes'];
        for ($attempt = 1; $attempt <= 5; $attempt++) {
            clearstatcache(true, $local);
            $have = is_file($local) ? (int) filesize($local) : 0;
            if ($have >= $size) {
                break;
            }
            $fh = fopen($local, 'ab');
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_FILE => $fh, CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4, CURLOPT_CONNECTTIMEOUT => 20,
                CURLOPT_LOW_SPEED_LIMIT => 1024, CURLOPT_LOW_SPEED_TIME => 120, CURLOPT_FAILONERROR => true,
                CURLOPT_HTTPHEADER => ['User-Agent: ManageHost agent'] + ($have > 0 ? [1 => "Range: bytes={$have}-"] : []),
            ]);
            $ok = curl_exec($ch);
            $err = curl_error($ch);
            curl_close($ch);
            fclose($fh);
            if (!$ok) {
                $this->system->log("download attempt {$attempt}: {$err}");
                sleep(min(30, 5 * $attempt));
            }
        }
        clearstatcache(true, $local);
        if (!is_file($local) || filesize($local) !== $size) {
            @unlink($local);
            throw new ProvisioningException('Could not download the uploaded file from the panel');
        }
        chmod($local, 0600);
        return [$local, $local];
    }

    /** @return array{0: int, 1: int} statements (approximately), bytes read */
    private function pipe(int $importId, string $path, string $database, string $user, string $password): array
    {
        $cnf = tempnam(sys_get_temp_dir(), 'mhimp');
        chmod($cnf, 0600);
        $socket = (string) Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock');
        file_put_contents($cnf, "[client]\nuser={$user}\npassword={$password}\nsocket={$socket}\n");
        $errFile = tempnam(sys_get_temp_dir(), 'mhimperr');
        $proc = proc_open(
            ['mysql', "--defaults-extra-file={$cnf}", '--default-character-set=utf8mb4', '--max-allowed-packet=1073741824', '--database=' . $database],
            [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', $errFile, 'w']],
            $pipes,
        );
        if (!is_resource($proc)) {
            @unlink($cnf);
            throw new ProvisioningException('Could not start the mysql client');
        }
        $in = $pipes[0];
        $statements = 0;
        $bytes = 0;
        $broken = false;
        try {
            foreach ($this->lines($path, $bytes) as $line) {
                $out = $this->filter($line);
                if ($out === null) {
                    continue;
                }
                if (str_ends_with(rtrim($out), ';')) {
                    $statements++;
                }
                if (@fwrite($in, $out) === false) {
                    $broken = true; // mysql stopped: its error says why
                    break;
                }
                if (time() - $this->lastReport >= 3) {
                    $this->lastReport = time();
                    $this->mark($importId, ['processed_bytes' => $bytes, 'statements' => $statements]);
                }
            }
        } finally {
            @fclose($in);
            $code = proc_close($proc);
            @unlink($cnf);
        }
        $err = trim((string) @file_get_contents($errFile));
        @unlink($errFile);
        $err = trim((string) preg_replace('/^mysql: \[Warning\].*$/m', '', $err));
        if ($code !== 0 || $broken) {
            throw new ProvisioningException('The import stopped: ' . ($err !== '' ? $err : "mysql exited with code {$code}"));
        }
        return [$statements, $bytes];
    }

    /**
     * Lines of the file, gunzipping gzip on the fly (several gzip members too).
     * $read is the number of bytes of the FILE consumed so far (for progress).
     * @return \Generator<string>
     */
    public function lines(string $path, int &$read): \Generator
    {
        $fh = fopen($path, 'rb');
        if ($fh === false) {
            throw new ProvisioningException('Cannot open the uploaded file');
        }
        $gzip = fread($fh, 2) === "\x1f\x8b";
        rewind($fh);
        $inflate = $gzip ? inflate_init(ZLIB_ENCODING_GZIP) : null;
        $member = false; // inside a gzip member that hasn't ended yet
        $buffer = '';
        try {
            while (!feof($fh)) {
                $raw = fread($fh, self::BLOCK);
                if ($raw === false || $raw === '') {
                    break;
                }
                $read += strlen($raw);
                if ($inflate !== null) {
                    $text = '';
                    while ($raw !== '') {
                        $member = true;
                        $part = @inflate_add($inflate, $raw, ZLIB_SYNC_FLUSH);
                        if ($part === false) {
                            throw new ProvisioningException('The file is not valid gzip (corrupt or truncated)');
                        }
                        $text .= $part;
                        if (inflate_get_status($inflate) === ZLIB_STREAM_END) {
                            // Another gzip member may follow in the same file.
                            $used = inflate_get_read_len($inflate);
                            $raw = substr($raw, $used);
                            $inflate = inflate_init(ZLIB_ENCODING_GZIP);
                            $member = false;
                            if (ltrim($raw, "\0") === '') {
                                $raw = ''; // padding after the last member
                            }
                            continue;
                        }
                        $raw = '';
                    }
                } else {
                    $text = $raw;
                }
                $buffer .= $text;
                $start = 0;
                while (($nl = strpos($buffer, "\n", $start)) !== false) {
                    yield substr($buffer, $start, $nl - $start + 1);
                    $start = $nl + 1;
                }
                $buffer = substr($buffer, $start);
            }
            if ($member) {
                throw new ProvisioningException('The gzip file ends early (truncated or corrupt): nothing after the break was imported');
            }
            if ($buffer !== '') {
                yield $buffer . "\n";
            }
        } finally {
            fclose($fh);
        }
    }

    /** One line of the dump as it should reach mysql, or null to drop it. */
    public function filter(string $line): ?string
    {
        if ($this->skipping) {
            if (str_ends_with(rtrim($line), ';')) {
                $this->skipping = false;
            }
            return null;
        }
        $bare = (string) preg_replace('#^/\*!\d{5}\s*#', '', ltrim($line)); // versioned comments: /*!40000 USE ... */
        if (preg_match(self::SKIP, $line) || preg_match(self::SKIP, $bare)) {
            if (!str_ends_with(rtrim($line), ';') && !str_ends_with(rtrim($line), '*/')) {
                $this->skipping = true; // e.g. a long GTID_PURGED list over several lines
            }
            return null;
        }
        if (stripos($line, 'DEFINER') !== false) {
            $line = (string) preg_replace(self::DEFINER, '', $line);
        }
        return $line;
    }

    /** Drop tables, views, routines and events (the "empty the database first" option). */
    private function emptyDatabase(string $name): void
    {
        $q = fn (string $sql, array $args = []) => (function () use ($sql, $args) {
            $st = $this->mysql->prepare($sql);
            $st->execute($args);
            return $st->fetchAll(PDO::FETCH_ASSOC);
        })();
        $this->mysql->exec('SET FOREIGN_KEY_CHECKS = 0');
        try {
            foreach ($q("SELECT TABLE_NAME AS n, TABLE_TYPE AS t FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?", [$name]) as $t) {
                $this->mysql->exec(($t['t'] === 'VIEW' ? 'DROP VIEW IF EXISTS' : 'DROP TABLE IF EXISTS') . " `{$name}`.`" . str_replace('`', '``', $t['n']) . '`');
            }
            foreach ($q('SELECT ROUTINE_NAME AS n, ROUTINE_TYPE AS t FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ?', [$name]) as $r) {
                $this->mysql->exec("DROP {$r['t']} IF EXISTS `{$name}`.`" . str_replace('`', '``', $r['n']) . '`');
            }
            foreach ($q('SELECT EVENT_NAME AS n FROM information_schema.EVENTS WHERE EVENT_SCHEMA = ?', [$name]) as $e) {
                $this->mysql->exec("DROP EVENT IF EXISTS `{$name}`.`" . str_replace('`', '``', $e['n']) . '`');
            }
        } finally {
            $this->mysql->exec('SET FOREIGN_KEY_CHECKS = 1');
        }
        $this->system->log("emptied {$name} before importing");
    }

    /** Give what the import created to the database's own user (the temporary one is about to go). */
    private function rehome(string $name, string $tmpUser, string $owner): void
    {
        $from = "`{$tmpUser}`@`localhost`";
        $to = "`{$owner}`@`localhost`";
        $fromPlain = "{$tmpUser}@localhost";
        $rows = function (string $sql, array $args = []): array {
            $st = $this->mysql->prepare($sql);
            $st->execute($args);
            return $st->fetchAll(PDO::FETCH_ASSOC);
        };
        $id = static fn (string $n) => '`' . str_replace('`', '``', $n) . '`';
        $moved = 0;
        $mode = (string) $this->mysql->query('SELECT @@SESSION.sql_mode')->fetchColumn();
        try {
            $this->rehomeAll($name, $from, $to, $fromPlain, $rows, $id, $moved);
        } finally {
            $this->mysql->exec('SET SESSION sql_mode = ' . $this->mysql->quote($mode)); // the worker's connection is shared
        }
        if ($moved > 0) {
            $this->system->log("{$moved} view(s), trigger(s), routine(s) or event(s) now belong to {$owner}");
        }
    }

    private function rehomeAll(string $name, string $from, string $to, string $fromPlain, \Closure $rows, \Closure $id, int &$moved): void
    {
        foreach ($rows('SELECT TABLE_NAME, VIEW_DEFINITION, SECURITY_TYPE, CHECK_OPTION FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ? AND DEFINER = ?', [$name, $fromPlain]) as $v) {
            $check = $v['CHECK_OPTION'] !== 'NONE' ? " WITH {$v['CHECK_OPTION']} CHECK OPTION" : '';
            $this->mysql->exec("ALTER DEFINER = {$to} SQL SECURITY {$v['SECURITY_TYPE']} VIEW {$id($name)}.{$id($v['TABLE_NAME'])} AS {$v['VIEW_DEFINITION']}{$check}");
            $moved++;
        }
        $recreate = function (string $kind, string $object, string $column) use ($name, $id, $from, $to, &$moved): void {
            $row = $this->mysql->query("SHOW CREATE {$kind} {$id($name)}.{$id($object)}")->fetch(PDO::FETCH_ASSOC);
            $sql = (string) ($row[$column] ?? '');
            if ($sql === '' || !str_contains($sql, "DEFINER={$from}")) {
                return;
            }
            $mode = (string) ($row['sql_mode'] ?? '');
            $this->mysql->exec("USE {$id($name)}");
            $this->mysql->exec('SET SESSION sql_mode = ' . $this->mysql->quote($mode));
            $this->mysql->exec("DROP {$kind} IF EXISTS {$id($name)}.{$id($object)}");
            $this->mysql->exec(str_replace("DEFINER={$from}", "DEFINER={$to}", $sql));
            $moved++;
        };
        foreach ($rows('SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = ? AND DEFINER = ?', [$name, $fromPlain]) as $t) {
            $recreate('TRIGGER', $t['TRIGGER_NAME'], 'SQL Original Statement');
        }
        foreach ($rows('SELECT ROUTINE_NAME, ROUTINE_TYPE FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ? AND DEFINER = ?', [$name, $fromPlain]) as $r) {
            $recreate($r['ROUTINE_TYPE'], $r['ROUTINE_NAME'], $r['ROUTINE_TYPE'] === 'FUNCTION' ? 'Create Function' : 'Create Procedure');
        }
        foreach ($rows('SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA = ? AND DEFINER = ?', [$name, $fromPlain]) as $e) {
            $recreate('EVENT', $e['EVENT_NAME'], 'Create Event');
        }
    }

    /** @param array<string, mixed> $fields */
    private function mark(int $importId, array $fields): void
    {
        $this->db->update('db_imports', $fields + ['updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$importId]);
    }
}
