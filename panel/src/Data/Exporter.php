<?php
declare(strict_types=1);

namespace ManageHost\Data;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use PDO;

/**
 * Makes an export on the server that holds the database (job database.export):
 *  - .sql.gz of the database or one table: mysqldump in one consistent
 *    snapshot (--single-transaction), with routines, triggers and events for
 *    a whole database, gzipped as it's written;
 *  - CSV of a table or a read query: run as the database's read-only account,
 *    streamed row by row with no time limit.
 * The file then goes to the control server (Exports::receive), or straight
 * into place when this is the control server.
 */
final class Exporter
{
    public function __construct(
        private readonly Database $db,
        private readonly PDO $root,
        private readonly System $system,
        private readonly int $serverId,
        private readonly bool $control,
    ) {
    }

    public function run(int $exportId, ?string $sealedToken): void
    {
        $export = $this->db->first('SELECT * FROM db_exports WHERE id = ? AND server_id = ?', [$exportId, $this->serverId]) ?? throw new ProvisioningException("No export #{$exportId} for this server");
        if ($export['status'] !== 'queued') {
            $this->system->log("export #{$exportId} is {$export['status']}: nothing to do");
            return;
        }
        $database = $this->db->first('SELECT id, name, server_id, status FROM `databases` WHERE id = ?', [$export['database_id']]) ?? throw new ProvisioningException('The database is gone');
        if (!preg_match('/^[A-Za-z0-9_]{1,64}$/D', (string) $database['name'])) {
            throw new ProvisioningException('Invalid database name');
        }
        $this->mark($exportId, ['status' => 'running']);
        $dir = rtrim((string) Config::get('paths.export_staging', '/var/lib/managehost-agent/exports'), '/');
        $this->system->ensureDir($dir, 0700, 'root', 'root');
        $file = "{$dir}/{$exportId}";
        @unlink($file);
        try {
            $size = $this->databaseBytes((string) $database['name']);
            $free = @disk_free_space($dir);
            if ($free !== false && $free < $size + 512 * 1048576) {
                throw new ProvisioningException('Not enough free disk on this server for the export (' . \ManageHost\Services\ImportService::human((int) $free) . ' free)');
            }
            $rows = null;
            if ($export['format'] === 'sql') {
                $this->dump((string) $database['name'], $export['scope'] === 'table' ? $this->tableName((string) $database['name'], (string) $export['table_name']) : null, $file);
            } else {
                $sql = $export['scope'] === 'table'
                    ? 'SELECT * FROM ' . Browser::ident($this->tableName((string) $database['name'], (string) $export['table_name']))
                    : Browser::single((string) $export['query']);
                if (!Browser::isRead($sql)) {
                    throw new ProvisioningException('Only a query that reads can be exported.');
                }
                $rows = $this->csv(new Browser($this->root, $database), $sql, $file);
            }
            clearstatcache(true, $file);
            $bytes = (int) filesize($file);
            $this->mark($exportId, ['size_bytes' => $bytes, 'rows_written' => $rows]);
            $this->system->log(sprintf('made %s: %s%s', $export['filename'], \ManageHost\Services\ImportService::human($bytes), $rows !== null ? ", {$rows} rows" : ''));
            if ($sealedToken === null) {
                if (!$this->control) {
                    throw new ProvisioningException('No token to send the export with');
                }
                (new Exports($this->db))->ready($exportId, $file);
            } else {
                $this->send($exportId, Sealer::fromNode($sealedToken), $file, $bytes);
            }
            $this->system->log('ready to download from the panel');
        } catch (\Throwable $e) {
            $this->mark($exportId, ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 2000), 'finished_at' => gmdate('Y-m-d H:i:s')]);
            throw $e;
        } finally {
            @unlink($file);
        }
    }

    private function dump(string $name, ?string $table, string $file): void
    {
        $args = ['mysqldump'];
        $password = (string) Config::get('provisioner.mysql_password', '');
        $cnf = null;
        if ($password !== '') {
            $cnf = tempnam(sys_get_temp_dir(), 'mhexp');
            chmod($cnf, 0600);
            file_put_contents($cnf, "[client]\npassword=\"" . addcslashes($password, "\"\\") . "\"\n");
            $args[] = "--defaults-extra-file={$cnf}";
        }
        array_push(
            $args,
            '--socket=' . Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock'),
            '--user=' . Config::get('provisioner.mysql_user', 'root'),
            '--single-transaction', '--quick', '--hex-blob', '--no-tablespaces', '--set-gtid-purged=OFF',
            '--default-character-set=utf8mb4', '--skip-comments', '--triggers',
        );
        if ($table === null) {
            array_push($args, '--routines', '--events');
        }
        $args[] = $name;
        if ($table !== null) {
            $args[] = $table;
        }
        $err = tempnam(sys_get_temp_dir(), 'mhexperr');
        $proc = proc_open($args, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $err, 'w']], $pipes);
        if (!is_resource($proc)) {
            throw new ProvisioningException('Could not start mysqldump');
        }
        $out = fopen($file, 'wb');
        $gz = deflate_init(ZLIB_ENCODING_GZIP, ['level' => 6]);
        try {
            while (!feof($pipes[1])) {
                $chunk = fread($pipes[1], 1048576);
                if ($chunk === false) {
                    break;
                }
                if ($chunk !== '') {
                    fwrite($out, deflate_add($gz, $chunk, ZLIB_NO_FLUSH));
                }
            }
            fwrite($out, deflate_add($gz, '', ZLIB_FINISH));
        } finally {
            fclose($pipes[1]);
            fclose($out);
            $code = proc_close($proc);
            if ($cnf !== null) {
                @unlink($cnf);
            }
        }
        $message = trim((string) @file_get_contents($err));
        @unlink($err);
        if ($code !== 0) {
            throw new ProvisioningException('mysqldump failed: ' . mb_substr($message, 0, 1000));
        }
    }

    /** @return int rows written */
    private function csv(Browser $browser, string $sql, string $file): int
    {
        $link = $browser->link(false);
        $link->query('SET SESSION max_execution_time = 0');
        $out = fopen($file, 'wb');
        $rows = 0;
        try {
            if (!$link->real_query($sql)) {
                throw new ProvisioningException($link->error);
            }
            $res = $link->use_result();
            if (!$res instanceof \mysqli_result) {
                throw new ProvisioningException('That statement returns no rows.');
            }
            fwrite($out, "\xEF\xBB\xBF"); // so spreadsheet apps read it as UTF-8
            fputcsv($out, array_map(static fn ($f) => (string) $f->name, $res->fetch_fields() ?: []), ',', '"', '');
            while (($row = $res->fetch_row()) !== null) {
                fputcsv($out, array_map(static fn ($v) => $v === null ? '' : (string) $v, $row), ',', '"', '');
                $rows++;
            }
            $res->free();
        } catch (\mysqli_sql_exception $e) {
            throw new ProvisioningException($e->getMessage());
        } finally {
            fclose($out);
            Browser::closeAll();
        }
        return $rows;
    }

    /** Send the file to the control server in pieces, carrying on where it stopped. */
    private function send(int $id, string $token, string $file, int $size): void
    {
        $base = 'https://' . Config::get('app.panel_domain') . "/exports/{$id}/upload?token={$token}";
        $fh = fopen($file, 'rb');
        $offset = 0;
        $failures = 0;
        try {
            while ($offset < $size || $size === 0) {
                fseek($fh, $offset);
                $piece = (string) fread($fh, Exports::CHUNK);
                $ch = curl_init("{$base}&offset={$offset}");
                curl_setopt_array($ch, [
                    CURLOPT_POST => true, CURLOPT_POSTFIELDS => $piece, CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4, CURLOPT_CONNECTTIMEOUT => 20, CURLOPT_TIMEOUT => 300,
                    CURLOPT_HTTPHEADER => ['Content-Type: application/octet-stream', 'Accept: application/json', 'User-Agent: ManageHost agent'],
                ]);
                $body = curl_exec($ch);
                $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
                $error = curl_error($ch);
                curl_close($ch);
                $answer = is_string($body) ? json_decode($body, true) : null;
                if ($code === 200 && is_array($answer) && isset($answer['received'])) {
                    $offset = (int) $answer['received'];
                    $failures = 0;
                    if ($size === 0) {
                        break;
                    }
                    continue;
                }
                if (++$failures >= 6 || in_array($code, [403, 404, 409], true)) {
                    throw new ProvisioningException("Could not send the export to the panel (HTTP {$code}" . ($error !== '' ? ", {$error}" : '') . ')');
                }
                $this->system->log("sending: attempt {$failures} failed (HTTP {$code}" . ($error !== '' ? ", {$error}" : '') . '), retrying');
                sleep(min(30, 5 * $failures));
            }
        } finally {
            fclose($fh);
        }
    }

    private function tableName(string $schema, string $table): string
    {
        $stmt = $this->root->prepare('SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?');
        $stmt->execute([$schema, $table]);
        $name = $stmt->fetchColumn();
        if ($name === false) {
            throw new ProvisioningException("There is no table {$table} in {$schema}");
        }
        return (string) $name;
    }

    private function databaseBytes(string $schema): int
    {
        $stmt = $this->root->prepare('SELECT COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?');
        $stmt->execute([$schema]);
        return (int) $stmt->fetchColumn();
    }

    /** @param array<string, mixed> $data */
    private function mark(int $id, array $data): void
    {
        $this->db->update('db_exports', $data, 'id = ?', [$id]);
    }
}
