<?php
declare(strict_types=1);

namespace ManageHost\Data;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\HttpException;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;

/**
 * Exports from the Data tab: a whole database or one table as .sql.gz, or a
 * table or a read query's result as CSV.
 *
 * The file is made on the database's server (Exporter) and sent here in
 * pieces, each with a single-use token sealed to that server and only from
 * its address. It can then be downloaded by anyone who can open the database
 * for backups.download_hours, and every export and download is in the audit log.
 */
final class Exports
{
    public const CHUNK = 4 * 1024 * 1024;
    public const SCOPES = ['database', 'table', 'query'];

    public function __construct(private readonly Database $db)
    {
    }

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.exports', '/var/lib/managehost/exports'), '/');
    }

    public static function path(int $id): string
    {
        return self::dir() . "/{$id}";
    }

    public static function hours(): int
    {
        return max(1, (int) Config::get('backups.download_hours', 24));
    }

    /**
     * Queue an export. @param array<string, mixed> $database
     * @return int the export's id
     */
    public function request(array $database, string $scope, ?string $table, ?string $query, string $format, ?int $actor, JobQueue $jobs): int
    {
        $errors = [];
        if (!in_array($scope, self::SCOPES, true)) {
            $errors['scope'] = 'Choose what to export.';
        }
        if (($database['status'] ?? '') !== 'active' || empty($database['server_id'])) {
            $errors['scope'] = 'The database isn\'t ready yet.';
        }
        $table = $table !== null ? trim($table) : null;
        if ($scope === 'table' && ($table === null || $table === '' || strlen($table) > 64)) {
            $errors['table'] = 'Choose a table.';
        }
        if ($scope === 'query') {
            try {
                $query = Browser::single((string) $query);
                if (!Browser::isRead($query)) {
                    $errors['query'] = 'Only a query that reads (SELECT, SHOW…) can be exported.';
                }
            } catch (BrowserException $e) {
                $errors['query'] = $e->getMessage();
            }
            $format = 'csv';
        }
        if ($scope === 'database') {
            $format = 'sql';
        }
        if (!in_array($format, ['sql', 'csv'], true)) {
            $errors['format'] = 'Choose .sql.gz or CSV.';
        }
        if ($this->db->scalar("SELECT COUNT(*) FROM db_exports WHERE database_id = ? AND status IN ('queued','running') AND created_at > UTC_TIMESTAMP() - INTERVAL 1 DAY", [$database['id']]) >= 3) {
            $errors['scope'] = 'Three exports of this database are already being made: wait for one to finish.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $server = $this->db->first('SELECT id, public_key FROM servers WHERE id = ?', [$database['server_id']]) ?? throw new ValidationException(['scope' => 'The database\'s server is gone.']);
        $local = (int) $server['id'] === (int) Config::get('node.server_id', 1);
        if (!$local && empty($server['public_key'])) {
            throw new ValidationException(['scope' => 'The database\'s server has no approved key yet.']);
        }
        $stamp = gmdate('Ymd-His');
        $base = $database['name'] . ($scope === 'table' ? '-' . preg_replace('/[^A-Za-z0-9_-]+/', '_', (string) $table) : ($scope === 'query' ? '-query' : ''));
        $filename = "{$base}-{$stamp}" . ($format === 'sql' ? '.sql.gz' : '.csv');
        $payload = [];
        $hash = null;
        if (!$local) {
            $token = bin2hex(random_bytes(24));
            $hash = hash('sha256', $token);
            $payload['token_sealed'] = Sealer::seal($token, (string) $server['public_key']);
        }
        $id = $this->db->insert('db_exports', [
            'database_id' => (int) $database['id'], 'server_id' => (int) $server['id'], 'user_id' => $actor,
            'scope' => $scope, 'table_name' => $scope === 'table' ? $table : null, 'query' => $scope === 'query' ? $query : null,
            'format' => $format, 'filename' => $filename, 'status' => 'queued', 'token_hash' => $hash,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $payload['export_id'] = $id;
        $jobId = $jobs->dispatch('database.export', $payload, $actor, isset($database['site_id']) ? (int) $database['site_id'] : null, (int) $database['id'], (int) $server['id']);
        $this->db->update('db_exports', ['job_id' => $jobId], 'id = ?', [$id]);
        return $id;
    }

    /**
     * A piece of the file from the database's server (no session): its token, its own address.
     * @param resource $body
     * @return int bytes received so far
     */
    public function receive(int $id, string $token, string $ip, int $offset, $body): int
    {
        $export = $this->db->first('SELECT e.*, s.public_ipv4, s.public_ipv6, s.private_ip FROM db_exports e JOIN servers s ON s.id = e.server_id WHERE e.id = ?', [$id]);
        if ($export === null || $export['token_hash'] === null || !preg_match('/^[0-9a-f]{48}$/D', $token) || !hash_equals((string) $export['token_hash'], hash('sha256', $token))) {
            throw new HttpException(404, 'Not found');
        }
        if (!in_array($ip, array_filter([$export['public_ipv4'], $export['public_ipv6'], $export['private_ip']]), true)) {
            throw new HttpException(403, 'Only the database\'s server can send this file');
        }
        if ($export['status'] !== 'running' || $export['size_bytes'] === null) {
            throw new HttpException(409, 'This export isn\'t accepting data.');
        }
        $received = (int) $export['received_bytes'];
        $size = (int) $export['size_bytes'];
        if ($offset !== $received) {
            return $received;
        }
        $this->ensureDir();
        $part = self::path($id) . '.part';
        $fh = @fopen($part, $offset === 0 ? 'wb' : 'r+b');
        if ($fh === false || !flock($fh, LOCK_EX)) {
            throw new HttpException(409, 'The export file is missing: start again from the beginning.');
        }
        try {
            fseek($fh, $offset);
            $written = stream_copy_to_stream($body, $fh, self::CHUNK + 1);
            if ($written === false || $written > self::CHUNK || $offset + $written > $size) {
                ftruncate($fh, $offset);
                throw new HttpException(400, 'That piece is larger than expected.');
            }
            fflush($fh);
            ftruncate($fh, $offset + $written);
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
        $received = $offset + $written;
        $this->db->update('db_exports', ['received_bytes' => $received], 'id = ?', [$id]);
        if ($received === $size) {
            $this->ready($id, $part);
        }
        return $received;
    }

    /** The file is complete here: rename it into place and start the clock. */
    public function ready(int $id, string $file): void
    {
        $this->ensureDir();
        $final = self::path($id);
        if (!@rename($file, $final)) {
            if (!@copy($file, $final)) {
                throw new \RuntimeException('Could not move the export into ' . self::dir());
            }
            @unlink($file);
        }
        @chmod($final, 0600);
        // Made by the root worker on the control server: the panel's web process reads it.
        @chown($final, (int) fileowner(self::dir()));
        @chgrp($final, (int) filegroup(self::dir()));
        clearstatcache(true, $final);
        $this->db->update('db_exports', [
            'status' => 'ready', 'size_bytes' => (int) filesize($final), 'received_bytes' => (int) filesize($final), 'token_hash' => null,
            'finished_at' => gmdate('Y-m-d H:i:s'), 'expires_at' => gmdate('Y-m-d H:i:s', time() + self::hours() * 3600),
        ], 'id = ?', [$id]);
    }

    /** A ready export that can still be downloaded. @return array<string, mixed>|null */
    public function available(int $id): ?array
    {
        $row = $this->db->first("SELECT * FROM db_exports WHERE id = ? AND status = 'ready' AND expires_at > UTC_TIMESTAMP()", [$id]);
        if ($row === null) {
            return null;
        }
        if (!is_file(self::path($id))) {
            $this->db->update('db_exports', ['status' => 'expired'], 'id = ?', [$id]);
            return null;
        }
        return $row;
    }

    /** Control maintenance: remove expired files, fail exports stuck for a day. */
    public function expire(): int
    {
        $removed = 0;
        foreach ($this->db->all("SELECT id FROM db_exports WHERE status = 'ready' AND expires_at <= UTC_TIMESTAMP()") as $r) {
            @unlink(self::path((int) $r['id']));
            $this->db->update('db_exports', ['status' => 'expired'], 'id = ?', [$r['id']]);
            $removed++;
        }
        foreach ($this->db->all("SELECT id FROM db_exports WHERE status IN ('queued','running') AND created_at < UTC_TIMESTAMP() - INTERVAL 1 DAY") as $r) {
            $this->db->update('db_exports', ['status' => 'failed', 'error' => 'Making the export did not finish.', 'token_hash' => null], 'id = ?', [$r['id']]);
            @unlink(self::path((int) $r['id']) . '.part');
        }
        $this->db->query("UPDATE db_exports SET token_hash = NULL WHERE token_hash IS NOT NULL AND status IN ('ready','failed','expired')");
        $live = array_flip(array_map('intval', array_column($this->db->all("SELECT id FROM db_exports WHERE status IN ('queued','running','ready')"), 'id')));
        foreach (glob(self::dir() . '/*') ?: [] as $file) {
            if (!isset($live[(int) basename($file)])) {
                @unlink($file);
                $removed++;
            }
        }
        return $removed;
    }

    private function ensureDir(): void
    {
        if (!is_dir(self::dir())) {
            @mkdir(self::dir(), 0700, true);
        }
    }
}
