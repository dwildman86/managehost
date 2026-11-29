<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\HttpException;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;

/**
 * Browser uploads of SQL files, panel side.
 *
 * Big files can't go up in one request: Cloudflare refuses request bodies
 * over 100 MB (Free and Pro plans) and the panel accepts 8 MB. So the
 * browser sends the file in 4 MiB pieces, in order, each appended at the
 * offset the server says it has reached. A dropped connection resumes from
 * there, and a resent piece is harmless.
 *
 * When the last piece is in, a `database.import` job goes to the server
 * that holds the database. If that's a node, it downloads the file from the
 * panel with a one-time token sealed to its key, from its own address only.
 */
final class ImportService
{
    public const CHUNK = 4 * 1024 * 1024;
    public const ACTIVE = ['uploading', 'queued', 'downloading', 'importing'];

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.imports', '/var/lib/managehost/imports'), '/');
    }

    public static function path(int $id): string
    {
        return self::dir() . "/{$id}.upload";
    }

    public static function maxBytes(): int
    {
        return (int) Config::get('imports.max_bytes', 20 * 1024 ** 3);
    }

    /**
     * Start an upload. @param array<string, mixed> $database
     * @return array{id: int, chunk: int, received: int}
     */
    public function start(array $database, string $filename, int $size, bool $dropExisting, ?int $actor): array
    {
        $filename = trim(basename(str_replace('\\', '/', $filename)));
        $errors = [];
        if (!preg_match('/\.(sql|sql\.gz|gz)$/i', $filename) || strlen($filename) > 255) {
            $errors['file'] = 'Choose a .sql or .sql.gz file.';
        }
        if ($size < 1) {
            $errors['file'] = 'That file is empty.';
        } elseif ($size > self::maxBytes()) {
            $errors['file'] = 'That file is larger than the ' . self::human(self::maxBytes()) . ' limit (imports.max_bytes).';
        }
        if ($database['status'] !== 'active') {
            $errors['file'] = 'The database isn\'t ready yet.';
        }
        if ($this->db->scalar("SELECT 1 FROM db_imports WHERE database_id = ? AND status IN ('uploading','queued','downloading','importing') AND updated_at > UTC_TIMESTAMP() - INTERVAL 1 DAY LIMIT 1", [$database['id']])) {
            $errors['file'] = 'An import into this database is already under way.';
        }
        if (!$errors) {
            $this->ensureDir();
            $free = @disk_free_space(self::dir());
            if ($free !== false && $free < $size + 1024 ** 3) {
                $errors['file'] = 'Not enough free disk on the control server for this upload (' . self::human((int) $free) . ' free; it needs the file\'s size plus 1 GB).';
            }
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $now = gmdate('Y-m-d H:i:s');
        $id = (int) $this->db->insert('db_imports', [
            'database_id' => $database['id'], 'server_id' => $database['server_id'], 'user_id' => $actor,
            'filename' => $filename, 'size_bytes' => $size, 'drop_existing' => $dropExisting ? 1 : 0,
            'status' => 'uploading', 'created_at' => $now, 'updated_at' => $now,
        ]);
        $fh = fopen(self::path($id), 'xb');
        if ($fh === false) {
            throw new \RuntimeException('Could not create the upload file');
        }
        fclose($fh);
        @chmod(self::path($id), 0600);
        return ['id' => $id, 'chunk' => self::CHUNK, 'received' => 0];
    }

    /**
     * Append one piece at $offset. Returns the bytes received so far.
     * @param resource $body
     */
    public function chunk(array $import, int $offset, $body): int
    {
        if ($import['status'] !== 'uploading') {
            throw new HttpException(409, 'This upload is no longer accepting data.');
        }
        $received = (int) $import['received_bytes'];
        if ($offset !== $received) {
            return $received; // out of step (a retry, or a resumed upload): the client continues from here
        }
        $path = self::path((int) $import['id']);
        $fh = @fopen($path, 'r+b');
        if ($fh === false || !flock($fh, LOCK_EX)) {
            throw new HttpException(409, 'The upload file is missing.');
        }
        try {
            fseek($fh, $offset);
            $written = stream_copy_to_stream($body, $fh, self::CHUNK + 1);
            if ($written === false || $written > self::CHUNK || $offset + $written > (int) $import['size_bytes']) {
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
        $this->db->update('db_imports', ['received_bytes' => $received, 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$import['id']]);
        return $received;
    }

    /** All pieces in: hand the import to the database's server. @return int the job id */
    public function complete(array $import, ?int $actor): int
    {
        if ($import['status'] !== 'uploading') {
            throw new HttpException(409, 'This upload has already been submitted.');
        }
        clearstatcache(true, self::path((int) $import['id']));
        if ((int) $import['received_bytes'] !== (int) $import['size_bytes'] || @filesize(self::path((int) $import['id'])) !== (int) $import['size_bytes']) {
            throw new HttpException(409, 'The upload is incomplete: ' . self::human((int) $import['received_bytes']) . ' of ' . self::human((int) $import['size_bytes']) . '.');
        }
        $server = $this->db->first('SELECT id, public_key FROM servers WHERE id = ?', [$import['server_id']]) ?? throw new HttpException(409, 'The database\'s server is gone.');
        $payload = ['import_id' => (int) $import['id']];
        $hash = null;
        if ((int) $server['id'] !== (int) Config::get('node.server_id', 1)) {
            if (empty($server['public_key'])) {
                throw new HttpException(409, 'The database\'s server has no approved key yet.');
            }
            $token = bin2hex(random_bytes(24));
            $hash = hash('sha256', $token);
            $payload['token_sealed'] = Sealer::seal($token, (string) $server['public_key']);
        }
        $database = $this->db->first('SELECT id, site_id FROM `databases` WHERE id = ?', [$import['database_id']]);
        $jobId = $this->jobs->dispatch('database.import', $payload, $actor, $database['site_id'] ?? null, (int) $import['database_id'], (int) $server['id']);
        $this->db->update('db_imports', ['status' => 'queued', 'token_hash' => $hash, 'job_id' => $jobId, 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$import['id']]);
        return (int) $jobId;
    }

    public function cancel(array $import): void
    {
        if (!in_array($import['status'], ['uploading', 'queued'], true)) {
            throw new HttpException(409, 'Only an upload, or an import that hasn\'t started, can be cancelled.');
        }
        $this->db->update('db_imports', ['status' => 'cancelled', 'token_hash' => null, 'finished_at' => gmdate('Y-m-d H:i:s'), 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$import['id']]);
        if ($import['job_id']) {
            $this->db->query("UPDATE jobs SET status = 'failed', log = CONCAT(COALESCE(log, ''), 'Cancelled before it started.\n'), finished_at = UTC_TIMESTAMP() WHERE id = ? AND status = 'queued'", [$import['job_id']]);
        }
        @unlink(self::path((int) $import['id']));
    }

    /**
     * The database's server fetching the file (no session): its token, its
     * own address, and only while queued or downloading.
     * @return array<string, mixed> the import
     */
    public function authorizeDownload(int $id, string $token, string $ip): array
    {
        $import = $this->db->first('SELECT i.*, s.public_ipv4, s.public_ipv6, s.private_ip FROM db_imports i JOIN servers s ON s.id = i.server_id WHERE i.id = ?', [$id]);
        if ($import === null || $import['token_hash'] === null || !preg_match('/^[0-9a-f]{48}$/D', $token) || !hash_equals((string) $import['token_hash'], hash('sha256', $token))) {
            throw new HttpException(404, 'Not found');
        }
        if (!in_array($import['status'], ['queued', 'downloading'], true)) {
            throw new HttpException(410, 'This file is no longer available');
        }
        if (!in_array($ip, array_filter([$import['public_ipv4'], $import['public_ipv6'], $import['private_ip']]), true)) {
            throw new HttpException(403, 'Only the database\'s server can fetch this file');
        }
        return $import;
    }

    /** Control maintenance: drop finished uploads' files, and uploads abandoned for a day. */
    public static function prune(Database $db): void
    {
        foreach ($db->all("SELECT id FROM db_imports WHERE status = 'uploading' AND updated_at < UTC_TIMESTAMP() - INTERVAL 1 DAY") as $r) {
            $db->update('db_imports', ['status' => 'cancelled', 'error' => 'Upload abandoned', 'finished_at' => gmdate('Y-m-d H:i:s'), 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$r['id']]);
        }
        foreach ($db->all("SELECT id FROM db_imports WHERE status IN ('done','failed','cancelled') AND finished_at > UTC_TIMESTAMP() - INTERVAL 30 DAY") as $r) {
            if (is_file(self::path((int) $r['id']))) {
                @unlink(self::path((int) $r['id']));
            }
        }
    }

    private function ensureDir(): void
    {
        if (!is_dir(self::dir())) {
            @mkdir(self::dir(), 0700, true);
        }
    }

    public static function human(int $bytes): string
    {
        foreach (['GB' => 1024 ** 3, 'MB' => 1024 ** 2, 'KB' => 1024] as $unit => $size) {
            if ($bytes >= $size) {
                return rtrim(rtrim(number_format($bytes / $size, 1), '0'), '.') . " {$unit}";
            }
        }
        return "{$bytes} bytes";
    }
}
