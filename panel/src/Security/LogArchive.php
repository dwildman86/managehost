<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Backup\Encryptor;
use ManageHost\Backup\S3Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Control server: packs each server's log chunks (LogShipper) into one
 * archive an hour in the backup bucket, encrypted with the platform backup
 * key, and clears them from the database. Kept for logs.retention_days
 * (a year by default, PCI DSS 10.5.1). Read back with `mh logs fetch`.
 *
 * Archive format: "MHLOGS1\n", then for each chunk a JSON header line
 * (id, source, first_at, line_count, bytes, sha256, gz_bytes) followed by
 * that many bytes of gzip.
 */
final class LogArchive
{
    private const MAGIC = "MHLOGS1\n";
    /** Pack a server's chunks once the oldest is this old... */
    public const EVERY_SECONDS = 3600;
    /** ...or once this much is waiting. */
    public const PACK_BYTES = 64 * 1024 * 1024;

    public function __construct(private readonly Database $db, private readonly ?S3Client $s3, private readonly ?Encryptor $encryptor)
    {
    }

    public static function fromConfig(Database $db, ?S3Client $s3): self
    {
        $key = (string) Config::get('backups.encryption_key', '');
        return new self($db, $s3, $key !== '' ? new Encryptor($key) : null);
    }

    public static function retentionDays(): int
    {
        return max(30, (int) Config::get('logs.retention_days', 365));
    }

    /** Pack what's due. Returns archives written. */
    public function run(?int $now = null, bool $force = false): int
    {
        if ($this->s3 === null) {
            return 0;
        }
        $now ??= time();
        $done = 0;
        // The daily log review reads every line first (LogReview); nothing it hasn't read is packed away.
        // If it can't run, archiving carries on regardless: keeping the logs matters more.
        $upTo = PHP_INT_MAX;
        if (LogReview::enabled()) {
            try {
                (new LogReview($this->db))->tally($now);
                $upTo = LogReview::cursor($this->db);
            } catch (\Throwable $e) {
                fwrite(STDERR, "log review: {$e->getMessage()}\n");
            }
        }
        foreach ($this->db->all('SELECT server_id, MIN(created_at) AS oldest, SUM(LENGTH(gz)) AS waiting FROM log_chunks WHERE archive_id IS NULL AND id <= ? GROUP BY server_id', [$upTo]) as $s) {
            $due = $force || strtotime($s['oldest'] . ' UTC') <= $now - self::EVERY_SECONDS || (int) $s['waiting'] >= self::PACK_BYTES;
            if ($due) {
                $done += $this->pack((int) $s['server_id'], $now, $upTo) ? 1 : 0;
            }
        }
        return $done;
    }

    private function pack(int $serverId, int $now, int $upTo = PHP_INT_MAX): bool
    {
        $range = $this->db->first('SELECT MIN(id) AS a, MAX(id) AS b FROM log_chunks WHERE server_id = ? AND archive_id IS NULL AND id <= ?', [$serverId, $upTo]);
        if ($range === null || $range['a'] === null) {
            return false;
        }
        // At most ~256 MB of compressed logs in one archive; the rest goes in the next.
        $to = (int) $range['b'];
        $sum = 0;
        foreach ($this->db->all('SELECT id, LENGTH(gz) AS n FROM log_chunks WHERE server_id = ? AND archive_id IS NULL AND id <= ? ORDER BY id', [$serverId, $upTo]) as $c) {
            $sum += (int) $c['n'];
            if ($sum > 4 * self::PACK_BYTES) {
                $to = (int) $c['id'];
                break;
            }
        }
        $id = $this->db->insert('log_archives', [
            'server_id' => $serverId, 'from_id' => (int) $range['a'], 'to_id' => $to, 'chunks' => 0, 'line_count' => 0, 'bytes' => 0,
            'first_at' => gmdate('Y-m-d H:i:s', $now), 'last_at' => gmdate('Y-m-d H:i:s', $now), 'encrypted' => $this->encryptor ? 1 : 0,
            'created_at' => gmdate('Y-m-d H:i:s', $now),
        ]);
        $this->db->query('UPDATE log_chunks SET archive_id = ? WHERE server_id = ? AND archive_id IS NULL AND id BETWEEN ? AND ?', [$id, $serverId, (int) $range['a'], $to]);
        $tmp = tempnam(sys_get_temp_dir(), 'mhlogs');
        $enc = "{$tmp}.mhenc";
        try {
            $fh = fopen($tmp, 'wb') ?: throw new \RuntimeException("Cannot write {$tmp}");
            fwrite($fh, self::MAGIC);
            $stats = ['chunks' => 0, 'line_count' => 0, 'bytes' => 0, 'first' => null, 'last' => null];
            $after = 0;
            do {
                // In batches: chunks hold up to a few MB each.
                $rows = $this->db->all('SELECT id, source, line_count, bytes, gz, sha256, first_at, created_at FROM log_chunks WHERE archive_id = ? AND id > ? ORDER BY id LIMIT 200', [$id, $after]);
                foreach ($rows as $r) {
                    $gz = (string) $r['gz'];
                    fwrite($fh, json_encode([
                        'id' => (int) $r['id'], 'source' => (string) $r['source'], 'first_at' => (string) $r['first_at'], 'received_at' => (string) $r['created_at'],
                        'line_count' => (int) $r['line_count'], 'bytes' => (int) $r['bytes'], 'sha256' => (string) $r['sha256'], 'gz_bytes' => strlen($gz),
                    ], JSON_UNESCAPED_SLASHES) . "\n");
                    fwrite($fh, $gz);
                    $stats['chunks']++;
                    $stats['line_count'] += (int) $r['line_count'];
                    $stats['bytes'] += (int) $r['bytes'];
                    $stats['first'] ??= (string) $r['first_at'];
                    $stats['last'] = (string) $r['first_at'];
                    $after = (int) $r['id'];
                }
            } while (count($rows) === 200);
            fclose($fh);
            $file = $tmp;
            if ($this->encryptor) {
                $this->encryptor->encryptFile($tmp, $enc);
                $file = $enc;
            }
            $size = (int) filesize($file);
            $key = $this->keyFor($serverId, $id, $now);
            $this->s3?->putFile($key, $file);
            if ($this->s3?->head($key) !== $size) {
                throw new \RuntimeException('the archive is not in the bucket after uploading it');
            }
            $this->db->update('log_archives', [
                'status' => 'done', 'storage_key' => $key, 'size_bytes' => $size, 'sha256' => hash_file('sha256', $file),
                'chunks' => $stats['chunks'], 'line_count' => $stats['line_count'], 'bytes' => $stats['bytes'],
                'first_at' => $stats['first'] ?? gmdate('Y-m-d H:i:s', $now), 'last_at' => $stats['last'] ?? gmdate('Y-m-d H:i:s', $now),
            ], 'id = ?', [$id]);
            $this->db->query('DELETE FROM log_chunks WHERE archive_id = ?', [$id]);
            return true;
        } catch (\Throwable $e) {
            // The chunks stay here and go in the next archive.
            $this->db->query('UPDATE log_chunks SET archive_id = NULL WHERE archive_id = ?', [$id]);
            $this->db->update('log_archives', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000)], 'id = ?', [$id]);
            fwrite(STDERR, "log archive for server #{$serverId}: {$e->getMessage()}\n");
            return false;
        } finally {
            @unlink($tmp);
            @unlink($enc);
        }
    }

    public function keyFor(int $serverId, int $archiveId, int $now): string
    {
        $prefix = trim((string) Config::get('backups.prefix', 'managehost'), '/');
        $host = preg_replace('/[^a-z0-9.\-]/', '', strtolower((string) Config::get('app.panel_domain', 'server'))) ?: 'server';
        return "{$prefix}/{$host}/logs/server-{$serverId}/" . gmdate('Y/m/d', $now) . '/' . gmdate('Ymd-His', $now) . "-{$archiveId}.mhlogs" . ($this->encryptor ? '.mhenc' : '');
    }

    /** Remove archives past retention, and chunks that couldn't be archived for that long. Returns archives removed. */
    public function prune(?int $now = null): int
    {
        $now ??= time();
        $cutoff = gmdate('Y-m-d H:i:s', $now - self::retentionDays() * 86400);
        $removed = 0;
        foreach ($this->db->all("SELECT id, storage_key FROM log_archives WHERE status = 'done' AND last_at < ? ORDER BY id LIMIT 1000", [$cutoff]) as $a) {
            if ($this->s3 === null) {
                break;
            }
            $this->s3->delete((string) $a['storage_key']);
            $this->db->query('DELETE FROM log_archives WHERE id = ?', [$a['id']]);
            $removed++;
        }
        $this->db->query("DELETE FROM log_archives WHERE status <> 'done' AND created_at < ?", [gmdate('Y-m-d H:i:s', $now - 30 * 86400)]);
        $this->db->query('DELETE FROM log_chunks WHERE archive_id IS NULL AND created_at < ? LIMIT 50000', [$cutoff]);
        return $removed;
    }

    /**
     * The chunks in an archive file (decrypted), checked against their hashes.
     * @return \Generator<int, array{array<string, mixed>, string}> header, text
     */
    public static function chunks(string $file): \Generator
    {
        $fh = fopen($file, 'rb') ?: throw new \RuntimeException("Cannot read {$file}");
        try {
            if (fread($fh, strlen(self::MAGIC)) !== self::MAGIC) {
                throw new \RuntimeException('Not a ManageHost log archive');
            }
            while (($line = fgets($fh)) !== false) {
                $h = json_decode($line, true, 8, JSON_THROW_ON_ERROR);
                $n = (int) $h['gz_bytes'];
                $gz = $n > 0 ? (string) fread($fh, $n) : '';
                $text = $gz === '' ? '' : (string) gzdecode($gz);
                if (hash('sha256', $text) !== $h['sha256']) {
                    throw new \RuntimeException("Chunk {$h['id']} doesn't match its hash: the archive is damaged");
                }
                yield [$h, $text];
            }
        } finally {
            fclose($fh);
        }
    }

    /**
     * Logs from a server between two times, from the archives and what's still
     * waiting to be archived: calls $emit(source, line) in order.
     * @param callable(string, string): void $emit
     * @return int lines
     */
    public function fetch(int $serverId, int $since, int $until, ?string $source, callable $emit): int
    {
        $lines = 0;
        $want = static fn (string $s): bool => $source === null || $s === $source || str_starts_with($s, rtrim($source, '*')) && str_ends_with($source, '*');
        $from = gmdate('Y-m-d H:i:s', $since);
        $to = gmdate('Y-m-d H:i:s', $until);
        $out = static function (string $s, string $text) use ($emit, &$lines): void {
            foreach (explode("\n", rtrim($text, "\n")) as $l) {
                $emit($s, $l);
                $lines++;
            }
        };
        foreach ($this->db->all("SELECT * FROM log_archives WHERE server_id = ? AND status = 'done' AND last_at >= ? AND first_at <= ? ORDER BY from_id", [$serverId, $from, $to]) as $a) {
            if ($this->s3 === null) {
                throw new \RuntimeException('Log archives are in the backup bucket, which is not configured here');
            }
            $tmp = tempnam(sys_get_temp_dir(), 'mhlogs');
            $plain = "{$tmp}.plain";
            try {
                $this->s3->getFile((string) $a['storage_key'], $tmp);
                if ((int) $a['encrypted']) {
                    ($this->encryptor ?? throw new \RuntimeException('The archives are encrypted with the platform key, but backups.encryption_key is not configured here'))->decryptFile($tmp, $plain);
                } else {
                    rename($tmp, $plain);
                }
                foreach (self::chunks($plain) as [$h, $text]) {
                    if ($text !== '' && $want((string) $h['source']) && $h['first_at'] >= $from && $h['first_at'] <= $to) {
                        $out((string) $h['source'], $text);
                    }
                }
            } finally {
                @unlink($tmp);
                @unlink($plain);
            }
        }
        $after = 0;
        do {
            $rows = $this->db->all('SELECT id, source, gz, sha256, first_at FROM log_chunks WHERE server_id = ? AND id > ? AND first_at BETWEEN ? AND ? AND line_count > 0 ORDER BY id LIMIT 200', [$serverId, $after, $from, $to]);
            foreach ($rows as $r) {
                $after = (int) $r['id'];
                $text = (string) gzdecode((string) $r['gz']);
                if ($want((string) $r['source']) && hash('sha256', $text) === $r['sha256']) {
                    $out((string) $r['source'], $text);
                }
            }
        } while (count($rows) === 200);
        return $lines;
    }

    /** When a server last sent logs, by its own clock (chunks archived an hour ago are still recent news). */
    public static function lastSeen(Database $db, int $serverId): ?string
    {
        $times = array_filter([
            $db->scalar('SELECT MAX(first_at) FROM log_chunks WHERE server_id = ?', [$serverId]),
            $db->scalar("SELECT MAX(last_at) FROM log_archives WHERE server_id = ? AND status = 'done'", [$serverId]),
        ]);
        return $times !== [] ? (string) max($times) : null;
    }
}
