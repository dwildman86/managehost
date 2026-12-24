<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Database;

/**
 * The control server's side of backups other servers can't delete.
 *
 * Servers hold no storage credentials. Each upload, download or test is a row
 * in backup_grants that this broker answers (`mh backup broker`, the
 * managehost-backup-broker service on the control server):
 *
 *  - put: for a backup the server is running now, of a site placed on it (or
 *    of itself), never one that already has an object. The broker names the
 *    object and records it on the backup row (which servers cannot change),
 *    then returns presigned links that upload that one object (and, for a big
 *    archive, its parts, complete and abort). Once the server says it is done,
 *    the broker looks at the object in storage and only then marks the backup
 *    verified. Retention trusts that mark, not what a server reports.
 *  - get: a finished backup of a site placed on the server, of the server
 *    itself, or of an account whose backup key the server holds.
 *  - test: one fixed object per server, for `mh backup test`.
 *
 * Links last a few hours. Nothing answered here can delete or overwrite a
 * stored backup; retention runs on the control server alone. Refusals are
 * written to the audit log: a server asking for what it shouldn't have is a
 * sign it has been taken over.
 */
final class BackupBroker
{
    public const LINK_SECONDS = 12 * 3600;
    public const MAX_PARTS = 10000;

    private readonly BackupTargets $targets;

    public function __construct(private readonly Database $db, private readonly S3Client $s3, private readonly int $partSize = S3Client::PART_SIZE, ?BackupTargets $targets = null)
    {
        $this->targets = $targets ?? new BackupTargets($db);
    }

    /** The bucket a backup is in: the platform's, or its account's own (BackupTargets). */
    private function s3For(mixed $targetId): S3Client
    {
        return $this->targets->client($targetId !== null ? (int) $targetId : null, $this->s3);
    }

    /** Answer every open request, then check finished uploads. Returns how many rows were handled. */
    public function runOnce(?int $now = null): int
    {
        $now ??= time();
        $n = 0;
        foreach ($this->db->all('SELECT * FROM backup_grants WHERE answered_at IS NULL ORDER BY id LIMIT 50') as $grant) {
            $this->answer($grant, $now);
            $n++;
        }
        foreach ($this->db->all("SELECT * FROM backup_grants WHERE op = 'put' AND status = 'done' AND checked_at IS NULL AND answered_at IS NOT NULL ORDER BY id LIMIT 50") as $grant) {
            $this->verify($grant, $now);
            $n++;
        }
        return $n;
    }

    /** Hourly: abort uploads that failed or were abandoned, and forget old requests. */
    public function housekeeping(?int $now = null): void
    {
        $now ??= time();
        $stale = gmdate('Y-m-d H:i:s', $now - self::LINK_SECONDS - 3600);
        foreach ($this->db->all("SELECT * FROM backup_grants WHERE upload_id IS NOT NULL AND (status = 'failed' OR (status = 'ready' AND answered_at < ?))", [$stale]) as $g) {
            try {
                $this->s3For($this->db->scalar('SELECT target_id FROM backups WHERE id = ?', [(int) $g['backup_id']]))->abortMultipart((string) $g['object_key'], (string) $g['upload_id']);
            } catch (S3Exception) {
                // Already completed or gone.
            }
            $this->db->update('backup_grants', ['upload_id' => null, 'status' => $g['status'] === 'ready' ? 'failed' : $g['status'], 'checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$g['id']]);
        }
        $this->db->query('DELETE FROM backup_grants WHERE created_at < ?', [gmdate('Y-m-d H:i:s', $now - 30 * 86400)]);
    }

    /** @param array<string, mixed> $grant */
    private function answer(array $grant, int $now): void
    {
        $server = (int) $grant['server_id'];
        try {
            $answer = match ($grant['op']) {
                'put' => $this->put($grant, $server, $now),
                'get' => $this->get($grant, $server, $now),
                'test' => $this->test($server, $now),
                default => throw new Refused('unknown request'),
            };
            $this->db->update('backup_grants', $answer + ['status' => 'ready', 'error' => null, 'answered_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ? AND answered_at IS NULL', [$grant['id']]);
        } catch (Refused $e) {
            $this->db->update('backup_grants', ['status' => 'refused', 'error' => $e->getMessage(), 'answered_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$grant['id']]);
            $this->db->insert('audit_log', ['user_id' => null, 'action' => 'backup.grant_refused', 'details' => mb_substr("server #{$server} asked to {$grant['op']} backup #" . ($grant['backup_id'] ?? '-') . ": {$e->getMessage()}", 0, 500), 'ip' => 'broker', 'created_at' => gmdate('Y-m-d H:i:s', $now)]);
        } catch (\Throwable $e) {
            // Storage trouble: say so, so the server stops waiting.
            $this->db->update('backup_grants', ['status' => 'refused', 'error' => mb_substr('storage error: ' . $e->getMessage(), 0, 1000), 'answered_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$grant['id']]);
        }
    }

    /**
     * @param array<string, mixed> $grant
     * @return array<string, mixed>
     */
    private function put(array $grant, int $server, int $now): array
    {
        $backup = $this->db->first('SELECT * FROM backups WHERE id = ?', [(int) $grant['backup_id']]) ?? throw new Refused('no such backup');
        if ((int) $backup['server_id'] !== $server) {
            throw new Refused('the backup belongs to another server');
        }
        if ($backup['status'] !== 'running' || (string) ($backup['storage_key'] ?? '') !== '') {
            throw new Refused('the backup is not one being taken now');
        }
        if (strtotime($backup['started_at'] . ' UTC') < $now - 86400) {
            throw new Refused('the backup started more than a day ago');
        }
        if ($this->db->scalar("SELECT 1 FROM backup_grants WHERE backup_id = ? AND op = 'put' AND answered_at IS NOT NULL AND status <> 'refused' AND id <> ?", [$backup['id'], $grant['id']])) {
            throw new Refused('an upload was already granted for this backup');
        }
        if ($backup['kind'] === 'binlog' && $backup['site_id'] === null) {
            throw new Refused('a binary log segment must belong to a site');
        }
        if ($backup['kind'] !== 'server' && !$this->placed((int) $backup['site_id'], $server)) {
            throw new Refused('the site is not on that server');
        }
        $size = (int) $grant['size_bytes'];
        if ($size < 1 || $size > self::MAX_PARTS * $this->partSize) {
            throw new Refused('size out of range');
        }

        // Which bucket: chosen here, never by the server. A site's account may have its own (BackupTargets).
        $targetId = $backup['kind'] !== 'server' ? $this->targets->forSite((int) $backup['site_id']) : null;
        $target = $targetId !== null ? $this->db->first('SELECT * FROM backup_targets WHERE id = ?', [$targetId]) : null;
        $s3 = $this->s3For($targetId);
        $key = BackupTargets::keyIn($target, BackupStores::keyFor($backup, $now));
        $answer = ['object_key' => $key];
        if ($size <= $this->partSize) {
            $answer['urls'] = json_encode(['put' => $s3->presign('PUT', $key, self::LINK_SECONDS, [], $now)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } else {
            $uploadId = $s3->createMultipart($key);
            $parts = [];
            for ($n = 1, $count = (int) ceil($size / $this->partSize); $n <= $count; $n++) {
                $parts[] = $s3->presign('PUT', $key, self::LINK_SECONDS, ['partNumber' => (string) $n, 'uploadId' => $uploadId], $now);
            }
            $answer['upload_id'] = $uploadId;
            $answer['urls'] = json_encode([
                'part_size' => $this->partSize,
                'parts' => $parts,
                'complete' => $s3->presign('POST', $key, self::LINK_SECONDS, ['uploadId' => $uploadId], $now),
            ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        }
        // Recorded here, where the server can't change it: retention only ever deletes objects we named.
        $this->db->update('backups', ['storage_key' => $key, 'target_id' => $targetId], 'id = ?', [$backup['id']]);
        return $answer;
    }

    /**
     * @param array<string, mixed> $grant
     * @return array<string, mixed>
     */
    private function get(array $grant, int $server, int $now): array
    {
        $backup = $this->db->first('SELECT * FROM backups WHERE id = ?', [(int) $grant['backup_id']]) ?? throw new Refused('no such backup');
        if ($backup['verified_at'] === null || (string) ($backup['storage_key'] ?? '') === '') {
            throw new Refused('the backup is not stored');
        }
        $allowed = (int) $backup['server_id'] === $server
            || ($backup['site_id'] !== null && $this->placed((int) $backup['site_id'], $server))
            || ($backup['key_id'] !== null && $this->db->scalar('SELECT 1 FROM node_backup_keys WHERE server_id = ? AND key_id = ?', [$server, $backup['key_id']]));
        if (!$allowed) {
            throw new Refused('the server has no site or key of that account');
        }
        return [
            'object_key' => $backup['storage_key'],
            'urls' => json_encode(['get' => $this->s3For($backup['target_id'] ?? null)->presign('GET', (string) $backup['storage_key'], self::LINK_SECONDS, [], $now)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
        ];
    }

    /** @return array<string, mixed> */
    private function test(int $server, int $now): array
    {
        $key = trim((string) \ManageHost\Core\Config::get('backups.prefix', 'managehost'), '/') . "/.connectivity-test-server-{$server}";
        return [
            'object_key' => $key,
            'urls' => json_encode(['put' => $this->s3->presign('PUT', $key, 600, [], $now), 'get' => $this->s3->presign('GET', $key, 600, [], $now)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
        ];
    }

    /** A server says its upload finished: look at the object, then trust the backup. @param array<string, mixed> $grant */
    private function verify(array $grant, int $now): void
    {
        $stamp = gmdate('Y-m-d H:i:s', $now);
        $backup = $this->db->first('SELECT * FROM backups WHERE id = ?', [(int) $grant['backup_id']]);
        $this->db->update('backup_grants', ['checked_at' => $stamp], 'id = ?', [$grant['id']]);
        if ($backup === null || $backup['storage_key'] !== $grant['object_key']) {
            return;
        }
        try {
            $size = $this->s3For($backup['target_id'] ?? null)->head((string) $grant['object_key']);
        } catch (\Throwable $e) {
            $this->db->update('backup_grants', ['checked_at' => null], 'id = ?', [$grant['id']]); // try again next round
            return;
        }
        if ($size === null || $size !== (int) $grant['size_bytes']) {
            $this->db->update('backups', ['status' => 'failed', 'error' => $size === null ? 'The server reported an upload the control server could not find in storage' : "Stored size {$size} differs from the {$grant['size_bytes']} bytes the server reported", 'finished_at' => $backup['finished_at'] ?? $stamp], 'id = ?', [$backup['id']]);
            return;
        }
        $this->db->update('backups', ['status' => 'done', 'size_bytes' => $size, 'verified_at' => $stamp, 'finished_at' => $backup['finished_at'] ?? $stamp], 'id = ?', [$backup['id']]);
    }

    private function placed(int $siteId, int $server): bool
    {
        return (bool) $this->db->scalar('SELECT 1 FROM site_placements WHERE site_id = ? AND server_id = ?', [$siteId, $server]);
    }
}
