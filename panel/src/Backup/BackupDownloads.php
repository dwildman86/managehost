<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Services\JobQueue;

/**
 * Site backups people can download. Asking queues a control-plane job that
 * fetches the backup from storage and decrypts it into a private folder the
 * panel can read; it can then be downloaded until backups.download_hours (24)
 * have passed, when the file is removed. Files never move with the platform
 * (installer/migrate.sh leaves the folder out): after a move, ask again.
 */
final class BackupDownloads
{
    public function __construct(private readonly Database $db)
    {
    }

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.downloads', '/var/lib/managehost/downloads'), '/');
    }

    public static function path(int $id): string
    {
        return self::dir() . "/{$id}.tar";
    }

    public static function hours(): int
    {
        return max(1, (int) Config::get('backups.download_hours', 24));
    }

    /**
     * Queue a download of a finished site backup (or return the one already
     * being prepared or ready for it).
     * @param array<string, mixed> $backup @param array<string, mixed> $site
     */
    public function request(array $backup, array $site, ?int $actor, JobQueue $jobs): int
    {
        if ($backup['kind'] !== 'site' || $backup['status'] !== 'done' || (int) $backup['site_id'] !== (int) $site['id']) {
            throw new ValidationException(['backup' => 'Only finished site backups can be downloaded.']);
        }
        $existing = $this->db->scalar(
            "SELECT id FROM backup_downloads WHERE backup_id = ? AND (status = 'preparing' OR (status = 'ready' AND expires_at > UTC_TIMESTAMP())) ORDER BY id DESC LIMIT 1",
            [$backup['id']],
        );
        if ($existing) {
            return (int) $existing;
        }
        $stamp = gmdate('Ymd-His', (int) strtotime($backup['started_at'] . ' UTC'));
        $id = $this->db->insert('backup_downloads', [
            'backup_id' => (int) $backup['id'],
            'site_id' => (int) $site['id'],
            'requested_by' => $actor,
            'filename' => "{$site['domain']}-backup-{$stamp}" . (($backup['scope'] ?? 'full') === 'database' ? '-databases' : '') . '.tar',
            'status' => 'preparing',
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $jobs->dispatch('backup.prepare_download', ['download_id' => $id], $actor, (int) $site['id']);
        return $id;
    }

    /** The prepared tar is in place (root worker): hand it to the panel and start the clock. */
    public function ready(int $id, string $tar): void
    {
        $dir = self::dir();
        if (!is_dir($dir)) {
            mkdir($dir, 0700, true);
        }
        $final = self::path($id);
        if (!rename($tar, $final)) {
            throw new \RuntimeException("Could not move the download into {$dir}");
        }
        chmod($final, 0600);
        // The panel's web process reads it: same owner as the folder the installer made for it.
        @chown($final, (int) fileowner($dir));
        @chgrp($final, (int) filegroup($dir));
        $this->db->update('backup_downloads', [
            'status' => 'ready',
            'size_bytes' => (int) filesize($final),
            'ready_at' => gmdate('Y-m-d H:i:s'),
            'expires_at' => gmdate('Y-m-d H:i:s', time() + self::hours() * 3600),
        ], 'id = ?', [$id]);
    }

    public function failed(int $id, string $error): void
    {
        $this->db->update('backup_downloads', ['status' => 'failed', 'error' => mb_substr($error, 0, 1000)], 'id = ?', [$id]);
        @unlink(self::path($id));
    }

    /**
     * A ready download that can still be fetched, or null (expired, or its
     * file is gone, for example after the platform moved servers).
     * @return array<string, mixed>|null
     */
    public function available(int $id): ?array
    {
        $row = $this->db->first("SELECT * FROM backup_downloads WHERE id = ? AND status = 'ready' AND expires_at > UTC_TIMESTAMP()", [$id]);
        if ($row === null) {
            return null;
        }
        if (!is_file(self::path($id))) {
            $this->db->update('backup_downloads', ['status' => 'expired'], 'id = ?', [$id]);
            return null;
        }
        return $row;
    }

    /** Remove expired files, and stale or orphaned ones. Returns how many were removed. */
    public function expire(): int
    {
        $removed = 0;
        foreach ($this->db->all("SELECT id FROM backup_downloads WHERE status = 'ready' AND expires_at <= UTC_TIMESTAMP()") as $r) {
            @unlink(self::path((int) $r['id']));
            $this->db->update('backup_downloads', ['status' => 'expired'], 'id = ?', [$r['id']]);
            $removed++;
        }
        // Stuck preparing for a day: the job died.
        $this->db->query("UPDATE backup_downloads SET status = 'failed', error = 'Preparing the download did not finish.' WHERE status = 'preparing' AND created_at < UTC_TIMESTAMP() - INTERVAL 1 DAY");
        // Files no row still wants.
        $live = array_flip(array_map('intval', array_column($this->db->all("SELECT id FROM backup_downloads WHERE status IN ('preparing','ready')"), 'id')));
        foreach (glob(self::dir() . '/*') ?: [] as $file) {
            $id = (int) basename($file);
            if (!isset($live[$id]) && filemtime($file) < time() - 3600) {
                @unlink($file);
                $removed++;
            }
        }
        return $removed;
    }
}
