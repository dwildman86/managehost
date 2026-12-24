<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

final class DirectStore implements BackupStore
{
    private readonly BackupTargets $targets;

    public function __construct(private readonly Database $db, private readonly S3Client $s3, ?BackupTargets $targets = null)
    {
        $this->targets = $targets ?? new BackupTargets($db);
    }

    public function put(array $backup, string $path): string
    {
        // A site's account may keep its backups in its own bucket (BackupTargets).
        $targetId = $backup['kind'] !== 'server' && $backup['site_id'] !== null ? $this->targets->forSite((int) $backup['site_id']) : null;
        $target = $targetId !== null ? $this->db->first('SELECT * FROM backup_targets WHERE id = ?', [$targetId]) : null;
        $key = BackupTargets::keyIn($target, BackupStores::keyFor($backup));
        $this->targets->client($targetId, $this->s3)->putFile($key, $path);
        // Seen in storage by the control server itself.
        $this->db->update('backups', ['storage_key' => $key, 'target_id' => $targetId, 'verified_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$backup['id']]);
        return $key;
    }

    public function get(array $backup, string $dest): void
    {
        $target = $backup['target_id'] ?? null;
        $this->targets->client($target !== null ? (int) $target : null, $this->s3)->getFile((string) $backup['storage_key'], $dest);
    }

    public function canDelete(): bool
    {
        return true;
    }

    public function delete(string $key, ?int $targetId = null): void
    {
        $this->targets->client($targetId, $this->s3)->delete($key);
    }

    public function test(): string
    {
        $probe = tempnam(sys_get_temp_dir(), 'mh');
        file_put_contents($probe, 'managehost connectivity test ' . gmdate('c'));
        $key = trim((string) Config::get('backups.prefix', 'managehost'), '/') . '/.connectivity-test';
        try {
            $this->s3->putFile($key, $probe);
            $this->s3->delete($key);
        } finally {
            unlink($probe);
        }
        return 'S3 upload/delete OK: ' . Config::get('backups.s3.bucket') . ' at ' . Config::get('backups.s3.endpoint');
    }
}
