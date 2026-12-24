<?php
declare(strict_types=1);

namespace ManageHost\Backup;

/**
 * Where backup archives go. The control server holds the S3 credentials and
 * talks to storage itself (DirectStore). Every other server goes through the
 * control server's broker (BrokeredStore): it can upload new backups and read
 * the ones it is entitled to, but holds nothing that can delete or overwrite
 * a stored backup.
 */
interface BackupStore
{
    /** Upload a finished backup archive; returns the object's key. @param array<string, mixed> $backup the backups row */
    public function put(array $backup, string $path): string;

    /** Download a backup's archive to $dest. @param array<string, mixed> $backup */
    public function get(array $backup, string $dest): void;

    /** Whether this server may delete from storage (retention runs where this is true). */
    public function canDelete(): bool;

    /** Delete a stored object, from the bucket it's in (null: the platform's, else a BackupTargets id). */
    public function delete(string $key, ?int $targetId = null): void;

    /** Upload and read back a small object; returns a description of the target. */
    public function test(): string;
}
