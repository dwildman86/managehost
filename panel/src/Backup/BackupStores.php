<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\Placements;

final class BackupStores
{
    public static function fromConfig(Database $db): BackupStore
    {
        // Only the control server talks to storage itself, even where an older install left
        // credentials on a server (mh backup scrub-credentials removes them).
        if (Placements::isControl()) {
            return new DirectStore($db, S3Client::fromConfig((array) Config::get('backups.s3', [])));
        }
        return new BrokeredStore($db);
    }

    /**
     * The object key for a backup: {prefix}/{panel domain}/sites/{domain}/{year}/… for
     * sites, …/server[-id]/{year}/… for servers. Always chosen by the control server.
     * @param array<string, mixed> $backup
     */
    public static function keyFor(array $backup, ?int $time = null): string
    {
        $time ??= time();
        $prefix = trim((string) Config::get('backups.prefix', 'managehost'), '/');
        $host = preg_replace('/[^a-z0-9.\-]/', '', strtolower((string) Config::get('app.panel_domain', 'server'))) ?: 'server';
        if ($backup['kind'] === 'site') {
            $label = preg_replace('/[^a-z0-9.\-]/', '', strtolower((string) $backup['label'])) ?: 'site';
            $folder = "sites/{$label}";
        } elseif ($backup['kind'] === 'binlog') {
            $label = preg_replace('/[^a-z0-9_]/', '', strtolower((string) $backup['label'])) ?: 'database';
            $folder = "binlog/{$label}";
        } else {
            $server = (int) ($backup['server_id'] ?? 1);
            $folder = $server === 1 ? 'server' : "server-{$server}";
        }
        $ext = $backup['kind'] === 'binlog' ? 'sql.mhenc' : ((int) $backup['encrypted'] ? 'tar.mhenc' : 'tar');
        return "{$prefix}/{$host}/{$folder}/" . gmdate('Y', $time) . '/' . gmdate('Ymd-His', $time) . "-{$backup['id']}.{$ext}";
    }
}
