<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Services\Placements;

/**
 * Storage credentials belong on the control server only. Servers that joined
 * before backups went through the control server's broker were given them;
 * updates remove them (`mh backup scrub-credentials`), and host checks report
 * any server that still has them.
 */
final class BackupCredentials
{
    /** Whether this server holds credentials it shouldn't. */
    public static function misplaced(): bool
    {
        return !Placements::isControl() && (trim((string) Config::get('backups.s3.secret_key', '')) !== '' || trim((string) Config::get('backups.offsite.secret_key', '')) !== '');
    }

    /**
     * Remove backups.s3 and backups.offsite from config.php and secrets.php in $dir. Returns the files changed.
     * @return list<string>
     */
    public static function scrub(string $dir): array
    {
        $changed = [];
        foreach (['config.php', 'secrets.php'] as $name) {
            $file = "{$dir}/{$name}";
            if (!is_file($file)) {
                continue;
            }
            $items = require $file;
            if (!is_array($items) || !isset($items['backups']) || !is_array($items['backups']) || (!array_key_exists('s3', $items['backups']) && !array_key_exists('offsite', $items['backups']))) {
                continue;
            }
            unset($items['backups']['s3'], $items['backups']['offsite']);
            $mode = fileperms($file) & 0777;
            $tmp = "{$file}.tmp-" . bin2hex(random_bytes(4));
            $php = "<?php\n// Storage credentials removed: on this server, backups go through the control server.\nreturn " . var_export($items, true) . ";\n";
            if (file_put_contents($tmp, $php) === false) {
                throw new \RuntimeException("Cannot write {$tmp}");
            }
            chmod($tmp, $mode);
            @chown($tmp, (int) fileowner($file));
            @chgrp($tmp, (int) filegroup($file));
            rename($tmp, $file);
            $changed[] = $file;
        }
        return $changed;
    }
}
