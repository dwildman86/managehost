<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * What one site may use, so one busy, attacked or broken site can't take its server down
 * for everyone else on it.
 *
 * - PHP: at most `workers` PHP-FPM processes, each held to `php_memory_mb` (php_admin_value,
 *   so the site can't raise it with ini_set). Its web traffic can use no more than
 *   workers × php_memory_mb.
 * - Its queue workers, Redis and scheduler run in their own systemd slice
 *   (mh-site-<user>.slice) with MemoryMax, CPUQuota and TasksMax: past them the site's own
 *   process is slowed or stopped, never a neighbour's.
 * - Disk: `disk_gb` (DiskQuota), and its database user `db_connections` connections at once.
 *
 * Shared hosts use hosting.site_limits (lower); a customer's own servers use
 * hosting.dedicated_limits. A customer's own figures (users.site_*) win over both.
 */
final class SiteLimits
{
    public const SHARED = ['workers' => 4, 'php_memory_mb' => 256, 'memory_mb' => 1024, 'cpu_percent' => 100, 'tasks' => 256, 'disk_gb' => 10, 'db_connections' => 20];
    public const DEDICATED = ['workers' => 10, 'php_memory_mb' => 256, 'memory_mb' => 0, 'cpu_percent' => 0, 'tasks' => 0, 'disk_gb' => 0, 'db_connections' => 0];

    /**
     * The site's limits. 0 means no limit.
     * @param array<string, mixed> $site
     * @return array{shared: bool, workers: int, php_memory_mb: int, memory_mb: int, cpu_percent: int, tasks: int, disk_gb: int, db_connections: int}
     */
    public static function for(Database $db, array $site): array
    {
        $shared = self::onSharedHost($db, (int) $site['id']);
        $limits = array_merge($shared ? self::SHARED : self::DEDICATED, array_map('intval', (array) Config::get($shared ? 'hosting.site_limits' : 'hosting.dedicated_limits', [])));
        if (!$shared) {
            // Before these limits, every site had php.max_children workers: keep that on customers' own servers.
            $limits['workers'] = (int) Config::get('php.max_children', $limits['workers']);
        }
        $owner = $site['user_id'] ? $db->first('SELECT site_php_workers, site_memory_mb, site_disk_gb, site_db_connections FROM users WHERE id = ?', [$site['user_id']]) : null;
        foreach (['site_php_workers' => 'workers', 'site_memory_mb' => 'memory_mb', 'site_disk_gb' => 'disk_gb', 'site_db_connections' => 'db_connections'] as $col => $key) {
            if ($owner !== null && $owner[$col] !== null) {
                $limits[$key] = (int) $owner[$col];
            }
        }
        $limits['workers'] = max(1, min(200, $limits['workers']));
        $limits['php_memory_mb'] = max(64, min(4096, $limits['php_memory_mb']));
        return ['shared' => $shared] + $limits;
    }

    /** Whether any of the site's servers is a shared host (customers without a server of their own). */
    public static function onSharedHost(Database $db, int $siteId): bool
    {
        return (bool) $db->scalar(
            "SELECT 1 FROM site_placements p JOIN servers s ON s.id = p.server_id
              WHERE p.site_id = ? AND p.status <> 'removing' AND s.shared_host = 1 AND s.user_id IS NULL LIMIT 1",
            [$siteId],
        );
    }

    public static function slice(string $user): string
    {
        return 'mh-site-' . str_replace('_', '-', $user) . '.slice';
    }

    /** Whether this server runs systemd (not a container): only then are slices used. */
    public static function systemd(): bool
    {
        return (bool) Config::get('hosting.slices', is_dir('/run/systemd/system'));
    }

    /** The slice's unit file, or null when it has no limits. @param array<string, int|bool> $limits */
    public static function sliceUnit(string $domain, array $limits): ?string
    {
        $lines = [];
        if ((int) $limits['memory_mb'] > 0) {
            $lines[] = 'MemoryMax=' . (int) $limits['memory_mb'] . 'M';
            $lines[] = 'MemoryHigh=' . (int) floor((int) $limits['memory_mb'] * 0.9) . 'M';
            $lines[] = 'MemorySwapMax=0';
        }
        if ((int) $limits['cpu_percent'] > 0) {
            $lines[] = 'CPUQuota=' . (int) $limits['cpu_percent'] . '%';
        }
        if ((int) $limits['tasks'] > 0) {
            $lines[] = 'TasksMax=' . (int) $limits['tasks'];
        }
        if ($lines === []) {
            return null;
        }
        return "# Managed by ManageHost for {$domain}: its workers, Redis and scheduler.\n[Unit]\nDescription=ManageHost site {$domain}\n\n[Slice]\n" . implode("\n", $lines) . "\n";
    }

    /** Write (or remove) the site's slice. @param array<string, mixed> $site */
    public static function writeSlice(System $system, array $site, array $limits): void
    {
        if (!self::systemd()) {
            return;
        }
        $path = '/etc/systemd/system/' . self::slice((string) $site['system_user']);
        $unit = self::sliceUnit((string) $site['domain'], $limits);
        $current = is_file($path) ? (string) file_get_contents($path) : null;
        if ($unit === $current) {
            return;
        }
        if ($unit === null) {
            $system->removeFile($path);
        } else {
            $system->writeFile($path, $unit, 0644, 'root', 'root');
        }
        $system->run(['systemctl', 'daemon-reload'], false);
    }

    /**
     * The prefix that runs a command as the site's user inside its slice (root runs it: supervisord,
     * cron), or null without systemd, where the caller drops to the user itself.
     */
    public static function runAs(string $user): ?string
    {
        if (!self::systemd()) {
            return null;
        }
        return '/usr/bin/systemd-run --scope --quiet --collect --slice=' . self::slice($user) . " --uid={$user} --gid={$user} --";
    }

    public static function removeSlice(System $system, string $user): void
    {
        $path = '/etc/systemd/system/' . self::slice($user);
        if (is_file($path)) {
            $system->removeFile($path);
            $system->run(['systemctl', 'daemon-reload'], false);
        }
    }
}
