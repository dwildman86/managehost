<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;

/**
 * What each site's files use on its server, measured hourly there, and its disk limit held by
 * the kernel where the server has disk quotas on (`mh quotas enable`).
 *
 * The limit is the site's SiteLimits disk_gb: writes past it fail for that site alone (its own
 * files; logs and uploads included), so it can't fill the disk its neighbours and MySQL need.
 * Files are held to 100,000 per GB. Without quotas on, the size is still measured, and the
 * alert at 90% (Alerts) still tells us and the customer.
 */
final class SiteUsage
{
    public const FILES_PER_GB = 100000;

    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    /** Measure (and hold to their limits) the sites on this server. @return int sites measured */
    public function collect(int $serverId): int
    {
        $n = 0;
        $quotaMount = null;
        foreach ($this->db->all(
            "SELECT DISTINCT s.* FROM sites s JOIN site_placements p ON p.site_id = s.id WHERE p.server_id = ? AND p.status = 'active'",
            [$serverId],
        ) as $site) {
            $user = (string) $site['system_user'];
            if (!\ManageHost\Core\Validator::systemUser($user)) {
                continue;
            }
            $home = Paths::siteHome($user);
            if (!is_dir($home)) {
                continue;
            }
            [$bytes, $files] = $this->measure($home);
            $this->db->update('sites', ['disk_bytes' => $bytes, 'disk_files' => $files, 'usage_checked_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$site['id']]);
            $quotaMount ??= $this->quotaMount($home) ?? '';
            if ($quotaMount !== '') {
                $this->applyQuota($user, SiteLimits::for($this->db, $site)['disk_gb'], $quotaMount);
            }
            $n++;
        }
        return $n;
    }

    /** @return array{0: int, 1: int} bytes on disk, files */
    public function measure(string $dir): array
    {
        [$code, $out] = $this->system->run(['du', '-s', '-B1', '-x', $dir], false);
        $bytes = $code === 0 || preg_match('/^\d+/', $out) ? (int) $out : 0;
        [, $out] = $this->system->run(['du', '-s', '--inodes', '-x', $dir], false);
        return [$bytes, (int) $out];
    }

    /** The filesystem holding $dir, when user quotas are on there. */
    public function quotaMount(string $dir): ?string
    {
        [$code, $mount] = $this->system->run(['findmnt', '-n', '-o', 'TARGET', '-T', $dir], false);
        $mount = trim($mount);
        if ($code !== 0 || $mount === '' || !is_executable('/usr/sbin/quotaon')) {
            return null;
        }
        [, $state] = $this->system->run(['/usr/sbin/quotaon', '-pu', $mount], false);
        return str_contains($state, 'is on') ? $mount : null;
    }

    /** Hold the site's user to $gb (0: no limit). Hard limit 10% above, so a moment's overrun doesn't break a write. */
    public function applyQuota(string $user, int $gb, string $mount): void
    {
        $softKb = $gb > 0 ? $gb * 1048576 : 0;
        $hardKb = $gb > 0 ? (int) ($softKb * 1.1) : 0;
        $softFiles = $gb > 0 ? $gb * self::FILES_PER_GB : 0;
        $hardFiles = $gb > 0 ? (int) ($softFiles * 1.1) : 0;
        $this->system->run(['/usr/sbin/setquota', '-u', $user, (string) $softKb, (string) $hardKb, (string) $softFiles, (string) $hardFiles, $mount], false);
    }

    /**
     * Turn user quotas on for the filesystem that holds the sites (ext4: in fstab, remounted, counted).
     * Run once per server: `mh quotas enable`. @return string what was done
     */
    public function enable(string $sitesDir): string
    {
        [$code, $info] = $this->system->run(['findmnt', '-n', '-o', 'TARGET,FSTYPE,OPTIONS', '-T', $sitesDir], false);
        if ($code !== 0 || !preg_match('/^(\S+)\s+(\S+)\s+(\S+)/', trim($info), $m)) {
            throw new ProvisioningException("Can't find the filesystem holding {$sitesDir}");
        }
        [, $mount, $type, $options] = $m;
        if ($type !== 'ext4') {
            throw new ProvisioningException("{$mount} is {$type}: quotas are set up here for ext4 only (XFS needs them on at boot: add uquota to its mount options and reboot)");
        }
        $this->system->run(['apt-get', 'install', '-y', '-qq', 'quota']);
        if (!preg_match('/(^|,)(usr|usrj)?quota(=|,|$)/', $options)) {
            $fstab = (string) file_get_contents('/etc/fstab');
            $lines = explode("\n", $fstab);
            $done = false;
            foreach ($lines as $i => $line) {
                $f = preg_split('/\s+/', trim($line));
                if (!$done && count($f) >= 4 && !str_starts_with($f[0], '#') && $f[1] === $mount) {
                    $f[3] .= ',usrquota';
                    $lines[$i] = implode("\t", $f);
                    $done = true;
                }
            }
            if (!$done) {
                throw new ProvisioningException("{$mount} isn't in /etc/fstab: add usrquota to its options by hand");
            }
            copy('/etc/fstab', '/etc/fstab.before-quotas');
            $this->system->writeFile('/etc/fstab', implode("\n", $lines), 0644, 'root', 'root');
            $this->system->run(['mount', '-o', 'remount,usrquota', $mount]);
        }
        $this->system->run(['/usr/sbin/quotacheck', '-cum', $mount], false);
        $this->system->run(['/usr/sbin/quotaon', '-u', $mount]);
        return "user quotas on for {$mount}; each site is held to its disk limit within the hour";
    }
}
