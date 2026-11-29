<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Core\Validator;

/**
 * A site's folder on network storage, mounted inside its home.
 *
 * `<mount>/<site user>` is bind-mounted at `<home>/network`, and every
 * shared path is a *relative* link into it (shared/public/uploads ->
 * ../../network/public/uploads). Relative links resolve the same for PHP
 * and nginx outside the SFTP chroot and for SFTP inside it, so files
 * uploaded either way land directly on the network storage.
 *
 * The source folder belongs to the customer, who could swap it for a link
 * between our check and the mount. So after mounting we check what actually
 * got mounted, in the kernel's mount table: the storage's filesystem, exactly
 * the folder <mount>/<user>, owned by the site's user. Anything else is
 * unmounted straight away.
 *
 * When the bind is missing (storage down at boot), `network/` is an empty,
 * root-owned folder: writes fail rather than silently going to local disk.
 * The agent re-creates missing binds every minute, and converts links from
 * before this change.
 */
final class NetworkBind
{
    public function __construct(private readonly System $system)
    {
    }

    public static function point(string $user): string
    {
        return Paths::siteHome($user) . '/network';
    }

    /**
     * The site's folder on the storage is what's mounted at <home>/network:
     * the mount table must show, at that point, the same filesystem as the
     * storage and exactly the folder <mount>/<user> within it (a link swapped
     * in would show as a different folder), owned by the site's user.
     * @param array<string, mixed> $site
     */
    public function bound(array $site, string $mount): bool
    {
        $user = (string) $site['system_user'];
        $point = self::point($user);
        $entries = self::mounts();
        $at = null;
        foreach ($entries as $e) {
            if ($e['point'] === $point) {
                $at = $e; // the last one is on top
            }
        }
        $fs = self::containing($entries, "{$mount}/{$user}");
        if ($at === null || $fs === null) {
            return false;
        }
        $expected = rtrim($fs['root'], '/') . substr("{$mount}/{$user}", strlen(rtrim($fs['point'], '/')));
        clearstatcache();
        $st = @stat($point);
        return $at['dev'] === $fs['dev'] && $at['root'] === $expected
            && $st !== false && $st['uid'] === NodeProvisioner::siteUid($site);
    }

    /** @return list<array{dev: string, root: string, point: string}> from /proc/self/mountinfo */
    public static function mounts(): array
    {
        $unescape = static fn (string $v) => (string) preg_replace_callback('/\\\\([0-7]{3})/', static fn ($m) => chr((int) octdec($m[1])), $v);
        $out = [];
        foreach (@file('/proc/self/mountinfo', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $f = explode(' ', $line);
            if (count($f) >= 5) {
                $out[] = ['dev' => $f[2], 'root' => $unescape($f[3]), 'point' => $unescape($f[4])];
            }
        }
        return $out;
    }

    /**
     * The mount a path lives on (the longest mount point that contains it).
     * @param list<array{dev: string, root: string, point: string}> $entries
     * @return array{dev: string, root: string, point: string}|null
     */
    private static function containing(array $entries, string $path): ?array
    {
        $best = null;
        foreach ($entries as $e) {
            $p = rtrim($e['point'], '/');
            if (($p === '' || $path === $p || str_starts_with($path, $p . '/')) && ($best === null || strlen($p) >= strlen(rtrim($best['point'], '/')))) {
                $best = $e;
            }
        }
        return $best;
    }

    public static function isMounted(string $point): bool
    {
        foreach (self::mounts() as $e) {
            if ($e['point'] === $point) {
                return true;
            }
        }
        return false;
    }

    /**
     * Make sure `<mount>/<user>` is mounted at `<home>/network`. The folder
     * on the storage must already exist (it is created as the site user).
     * @param array<string, mixed> $site
     */
    public function ensure(array $site, string $mount): void
    {
        $user = (string) $site['system_user'];
        if (!Validator::systemUser($user) || !preg_match('#^/[A-Za-z0-9._/-]+$#', $mount) || str_contains($mount, '..')) {
            throw new ProvisioningException('Invalid site user or storage path');
        }
        if ($this->bound($site, $mount)) {
            return;
        }
        $point = self::point($user);
        if (self::isMounted($point)) {
            $this->unmount($point); // something else is mounted there
        }
        if (is_link($point) || (file_exists($point) && !is_dir($point))) {
            throw new ProvisioningException("{$point} is not a directory");
        }
        $this->system->ensureDir($point, 0755, 'root', 'root');
        $source = "{$mount}/{$user}";
        clearstatcache();
        if (is_link($source) || !is_dir($source)) {
            throw new ProvisioningException("The site's folder on network storage is missing or not a folder: {$source}");
        }
        [$code, $out] = $this->system->run(['mount', '--bind', $source, $point], false);
        if ($code !== 0) {
            throw new ProvisioningException('Could not mount the site\'s network storage folder: ' . trim($out));
        }
        if (!$this->bound($site, $mount)) {
            $this->unmount($point);
            throw new ProvisioningException("Refused the network storage mount for {$user}: what got mounted isn't the site's own folder on the storage");
        }
        $this->system->log("network storage mounted at {$point}");
    }

    /** Unmount the site's network folder (removing a site). */
    public function release(string $user): void
    {
        $point = self::point($user);
        while (self::isMounted($point)) {
            if (!$this->unmount($point)) {
                break;
            }
        }
    }

    private function unmount(string $point): bool
    {
        [$code] = $this->system->run(['umount', $point], false);
        if ($code !== 0) {
            [$code] = $this->system->run(['umount', '-l', $point], false); // busy: detach now, finish when released
        }
        return $code === 0;
    }

    /**
     * The link from shared/<path> into network/, relative so that it resolves
     * the same inside the SFTP chroot (whose root is the site's home).
     */
    public static function linkTarget(string $path): string
    {
        return str_repeat('../', substr_count($path, '/') + 1) . 'network/' . $path;
    }

    /**
     * Agent, every minute: re-create missing binds for this server's sites on
     * network storage, and turn links made before relative links existed into
     * relative ones. Returns the number of sites fixed.
     */
    public static function maintain(Database $db, System $system, int $serverId): int
    {
        $mount = rtrim((string) $db->scalar('SELECT shared_storage_path FROM servers WHERE id = ?', [$serverId]), '/');
        if ($mount === '' || !Heartbeat::storageOk($mount)) {
            return 0; // not configured, or not answering: don't touch it
        }
        $bind = new self($system);
        $fixed = 0;
        $sites = $db->all(
            "SELECT s.* FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE s.shared_storage = 'network' AND p.status IN ('active','pending','error')",
            [$serverId],
        );
        foreach ($sites as $site) {
            $user = (string) $site['system_user'];
            if (!Validator::systemUser($user) || !is_dir(Paths::siteHome($user)) || !is_dir("{$mount}/{$user}")) {
                continue;
            }
            try {
                $changed = false;
                if (!$bind->bound($site, $mount)) {
                    $bind->ensure($site, $mount);
                    $changed = true;
                }
                $changed = $bind->relink($site, $mount) || $changed;
                $fixed += $changed ? 1 : 0;
            } catch (\Throwable $e) {
                fwrite(STDERR, "network storage {$user}: {$e->getMessage()}\n");
            }
        }
        return $fixed;
    }

    /**
     * Replace absolute links into the storage with relative ones (as the site
     * user: shared/ is the customer's). @param array<string, mixed> $site
     */
    public function relink(array $site, string $mount): bool
    {
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        $script = '';
        foreach (Releases::sharedPaths((string) $site['shared_paths']) as $path) {
            $link = "{$home}/shared/{$path}";
            if (is_link($link) && readlink($link) === "{$mount}/{$user}/{$path}") {
                $script .= 'ln -sfn ' . escapeshellarg(self::linkTarget($path)) . ' ' . escapeshellarg("shared/{$path}") . "\n";
            }
        }
        if ($script === '') {
            return false;
        }
        [$code, $out] = $this->system->run(['runuser', '-u', $user, '--', 'env', '-i', 'PATH=/usr/bin:/bin', '/bin/bash', '-c', 'set -e; cd ' . escapeshellarg($home) . "\n" . $script], false);
        if ($code !== 0) {
            throw new ProvisioningException('Could not update shared links: ' . trim($out));
        }
        return true;
    }
}
