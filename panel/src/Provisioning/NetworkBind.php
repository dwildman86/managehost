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
        if (!self::matches(self::mounts(), $point, "{$mount}/{$user}")) {
            return false;
        }
        clearstatcache();
        $st = @stat($point);
        return $st !== false && $st['uid'] === NodeProvisioner::siteUid($site);
    }

    /**
     * Is exactly the folder $source (on the filesystem that contains it)
     * what's mounted at $point? Pure, so it can be tested with real
     * mountinfo lines.
     *
     * Local filesystems record a bind mount's subfolder in the root column
     * ("/mh_site3"). NFS doesn't: every NFS mount shows root "/" and carries
     * the folder in its source instead ("server:/export/x/mh_site3"), so for
     * NFS the source is compared.
     * @param list<array{dev: string, root: string, point: string, fstype?: string, source?: string}> $entries
     */
    public static function matches(array $entries, string $point, string $source): bool
    {
        $at = null;
        foreach ($entries as $e) {
            if ($e['point'] === $point) {
                $at = $e; // the last one is on top
            }
        }
        $fs = self::containing(array_values(array_filter($entries, static fn ($e) => $e['point'] !== $point)), $source);
        if ($at === null || $fs === null || $at['dev'] !== $fs['dev']) {
            return false;
        }
        $sub = substr($source, strlen(rtrim($fs['point'], '/')));   // "/mh_site3"
        if ($at['root'] === rtrim($fs['root'], '/') . $sub) {
            return true;
        }
        $nfs = str_starts_with((string) ($fs['fstype'] ?? ''), 'nfs');
        return $nfs && ($at['fstype'] ?? '') === ($fs['fstype'] ?? '') && $at['root'] === $fs['root']
            && isset($at['source'], $fs['source']) && $at['source'] === rtrim((string) $fs['source'], '/') . $sub;
    }

    /**
     * The server's own mount table (PID 1's view). A worker started by systemd
     * with namespacing options lives in a private mount namespace: its own
     * view would show mounts nginx and PHP-FPM never see.
     * @return list<array{dev: string, root: string, point: string, fstype: string, source: string}>
     */
    public static function mounts(): array
    {
        $file = self::privateNamespace() ? '/proc/1/mountinfo' : '/proc/self/mountinfo';
        return self::parseMountinfo(@file($file, FILE_IGNORE_NEW_LINES) ?: []);
    }

    /** Is this process in a different mount namespace from the server's (PID 1)? */
    public static function privateNamespace(): bool
    {
        $mine = @readlink('/proc/self/ns/mnt');
        $host = @readlink('/proc/1/ns/mnt');
        return $mine !== false && $host !== false && $mine !== $host;
    }

    /** A mount command run in the server's mount namespace, so everything on the server sees it. @param list<string> $args @return list<string> */
    public static function hostCommand(array $args): array
    {
        return self::privateNamespace() ? ['nsenter', '--mount=/proc/1/ns/mnt', '--', ...$args] : $args;
    }

    /**
     * @param list<string> $lines
     * @return list<array{dev: string, root: string, point: string, fstype: string, source: string}>
     */
    public static function parseMountinfo(array $lines): array
    {
        $unescape = static fn (string $v) => (string) preg_replace_callback('/\\\\([0-7]{3})/', static fn ($m) => chr((int) octdec($m[1])), $v);
        $out = [];
        foreach ($lines as $line) {
            $f = explode(' ', trim($line));
            $dash = array_search('-', $f, true); // optional fields end at " - ", then fstype and source
            if (count($f) >= 5) {
                $out[] = [
                    'dev' => $f[2], 'root' => $unescape($f[3]), 'point' => $unescape($f[4]),
                    'fstype' => $dash !== false ? (string) ($f[$dash + 1] ?? '') : '',
                    'source' => $dash !== false ? $unescape((string) ($f[$dash + 2] ?? '')) : '',
                ];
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
        $lock = fopen('/run/managehost-network-bind.lock', 'c');
        if ($lock !== false) {
            flock($lock, LOCK_EX); // one mount at a time on this server, whichever worker asks
        }
        try {
            $this->ensureLocked($site, $mount, $user);
        } finally {
            if ($lock !== false) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }

    /** @param array<string, mixed> $site */
    private function ensureLocked(array $site, string $mount, string $user): void
    {
        $point = self::point($user);
        $this->tidy($mount, $user);
        if ($this->bound($site, $mount)) {
            return;
        }
        while (self::isMounted($point)) {
            if (!$this->unmount($point)) { // something else is mounted there
                break;
            }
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
        [$code, $out] = $this->system->run(self::hostCommand(['mount', '--bind', $source, $point]), false);
        if ($code !== 0) {
            throw new ProvisioningException('Could not mount the site\'s network storage folder: ' . trim($out));
        }
        // Private: nothing mounted here later is copied back onto the storage's own mount.
        $this->system->run(self::hostCommand(['mount', '--make-private', $point]), false);
        if (!$this->bound($site, $mount)) {
            $this->unmount($point);
            throw new ProvisioningException("Refused the network storage mount for {$user}: what got mounted isn't the site's own folder on the storage");
        }
        $this->system->log("network storage mounted at {$point}");
    }

    /**
     * Undo duplicates: extra binds stacked at <home>/network (only the bottom
     * one is kept), and any copy mounted over the storage's own folder
     * <mount>/<user> (which propagation of a stacked bind can create).
     */
    private function tidy(string $mount, string $user): void
    {
        $point = self::point($user);
        $layers = count(array_filter(self::mounts(), static fn ($e) => $e['point'] === $point));
        for ($i = 1; $i < $layers; $i++) {
            if (!$this->unmount($point)) {
                break;
            }
        }
        $stray = "{$mount}/{$user}";
        for ($i = 0; $i < 10 && self::isMounted($stray); $i++) {
            if (!$this->unmount($stray)) {
                break;
            }
        }
        if ($layers > 1) {
            $this->system->log("removed " . ($layers - 1) . " duplicate network storage mount(s) for {$user}");
        }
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
        [$code] = $this->system->run(self::hostCommand(['umount', $point]), false);
        if ($code !== 0) {
            [$code] = $this->system->run(self::hostCommand(['umount', '-l', $point]), false); // busy: detach now, finish when released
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
                $dupes = count(array_filter(self::mounts(), static fn ($e) => $e['point'] === self::point($user))) > 1 || self::isMounted("{$mount}/{$user}");
                if ($dupes || !$bind->bound($site, $mount)) {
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
