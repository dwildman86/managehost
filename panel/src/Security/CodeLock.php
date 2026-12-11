<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\Releases;
use ManageHost\Provisioning\System;

/**
 * Read-only site code (per site, git deploys). A sealed release belongs to
 * root: the site's PHP reads it through an ACL and nginx through its group,
 * but nothing running as the site can change, add or delete a file in it.
 * Only the shared paths (storage, uploads, .env) stay writable: they're
 * links out of the release into shared/, which still belongs to the site.
 *
 * Releases are sealed after their build and release commands, before they
 * take traffic. Sealing starts by closing the release to everyone but root,
 * so nothing can swap a folder for a link while it runs; the walk never
 * follows links (chown -h, setfacl -P, chmod skips them).
 */
final class CodeLock
{
    public function __construct(private readonly System $system)
    {
    }

    public function seal(string $dir, string $user): void
    {
        $this->guard($dir, $user);
        $this->system->run(['chown', 'root:root', $dir]);
        $this->system->run(['chmod', '0700', $dir]);
        $this->system->run(['chown', '-R', '-h', 'root:www-data', $dir]);
        $this->system->run(['chmod', '-R', 'u=rwX,g=rX,o=', $dir]);
        $this->system->run(['setfacl', '-R', '-P', '-m', "u:{$user}:rX,m::rX", $dir]);
        $this->system->run(['chmod', '0750', $dir]);
        $this->system->run(['setfacl', '-m', "u:{$user}:rx,m::rx", $dir]);
    }

    public function unseal(string $dir, string $user): void
    {
        $this->guard($dir, $user);
        $this->system->run(['chown', 'root:root', $dir]);
        $this->system->run(['chmod', '0700', $dir]);
        $this->system->run(['setfacl', '-R', '-P', '-b', $dir]);
        $this->system->run(['chown', '-R', '-h', "{$user}:www-data", $dir]);
        $this->system->run(['chmod', '-R', 'u+rwX,g+rX,g-w,o-rwx', $dir]);
        $this->system->run(['chmod', '2750', $dir]);
    }

    /** Whether a release is sealed (root owns it). */
    public static function sealed(string $dir): bool
    {
        $st = @lstat($dir);
        return $st !== false && $st['uid'] === 0 && is_dir($dir) && !is_link($dir);
    }

    /**
     * Seal or unseal every release of a site on this server.
     * @param array<string, mixed> $site
     * @return int releases changed
     */
    public function apply(array $site): int
    {
        if (empty($site['deploy_repo'])) {
            return 0; // files managed over SFTP or by the panel's WordPress manager stay the site's
        }
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        $want = !empty($site['code_lock']);
        $n = 0;
        foreach (Releases::onDisk($home) as $release) {
            $dir = "{$home}/releases/{$release}";
            if (self::sealed($dir) === $want) {
                continue;
            }
            $want ? $this->seal($dir, $user) : $this->unseal($dir, $user);
            $n++;
        }
        $this->system->log(($want ? 'code lock on: sealed ' : 'code lock off: opened ') . "{$n} release(s)");
        return $n;
    }

    private function guard(string $dir, string $user): void
    {
        if (!preg_match('/^[a-z_][a-z0-9_-]{0,31}$/', $user)) {
            throw new \InvalidArgumentException("Invalid site user {$user}");
        }
        if (is_link($dir) || !is_dir($dir) || !preg_match('#/releases/[^/]+$#', $dir)) {
            throw new \InvalidArgumentException("Not a release folder: {$dir}");
        }
    }
}
