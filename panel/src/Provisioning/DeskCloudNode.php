<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Validator;

/**
 * Desk cloud on a server: desk-cloud's own account and what only it can reach.
 *
 * Two accounts serve one Desk cloud site. The site's own (mh_siteN) runs Desk: its PHP pool, its releases and
 * the scheduler line that runs every organisation's Desk work (`due --orgs`). desk-cloud's (mh_dcN) runs the
 * billing site (its own PHP pool), the platform's scheduler line (`due --platform`: billing, backups, alerts) and
 * console commands starting `desk-cloud`. Only desk-cloud's account can read admin.php, which holds Stripe's key,
 * GhostParse's reseller key and the MySQL account that creates databases. So code running as the site, Desk
 * itself or anything that gets into it, never holds them.
 *
 *     <home>/desk-cloud            root:mh_dcN  0750, +site r-x, +www-data --x   (root's: neither account can
 *     ├── code/                    root:mh_dcN  0750, +site r-X, +www-data r-X    add, move or swap anything here)
 *     ├── config.php               root:mh_dcN  0640, +site r--   (the registry read-only; the key's path)
 *     ├── platform.key             root:mh_dcN  0640, +site r--   (Desk opens each organisation's secrets)
 *     ├── admin.php                root:mh_dcN  0640              (desk-cloud's account only)
 *     ├── orgs/                    mh_dcN:mh_dcN 2770, +site rwx, both by default (organisations' files)
 *     └── .home/                   mh_dcN 0700 (its HOME, temporary files and PHP sessions)
 *
 * Everything inside folders an account owns is made as that account (runuser), never by root following a path
 * that account could have swapped for a link.
 */
final class DeskCloudNode
{
    public function __construct(private readonly System $system)
    {
    }

    public static function dir(array $site): string
    {
        return Paths::siteHome((string) $site['system_user']) . '/' . AppPresets::CLOUD_DIR;
    }

    /** The account's numeric IDs: the site's plus a million, the same on every server (like the site's). */
    public static function uid(array $site): int
    {
        return NodeProvisioner::siteUid($site) + 1_000_000;
    }

    /** Set up (or put right) the account, its folder, its PHP pool. Safe to run again. @param array<string, mixed> $site */
    public function ensure(array $site): void
    {
        $user = AppPresets::cloudUser($site) ?? throw new ProvisioningException('Not a Desk cloud site');
        $siteUser = (string) $site['system_user'];
        if (!Validator::systemUser($siteUser) || !Validator::cloudUser($user)) {
            throw new ProvisioningException('Unexpected account names');
        }
        $home = Paths::siteHome($siteUser);
        $dir = self::dir($site);
        if (!is_dir($home) || is_link($home) || is_link($dir)) {
            throw new ProvisioningException("{$home} isn't set up");
        }
        $this->ensureUser($site, $user, $dir);

        $this->system->ensureDir($dir, 0750, 'root', $user);
        $this->acl($dir, ["u:{$siteUser}:rx", 'u:www-data:x', 'm::rx']);
        // Logs: root's folder, which the site's account reads; desk-cloud's account writes its own two files there.
        $this->system->run(['setfacl', '-m', "u:{$user}:x", "{$home}/logs"], false);
        foreach (['desk-cloud.log', 'desk-cloud-error.log', 'desk-cloud-slow.log'] as $log) {
            $path = "{$home}/logs/{$log}";
            if (is_link($path)) {
                unlink($path);
            }
            if (!is_file($path)) {
                touch($path);
            }
            chown($path, $user);
            chgrp($path, $siteUser); // the site's account reads its logs (the panel's log viewer)
            chmod($path, 0640);
        }

        // Its home: root makes it here (its folder is root's, so nothing can be swapped in first); what's inside,
        // the account makes itself.
        if (!is_dir("{$dir}/.home")) {
            $this->system->ensureDir("{$dir}/.home", 0700, $user, $user);
        }
        $this->asUser($user, ['mkdir', '-p', '-m', '0700', "{$dir}/.home/tmp", "{$dir}/.home/tmp/sessions"]);

        // The organisations' files: desk-cloud's account owns the folder; both accounts can read and write
        // everything in it, now and later (default entries), whichever made it.
        if (!is_dir("{$dir}/orgs")) {
            $this->system->ensureDir("{$dir}/orgs", 02770, $user, $user);
        } elseif ((int) (lstat("{$dir}/orgs")['uid'] ?? -1) !== self::uid($site)) {
            throw new ProvisioningException("{$dir}/orgs belongs to someone else: move it aside and run this again");
        } else {
            chmod("{$dir}/orgs", 02770);
        }
        $this->acl("{$dir}/orgs", ["u:{$siteUser}:rwx", 'm::rwx']);
        $this->acl("{$dir}/orgs", ["u:{$siteUser}:rwx", "u:{$user}:rwx", 'm::rwx'], true);

        // Code and settings: root's, readable as the table above says.
        if (is_dir("{$dir}/code") && !is_link("{$dir}/code")) {
            $this->system->run(['chown', '-R', '-h', "root:{$user}", "{$dir}/code"]);
            $this->system->run(['chmod', '-R', 'u=rwX,g=rX,o=', "{$dir}/code"]);
            $this->system->run(['setfacl', '-R', '-P', '-m', "u:{$siteUser}:rX,u:www-data:rX,m::rX", "{$dir}/code"]);
        }
        foreach (['config.php' => true, 'platform.key' => true, 'admin.php' => false] as $file => $siteReads) {
            $path = "{$dir}/{$file}";
            if (!is_file($path) || is_link($path)) {
                continue;
            }
            chown($path, 'root');
            chgrp($path, $user);
            chmod($path, 0640);
            $this->system->run(['setfacl', '-b', $path], false);
            if ($siteReads) {
                $this->system->run(['setfacl', '-m', "u:{$siteUser}:r,m::r", $path], false);
            }
        }
        $this->writePool($site);
    }

    /** The preset is gone, or the site is: the account's pool and the account go (its files stay). @param array<string, mixed> $site */
    public function remove(array $site, ?string $user = null): void
    {
        $user ??= preg_match('/^mh_site(\d{1,9})$/', (string) $site['system_user'], $m) ? 'mh_dc' . $m[1] : null;
        if ($user === null || !Validator::cloudUser($user)) {
            return;
        }
        foreach (Validator::phpVersions() as $version) {
            $pool = Paths::fpmPool($version, $user);
            if (is_file($pool)) {
                $this->system->removeFile($pool);
                $this->system->reloadService("php{$version}-fpm");
            }
        }
        if ($this->system->userExists($user)) {
            $this->system->run(['pkill', '-KILL', '-u', $user], false);
            $this->system->run(['userdel', $user], false);
            $this->system->run(['groupdel', $user], false);
        }
    }

    /** The billing site's PHP pool. @param array<string, mixed> $site */
    public function poolConfig(array $site, string $version): string
    {
        $user = (string) AppPresets::cloudUser($site);
        $home = Paths::siteHome((string) $site['system_user']);
        $dir = self::dir($site);
        return Templates::render('fpm-pool.conf', [
            'domain' => AppPresets::billingHost($site) ?? (string) $site['domain'],
            'user' => $user,
            'home' => $dir,
            'socket' => Paths::fpmSocket($user),
            'phpVersion' => $version,
            'maxChildren' => max(2, (int) Config::get('desk_cloud.max_children', 4)),
            'env' => AppPresets::cloudEnv($site, $home),
            'production' => true,
            'tmp' => "{$dir}/.home/tmp",
            // Desk's code too: setting an organisation up creates its tables with Desk's own installer.
            'openBasedir' => "{$dir}/:{$home}/current/:{$home}/releases/",
            'logs' => "{$home}/logs",
            'logPrefix' => 'desk-cloud',
        ]);
    }

    private function writePool(array $site): void
    {
        $version = (string) $site['php_version'];
        if (Validator::phpVersion($version) === null) {
            return;
        }
        $user = (string) AppPresets::cloudUser($site);
        foreach (Validator::phpVersions() as $other) {
            $pool = Paths::fpmPool($other, $user);
            if ($other !== $version && is_file($pool)) {
                $this->system->removeFile($pool);
                $this->system->reloadService("php{$other}-fpm");
            }
        }
        $path = Paths::fpmPool($version, $user);
        $config = $this->poolConfig($site, $version);
        if (is_file($path) && (string) file_get_contents($path) === $config) {
            return;
        }
        $this->system->writeFile($path, $config, 0600, 'root', 'root');
        [$code, $out] = $this->system->run(["php-fpm{$version}", '-t'], false);
        if ($code !== 0) {
            $this->system->removeFile($path);
            throw new ProvisioningException("PHP-FPM {$version} rejected desk-cloud's pool: " . trim($out));
        }
        $this->system->reloadService("php{$version}-fpm");
    }

    /**
     * Put desk-cloud's settings in place (from the panel: config.php, admin.php, the platform key). Only what's
     * given is written; each is checked by PHP before it replaces the one there.
     * @param array<string, mixed> $site
     * @param array{config?: ?string, admin?: ?string, key?: ?string} $files
     */
    public function writeSettings(array $site, array $files): void
    {
        $user = AppPresets::cloudUser($site) ?? throw new ProvisioningException('Not a Desk cloud site');
        $this->ensure($site);
        $dir = self::dir($site);
        $siteUser = (string) $site['system_user'];
        foreach (['config' => 'config.php', 'admin' => 'admin.php', 'key' => 'platform.key'] as $k => $name) {
            $content = $files[$k] ?? null;
            if ($content === null || $content === '') {
                continue;
            }
            if ($k === 'key') {
                $raw = base64_decode(trim($content), true);
                if ($raw === false || strlen($raw) !== 32) {
                    throw new ProvisioningException('The platform key must be 32 bytes, base64');
                }
                $content = trim($content) . "\n";
            } else {
                $this->lint($content, $name);
            }
            $path = "{$dir}/{$name}";
            $this->system->writeFile($path, $content, 0640, 'root', $user);
            $this->system->run(['setfacl', '-b', $path], false);
            if ($k !== 'admin') {
                $this->system->run(['setfacl', '-m', "u:{$siteUser}:r,m::r", $path]);
            }
            $this->system->log("desk-cloud: {$name} written");
        }
    }

    /**
     * Fetch desk-cloud's code at a commit and put it in place: exported (no .git), owned by root, swapped in
     * whole. Then its database tables are brought up to date, as desk-cloud's account.
     * @param array<string, mixed> $site
     * @return string the commit
     */
    public function updateCode(array $site, string $repo, string $branch, ?string $key): string
    {
        $user = AppPresets::cloudUser($site) ?? throw new ProvisioningException('Not a Desk cloud site');
        if (!Git::validRepo($repo) || !Git::validBranch($branch)) {
            throw new ProvisioningException('Invalid repository or branch');
        }
        $this->ensure($site);
        $dir = self::dir($site);
        $git = new Git($this->system);
        $cache = Paths::repoCache('desk-cloud-' . $site['system_user']);
        $git->mirror($cache, $repo, $key);
        $commit = $git->resolve($cache, $branch);
        $new = "{$dir}/.code-" . bin2hex(random_bytes(4));
        $old = "{$dir}/.code-old-" . bin2hex(random_bytes(4));
        try {
            $this->system->ensureDir($new, 0700, 'root', 'root');
            $git->export($cache, $commit['sha'], $new);
            if (!is_file("{$new}/bin/desk-cloud") || !is_file("{$new}/resolver.php")) {
                throw new ProvisioningException("That doesn't look like desk-cloud: there's no bin/desk-cloud or resolver.php");
            }
            if (is_dir("{$dir}/code") && !rename("{$dir}/code", $old)) {
                throw new ProvisioningException("Couldn't move the old code aside");
            }
            if (!rename($new, "{$dir}/code")) {
                is_dir($old) && rename($old, "{$dir}/code");
                throw new ProvisioningException("Couldn't put the new code in place");
            }
        } finally {
            foreach ([$new, $old] as $leftover) {
                if (is_dir($leftover)) {
                    $this->system->run(['rm', '-rf', '--one-file-system', $leftover], false);
                }
            }
        }
        $this->ensure($site); // its permissions
        $this->system->log('desk-cloud: code at ' . substr($commit['sha'], 0, 12) . " – {$commit['message']}");
        if (is_file("{$dir}/config.php") && is_file("{$dir}/admin.php")) {
            [$code, $out] = $this->run($site, ['migrate']);
            $this->system->log('desk-cloud migrate: ' . trim($out));
            if ($code !== 0) {
                throw new ProvisioningException('desk-cloud migrate failed: ' . trim($out));
            }
        }
        return $commit['sha'];
    }

    /**
     * The command line that runs desk-cloud as its own account (console commands, migrate), with a clean
     * environment. @param array<string, mixed> $site @param list<string> $args @return list<string>
     */
    public static function command(array $site, array $args, int $timeout): array
    {
        $user = AppPresets::cloudUser($site) ?? throw new ProvisioningException('Not a Desk cloud site');
        $version = (string) $site['php_version'];
        $home = Paths::siteHome((string) $site['system_user']);
        $dir = self::dir($site);
        $env = AppPresets::cloudEnv($site, $home);
        return [
            'timeout', '--kill-after=15', (string) $timeout,
            'runuser', '-u', $user, '--',
            'env', '-i', '-C', $dir,
            "HOME={$dir}/.home", "TMPDIR={$dir}/.home/tmp",
            'PATH=' . Paths::phpBinDir($version) . ':/usr/local/bin:/usr/bin:/bin',
            'LANG=C.UTF-8', 'TERM=dumb',
            ...array_map(static fn ($k, $v) => "{$k}={$v}", array_keys($env), $env),
            "/usr/bin/php{$version}", "{$dir}/code/bin/desk-cloud", ...$args,
        ];
    }

    /** @param list<string> $args @return array{int, string} */
    public function run(array $site, array $args, int $timeout = 300): array
    {
        return $this->system->run(self::command($site, $args, $timeout), false);
    }

    /** @param array{0: string}|list<string> $entries */
    private function acl(string $path, array $entries, bool $default = false): void
    {
        $this->system->run(['setfacl', ...($default ? ['-d'] : []), '-m', implode(',', $entries), $path]);
    }

    /** @param list<string> $command */
    private function asUser(string $user, array $command): void
    {
        $this->system->run(['runuser', '-u', $user, '--', ...$command]);
    }

    private function ensureUser(array $site, string $user, string $dir): void
    {
        if ($this->system->userExists($user)) {
            return;
        }
        $id = self::uid($site);
        if (posix_getpwuid($id) !== false || posix_getgrgid($id) !== false) {
            throw new ProvisioningException("User/group ID {$id} is already taken on this server");
        }
        $this->system->run(['groupadd', '--gid', (string) $id, $user]);
        $this->system->run([
            'useradd', '--uid', (string) $id, '--gid', (string) $id, '--home-dir', "{$dir}/.home", '--no-create-home',
            '--shell', '/usr/sbin/nologin', '--comment', "ManageHost desk-cloud {$site['domain']}", $user,
        ]);
        $this->system->run(['usermod', '-p', '*', $user]);
    }

    private function lint(string $content, string $name): void
    {
        if (!str_starts_with(ltrim($content), '<?php')) {
            throw new ProvisioningException("{$name} must start with <?php and return an array");
        }
        $tmp = (string) tempnam(sys_get_temp_dir(), 'mh-dc-');
        try {
            file_put_contents($tmp, $content);
            [$code, $out] = $this->system->run([PHP_BINARY, '-l', $tmp], false);
            if ($code !== 0) {
                throw new ProvisioningException("{$name} isn't valid PHP: " . trim(str_replace($tmp, $name, $out)));
            }
        } finally {
            @unlink($tmp);
        }
    }
}
