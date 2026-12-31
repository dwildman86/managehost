<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\Placements;

/**
 * Node side of a deployment: atomic releases.
 *
 *   <home>/releases/<id>/   one directory per release (exported from git, built as the site user)
 *   <home>/shared/          persistent paths linked into every release (storage, uploads, .env…)
 *   <home>/current          relative symlink to the live release, swapped with rename(2)
 *
 * The home directory is root-owned (SFTP chroot), so only the platform can
 * move `current`; the customer's code can't repoint it.
 */
final class Releases
{
    public const BUILD_TIMEOUT = 1800;

    /** Output of the build so far, kept for the deployment log even when a command fails. */
    private string $buildLog = '';

    public function __construct(
        private readonly Database $db,
        private readonly System $system,
        private readonly NodeProvisioner $node,
    ) {
    }

    public function build(int $deploymentId, int $siteId, string $releaseId, string $commit, string $sealedKey, bool $runReleaseCommands): void
    {
        self::assertRelease($releaseId);
        if (!preg_match('/^[0-9a-f]{40}$/', $commit)) {
            throw new ProvisioningException('Invalid commit');
        }
        $site = $this->node->load($siteId);
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        $dir = "{$home}/releases/{$releaseId}";
        $this->markNode($deploymentId, 'building', null, true);
        $this->buildLog = '';
        try {
            $this->node->ensureLayout($user);
            $this->system->ensureDir("{$home}/releases", 0755, 'root', 'root');
            $this->system->ensureDir("{$home}/shared", 02750, $user, 'www-data');
            if (file_exists($dir)) {
                $this->remove($home, $releaseId);
            }
            $this->system->ensureDir($dir, 02750, 'root', 'root');

            $key = $sealedKey !== '' ? Sealer::fromNode($sealedKey) : null;
            $git = new Git($this->system);
            $cache = Paths::repoCache($user);
            $git->mirror($cache, (string) $site['deploy_repo'], $key);
            if ($key !== null) {
                sodium_memzero($key);
            }
            $git->export($cache, $commit, $dir);
            // releases/<id> is still root-owned here, so nothing can race us; never write through a link the repo shipped.
            @unlink("{$dir}/REVISION");
            file_put_contents("{$dir}/REVISION", $commit . "\n");
            $this->system->run(['chown', '-R', "{$user}:www-data", $dir]);
            $this->system->run(['chmod', '-R', 'u+rwX,g+rX,g-w,o-rwx', $dir]);
            $this->system->run(['chmod', '2750', $dir]);

            if ($runReleaseCommands) {
                // Once per deploy (the first server), on the code as committed: before anything of it runs.
                $this->checkCode($deploymentId, $site, $dir, $commit);
            }

            $this->linkShared($site, $dir);

            if (trim((string) $site['build_commands']) !== '') {
                $this->system->log('build: running build commands as ' . $user);
                $this->runAsSite($site, $dir, (string) $site['build_commands'], $releaseId);
            }
            if ($runReleaseCommands && trim((string) $site['release_commands']) !== '') {
                $this->system->log('build: running release commands (once per deploy)');
                $this->runAsSite($site, $dir, (string) $site['release_commands'], $releaseId);
            }
            // The PHP lock's list: what this release ships, taken before it can take any traffic.
            $docroot = trim((string) $site['docroot'], '/');
            $phpFiles = \ManageHost\Security\PhpLock::scan($docroot === '' || $docroot === '.' ? $dir : "{$dir}/{$docroot}");
            $this->system->writeFile(\ManageHost\Security\PhpLock::listFile($home, $releaseId), \ManageHost\Security\PhpLock::encode($phpFiles), 0644, 'root', 'root');
            // What this release holds, so the live code can be compared with it later (CodeDrift).
            $n = \ManageHost\Security\CodeDrift::record($home, $releaseId, $dir);
            $this->system->log("build: {$n} files fingerprinted");
            if (!empty($site['code_lock'])) {
                // Read-only from here on: built, before it takes any traffic.
                (new \ManageHost\Security\CodeLock($this->system))->seal($dir, $user);
                $this->system->log('build: release sealed (code lock)');
            }
            $this->markNode($deploymentId, 'built', $this->buildLog . "release {$releaseId} built\n");
        } catch (\Throwable $e) {
            $this->markNode($deploymentId, 'failed', $this->buildLog . $e->getMessage() . "\n");
            if (is_dir($dir)) {
                $this->remove($home, $releaseId);
            }
            throw $e;
        }
    }

    /** Point `current` at the release – atomically – and tidy up old releases. */
    public function activate(?int $deploymentId, int $siteId, string $releaseId): void
    {
        self::assertRelease($releaseId);
        $site = $this->node->load($siteId);
        $home = Paths::siteHome((string) $site['system_user']);
        if (!is_dir("{$home}/releases/{$releaseId}")) {
            throw new ProvisioningException("Release {$releaseId} is not on this server");
        }
        $firstRelease = !is_link("{$home}/current");
        $tmp = "{$home}/.current-" . bin2hex(random_bytes(4));
        if (!symlink("releases/{$releaseId}", $tmp) || !rename($tmp, "{$home}/current")) {
            @unlink($tmp);
            throw new ProvisioningException('Could not switch the current release');
        }
        $this->system->log("current → releases/{$releaseId}");
        if ($firstRelease || !str_contains((string) @file_get_contents(Paths::nginxSite((string) $site['domain'])), '/current/')) {
            // The first release moves the document root from public/ into current/<docroot>.
            $this->node->refreshVhost($siteId);
        }
        (new AppServices($this->db, $this->system))->restartWorkers($siteId);

        $this->db->update('site_placements', ['release_id' => $releaseId], 'site_id = ? AND server_id = ?', [$siteId, Placements::localServerId()]);
        if ($deploymentId !== null) {
            $this->markNode($deploymentId, 'active', null, false, true);
        }
        $this->prune($site, $releaseId);
    }

    public function discard(int $siteId, string $releaseId): void
    {
        self::assertRelease($releaseId);
        $site = $this->node->load($siteId);
        $home = Paths::siteHome((string) $site['system_user']);
        if (self::currentRelease($home) === $releaseId) {
            $this->system->log("release {$releaseId} is live here; keeping it");
            return;
        }
        if (is_dir("{$home}/releases/{$releaseId}")) {
            $this->remove($home, $releaseId);
        }
    }

    /** @return list<string> release ids on disk, newest first */
    public static function onDisk(string $home): array
    {
        $ids = array_values(array_filter(array_map('basename', glob("{$home}/releases/*", GLOB_ONLYDIR) ?: []), static fn ($id) => preg_match('/^\d{14}-\d+$/', $id) === 1));
        rsort($ids, SORT_STRING);
        return $ids;
    }

    public static function currentRelease(string $home): ?string
    {
        $target = @readlink("{$home}/current");
        return $target !== false && preg_match('#^releases/(\d{14}-\d+)$#', $target, $m) ? $m[1] : null;
    }

    /** @param array<string, mixed> $site */
    private function prune(array $site, string $current): void
    {
        $home = Paths::siteHome((string) $site['system_user']);
        $keep = max(2, (int) ($site['keep_releases'] ?? 5));
        $kept = 0;
        foreach (self::onDisk($home) as $id) {
            if ($id === $current || ++$kept <= $keep - 1) {
                continue;
            }
            $this->remove($home, $id);
            $this->system->log("pruned release {$id}");
        }
        \ManageHost\Security\CodeDrift::prune($home);
    }

    /**
     * Link persistent paths into the release. Runs as the site user, never as
     * root: shared/ belongs to the customer, so root must not follow anything
     * inside it.
     * @param array<string, mixed> $site
     */
    private function linkShared(array $site, string $dir): void
    {
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        $paths = self::sharedPaths((string) $site['shared_paths']);
        if ((is_file("{$home}/shared/.env") || is_link("{$home}/shared/.env")) && !in_array('.env', $paths, true)) {
            $paths[] = '.env'; // managed from the environment variables screen
        }
        if ($paths === []) {
            return;
        }
        $rel = 'releases/' . basename($dir);
        $script = "set -e\ncd " . escapeshellarg($home) . "\numask 027\n";
        foreach (AppPresets::privateDirs($site) as $private) {
            // The preset's private folder (e.g. Desk's settings and key): the site's own, outside every release.
            $script .= 'mkdir -p ' . escapeshellarg($private) . ' && chmod 750 ' . escapeshellarg($private) . "\n";
        }
        $script .= WordPress::releaseScript($site, $rel);
        if (($site['shared_storage'] ?? 'local') === 'network') {
            $script .= $this->networkScript($site, array_values(array_filter($paths, static fn ($p) => $p !== '.env')), $rel);
        }
        foreach ($paths as $path) {
            $p = escapeshellarg($path);
            $fileLike = preg_match('/(^|\/)\.[^\/]+$|\.[a-z0-9]{1,8}$/i', $path) === 1;
            $up = escapeshellarg(str_repeat('../', substr_count($path, '/') + 2) . 'shared/' . $path);
            $script .= "if [ ! -e shared/{$p} ] && [ ! -L shared/{$p} ]; then\n"
                . "  mkdir -p \"\$(dirname shared/{$p})\"\n"
                . "  if [ -e {$rel}/{$p} ] && [ ! -L {$rel}/{$p} ]; then cp -a {$rel}/{$p} shared/{$p}\n"
                . ($fileLike ? "  else : > shared/{$p}; chmod 640 shared/{$p}\n" : "  else mkdir -p shared/{$p}; chmod 2770 shared/{$p}\n")
                . "  fi\nfi\n"
                . "rm -rf {$rel}/{$p}\nmkdir -p \"\$(dirname {$rel}/{$p})\"\nln -s {$up} {$rel}/{$p}\n"
                . "echo linked {$p}\n";
        }
        [$code, $out] = $this->system->run(['runuser', '-u', $user, '--', 'env', '-i', 'PATH=/usr/bin:/bin', '/bin/bash', '-c', $script], false);
        if ($code !== 0) {
            throw new ProvisioningException('Linking shared paths failed: ' . trim($out));
        }
        $this->system->log('shared: ' . implode(', ', $paths));
    }

    /**
     * Network storage: each shared path (except .env) lives on the NFS export
     * under <mount>/<site user>/, which is mounted at <home>/network, and
     * shared/<path> on this server is a relative link into it (so it resolves
     * inside the SFTP chroot too). Everything runs as the site user: with root_squash the share refuses
     * root, and the site's fixed user ID is the same on every server.
     *
     * Paths under the web root are world-readable (nginx can't rely on group
     * membership over NFS); everything else is readable by the site only.
     * Existing local data is copied across once and kept as shared/.local-*.
     * @param array<string, mixed> $site
     * @param list<string> $paths
     */
    private function networkScript(array $site, array $paths, string $rel): string
    {
        $mount = rtrim((string) $this->db->scalar('SELECT shared_storage_path FROM servers WHERE id = ?', [Placements::localServerId()]), '/');
        if ($mount === '' || !preg_match('#^/[A-Za-z0-9._/-]+$#', $mount) || str_contains($mount, '..')) {
            throw new ProvisioningException('This server has no network storage configured');
        }
        if (!is_dir($mount) || (\ManageHost\Core\Config::get('storage.require_mount', true) && !self::isMountPoint($mount))) {
            throw new ProvisioningException("Network storage is not mounted at {$mount} on this server");
        }
        $user = (string) $site['system_user'];
        $siteDir = escapeshellarg("{$mount}/{$user}");
        $docroot = trim((string) $site['docroot'], '/');
        $stamp = gmdate('YmdHis');
        // The site's folder on the storage, created as the site user, then mounted at <home>/network
        // so that shared paths can be relative links that also work inside the SFTP chroot.
        [$code, $out] = $this->system->run(['runuser', '-u', $user, '--', 'env', '-i', 'PATH=/usr/bin:/bin', '/bin/bash', '-c',
            "umask 022; if ! mkdir -p {$siteDir} 2>/dev/null; then echo 'The network storage root is not writable by site users: make it mode 1777 (or 1733) on the file server' >&2; exit 3; fi; chmod 0711 {$siteDir}"], false);
        if ($code !== 0) {
            throw new ProvisioningException(trim($out) ?: 'Could not create the site\'s folder on network storage');
        }
        (new NetworkBind($this->system))->ensure($site, $mount);
        $script = '';
        foreach ($paths as $path) {
            $p = escapeshellarg($path);
            $t = escapeshellarg("{$mount}/{$user}/{$path}");
            $public = $docroot !== '' && str_starts_with($path . '/', $docroot . '/');
            $fileLike = preg_match('/(^|\/)\.[^\/]+$|\.[a-z0-9]{1,8}$/i', $path) === 1;
            $mode = $fileLike ? ($public ? '0644' : '0600') : ($public ? '0755' : '0700');
            $script .= "( umask " . ($public ? '022' : '077') . "\n"
                . "if [ ! -e {$t} ] && [ ! -L {$t} ]; then\n"
                . "  mkdir -p \"\$(dirname {$t})\"\n"
                . "  if [ -e shared/{$p} ] && [ ! -L shared/{$p} ]; then cp -a shared/{$p} {$t}\n"
                . "  elif [ -e {$rel}/{$p} ] && [ ! -L {$rel}/{$p} ]; then cp -a {$rel}/{$p} {$t}\n"
                . ($fileLike ? "  else : > {$t}\n" : "  else mkdir -p {$t}\n")
                . "  fi\n"
                . ($fileLike ? "  chmod {$mode} {$t}\n" : '  chmod -R ' . ($public ? 'u+rwX,go+rX,go-w' : 'u+rwX,go-rwx') . " {$t}\n")
                . "fi )\n"
                // Keep any local copy as a backup, then point shared/<path> at the network copy.
                . "if [ -e shared/{$p} ] && [ ! -L shared/{$p} ]; then mv shared/{$p} \"shared/.local-\$(echo {$p} | tr / -)-{$stamp}\"; fi\n"
                . "mkdir -p \"\$(dirname shared/{$p})\"\nln -sfn " . escapeshellarg(NetworkBind::linkTarget($path)) . " shared/{$p}\n"
                . "echo on network storage: {$p}\n";
        }
        return $script;
    }

    public static function isMountPoint(string $path): bool
    {
        $a = @stat($path);
        $b = @stat(dirname($path));
        return $a !== false && $b !== false && ($a['dev'] !== $b['dev'] || $a['ino'] === $b['ino']);
    }

    /** @return list<string> */
    public static function sharedPaths(string $value): array
    {
        $paths = [];
        foreach (preg_split('/[\s,]+/', trim($value)) ?: [] as $p) {
            $p = trim($p, '/');
            if ($p === '') {
                continue;
            }
            if (!preg_match('#^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+){0,5}$#', $p) || preg_match('#(^|/)\.\.?(/|$)#', $p) || preg_match('#(^|/)\.git(/|$)#', $p)) {
                throw new ProvisioningException("Invalid shared path: {$p}");
            }
            $paths[] = $p;
        }
        return array_values(array_unique($paths));
    }

    /** @param array<string, mixed> $site */
    /**
     * Syntax, Composer and committed secrets (can stop the deploy), and the OWASP scan (report
     * only). The result is kept with the deployment for the panel.
     * @param array<string, mixed> $site
     */
    private function checkCode(int $deploymentId, array $site, string $dir, string $commit): void
    {
        $mode = (string) ($site['code_checks'] ?? 'block');
        if ($mode === 'off') {
            return;
        }
        $php = '/usr/bin/php' . $site['php_version'];
        $check = new \ManageHost\Security\CodeCheck(\ManageHost\Security\CodeCheck::linter($this->system, is_file($php) ? $php : PHP_BINARY, (string) $site['system_user']));
        $this->system->log('checks: syntax, Composer, secrets and security scan…');
        $r = $check->run($dir, $mode);
        try {
            $this->db->insert('code_checks', [
                'site_id' => (int) $site['id'], 'deployment_id' => $deploymentId, 'commit_sha' => $commit,
                'status' => $r['status'], 'blocked' => $r['blocked'] ? 1 : 0, 'files' => $r['files'],
                'summary' => mb_substr($r['summary'], 0, 500),
                'findings' => json_encode($r['findings'], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
        } catch (\Throwable $e) {
            $this->system->log('checks: the result could not be saved: ' . $e->getMessage());
        }
        $this->system->log("checks: {$r['summary']}");
        foreach (array_slice(array_filter($r['findings'], static fn ($f) => $f['blocking']), 0, 10) as $f) {
            $this->system->log("  ✗ {$f['file']}" . ($f['line'] ? ":{$f['line']}" : '') . " {$f['message']}");
        }
        if ($r['blocked']) {
            throw new ProvisioningException(\ManageHost\Security\CodeCheck::blockMessage($r));
        }
    }

    private function runAsSite(array $site, string $dir, string $commands, string $releaseId): void
    {
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        $phpDir = Paths::phpBinDir((string) $site['php_version']);
        $this->system->ensureDir($phpDir, 0755, 'root', 'root');
        if (!is_link("{$phpDir}/php")) {
            @symlink("/usr/bin/php{$site['php_version']}", "{$phpDir}/php");
        }
        $this->system->ensureDir("{$home}/tmp/.cache", 0700, $user, $user);
        $script = "cd " . escapeshellarg($dir) . "\n" . str_replace("\r", '', $commands) . "\n";
        [$code, $out] = $this->system->run([
            'timeout', '--kill-after=30', (string) (int) Config::get('deploy.build_timeout', self::BUILD_TIMEOUT),
            // The mh-egress group: builds may fetch packages even when the site has an outbound allowlist.
            'runuser', '-u', $user, ...Egress::exemptRunuserArgs($user), '--',
            'env', '-i',
            "HOME={$home}/tmp",
            // Builds and tools unpack and run helpers in TMPDIR: the site's own, as /tmp may be noexec (CIS).
            "TMPDIR={$home}/tmp",
            "PATH={$phpDir}:/usr/local/bin:/usr/bin:/bin",
            "COMPOSER_HOME={$home}/tmp/.cache/composer",
            'COMPOSER_NO_INTERACTION=1',
            "npm_config_cache={$home}/tmp/.cache/npm",
            'LANG=C.UTF-8',
            "MH_RELEASE={$releaseId}",
            "MH_RELEASE_PATH={$dir}",
            ...array_map(static fn ($k, $v) => "{$k}={$v}", array_keys(AppPresets::phpEnv($site, $home)), AppPresets::phpEnv($site, $home)),
            '/bin/bash', '-eo', 'pipefail', '-c', $script,
        ], false);
        $tail = mb_substr($out, -8000);
        foreach (array_slice(explode("\n", rtrim($tail)), -40) as $line) {
            $this->system->log('  | ' . $line);
        }
        if ($tail !== '') {
            $this->buildLog .= rtrim($tail) . "\n";
        }
        if ($code !== 0) {
            throw new ProvisioningException($code === 124 ? 'Build timed out' : "Build command failed (exit {$code})");
        }
    }

    private function remove(string $home, string $releaseId): void
    {
        self::assertRelease($releaseId);
        $path = "{$home}/releases/{$releaseId}";
        if (realpath(dirname($path)) !== realpath("{$home}/releases")) {
            throw new ProvisioningException('Refusing to remove a path outside releases/');
        }
        $this->system->run(['rm', '-rf', '--one-file-system', '--', $path]);
        @unlink(\ManageHost\Security\PhpLock::listFile($home, $releaseId));
        clearstatcache();
    }

    private function markNode(int $deploymentId, string $status, ?string $log, bool $start = false, bool $finish = false): void
    {
        $data = ['status' => $status];
        if ($log !== null) {
            $data['log'] = mb_substr($log, -60000);
        }
        if ($start) {
            $data['started_at'] = gmdate('Y-m-d H:i:s');
        }
        if ($finish || in_array($status, ['built', 'failed'], true)) {
            $data['finished_at'] = gmdate('Y-m-d H:i:s');
        }
        $this->db->update('deployment_nodes', $data, 'deployment_id = ? AND server_id = ?', [$deploymentId, Placements::localServerId()]);
    }

    private static function assertRelease(string $id): void
    {
        if (!preg_match('/^\d{14}-\d+$/', $id)) {
            throw new ProvisioningException('Invalid release id');
        }
    }
}
