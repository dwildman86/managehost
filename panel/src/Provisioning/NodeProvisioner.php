<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\Placements;

/**
 * Node side of a site's lifecycle: everything local to one server (Linux
 * user, directory layout, PHP-FPM pool, nginx vhost, certificate files,
 * SFTP/SSH). Runs on every node a site is placed on. Never talks to
 * Cloudflare; secrets arrive sealed to this node's key.
 */
final class NodeProvisioner
{
    private readonly int $serverId;

    public function __construct(
        private readonly Database $db,
        private readonly System $system,
    ) {
        $this->serverId = Placements::localServerId();
    }

    public function install(int $siteId, string $sealedCertificate): void
    {
        $site = $this->load($siteId);
        try {
            $this->ensureSystemUser($site);
            $this->writePool($site, $site['php_version']);
            $this->writeCertificate($site, $sealedCertificate);
            $this->writeVhost($site, self::closed($site));
            $this->syncSsh($siteId);
            $this->reloadFail2ban();
            $this->setPlacement($siteId, 'active');
            $this->system->log("site {$site['domain']} is installed on this node");
        } catch (\Throwable $e) {
            $this->setPlacement($siteId, 'error', $e->getMessage());
            $this->db->update('sites', ['status' => 'error', 'status_message' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$siteId]);
            throw $e;
        }
    }

    public function installCertificate(int $siteId, string $sealedCertificate): void
    {
        $site = $this->load($siteId);
        $this->writeCertificate($site, $sealedCertificate);
        $this->testAndReloadNginx();
        $this->system->log('new certificate installed');
    }

    /**
     * Remove a site from this server. $archive: keep a copy of its files here
     * first (when the site itself is being deleted, not when it merely leaves
     * one of several servers, e.g. on scale-in).
     */
    public function uninstall(int $siteId, bool $purgeStorage = false, bool $archive = true): void
    {
        $site = $this->load($siteId, false);
        $domain = $site['domain'];
        $user = $site['system_user'];

        (new AppServices($this->db, $this->system))->remove($site);
        (new DeskCloudNode($this->system))->remove($site); // its account and pool (its files go with the home)
        $this->system->removeFile(Paths::nginxSite($domain));
        $this->system->removeFile(Paths::htpasswd($domain));
        $this->system->removeFile(Waf::siteFile($domain));
        $this->testAndReloadNginx();

        foreach (Validator::phpVersions() as $version) {
            $pool = Paths::fpmPool($version, $user);
            if (is_file($pool)) {
                $this->system->removeFile($pool);
                $this->system->reloadService("php{$version}-fpm");
            }
        }
        OriginCertificates::removeFiles($this->system, $domain);
        $this->system->removeFile(Paths::sshKeys($user));

        if ($this->system->userExists($user)) {
            $this->system->run(['pkill', '-KILL', '-u', $user], false); // end SFTP/SSH sessions
            (new NetworkBind($this->system))->release($user); // never archive or delete through the storage mount
            $home = Paths::siteHome($user);
            // A restore test's copy came from a backup that still exists: nothing to keep.
            if ($archive && is_dir($home) && Config::get('sites.backup_on_delete', true) && ($site['environment'] ?? '') !== 'restore_test') {
                $archive = $this->archiveEncrypted(['tar', '--one-file-system', '-czf', '-', '-C', Paths::sitesRoot(), $user], "{$domain}-" . gmdate('Ymd-His'), $site['user_id'] !== null ? (int) $site['user_id'] : null);
                $this->system->log("archived site files, encrypted, to {$archive}");
            }
            if ($purgeStorage) { // also cleans up after a move to the storage that didn't finish
                $this->purgeNetworkStorage($site); // needs the user: the share refuses root
            }
            $this->system->run(['pkill', '-u', $user], false);
            $this->system->run(['userdel', '--remove', $user], false);
            if (is_dir($home)) {
                $this->system->run(['rm', '-rf', '--one-file-system', $home]);
            }
        }
        $this->db->query('DELETE FROM site_placements WHERE site_id = ? AND server_id = ?', [$siteId, $this->serverId]);
        $this->reloadFail2ban();
        $this->system->log("site {$domain} removed from this node");
    }

    /**
     * A site without git deployments: move its whole public/ folder onto the
     * network storage. The site's folder on the storage is mounted at
     * <home>/network (checked, as for shared paths) and public becomes the
     * relative link network/public, which resolves the same for nginx, PHP and
     * SFTP inside the chroot. Files keep their owner, group www-data and 2750
     * folders, so root must keep its identity on the share (no root_squash).
     * The local copy is kept as <home>/.public-local-<time>. Safe to run again.
     */
    public function publicToNetwork(int $siteId): void
    {
        $site = $this->load($siteId);
        if (!empty($site['deploy_repo'])) {
            throw new ProvisioningException('This site deploys from git: its shared paths go on network storage instead (Deployments → settings)');
        }
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        if (!$this->system->userExists($user) || !is_dir($home)) {
            throw new ProvisioningException("The site isn't installed on this server yet (no user {$user}): finish provisioning it first");
        }
        $mount = rtrim((string) $this->db->scalar('SELECT shared_storage_path FROM servers WHERE id = ?', [$this->serverId]), '/');
        if ($mount === '' || !preg_match('#^/[A-Za-z0-9._/-]+$#', $mount) || str_contains($mount, '..')) {
            throw new ProvisioningException('This server has no network storage mount point set (Servers → this server)');
        }
        if (!is_dir($mount) || (Config::get('storage.require_mount', true) && !Releases::isMountPoint($mount))) {
            throw new ProvisioningException("Network storage is not mounted at {$mount} on this server");
        }
        $pub = "{$home}/public";
        if (is_link($pub)) {
            if (readlink($pub) === 'network/public') {
                (new NetworkBind($this->system))->ensure($site, $mount);
                $this->system->log('public/ is already on network storage');
                return;
            }
            throw new ProvisioningException("{$pub} is a link to somewhere unexpected; refusing to move it");
        }
        if (!is_dir($pub)) {
            throw new ProvisioningException("{$pub} is missing");
        }
        // Root has to keep its identity on the share to give files the www-data group.
        $probe = "{$mount}/.mh-root-" . bin2hex(random_bytes(4));
        if (!@touch($probe)) {
            throw new ProvisioningException('Root cannot write to the network storage (root_squash). Moving a whole public folder needs an export without root_squash: ask the storage provider, or use git deployments, whose shared paths work either way.');
        }
        clearstatcache(true, $probe);
        $owner = (int) @fileowner($probe);
        @unlink($probe);
        if ($owner !== 0) {
            throw new ProvisioningException('The network storage maps root to another user (root_squash), so files there could not keep the www-data group. Ask the storage provider to turn off root_squash for this export, or use git deployments.');
        }
        $siteDir = "{$mount}/{$user}";
        if (is_link($siteDir) || (file_exists($siteDir) && !is_dir($siteDir))) {
            throw new ProvisioningException("{$siteDir} is not a folder");
        }
        $this->system->ensureDir($siteDir, 0711, $user, $user);
        (new NetworkBind($this->system))->ensure($site, $mount);

        // Work on the storage path itself: the bind at <home>/network is checked above
        // in the server's view, which a sandboxed worker's own view may not share.
        $net = "{$siteDir}/public";
        if (is_link($net) || (file_exists($net) && !is_dir($net))) {
            throw new ProvisioningException("{$net} is not a folder");
        }
        $this->system->ensureDir($net, 02750, $user, 'www-data');
        $this->system->run(['cp', '-a', '--', "{$pub}/.", "{$net}/"]);
        $count = static function (string $dir): int {
            $n = 0;
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::SELF_FIRST);
            foreach ($it as $_) {
                $n++;
            }
            return $n;
        };
        $local = $count($pub);
        $copied = $count($net);
        if ($copied < $local) {
            throw new ProvisioningException("Only {$copied} of {$local} files reached the network storage; nothing was switched. Run it again.");
        }
        $backup = "{$home}/.public-local-" . gmdate('YmdHis');
        $this->system->run(['mv', '--', $pub, $backup]);
        if (!is_dir("{$home}/network/public") && !NetworkBind::privateNamespace()) {
            throw new ProvisioningException('The storage folder is not visible at network/ on this server; nothing was switched');
        }
        if (!@symlink('network/public', $pub)) {
            $this->system->run(['mv', '--', $backup, $pub]);
            throw new ProvisioningException('Could not point public/ at the network storage; the local folder is back in place');
        }
        $this->system->reloadService("php{$site['php_version']}-fpm"); // fresh realpath cache
        $this->system->log("public/ is now on network storage ({$copied} files); the local copy is kept at {$backup}");
    }

    /**
     * Staging for a site without git: copy production's public/ files into the
     * staging site's public/ (replacing what is there), owned by the staging
     * site's user. Both live on this server (staging is placed on production's
     * primary server).
     */
    public function copyFromParent(int $siteId): void
    {
        $site = $this->load($siteId);
        if (($site['environment'] ?? 'production') !== 'staging' || empty($site['parent_site_id']) || !empty($site['deploy_repo'])) {
            throw new ProvisioningException('Only a staging copy of a site without git takes files from production');
        }
        $parent = $this->load((int) $site['parent_site_id']);
        $from = Paths::siteHome((string) $parent['system_user']) . '/public';
        $to = Paths::siteHome((string) $site['system_user']) . '/public';
        if (!is_dir($from)) {
            throw new ProvisioningException("Production's files aren't on this server ({$from})");
        }
        if (!is_dir($to)) {
            throw new ProvisioningException("The staging site's public/ is missing ({$to})");
        }
        // Empty staging's folder, then copy production's contents ("<dir>/." also follows public/ itself
        // when it is the link onto network storage). Core tools only, so it runs on any server.
        $this->system->run(['find', "{$to}/", '-mindepth', '1', '-delete']);
        $this->system->run(['cp', '-a', '--', "{$from}/.", "{$to}/"]);
        $this->system->run(['chown', '-R', '-h', "{$site['system_user']}:www-data", "{$to}/"]);
        $this->system->run(['chmod', '2750', "{$to}/"]);
        $this->system->log("copied {$parent['domain']}'s files into {$site['domain']}");
    }

    public function changePhpVersion(int $siteId, string $to): void
    {
        $site = $this->load($siteId);
        if (Validator::phpVersion($to) === null) {
            throw new ProvisioningException("PHP {$to} is not installed on this server");
        }
        // Stop the old pool first: both versions would otherwise fight over the socket.
        foreach (Validator::phpVersions() as $version) {
            $pool = Paths::fpmPool($version, $site['system_user']);
            if ($version !== $to && is_file($pool)) {
                $this->system->removeFile($pool);
                $this->system->reloadService("php{$version}-fpm");
            }
        }
        $this->db->update('sites', ['php_version' => $to], 'id = ?', [$siteId]);
        $site['php_version'] = $to;
        $this->writePool($site, $to);
        $this->system->log("site {$site['domain']} now runs PHP {$to}");
    }

    public function setSuspended(int $siteId, bool $suspended): void
    {
        $site = $this->load($siteId);
        $this->writeVhost($site, $suspended || !empty($site['frozen_at']));
        $this->db->update('sites', ['status' => $suspended ? 'suspended' : 'active'], 'id = ?', [$siteId]);
        $this->syncSsh($siteId);
        $this->system->log($suspended ? "site {$site['domain']} suspended" : "site {$site['domain']} restored");
    }

    /**
     * A frozen site (Containment), or one unfrozen: the vhost serves a holding page, nothing runs
     * as the site's user (its processes are killed), and nobody can sign in as it. The panel takes
     * its database users down to reading only. Unfreezing puts back what the site's settings say
     * (workers and the scheduler come back with site.app_sync).
     */
    public function applyFrozen(int $siteId): void
    {
        $site = $this->load($siteId);
        $frozen = !empty($site['frozen_at']);
        $this->writeVhost($site, self::closed($site));
        $this->syncSsh($siteId);
        if ($frozen) {
            (new AppServices($this->db, $this->system))->stopAll($siteId);
            // Whatever was running as the site (a web shell, a reverse shell, a miner) stops now.
            $this->system->run(['pkill', '-KILL', '-u', (string) $site['system_user']], false);
            if (($cloud = AppPresets::cloudUser($site)) !== null && $this->system->userExists($cloud)) {
                $this->system->run(['pkill', '-KILL', '-u', $cloud], false);
            }
        }
        $this->system->log($frozen ? "site {$site['domain']} frozen: no code runs as it and nobody can sign in as it" : "site {$site['domain']} unfrozen");
    }

    /** Re-render the vhost (e.g. after the first release, or basic-auth changes). */
    public function refreshVhost(int $siteId, ?string $htpasswd = null, bool $refreshPhpList = false): void
    {
        $site = $this->load($siteId);
        if ($htpasswd !== null) {
            $this->writeHtpasswd($site, $htpasswd);
        }
        if ($refreshPhpList) {
            $this->phpAllow($site, true);
        }
        $this->writeVhost($site, self::closed($site));
        // Pool template changes (run by every update) reach existing sites too.
        $version = (string) $site['php_version'];
        $pool = Paths::fpmPool($version, (string) $site['system_user']);
        if (Validator::phpVersion($version) !== null && is_file($pool) && (string) file_get_contents($pool) !== $this->poolConfig($site, $version)) {
            $this->writePool($site, $version);
        } else {
            $this->syncCloud($site);
        }
        // Its workers' and scheduler's slice follows the customer's limits too.
        $user = (string) $site['system_user'];
        if (is_file(Paths::supervisorConf($user)) || is_file(Paths::cronFile($user))) {
            SiteLimits::writeSlice($this->system, $site, SiteLimits::for($this->db, $site));
        }
    }

    /** Desk cloud's own account, pool and folder (or, once the preset is gone, no account). @param array<string, mixed> $site */
    private function syncCloud(array $site): void
    {
        $cloud = new DeskCloudNode($this->system);
        if (AppPresets::cloudUser($site) !== null) {
            $cloud->ensure($site);
        } elseif (preg_match('/^mh_site(\d{1,9})$/', (string) $site['system_user'], $m) && $this->system->userExists('mh_dc' . $m[1])) {
            $cloud->remove($site);
        }
    }

    /**
     * Apply the site's SFTP/SSH settings: login shell, chroot group and the
     * root-owned authorized_keys file sshd reads (users cannot edit it).
     */
    public function syncSsh(int $siteId): void
    {
        $site = $this->load($siteId);
        $user = $site['system_user'];
        $mode = self::closed($site) ? 'disabled' : (string) $site['ssh_mode'];
        $this->ensureLayout($user);

        foreach (['mh-sftp', 'mh-ssh'] as $group) {
            if ($this->system->run(['getent', 'group', $group], false)[0] !== 0) {
                $this->system->run(['groupadd', '--system', $group]);
            }
        }
        [$shell, $groups] = match ($mode) {
            'ssh' => ['/bin/bash', 'mh-ssh'],
            'sftp' => ['/usr/sbin/nologin', 'mh-sftp'],
            default => ['/usr/sbin/nologin', ''],
        };
        $this->system->run(['usermod', '--shell', $shell, '-G', $groups, $user]);

        $keyFile = Paths::sshKeys($user);
        $lines = [];
        if ($mode !== 'disabled') {
            foreach ($this->db->all('SELECT public_key FROM ssh_keys WHERE site_id = ? ORDER BY id', [$siteId]) as $row) {
                $key = \ManageHost\Core\SshKey::parse((string) $row['public_key']);
                if ($key !== null) {
                    $lines[] = $key->line();
                }
            }
        }
        if ($lines === []) {
            $this->system->removeFile($keyFile);
        } else {
            $this->system->ensureDir(Paths::sshKeysDir(), 0755, 'root', 'root');
            $this->system->writeFile($keyFile, "# Managed by ManageHost\n" . implode("\n", $lines) . "\n", 0644, 'root', 'root');
        }
        if ($mode === 'disabled') {
            $this->system->run(['pkill', '-KILL', '-u', $user, 'sshd'], false);
        }
        $this->system->log(sprintf('access for %s: %s, %d key(s)', $user, $mode, count($lines)));
    }

    public function setSshPassword(int $siteId, ?string $hash): void
    {
        $site = $this->load($siteId);
        if ($hash !== null && !preg_match('#^\$6\$(rounds=\d{4,9}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$#', $hash)) {
            throw new ProvisioningException('Refusing to set a password hash with an unexpected format');
        }
        $this->system->run(['usermod', '-p', $hash ?? '*', $site['system_user']]);
        $this->system->log($hash === null ? 'SFTP/SSH password removed' : 'SFTP/SSH password set');
    }

    // ------------------------------------------------------------------ steps

    /** @return array<string, mixed> */
    public function load(int $siteId, bool $requirePhp = true): array
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
        if ($site === null) {
            throw new ProvisioningException("Site {$siteId} no longer exists");
        }
        // Re-validate everything coming from the database before it touches the system.
        if (Validator::domain($site['domain']) !== $site['domain'] || !Validator::systemUser((string) $site['system_user'])) {
            throw new ProvisioningException("Site {$siteId} has invalid stored values; refusing to provision");
        }
        if (!preg_match('#^[A-Za-z0-9._-]{1,100}(/[A-Za-z0-9._-]{1,100}){0,3}$#', (string) $site['docroot']) || str_contains((string) $site['docroot'], '..')) {
            throw new ProvisioningException("Site {$siteId} has an invalid document root");
        }
        if ($requirePhp && Validator::phpVersion($site['php_version']) === null) {
            throw new ProvisioningException("PHP {$site['php_version']} is not installed on this server");
        }
        return $site;
    }

    private function setPlacement(int $siteId, string $status, ?string $message = null): void
    {
        $this->db->update('site_placements', ['status' => $status, 'status_message' => $message !== null ? mb_substr($message, 0, 500) : null], 'site_id = ? AND server_id = ?', [$siteId, $this->serverId]);
    }

    /** @param array<string, mixed> $site */
    private function writeCertificate(array $site, string $sealed): void
    {
        $bundle = json_decode(Sealer::fromNode($sealed), true);
        if (!is_array($bundle)) {
            throw new ProvisioningException('Certificate bundle is unreadable');
        }
        OriginCertificates::write($this->system, $site['domain'], (string) $bundle['certificate'], (string) $bundle['private_key']);
    }

    /** @param array<string, mixed> $site */
    private function ensureSystemUser(array $site): void
    {
        $user = $site['system_user'];
        $home = Paths::siteHome($user);
        $this->system->ensureDir(Paths::sitesRoot(), 0755, 'root', 'root');

        if (!$this->system->userExists($user)) {
            // The same numeric user and group ID on every server (100000 + site id), so files on
            // shared network storage belong to the site wherever they are read from.
            $id = self::siteUid($site);
            if (posix_getpwuid($id) !== false || posix_getgrgid($id) !== false) {
                throw new ProvisioningException("User/group ID {$id} is already taken on this server");
            }
            $this->system->run(['groupadd', '--gid', (string) $id, $user]);
            $this->system->run([
                'useradd', '--uid', (string) $id, '--gid', (string) $id, '--home-dir', $home, '--no-create-home',
                '--shell', '/usr/sbin/nologin', '--comment', "ManageHost {$site['domain']}", $user,
            ]);
            $this->system->run(['usermod', '-p', '*', $user]); // no password until one is set
        }
        $this->ensureLayout($user);

        if (!$site['deploy_repo'] && !glob("{$home}/public/*")) {
            $index = (string) file_get_contents(MH_ROOT . '/templates/default-index.php');
            $this->system->writeFile("{$home}/public/index.php", $index, 0640, $user, 'www-data');
        }
    }

    /** Archive (when enabled) and delete the site's directory on network storage, as the site user. */
    private function purgeNetworkStorage(array $site): void
    {
        $user = (string) $site['system_user'];
        $mount = rtrim((string) $this->db->scalar('SELECT shared_storage_path FROM servers WHERE id = ?', [$this->serverId]), '/');
        if ($mount === '' || !preg_match('#^/[A-Za-z0-9._/-]+$#', $mount) || !is_dir("{$mount}/{$user}")) {
            return;
        }
        $as = 'runuser -u ' . escapeshellarg($user) . ' -- ';
        if (Config::get('sites.backup_on_delete', true)) {
            $archive = $this->archiveEncrypted(['runuser', '-u', $user, '--', 'tar', '-czf', '-', '-C', $mount, $user], "{$site['domain']}-shared-" . gmdate('Ymd-His'));
            $this->system->log("archived network storage, encrypted, to {$archive}");
        }
        $this->system->run(['bash', '-c', $as . 'rm -rf --one-file-system -- ' . escapeshellarg("{$mount}/{$user}")], false);
        $this->system->log('removed the site from network storage');
    }

    /**
     * Archive a deleted site: the command's tar output is encrypted with the
     * backup key as it streams, so no plain copy is ever written to disk. A
     * missing key stops the deletion rather than keep the files in plain;
     * archives are removed after sites.delete_archive_days (pruneArchives).
     * @param list<string> $command
     */
    private function archiveEncrypted(array $command, string $name, ?int $ownerId = null): string
    {
        // The owner's backup key when this server holds it, else the platform key.
        $encryptor = null;
        if ($ownerId !== null) {
            try {
                $encryptor = (new \ManageHost\Backup\BackupKeys($this->db))->encryptorFor($ownerId);
            } catch (\ManageHost\Backup\KeyNotReady) {
            }
        }
        $key = (string) Config::get('backups.encryption_key', '');
        if ($encryptor === null && $key === '') {
            throw new ProvisioningException('Not deleting: there is no backups.encryption_key in /etc/managehost/secrets.php to encrypt the archive with. Add one (mh backup key), or set sites.backup_on_delete to false to delete without an archive.');
        }
        $encryptor ??= new \ManageHost\Backup\Encryptor($key);
        $this->system->ensureDir(Paths::backups(), 0700, 'root', 'root');
        $final = Paths::backups() . "/{$name}.tar.gz.mhenc";
        $partial = "{$final}.partial";
        $old = umask(077);
        try {
            $this->system->runStream($command, static fn ($out) => $encryptor->encryptStream($out, $partial));
            chmod($partial, 0600);
            rename($partial, $final);
        } catch (\Throwable $e) {
            @unlink($partial);
            throw $e;
        } finally {
            umask($old);
        }
        return $final;
    }

    /**
     * Deleted-site archives on this server: encrypt any plain ones left by
     * older versions, and remove them after sites.delete_archive_days (30;
     * 0 keeps them). Returns what was done, for the worker's log.
     * @return list<string>
     */
    public static function pruneArchives(?int $now = null): array
    {
        $now ??= time();
        $dir = Paths::backups();
        $days = (int) Config::get('sites.delete_archive_days', 30);
        $key = (string) Config::get('backups.encryption_key', '');
        $done = [];
        foreach (glob("{$dir}/*.tar.gz") ?: [] as $plain) {
            if ($key === '' || !is_file($plain) || is_link($plain)) {
                continue;
            }
            $enc = "{$plain}.mhenc";
            $old = umask(077);
            try {
                (new \ManageHost\Backup\Encryptor($key))->encryptFile($plain, "{$enc}.partial");
                touch("{$enc}.partial", (int) filemtime($plain));
                rename("{$enc}.partial", $enc);
                self::shred($plain);
                $done[] = 'encrypted ' . basename($plain);
            } catch (\Throwable $e) {
                @unlink("{$enc}.partial");
                $done[] = 'could not encrypt ' . basename($plain) . ": {$e->getMessage()}";
            } finally {
                umask($old);
            }
        }
        foreach (glob("{$dir}/*.mhenc.partial") ?: [] as $partial) {
            if (filemtime($partial) < $now - 86400) {
                @unlink($partial);
            }
        }
        if ($days > 0) {
            foreach (glob("{$dir}/*.tar.gz.mhenc") ?: [] as $archive) {
                if (filemtime($archive) < $now - $days * 86400) {
                    unlink($archive);
                    $done[] = 'removed ' . basename($archive) . " (older than {$days} days)";
                }
            }
        }
        return $done;
    }

    /** Overwrite a plain file before removing it (best effort: SSDs and journals may keep copies). */
    private static function shred(string $file): void
    {
        $size = (int) filesize($file);
        $fh = fopen($file, 'r+b');
        if ($fh) {
            for ($done = 0; $done < $size; $done += 1048576) {
                fwrite($fh, random_bytes(min(1048576, $size - $done)));
            }
            fflush($fh);
            fclose($fh);
        }
        unlink($file);
    }

    /** The fixed numeric user and group ID of a site's Linux user. */
    public static function siteUid(array $site): int
    {
        return (int) Config::get('sites.uid_base', 100000) + (int) $site['id'];
    }

    /**
     * Give an existing site user its fixed ID (sites created before 0.9 got the
     * next free ID, which differs between servers). Stops the site's processes,
     * renumbers the user and group and re-owns its files, then restarts them.
     */
    public function fixUid(int $siteId): bool
    {
        $site = $this->load($siteId, false);
        $user = (string) $site['system_user'];
        $want = self::siteUid($site);
        $pw = posix_getpwnam($user);
        if ($pw === false) {
            return false;
        }
        $oldUid = (int) $pw['uid'];
        $oldGid = (int) $pw['gid'];
        if ($oldUid === $want && $oldGid === $want) {
            return false;
        }
        $owner = posix_getpwuid($want);
        $group = posix_getgrgid($want);
        if (($owner !== false && $owner['name'] !== $user) || ($group !== false && $group['name'] !== $user)) {
            throw new ProvisioningException("ID {$want} is taken by another account on this server");
        }
        // Supervisor would restart workers and Redis straight away: stop them first.
        $programs = [Paths::programPrefix($user) . '-redis', Paths::programPrefix($user) . '-workers:*'];
        $this->system->run(['supervisorctl', 'stop', ...$programs], false);
        if ($oldGid !== $want) {
            $this->system->run(['groupmod', '--gid', (string) $want, $user]);
        }
        if ($oldUid !== $want) {
            for ($try = 1; ; $try++) {
                $this->system->run(['pkill', '-KILL', '-u', $user], false); // PHP-FPM children, SSH sessions
                usleep(300_000);
                [$code, $out] = $this->system->run(['usermod', '--uid', (string) $want, '--gid', (string) $want, $user], false);
                if ($code === 0) {
                    break;
                }
                if ($try >= 10) {
                    $this->system->run(['supervisorctl', 'start', ...$programs], false);
                    throw new ProvisioningException('Could not renumber the site user: ' . trim($out));
                }
            }
        }
        $home = Paths::siteHome($user);
        foreach (array_filter([$home, Paths::redisConf($user), Paths::sshKeys($user)], 'file_exists') as $path) {
            // Never follow links (-h, -xdev): only this site's own files change hands.
            $this->system->run(['find', $path, '-xdev', '-uid', (string) $oldUid, '-exec', 'chown', '-h', (string) $want, '{}', '+'], false);
            $this->system->run(['find', $path, '-xdev', '-gid', (string) $oldGid, '-exec', 'chgrp', '-h', (string) $want, '{}', '+'], false);
        }
        foreach (Validator::phpVersions() as $version) {
            if (is_file(Paths::fpmPool($version, $user))) {
                $this->system->reloadService("php{$version}-fpm");
            }
        }
        $this->system->run(['supervisorctl', 'start', ...$programs], false);
        $this->system->log("{$user} renumbered from {$oldUid}:{$oldGid} to {$want}:{$want}");
        return true;
    }

    /**
     * Site home layout. The home is root-owned (OpenSSH requires that for
     * ChrootDirectory); listing it only reveals the standard folder names.
     *
     *   /home/sites/mh_siteN          root:root         0755  SFTP chroot
     *   ├── public                    mh_siteN:www-data 2750  document root (sites without git deploys)
     *   ├── releases/<id>             mh_siteN:www-data 2750  git deploys: one directory per release
     *   ├── shared                    mh_siteN:www-data 2750  storage/, .env … linked into every release
     *   ├── current -> releases/<id>                          switched atomically on deploy/rollback
     *   ├── logs                      root:mh_siteN     0750  root-owned (nginx/Supervisor open files here); default read ACL for the site
     *   ├── run                       mh_siteN          0700  runtime files
     *   └── tmp                       mh_siteN          0700  uploads + sessions
     */
    public function ensureLayout(string $user): void
    {
        $home = Paths::siteHome($user);
        $this->system->ensureDir($home, 0755, 'root', 'root');
        $this->system->ensureDir("{$home}/public", 02750, $user, 'www-data');
        // logs/ is root-owned: nginx and Supervisor (root) open files here, so the site user must not be
        // able to swap a log for a symlink. The few files the site writes itself are pre-created for it.
        $this->system->ensureDir("{$home}/logs", 0750, 'root', $user);
        $this->system->ensureDir("{$home}/tmp", 0700, $user, $user);
        $this->system->ensureDir("{$home}/tmp/sessions", 0700, $user, $user);
        $this->system->ensureDir("{$home}/run", 0700, $user, $user);
        foreach (['php-error.log', 'scheduler.log', 'scheduler.state', 'mail.log', 'mail.count'] as $own) {
            $path = "{$home}/logs/{$own}";
            if (is_link($path)) {
                unlink($path); // left over from when logs/ belonged to the site user
            }
            if (!is_file($path)) {
                touch($path);
            }
            chown($path, $user);
            chgrp($path, $user);
            chmod($path, 0640);
        }
        // Files root creates later (access logs, worker logs) stay readable by the site user.
        $this->system->run(['setfacl', '-d', '-m', "u:{$user}:r", "{$home}/logs"], false);
        $this->system->run(['setfacl', '-m', 'm::rx', "{$home}/logs"], false);
    }

    /** @param array<string, mixed> $site */
    private function poolConfig(array $site, string $version): string
    {
        $user = $site['system_user'];
        $limits = SiteLimits::for($this->db, $site);
        return Templates::render('fpm-pool.conf', [
            'domain' => $site['domain'],
            'user' => $user,
            'home' => Paths::siteHome($user),
            'socket' => Paths::fpmSocket($user),
            'phpVersion' => $version,
            'maxChildren' => $limits['workers'],
            'phpMemoryMb' => $limits['php_memory_mb'],
            'memoryLocked' => $limits['shared'],
            'env' => AppPresets::phpEnv($site, Paths::siteHome($user)) + \ManageHost\Apm\Tracing::env($site),
            'production' => ($site['environment'] ?? 'production') === 'production',
        ]);
    }

    private function writePool(array $site, string $version): void
    {
        $user = $site['system_user'];
        $config = $this->poolConfig($site, $version);
        $path = Paths::fpmPool($version, $user);
        // Only PHP-FPM (root) reads it: other sites can't see its variables (its tracing token).
        $this->system->writeFile($path, $config, 0600, 'root', 'root');
        [$code, $out] = $this->system->run(["php-fpm{$version}", '-t'], false);
        if ($code !== 0) {
            $this->system->removeFile($path);
            throw new ProvisioningException("PHP-FPM {$version} rejected the pool config: " . trim($out));
        }
        $this->system->reloadService("php{$version}-fpm");
        $this->syncCloud($site);
    }

    /** Document root: the active git release once there is one, otherwise public/. @param array<string, mixed> $site */
    public static function documentRoot(array $site): string
    {
        $home = Paths::siteHome($site['system_user']);
        if ($site['deploy_repo'] && is_link("{$home}/current")) {
            $docroot = trim((string) $site['docroot'], '/');
            // "." is the repository's top folder (application presets only, which list what nginx must not serve).
            return $docroot === '.' || $docroot === '' ? "{$home}/current" : "{$home}/current/{$docroot}";
        }
        return "{$home}/public";
    }

    /** @param array<string, mixed> $site */
    private function writeHtpasswd(array $site, string $htpasswd): void
    {
        $path = Paths::htpasswd($site['domain']);
        if ($htpasswd === '') {
            $this->system->removeFile($path);
            return;
        }
        if (!preg_match('#^[A-Za-z0-9._-]{1,64}:\$6\$[./A-Za-z0-9$=]{20,200}$#', trim($htpasswd))) {
            throw new ProvisioningException('Refusing to write a malformed htpasswd entry');
        }
        $this->system->ensureDir(dirname($path), 0750, 'root', 'www-data');
        $this->system->writeFile($path, trim($htpasswd) . "\n", 0640, 'root', 'www-data');
    }

    /**
     * The site's extra domains (and Desk cloud organisations' own) that nginx answers for: only live ones, and
     * only names nginx can take as they are. $mode 'redirect' gives just those that send visitors to the domain.
     * @param array<string, mixed> $site
     * @return list<string>
     */
    public static function liveHostnames(\ManageHost\Core\Database $db, array $site, ?string $mode = null): array
    {
        $names = [];
        $sql = 'SELECT hostname FROM site_hostnames WHERE site_id = ? AND active_at IS NOT NULL' . ($mode !== null ? ' AND mode = ?' : '') . ' ORDER BY hostname';
        foreach ($db->all($sql, $mode !== null ? [$site['id'], $mode] : [$site['id']]) as $r) {
            $h = strtolower((string) $r['hostname']);
            if (preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/', $h) && strlen($h) <= 253) {
                $names[] = $h;
            }
        }
        return $names;
    }

    /** Suspended, or frozen after a break-in: no code runs and nobody signs in as the site. @param array<string, mixed> $site */
    public static function closed(array $site): bool
    {
        return ($site['status'] ?? '') === 'suspended' || !empty($site['frozen_at']);
    }

    /** @param array<string, mixed> $site */
    private function writeVhost(array $site, bool $suspended): void
    {
        $user = $site['system_user'];
        $home = Paths::siteHome($user);
        $names = [$site['domain']];
        if ((int) $site['include_www']) {
            $names[] = 'www.' . $site['domain'];
        }
        // Desk cloud: every organisation's address. Then extra domains (and organisations' own) once live.
        $names = [...$names, ...AppPresets::wildcardNames($site), ...self::liveHostnames($this->db, $site)];
        $redirect = self::liveHostnames($this->db, $site, 'redirect');
        $zone = $site['zone_id'] ? $this->db->first('SELECT aop_enabled, cf_zone_id FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        // Cloudflare's client certificate only once a site is settled on Cloudflare, and the edge's
        // key only once it is settled on the WILDYE edge: while a switch is under way (and visitors'
        // resolvers still hold the old addresses) both ways in keep working.
        $edge = (string) ($site['edge'] ?? 'cloudflare');
        $settled = empty($site['edge_target']);
        $originPulls = $edge === 'cloudflare' && $settled && $zone !== null && (int) $zone['aop_enabled'] === 1 && is_file(Paths::originPullCa());
        $edgeOnly = $edge === 'wildye' && $settled && is_file(\ManageHost\Edge\EdgeTrust::keyConf());
        // Cloudflare kept ready: its client certificate is let in too, so the fallback needs no change here.
        $cloudflareBackup = $edgeOnly && $zone !== null && (int) $zone['aop_enabled'] === 1 && (string) ($zone['cf_zone_id'] ?? '') !== '' && is_file(Paths::originPullCa());
        $htpasswd = Paths::htpasswd($site['domain']);
        // Password protection (staging sites, or on request) comes from the site record.
        $this->writeHtpasswd($site, $site['basic_auth_user'] && $site['basic_auth_hash'] ? "{$site['basic_auth_user']}:{$site['basic_auth_hash']}" : '');

        $wafPath = Waf::siteFile($site['domain']);
        $wafPrevious = is_file($wafPath) ? file_get_contents($wafPath) : null;
        $wafFile = $suspended ? '' : $this->writeWafRules($site);

        $probeLog = '';
        // The http-level log format ships with the throttle map (installer); without it nginx would refuse the vhost.
        if (ProbeMonitor::enabled() && !$suspended && is_file(ProbeMonitor::throttleMap())) {
            $this->system->ensureDir(ProbeMonitor::logDir(), 0750, 'root', 'adm');
            $probeLog = ProbeMonitor::requestsLog();
        }

        WordPress::writeConfig($this->system, $site);

        $cspLog = '';
        if (!$suspended && ($site['checkout_csp_mode'] ?? 'off') !== 'off' && CspReports::ready()) {
            $this->system->ensureDir(dirname(CspReports::log()), 0750, 'root', 'adm');
            $cspLog = CspReports::log();
        }

        $config = Templates::render('nginx-site.conf', [
            'domain' => $site['domain'],
            'serverNames' => $names,
            'redirectNames' => $redirect,
            'root' => self::documentRoot($site),
            'socket' => Paths::fpmSocket($user),
            'certificate' => Paths::certificate($site['domain']),
            'privateKey' => Paths::privateKey($site['domain']),
            'logDir' => "{$home}/logs",
            'originPulls' => $originPulls,
            'edgeOnly' => $edgeOnly,
            'cloudflareBackup' => $cloudflareBackup,
            'originPullCa' => Paths::originPullCa(),
            'suspended' => $suspended,
            'http2Directive' => $this->system->nginxHasHttp2Directive(),
            'ipv6' => $this->system->ipv6Available(),
            'basicAuthFile' => $site['basic_auth_user'] && is_file($htpasswd) ? $htpasswd : '',
            'noindex' => ($site['environment'] ?? 'production') !== 'production',
            'wafRules' => $wafFile,
            'wafTestPort' => WafLiveTest::port(),
            'probeLog' => $probeLog,
            'preset' => AppPresets::nginx($site),
            'billing' => $suspended ? null : AppPresets::billingServer($site, $home),
            'phpAllow' => $suspended ? null : $this->phpAllow($site),
            'phpMapVar' => \ManageHost\Security\PhpLock::mapVar((int) $site['id']),
            'sourceMaps' => !empty($site['source_maps']),
            'csp' => $suspended ? null : \ManageHost\Security\CheckoutMonitor::vhostCsp($site),
            'cspVar' => 'mh_csp_' . (int) $site['id'],
            'cspLog' => $cspLog,
        ]);

        $path = Paths::nginxSite($site['domain']);
        $previous = is_file($path) ? file_get_contents($path) : null;
        $this->system->writeFile($path, $config, 0644, 'root', 'root');
        try {
            $this->testAndReloadNginx();
        } catch (\Throwable $e) {
            // Roll back so one broken vhost can never take down every site.
            $previous === null ? $this->system->removeFile($path) : $this->system->writeFile($path, $previous, 0644, 'root', 'root');
            $wafPrevious === null ? $this->system->removeFile($wafPath) : $this->system->writeFile($wafPath, $wafPrevious, 0644, 'root', 'root');
            throw $e;
        }
    }

    /**
     * The PHP files allowed to run when the site's PHP lock is on (null: lock off, any PHP runs).
     * A release's list is taken when it's built; a site without releases gets one the first time
     * (or when an administrator refreshes it), from its document root as it stands.
     * @param array<string, mixed> $site
     * @return list<string>|null
     */
    public function phpAllow(array $site, bool $refresh = false): ?array
    {
        if (empty($site['php_lock'])) {
            return null;
        }
        $home = Paths::siteHome((string) $site['system_user']);
        $release = $site['deploy_repo'] ? Releases::currentRelease($home) : null;
        $file = \ManageHost\Security\PhpLock::listFile($home, $release);
        $list = $refresh ? null : \ManageHost\Security\PhpLock::read($file);
        if ($list === null) {
            $list = \ManageHost\Security\PhpLock::scan(self::documentRoot($site));
            $this->system->writeFile($file, \ManageHost\Security\PhpLock::encode($list), 0644, 'root', 'root');
            $this->system->log('PHP lock: ' . count($list) . " PHP file(s) listed for {$site['domain']}");
        }
        return $list;
    }

    /**
     * Write (or remove) the site's WAF rules file. Returns its path when nginx
     * should load it, '' when the WAF is off for the site or unavailable here.
     * @param array<string, mixed> $site
     */
    private function writeWafRules(array $site): string
    {
        $path = Waf::siteFile($site['domain']);
        $rules = Waf::available()
            ? Waf::render($site, $this->db->all('SELECT * FROM waf_exclusions WHERE site_id = ? ORDER BY id', [$site['id']]))
            : null;
        if ($rules === null) {
            $this->system->removeFile($path);
            return '';
        }
        $this->system->ensureDir(Waf::sitesDir(), 0755, 'root', 'root');
        $this->system->writeFile($path, $rules, 0644, 'root', 'root');
        return $path;
    }

    /** fail2ban expands log globs at load time; reload so new sites' logs are watched. */
    private function reloadFail2ban(): void
    {
        $this->system->run(['systemctl', 'try-reload-or-restart', 'fail2ban'], false);
    }

    private function testAndReloadNginx(): void
    {
        $this->system->run(['nginx', '-t', '-q']);
        $this->system->reloadService('nginx');
    }
}
