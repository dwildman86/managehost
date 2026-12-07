<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * Off-site backups (runs as root: scheduled timer or worker job).
 *
 *   site backup   = public/ files + every database linked to the site
 *                   (scope 'database': the databases only, for hourly backups)
 *   server backup = every database (incl. the panel's) + ManageHost/nginx/PHP-FPM/SSH config + Origin certs
 *
 * Each backup is a tar bundle with a manifest, encrypted with libsodium
 * before upload, stored under {prefix}/{panel_domain}/...
 */
final class BackupManager
{
    private const SYSTEM_SCHEMAS = ['mysql', 'sys', 'information_schema', 'performance_schema'];

    public function __construct(
        private readonly Database $db,
        private readonly System $system,
        private readonly S3Client $s3,
        private readonly ?Encryptor $encryptor,
    ) {
    }

    public static function fromConfig(Database $db, System $system): self
    {
        if (!Config::get('backups.enabled', false)) {
            throw new ProvisioningException('Backups are not enabled (backups.enabled in /etc/managehost/config.php)');
        }
        $key = (string) Config::get('backups.encryption_key', '');
        return new self($db, $system, S3Client::fromConfig((array) Config::get('backups.s3', [])), $key !== '' ? new Encryptor($key) : null);
    }

    // ------------------------------------------------------------- backups

    public function backupSite(int $siteId, string $trigger = 'manual', string $scope = 'full'): int
    {
        $scope = $scope === 'database' ? 'database' : 'full';
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        if (Validator::domain($site['domain']) !== $site['domain'] || !Validator::systemUser((string) $site['system_user'])) {
            throw new ProvisioningException('Site has invalid stored values');
        }
        $databases = array_values(array_filter(
            $this->db->all("SELECT name FROM `databases` WHERE site_id = ? AND status = 'active'", [$siteId]),
            static fn ($d) => Validator::dbIdentifier($d['name']),
        ));

        if ($scope === 'database' && $databases === []) {
            throw new ProvisioningException("{$site['domain']} has no databases to back up");
        }
        return $this->run('site', $site['domain'], $siteId, $trigger, function (string $stage) use ($site, $databases, $scope): array {
            $home = Paths::siteHome($site['system_user']);
            $hasShared = false;
            if ($scope === 'full') {
                // public/ may be the link network/public (a site without git on network storage): archive what it points at.
                $this->system->run(['tar', '-czf', "{$stage}/files.tar.gz", '-C', self::publicParent($home), 'public']);
                $hasShared = $this->archiveShared($site, "{$stage}/shared.tar.gz");
            }
            $names = [];
            foreach ($databases as $d) {
                $this->dump($d['name'], "{$stage}/db-{$d['name']}.sql");
                $names[] = $d['name'];
            }
            return [
                'manifest' => ['site_id' => (int) $site['id'], 'domain' => $site['domain'], 'system_user' => $site['system_user'], 'php_version' => $site['php_version'], 'databases' => $names, 'shared' => $hasShared, 'scope' => $scope],
                'key' => "sites/{$site['domain']}/" . gmdate('Y'),
            ];
        }, $scope);
    }

    public function backupServer(string $trigger = 'manual'): int
    {
        return $this->run('server', 'server', null, $trigger, function (string $stage): array {
            $schemas = [];
            foreach ($this->mysql()->query('SHOW DATABASES')->fetchAll(\PDO::FETCH_COLUMN) as $name) {
                if (!in_array($name, self::SYSTEM_SCHEMAS, true) && preg_match('/^[A-Za-z0-9_]{1,64}$/', $name)) {
                    $this->dump($name, "{$stage}/db-{$name}.sql");
                    $schemas[] = $name;
                }
            }
            $paths = array_filter(
                ['etc/managehost', 'etc/nginx/managehost', 'etc/nginx/conf.d/managehost.conf', 'etc/ssh/managehost_keys', 'etc/ssh/sshd_config.d/10-managehost.conf', 'etc/fail2ban/jail.d/managehost.conf', 'etc/mysql/mysql.conf.d/zz-managehost.cnf',
                 ...array_map(static fn ($p) => ltrim($p, '/'), glob('/etc/php/*/fpm/pool.d/managehost-*.conf') ?: [])],
                static fn ($p) => file_exists('/' . $p),
            );
            if ($paths) {
                $this->system->run(['tar', '-czf', "{$stage}/config.tar.gz", '-C', '/', ...array_values($paths)]);
            }
            return ['manifest' => ['databases' => $schemas, 'config_paths' => array_values($paths)], 'key' => 'server/' . gmdate('Y')];
        });
    }

    /** The UTC hour of the daily backup: backups.daily_hour, or the hour in backups.schedule (03:30 by default). */
    /**
     * The folder that holds the site's real public/: its home, or <home>/network
     * when public is the link network/public onto network storage.
     */
    public static function publicParent(string $home): string
    {
        if (is_link("{$home}/public")) {
            if (readlink("{$home}/public") !== 'network/public' || !is_dir("{$home}/network/public")) {
                throw new ProvisioningException('public/ points at network storage, which is not mounted here right now');
            }
            return "{$home}/network";
        }
        return $home;
    }

    public static function dailyHour(): int
    {
        if (Config::get('backups.daily_hour') !== null) {
            return max(0, min(23, (int) Config::get('backups.daily_hour')));
        }
        return preg_match('/(\d{1,2}):\d{2}/', (string) Config::get('backups.schedule', '*-*-* 03:30:00'), $m) ? max(0, min(23, (int) $m[1])) : 3;
    }

    /**
     * What a site is due for in this hour: 'full', 'database' or null.
     * Every site: a full backup at the daily hour. Frequent backups: also a
     * full backup every 6 hours from then, and the databases every other hour.
     * @param array<string, mixed> $site
     */
    public static function dueFor(array $site, int $hour, int $dailyHour, bool $hasDatabases): ?string
    {
        if ($hour === $dailyHour) {
            return 'full';
        }
        if (($site['backup_frequency'] ?? 'daily') !== 'frequent') {
            return null;
        }
        if ((($hour - $dailyHour) % 6 + 6) % 6 === 0) {
            return 'full';
        }
        return $hasDatabases ? 'database' : null;
    }

    /**
     * The hourly run: back up what each site on THIS server is due for (only
     * where this server is the site's primary, so a site on several servers
     * is backed up once), the server itself at the daily hour, then apply
     * retention. Safe to run twice in an hour: what has run is skipped.
     * @return array{ok: int, failed: int, skipped: int}
     */
    public function runScheduled(?int $now = null): array
    {
        $now ??= time();
        $hour = (int) gmdate('G', $now);
        $daily = self::dailyHour();
        $hourStart = gmdate('Y-m-d H:00:00', $now);
        $local = \ManageHost\Services\Placements::localServerId();
        $placements = new \ManageHost\Services\Placements($this->db);
        $ok = $failed = $skipped = 0;
        foreach ($this->db->all("SELECT * FROM sites WHERE status IN ('active','suspended') ORDER BY id") as $site) {
            if ($placements->primaryServerId((int) $site['id']) !== $local) {
                continue;
            }
            $hasDb = (bool) $this->db->scalar("SELECT 1 FROM `databases` WHERE site_id = ? AND status = 'active' LIMIT 1", [$site['id']]);
            $scope = self::dueFor($site, $hour, $daily, $hasDb);
            if ($scope === null) {
                continue;
            }
            if ($this->db->scalar("SELECT 1 FROM backups WHERE kind = 'site' AND site_id = ? AND scope = ? AND trigger_type = 'schedule' AND started_at >= ? LIMIT 1", [$site['id'], $scope, $hourStart])) {
                $skipped++;
                continue;
            }
            try {
                $this->backupSite((int) $site['id'], 'schedule', $scope);
                $ok++;
            } catch (\Throwable $e) {
                $failed++;
                $this->system->log("backup of {$site['domain']} ({$scope}) failed: {$e->getMessage()}");
            }
        }
        if ($hour === $daily && !$this->db->scalar("SELECT 1 FROM backups WHERE kind = 'server' AND server_id = ? AND trigger_type = 'schedule' AND started_at >= ? LIMIT 1", [$local, $hourStart])) {
            try {
                $this->backupServer('schedule');
                $ok++;
            } catch (\Throwable $e) {
                $failed++;
                $this->system->log("server backup failed: {$e->getMessage()}");
            }
        }
        $this->prune(null, $now);
        return ['ok' => $ok, 'failed' => $failed, 'skipped' => $skipped];
    }

    /**
     * Retention, per site and for the server:
     *  - database-only backups: 48 hours;
     *  - with frequent backups, every full backup for 7 days;
     *  - one full backup per day for backups.retention_days (14);
     *  - extended retention: also one per week for 12 weeks and one per month for 12 months;
     *  - failed attempts: 14 days; the newest good full backup is always kept.
     * $days overrides the daily window (the `mh backup prune` command).
     */
    public function prune(?int $days = null, ?int $now = null): int
    {
        $now ??= time();
        $days ??= (int) Config::get('backups.retention_days', 14);
        if ($days < 1) {
            return 0;
        }
        $sites = [];
        foreach ($this->db->all('SELECT id, backup_frequency, backup_retention FROM sites') as $s) {
            $sites[(int) $s['id']] = $s;
        }
        $groups = [];
        foreach ($this->db->all("SELECT id, kind, scope, label, site_id, status, storage_key, started_at FROM backups WHERE status IN ('done','failed') ORDER BY started_at DESC, id DESC") as $b) {
            $groups[$b['kind'] . '|' . $b['label']][] = $b;
        }
        $removed = 0;
        foreach ($groups as $rows) {
            $site = $rows[0]['site_id'] !== null ? ($sites[(int) $rows[0]['site_id']] ?? []) : [];
            $policy = [
                'days' => $days,
                'frequent' => ($site['backup_frequency'] ?? 'daily') === 'frequent',
                'extended' => ($site['backup_retention'] ?? 'standard') === 'extended',
            ];
            $keep = array_flip(self::keep($rows, $policy, $now));
            foreach ($rows as $b) {
                if (isset($keep[(int) $b['id']])) {
                    continue;
                }
                try {
                    if ($b['storage_key']) {
                        $this->s3->delete($b['storage_key']);
                    }
                    $this->db->query('DELETE FROM backups WHERE id = ?', [$b['id']]);
                    $removed++;
                } catch (\Throwable $e) {
                    $this->system->log("could not prune backup #{$b['id']}: {$e->getMessage()}");
                }
            }
        }
        if ($removed) {
            $this->system->log("pruned {$removed} backup(s)");
        }
        return $removed;
    }

    /**
     * Which backups of one target to keep (pure; unit-tested).
     * @param list<array<string, mixed>> $rows newest first: id, scope, status, started_at
     * @param array{days: int, frequent: bool, extended: bool} $policy
     * @return list<int>
     */
    public static function keep(array $rows, array $policy, int $now): array
    {
        $keep = [];
        $seenDay = $seenWeek = $seenMonth = [];
        $newestGood = null;
        // Walk oldest first, so "one per day/week/month" keeps the first of each.
        foreach (array_reverse($rows) as $b) {
            $id = (int) $b['id'];
            $age = $now - (int) strtotime($b['started_at'] . ' UTC');
            if ($b['status'] === 'failed') {
                if ($age <= 14 * 86400) {
                    $keep[$id] = true;
                }
                continue;
            }
            if (($b['scope'] ?? 'full') === 'database') {
                if ($age <= 48 * 3600) {
                    $keep[$id] = true;
                }
                continue;
            }
            $newestGood = $id;
            $t = (int) strtotime($b['started_at'] . ' UTC');
            if ($policy['frequent'] && $age <= 7 * 86400) {
                $keep[$id] = true;
            }
            $day = gmdate('Y-m-d', $t);
            if ($age <= $policy['days'] * 86400 && !isset($seenDay[$day])) {
                $seenDay[$day] = $keep[$id] = true;
            }
            if ($policy['extended']) {
                $week = gmdate('o-W', $t);
                if ($age <= 12 * 7 * 86400 && !isset($seenWeek[$week])) {
                    $seenWeek[$week] = $keep[$id] = true;
                }
                $month = gmdate('Y-m', $t);
                if ($age <= 366 * 86400 && !isset($seenMonth[$month])) {
                    $seenMonth[$month] = $keep[$id] = true;
                }
            }
        }
        if ($newestGood !== null) {
            $keep[$newestGood] = true;
        }
        return array_map('intval', array_keys($keep));
    }

    // ------------------------------------------------------------- restore

    /** Restore a site's files and linked databases from one of its backups. */
    public function restoreSite(int $backupId): void
    {
        $backup = $this->db->first("SELECT * FROM backups WHERE id = ? AND kind = 'site' AND status = 'done'", [$backupId])
            ?? throw new ProvisioningException("Backup {$backupId} is not a completed site backup");
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$backup['site_id']])
            ?? throw new ProvisioningException('The site for this backup no longer exists');
        if (!Validator::systemUser((string) $site['system_user'])) {
            throw new ProvisioningException('Site has invalid stored values');
        }

        $stage = $this->stage("restore-{$backupId}");
        try {
            $bundle = $this->fetch($backup, $stage);
            $this->system->ensureDir("{$stage}/bundle", 0700, 'root', 'root');
            $this->system->run(['tar', '-xf', $bundle, '-C', "{$stage}/bundle", '--no-same-owner']);
            $manifest = json_decode((string) @file_get_contents("{$stage}/bundle/manifest.json"), true);
            if (!is_array($manifest) || ($manifest['kind'] ?? '') !== 'site' || ($manifest['domain'] ?? '') !== $site['domain']) {
                throw new ProvisioningException('Backup manifest does not match this site');
            }

            // Files: extract beside the live docroot, then swap (a database-only backup has none).
            $home = Paths::siteHome($site['system_user']);
            if (($manifest['scope'] ?? 'full') === 'full') {
            $this->system->ensureDir("{$stage}/files", 0700, 'root', 'root');
            $this->system->run(['tar', '-xzf', "{$stage}/bundle/files.tar.gz", '-C', "{$stage}/files", '--no-same-owner']);
            if (!is_dir("{$stage}/files/public")) {
                throw new ProvisioningException('Backup does not contain a public/ directory');
            }
            // On network storage the swap happens there, keeping the public -> network/public link.
            $parent = self::publicParent($home);
            $incoming = "{$parent}/.restore-incoming";
            $previous = "{$parent}/.restore-previous";
            $this->system->run(['rm', '-rf', '--one-file-system', $incoming, $previous]);
            $this->system->run(['mv', "{$stage}/files/public", $incoming]);
            $this->system->run(['chown', '-R', '-h', "{$site['system_user']}:www-data", $incoming]);
            $this->system->run(['chmod', '2750', $incoming]);
            $this->system->run(['mv', "{$parent}/public", $previous]);
            $this->system->run(['mv', $incoming, "{$parent}/public"]);
            $this->system->run(['rm', '-rf', '--one-file-system', $previous]);
            $this->system->log('files restored to public/');
            if (is_file("{$stage}/bundle/shared.tar.gz")) {
                $this->restoreShared($site, "{$stage}/bundle/shared.tar.gz");
            }
            }

            // Databases: only ones that still exist and belong to the site's owner.
            foreach ((array) ($manifest['databases'] ?? []) as $name) {
                $name = (string) $name;
                $owned = $this->db->scalar("SELECT 1 FROM `databases` WHERE name = ? AND user_id = ? AND status = 'active'", [$name, $site['user_id']]);
                $dump = "{$stage}/bundle/db-{$name}.sql.gz";
                if (!Validator::dbIdentifier($name) || !$owned || !is_file($dump)) {
                    $this->system->log("skipped database {$name} (missing or no longer owned by this account)");
                    continue;
                }
                $this->system->run(['gzip', '-d', $dump]);
                $this->system->run(['mysql', ...$this->mysqlArgs(), $name], true, substr($dump, 0, -3));
                $this->system->log("database {$name} restored");
            }
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
    }

    // ------------------------------------------------------------- internals

    /** @param callable(string): array{manifest: array<string, mixed>, key: string} $collect */
    private function run(string $kind, string $label, ?int $siteId, string $trigger, callable $collect, string $scope = 'full'): int
    {
        $id = $this->db->insert('backups', [
            'site_id' => $siteId,
            'scope' => $scope,
            'server_id' => \ManageHost\Services\Placements::localServerId(),
            'kind' => $kind,
            'label' => $label,
            'status' => 'running',
            'trigger_type' => $trigger === 'schedule' ? 'schedule' : 'manual',
            'encrypted' => $this->encryptor ? 1 : 0,
            'started_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $stage = $this->stage((string) $id);
        try {
            $this->system->log("backing up {$label} (#{$id})");
            $result = $collect("{$stage}/bundle");
            $manifest = ['kind' => $kind, 'backup_id' => $id, 'created_at' => gmdate('c'), 'managehost_version' => MH_VERSION] + $result['manifest'];
            file_put_contents("{$stage}/bundle/manifest.json", json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            $tar = "{$stage}/backup.tar";
            $this->system->run(['tar', '-cf', $tar, '-C', "{$stage}/bundle", '.']);
            $upload = $tar;
            $ext = 'tar';
            if ($this->encryptor) {
                $this->encryptor->encryptFile($tar, "{$tar}.mhenc");
                unlink($tar);
                $upload = "{$tar}.mhenc";
                $ext = 'tar.mhenc';
            }
            $prefix = trim((string) Config::get('backups.prefix', 'managehost'), '/');
            $host = preg_replace('/[^a-z0-9.\-]/', '', strtolower((string) Config::get('app.panel_domain', 'server'))) ?: 'server';
            $key = "{$prefix}/{$host}/{$result['key']}/" . gmdate('Ymd-His') . "-{$id}.{$ext}";
            $size = (int) filesize($upload);
            $this->s3->putFile($key, $upload);

            $this->db->update('backups', ['status' => 'done', 'storage_key' => $key, 'size_bytes' => $size, 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$id]);
            $this->system->log(sprintf('uploaded %s (%s bytes)', $key, number_format($size)));
            return $id;
        } catch (\Throwable $e) {
            $this->db->update('backups', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$id]);
            throw $e;
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
    }

    private function stage(string $name): string
    {
        $root = Paths::backups() . '/staging';
        $this->system->ensureDir(Paths::backups(), 0700, 'root', 'root');
        $this->system->ensureDir($root, 0700, 'root', 'root');
        $dir = "{$root}/{$name}";
        $this->system->run(['rm', '-rf', '--one-file-system', $dir], false);
        $this->system->ensureDir("{$dir}/bundle", 0700, 'root', 'root');
        return $dir;
    }

    /**
     * Prepare a backup for someone to download (control plane): fetch and
     * decrypt it, then hand the tar to the panel (BackupDownloads).
     */
    public function prepareDownload(int $downloadId): void
    {
        $downloads = new BackupDownloads($this->db);
        $row = $this->db->first('SELECT * FROM backup_downloads WHERE id = ?', [$downloadId]) ?? throw new ProvisioningException("Download {$downloadId} not found");
        $backup = $this->db->first("SELECT * FROM backups WHERE id = ? AND status = 'done'", [(int) $row['backup_id']]);
        if ($backup === null) {
            $downloads->failed($downloadId, 'The backup no longer exists.');
            return;
        }
        $stage = $this->stage("download-{$downloadId}");
        try {
            $tar = $this->fetch($backup, $stage);
            $downloads->ready($downloadId, $tar);
            $this->system->log(sprintf('%s is ready to download (%s bytes)', $row['filename'], number_format((int) filesize(BackupDownloads::path($downloadId)))));
        } catch (\Throwable $e) {
            $downloads->failed($downloadId, $e->getMessage());
            throw $e;
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
    }

    /** Download (and decrypt) a backup into the stage dir; returns the tar path. */
    private function fetch(array $backup, string $stage): string
    {
        $download = "{$stage}/download";
        $this->s3->getFile((string) $backup['storage_key'], $download);
        if (!(int) $backup['encrypted']) {
            return $download;
        }
        if (!$this->encryptor) {
            throw new ProvisioningException('This backup is encrypted but backups.encryption_key is not configured');
        }
        $this->encryptor->decryptFile($download, "{$stage}/backup.tar");
        unlink($download);
        return "{$stage}/backup.tar";
    }

    /**
     * shared/ (uploads, storage…) as the site user, following its links: on
     * network storage the data lives on the NFS export, which refuses root.
     * .env is left out (the platform rewrites it).
     * @param array<string, mixed> $site
     */
    private function archiveShared(array $site, string $file): bool
    {
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        if (!is_dir("{$home}/shared")) {
            return false;
        }
        $cmd = 'runuser -u ' . escapeshellarg($user) . ' -- tar -czhf - -C ' . escapeshellarg($home)
            . " --exclude=shared/.env --exclude='shared/.local-*' --exclude=shared/.env.new shared > " . escapeshellarg($file);
        [$code, $out] = $this->system->run(['bash', '-o', 'pipefail', '-c', $cmd], false);
        if ($code !== 0) {
            throw new ProvisioningException('Could not archive shared files: ' . mb_substr(trim($out), 0, 500));
        }
        return true;
    }

    /** @param array<string, mixed> $site */
    private function restoreShared(array $site, string $file): void
    {
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        // Extracted by the site user, through existing links (network storage), never as root.
        $cmd = 'runuser -u ' . escapeshellarg($user) . ' -- tar -xzf - -C ' . escapeshellarg($home)
            . ' --keep-directory-symlink --no-same-owner --no-overwrite-dir < ' . escapeshellarg($file);
        [$code, $out] = $this->system->run(['bash', '-c', $cmd], false);
        if ($code !== 0) {
            throw new ProvisioningException('Could not restore shared files: ' . mb_substr(trim($out), 0, 500));
        }
        $this->system->log('shared files restored');
    }

    private function dump(string $database, string $file): void
    {
        $this->system->run([
            'mysqldump', ...$this->mysqlArgs(), '--single-transaction', '--quick', '--routines', '--triggers',
            '--events', '--no-tablespaces', '--set-gtid-purged=OFF', "--result-file={$file}", $database,
        ]);
        $this->system->run(['gzip', '-6', $file]);
    }

    /** @return list<string> */
    private function mysqlArgs(): array
    {
        $args = [
            '--socket=' . Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock'),
            '--user=' . Config::get('provisioner.mysql_user', 'root'),
        ];
        // A password (when root isn't on auth_socket) goes through MYSQL_PWD-free defaults file.
        $password = (string) Config::get('provisioner.mysql_password', '');
        if ($password !== '') {
            $file = Paths::backups() . '/.my.cnf';
            if (!is_file($file)) {
                $this->system->writeFile($file, "[client]\npassword=\"" . addcslashes($password, "\"\\") . "\"\n", 0600, 'root', 'root');
            }
            array_unshift($args, "--defaults-extra-file={$file}");
        }
        return $args;
    }

    private function mysql(): \PDO
    {
        return Database::connect('', 0, null,
            (string) Config::get('provisioner.mysql_user', 'root'),
            (string) Config::get('provisioner.mysql_password', ''),
            (string) Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock'),
        )->pdo();
    }
}
