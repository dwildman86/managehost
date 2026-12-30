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
        private readonly BackupStore $store,
        private readonly ?Encryptor $encryptor,
    ) {
    }

    public static function fromConfig(Database $db, System $system): self
    {
        if (!Config::get('backups.enabled', false)) {
            throw new ProvisioningException('Backups are not enabled (backups.enabled in /etc/managehost/config.php)');
        }
        $key = (string) Config::get('backups.encryption_key', '');
        return new self($db, $system, BackupStores::fromConfig($db), $key !== '' ? new Encryptor($key) : null);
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
        // Encrypted with the owner's own key (BackupKeys); waits (KeyNotReady) until this server has it.
        $encryptor = (new BackupKeys($this->db))->encryptorFor((int) $site['user_id']);
        return $this->run('site', $site['domain'], $siteId, $trigger, function (string $stage) use ($site, $databases, $scope): array {
            $home = Paths::siteHome($site['system_user']);
            $hasShared = false;
            if ($scope === 'full') {
                // public/ may be the link network/public (a site without git on network storage): archive what it points at.
                $this->system->run(['tar', '-czf', "{$stage}/files.tar.gz", '-C', self::publicParent($home), 'public']);
                $hasShared = $this->archiveShared($site, "{$stage}/shared.tar.gz");
            }
            $names = $positions = [];
            foreach ($databases as $d) {
                $at = $this->dump($d['name'], "{$stage}/db-{$d['name']}.sql");
                $names[] = $d['name'];
                if ($at !== null) {
                    $positions[$d['name']] = $at;
                }
            }
            return [
                // binlog: where each dump stands in this server's binary log, for point-in-time recovery (PointInTime).
                'manifest' => ['site_id' => (int) $site['id'], 'domain' => $site['domain'], 'system_user' => $site['system_user'], 'php_version' => $site['php_version'], 'databases' => $names, 'shared' => $hasShared, 'scope' => $scope, 'binlog' => $positions],
            ];
        }, $scope, $encryptor);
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
            return ['manifest' => ['databases' => $schemas, 'config_paths' => array_values($paths)]];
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
        foreach ($this->db->all("SELECT * FROM sites WHERE status IN ('active','suspended') AND environment <> 'restore_test' ORDER BY id") as $site) {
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
        // Only the control server deletes from storage; it prunes every server's backups.
        if ($days < 1 || !$this->store->canDelete()) {
            return 0;
        }
        $sites = [];
        foreach ($this->db->all('SELECT id, backup_frequency, backup_retention FROM sites') as $s) {
            $sites[(int) $s['id']] = $s;
        }
        $groups = [];
        // A backup counts as good only once the control server has seen it in storage (verified_at):
        // a server reporting its backups failed can't get good ones deleted.
        foreach ($this->db->all("SELECT id, kind, scope, label, site_id, server_id, status, storage_key, target_id, started_at, verified_at FROM backups WHERE status IN ('done','failed') OR verified_at IS NOT NULL ORDER BY started_at DESC, id DESC") as $b) {
            $b['status'] = $b['verified_at'] !== null ? 'done' : 'failed';
            $groups[$b['kind'] . '|' . $b['label']][] = $b;
        }
        $removed = 0;
        foreach ($groups as $rows) {
            $site = $rows[0]['site_id'] !== null ? ($sites[(int) $rows[0]['site_id']] ?? []) : [];
            $policy = [
                'days' => $days,
                'frequent' => ($site['backup_frequency'] ?? 'daily') === 'frequent',
                'extended' => ($site['backup_retention'] ?? 'standard') === 'extended',
                'pitr_days' => max(1, (int) Config::get('backups.point_in_time_days', 7)),
            ];
            $keep = array_flip(self::keep($rows, $policy, $now));
            foreach ($rows as $b) {
                if (isset($keep[(int) $b['id']])) {
                    continue;
                }
                try {
                    if ($b['storage_key']) {
                        $this->store->delete($b['storage_key'], $b['target_id'] !== null ? (int) $b['target_id'] : null);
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
            if (($b['kind'] ?? '') === 'binlog') {
                // Point-in-time segments: all of them for the window, good or failed (they chain).
                if ($age <= ($policy['pitr_days'] ?? 7) * 86400) {
                    $keep[$id] = true;
                }
                continue;
            }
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
    /** Delete one backup from storage and the list (control server). @return bool whether it's gone */
    public function deleteBackup(int $backupId): bool
    {
        $b = $this->db->first('SELECT id, storage_key, target_id FROM backups WHERE id = ?', [$backupId]);
        if ($b === null) {
            return true;
        }
        if (!$this->store->canDelete()) {
            return false;
        }
        try {
            if ($b['storage_key']) {
                $this->store->delete($b['storage_key'], $b['target_id'] !== null ? (int) $b['target_id'] : null);
            }
            $this->db->query('DELETE FROM backups WHERE id = ?', [$backupId]);
            return true;
        } catch (\Throwable $e) {
            $this->system->log("could not delete backup #{$backupId}: {$e->getMessage()}");
            return false;
        }
    }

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
            if (($manifest['scope'] ?? 'full') === 'full') {
                $this->restoreFiles($site, $stage);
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

    /**
     * Recovery onto this server (Recovery): the site's files from the newest
     * full backup taken on the failed server. Shared files (uploads, storage…)
     * always; public/ too for a site that isn't deployed from git. Databases
     * are left alone: they are recovered on their own, up to the last shipped
     * binary log. Returns the backup used, or null when there is none.
     */
    public function recoverFiles(int $siteId, int $fromServerId, bool $withPublic): ?int
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        if (!Validator::systemUser((string) $site['system_user'])) {
            throw new ProvisioningException('Site has invalid stored values');
        }
        $backup = $this->db->first(
            "SELECT * FROM backups WHERE kind = 'site' AND scope = 'full' AND site_id = ? AND server_id = ? AND verified_at IS NOT NULL ORDER BY finished_at DESC, id DESC LIMIT 1",
            [$siteId, $fromServerId],
        );
        if ($backup === null) {
            $this->system->log('no full backup from the failed server: the site starts without its earlier files');
            return null;
        }
        $stage = $this->stage("recover-files-{$siteId}");
        try {
            $bundle = $this->fetch($backup, $stage);
            $this->system->ensureDir("{$stage}/bundle", 0700, 'root', 'root');
            $this->system->run(['tar', '-xf', $bundle, '-C', "{$stage}/bundle", '--no-same-owner']);
            $manifest = json_decode((string) @file_get_contents("{$stage}/bundle/manifest.json"), true);
            if (!is_array($manifest) || ($manifest['domain'] ?? '') !== $site['domain']) {
                throw new ProvisioningException('Backup manifest does not match this site');
            }
            if ($withPublic) {
                $this->restoreFiles($site, $stage);
            } elseif (is_file("{$stage}/bundle/shared.tar.gz")) {
                $this->restoreShared($site, "{$stage}/bundle/shared.tar.gz");
            }
            $this->system->log("files from backup #{$backup['id']} ({$backup['finished_at']} UTC)");
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
        return (int) $backup['id'];
    }

    /**
     * Swap the backup's public/ in for the site's, then its shared files.
     * @param array<string, mixed> $site
     */
    private function restoreFiles(array $site, string $stage): void
    {
        $home = Paths::siteHome($site['system_user']);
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

    /**
     * Restore test (on the copy's server): the backup goes into the temporary
     * copy of its site and that copy's own databases, never the live ones.
     * Restored files that name a live database are rewritten to name the copy.
     * Returns the checks people see.
     * @param array<string, mixed> $payload storage_key, encrypted, domain (the live site's), copies (live name => copy name)
     * @return list<array{check: string, ok: bool|null, detail: string}>
     */
    public function restoreTest(int $testSiteId, array $payload): array
    {
        $site = $this->db->first("SELECT * FROM sites WHERE id = ? AND environment = 'restore_test'", [$testSiteId])
            ?? throw new ProvisioningException("Site {$testSiteId} is not a restore test");
        if (!Validator::systemUser((string) $site['system_user'])) {
            throw new ProvisioningException('Site has invalid stored values');
        }
        $copies = [];
        foreach ((array) ($payload['copies'] ?? []) as $live => $copy) {
            if (!Validator::dbIdentifier((string) $live) || !Validator::dbIdentifier((string) $copy) || $live === $copy) {
                throw new ProvisioningException('Invalid database names for the restore test');
            }
            $copies[(string) $live] = (string) $copy;
        }
        // The copies must exist first (created on this server just before).
        foreach ($copies as $copy) {
            $status = $this->db->scalar('SELECT status FROM `databases` WHERE name = ? AND site_id = ?', [$copy, $testSiteId]);
            if ($status !== 'active') {
                throw new ProvisioningException("The database copy {$copy} is not ready yet ({$status})");
            }
        }

        $checks = [];
        $stage = $this->stage("restore-test-{$testSiteId}");
        try {
            $bundle = $this->fetch(['id' => (int) ($payload['backup_id'] ?? 0), 'storage_key' => (string) $payload['storage_key'], 'target_id' => $payload['target_id'] ?? null, 'encrypted' => (int) $payload['encrypted'], 'key_id' => $payload['key_id'] ?? null], $stage);
            $checks[] = ['check' => 'backup', 'ok' => true, 'detail' => 'The backup was downloaded and ' . ((int) $payload['encrypted'] ? 'decrypted' : 'opened') . ' (' . self::bytes((int) filesize($bundle)) . ').'];
            $this->system->ensureDir("{$stage}/bundle", 0700, 'root', 'root');
            $this->system->run(['tar', '-xf', $bundle, '-C', "{$stage}/bundle", '--no-same-owner']);
            $manifest = json_decode((string) @file_get_contents("{$stage}/bundle/manifest.json"), true);
            if (!is_array($manifest) || ($manifest['kind'] ?? '') !== 'site' || ($manifest['domain'] ?? '') !== (string) $payload['domain']) {
                throw new ProvisioningException('Backup manifest does not match the site');
            }
            if (($manifest['scope'] ?? 'full') !== 'full') {
                throw new ProvisioningException('This is a database-only backup: test a full one');
            }

            $this->restoreFiles($site, $stage);
            $home = Paths::siteHome($site['system_user']);
            $public = self::publicParent($home) . '/public';
            [$files, $bytes] = self::tally($public);
            $hasShared = is_file("{$stage}/bundle/shared.tar.gz");
            if ($hasShared) {
                [$sharedFiles, $sharedBytes] = self::tally("{$home}/shared");
                $files += $sharedFiles;
                $bytes += $sharedBytes;
            }
            $checks[] = ['check' => 'files', 'ok' => $files > 0 || !empty($site['deploy_repo']), 'detail' => number_format($files) . ' files restored (' . self::bytes($bytes) . ')' . ($hasShared ? ', including shared files such as uploads.' : '.')];

            // Files that name a live database (config written into the code) now name the copy.
            $rewritten = $copies ? $this->rewriteDatabaseNames([$public, "{$home}/shared"], $copies) : 0;
            if ($rewritten > 0) {
                $checks[] = ['check' => 'config', 'ok' => null, 'detail' => "{$rewritten} file(s) named a live database; on the copy they name its own copy instead. If the site keeps a database password in its files, it can't connect on the copy: move the settings into the panel's variables (Environment tab)."];
            }

            foreach ((array) ($manifest['databases'] ?? []) as $name) {
                $name = (string) $name;
                $dump = "{$stage}/bundle/db-{$name}.sql.gz";
                if (!isset($copies[$name])) {
                    $checks[] = ['check' => 'database', 'ok' => null, 'detail' => "Database {$name} is in the backup but no longer belongs to the site: not tested."];
                    continue;
                }
                if (!is_file($dump)) {
                    $checks[] = ['check' => 'database', 'ok' => false, 'detail' => "Database {$name} is missing from the backup."];
                    continue;
                }
                $this->system->run(['gzip', '-d', $dump]);
                $this->system->run(['mysql', ...$this->mysqlArgs(), $copies[$name]], true, substr($dump, 0, -3));
                [, $out] = $this->system->run(['mysql', ...$this->mysqlArgs(), '-N', '-B', '-e',
                    "SELECT COUNT(*), COALESCE(SUM(table_rows), 0) FROM information_schema.tables WHERE table_schema = '{$copies[$name]}' AND table_type = 'BASE TABLE'"]);
                [$tables, $rows] = array_map('intval', preg_split('/\s+/', trim($out)) ?: [0, 0]) + [0, 0];
                $checks[] = ['check' => 'database', 'ok' => $tables > 0, 'detail' => "Database {$name}: {$tables} tables, about " . number_format($rows) . " rows, restored into its copy {$copies[$name]}."];
                $this->system->log("database {$name} restored into {$copies[$name]}");
            }
            foreach (array_diff(array_keys($copies), (array) ($manifest['databases'] ?? [])) as $missing) {
                $checks[] = ['check' => 'database', 'ok' => false, 'detail' => "Database {$missing} belongs to the site but isn't in this backup."];
            }

            if (empty($site['deploy_repo'])) {
                $checks[] = $this->homePage($site);
            }
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
        return $checks;
    }

    /**
     * Ask the copy for its home page straight from PHP-FPM, as nginx would
     * (the copy is password-protected at nginx).
     * @param array<string, mixed> $site
     * @return array{check: string, ok: bool|null, detail: string}
     */
    private function homePage(array $site): array
    {
        $root = \ManageHost\Provisioning\NodeProvisioner::documentRoot($site);
        $real = realpath($root) ?: $root;
        if (!is_file("{$real}/index.php")) {
            return is_file("{$real}/index.html")
                ? ['check' => 'home', 'ok' => true, 'detail' => 'The home page is a static index.html.']
                : ['check' => 'home', 'ok' => false, 'detail' => 'There is no index.php or index.html in the restored files.'];
        }
        try {
            $out = \ManageHost\Provisioning\Migration::fastcgi(Paths::fpmSocket((string) $site['system_user']), [
                'GATEWAY_INTERFACE' => 'CGI/1.1', 'SERVER_SOFTWARE' => 'nginx', 'REQUEST_METHOD' => 'GET',
                'REQUEST_URI' => '/', 'QUERY_STRING' => '', 'DOCUMENT_URI' => '/index.php', 'SCRIPT_NAME' => '/index.php',
                'SCRIPT_FILENAME' => "{$real}/index.php", 'DOCUMENT_ROOT' => $real, 'SERVER_PROTOCOL' => 'HTTP/1.1',
                'SERVER_NAME' => (string) $site['domain'], 'SERVER_PORT' => '443', 'SERVER_ADDR' => '127.0.0.1',
                'REMOTE_ADDR' => '127.0.0.1', 'REMOTE_PORT' => '40000', 'HTTPS' => 'on', 'HTTP_HOST' => (string) $site['domain'],
                'HTTP_USER_AGENT' => 'ManageHost-restore-test', 'HTTP_ACCEPT' => 'text/html',
            ], 30.0);
        } catch (\Throwable $e) {
            return ['check' => 'home', 'ok' => false, 'detail' => 'The home page did not answer: ' . $e->getMessage()];
        }
        [$head, $body] = array_pad(preg_split("/\r?\n\r?\n/", $out, 2) ?: [], 2, '');
        $status = preg_match('/^Status:\s*(\d{3})/mi', $head, $m) ? (int) $m[1] : 200;
        $size = self::bytes(strlen($body));
        return match (true) {
            $status < 300 => ['check' => 'home', 'ok' => true, 'detail' => "The home page answered {$status} ({$size})."],
            $status < 400 => ['check' => 'home', 'ok' => true, 'detail' => "The home page answered {$status}, a redirect" . (preg_match('/^Location:\s*(\S+)/mi', $head, $l) ? " to {$l[1]}" : '') . '.'],
            $status < 500 => ['check' => 'home', 'ok' => null, 'detail' => "The home page answered {$status}. Open the copy to see whether that's expected."],
            default => ['check' => 'home', 'ok' => false, 'detail' => "The home page answered {$status}: the site errors on the copy."],
        };
    }

    /**
     * Rewrite live database names to their copies in the copy's text files
     * (config, .env…). Returns how many files changed.
     * @param list<string> $roots
     * @param array<string, string> $copies
     */
    private function rewriteDatabaseNames(array $roots, array $copies): int
    {
        $pattern = '/\b(' . implode('|', array_map(static fn ($n) => preg_quote($n, '/'), array_keys($copies))) . ')\b/';
        $changed = 0;
        foreach ($roots as $root) {
            if (!is_dir($root)) {
                continue;
            }
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $file) {
                /** @var \SplFileInfo $file */
                if ($file->isLink() || !$file->isFile() || $file->getSize() > 2_000_000
                    || !preg_match('/(\.(php|inc|env|ini|json|ya?ml|xml|conf|cnf|neon|config)|^\.env.*)$/i', $file->getFilename())) {
                    continue;
                }
                $text = (string) file_get_contents($file->getPathname());
                $new = preg_replace_callback($pattern, static fn ($m) => $copies[$m[1]], $text);
                if ($new !== null && $new !== $text) {
                    file_put_contents($file->getPathname(), $new); // in place: owner and mode stay
                    $changed++;
                }
            }
        }
        if ($changed) {
            $this->system->log("{$changed} file(s) now name the database copies");
        }
        return $changed;
    }

    /** @return array{int, int} files, bytes (links not followed) */
    private static function tally(string $dir): array
    {
        if (!is_dir($dir)) {
            return [0, 0];
        }
        $files = $bytes = 0;
        $real = realpath($dir) ?: $dir;
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($real, \FilesystemIterator::SKIP_DOTS)) as $f) {
            /** @var \SplFileInfo $f */
            if ($f->isFile() && !$f->isLink()) {
                $files++;
                $bytes += $f->getSize();
            }
        }
        return [$files, $bytes];
    }

    private static function bytes(int $n): string
    {
        foreach (['bytes', 'KB', 'MB', 'GB'] as $i => $unit) {
            if ($n < 1024 ** ($i + 1) || $unit === 'GB') {
                return $i === 0 ? "{$n} bytes" : sprintf('%.1f %s', $n / 1024 ** $i, $unit);
            }
        }
        return "{$n} bytes";
    }

    // ------------------------------------------------------------- internals

    /** @param callable(string): array{manifest: array<string, mixed>} $collect */
    private function run(string $kind, string $label, ?int $siteId, string $trigger, callable $collect, string $scope = 'full', ?Encryptor $encryptor = null): int
    {
        $encryptor ??= $this->encryptor;
        $id = $this->db->insert('backups', [
            'site_id' => $siteId,
            'scope' => $scope,
            'server_id' => \ManageHost\Services\Placements::localServerId(),
            'kind' => $kind,
            'label' => $label,
            'status' => 'running',
            'trigger_type' => $trigger === 'schedule' ? 'schedule' : 'manual',
            'encrypted' => $encryptor ? 1 : 0,
            'key_id' => $encryptor?->keyId,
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
            if ($encryptor) {
                $encryptor->encryptFile($tar, "{$tar}.mhenc");
                unlink($tar);
                $upload = "{$tar}.mhenc";
            }
            $size = (int) filesize($upload);
            $key = $this->store->put($this->db->first('SELECT * FROM backups WHERE id = ?', [$id]) ?? throw new ProvisioningException("Backup {$id} vanished"), $upload);

            $this->db->update('backups', ['status' => 'done', 'size_bytes' => $size, 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$id]);
            $this->system->log(sprintf('uploaded %s (%s bytes)', $key, number_format($size)));
            return $id;
        } catch (\Throwable $e) {
            $this->db->update('backups', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$id]);
            throw $e;
        } finally {
            $this->system->run(['rm', '-rf', '--one-file-system', $stage], false);
        }
    }

    public function stage(string $name): string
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
    public function fetch(array $backup, string $stage): string
    {
        $download = "{$stage}/download";
        $this->store->get($backup, $download);
        if (!(int) $backup['encrypted']) {
            return $download;
        }
        $keyId = (string) ($backup['key_id'] ?? '');
        $encryptor = $keyId !== '' ? (new BackupKeys($this->db))->encryptorById($keyId) : $this->encryptor;
        if (!$encryptor) {
            throw new ProvisioningException('This backup is encrypted with the platform key, but backups.encryption_key is not configured here');
        }
        $encryptor->decryptFile($download, "{$stage}/backup.tar");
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
        // The home is root's (SFTP chroot), so shared/ must exist before the site user can fill it:
        // a new site (a restore test's copy) has none until its settings are first written.
        if (!is_dir("{$home}/shared") && !is_link("{$home}/shared")) {
            $this->system->ensureDir("{$home}/shared", 02750, $user, 'www-data');
        }
        // Extracted by the site user, through existing links (network storage), never as root.
        $cmd = 'runuser -u ' . escapeshellarg($user) . ' -- tar -xzf - -C ' . escapeshellarg($home)
            . ' --keep-directory-symlink --no-same-owner --no-overwrite-dir < ' . escapeshellarg($file);
        [$code, $out] = $this->system->run(['bash', '-c', $cmd], false);
        if ($code !== 0) {
            throw new ProvisioningException('Could not restore shared files: ' . mb_substr(trim($out), 0, 500));
        }
        $this->system->log('shared files restored');
    }

    /**
     * Dump one database to {$file}.gz.
     * @return array{string, int}|null the dump's position in the binary log (file, position), when the server keeps one
     */
    private function dump(string $database, string $file): ?array
    {
        $binlog = $this->binlogOn();
        $this->system->run([
            'mysqldump', ...$this->mysqlArgs(), '--single-transaction', '--quick', '--routines', '--triggers',
            '--events', '--no-tablespaces', '--set-gtid-purged=OFF', ...($binlog ? ['--source-data=2'] : []), "--result-file={$file}", $database,
        ]);
        $at = $binlog ? self::dumpPosition($file) : null;
        $this->system->run(['gzip', '-6', $file]);
        return $at;
    }

    private ?bool $binlogOn = null;

    private function binlogOn(): bool
    {
        if ($this->binlogOn === null) {
            try {
                $this->binlogOn = (int) $this->mysql()->query('SELECT @@log_bin')->fetchColumn() === 1;
            } catch (\Throwable) {
                $this->binlogOn = false;
            }
        }
        return $this->binlogOn;
    }

    /**
     * The position mysqldump --source-data=2 noted near the top of a dump (pure; unit-tested).
     * @return array{string, int}|null
     */
    public static function dumpPosition(string $file): ?array
    {
        $fh = @fopen($file, 'rb');
        if (!$fh) {
            return null;
        }
        try {
            for ($i = 0; $i < 60 && ($line = fgets($fh, 4096)) !== false; $i++) {
                if (preg_match("/(?:MASTER|SOURCE)_LOG_FILE='([A-Za-z0-9_.\-]{1,64})', (?:MASTER|SOURCE)_LOG_POS=(\d+)/", $line, $m)) {
                    return [$m[1], (int) $m[2]];
                }
            }
        } finally {
            fclose($fh);
        }
        return null;
    }

    /** @return list<string> */
    public function mysqlArgs(): array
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

    public function mysql(): \PDO
    {
        return Database::connect('', 0, null,
            (string) Config::get('provisioner.mysql_user', 'root'),
            (string) Config::get('provisioner.mysql_password', ''),
            (string) Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock'),
        )->pdo();
    }
}
