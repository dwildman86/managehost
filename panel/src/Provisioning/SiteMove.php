<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\DatabaseService;
use ManageHost\Services\DeployService;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;
use ManageHost\Services\SiteService;

/**
 * A planned move of a site from one server to another, for instance off the
 * control server onto a node (docs/CLUSTER.md, "Moving a site to another
 * server"). Where Recovery rebuilds a site after its server died, here the
 * old server is alive, so nothing is lost: its databases are made read-only
 * before the copy is taken.
 *
 *   installing  the site is installed on the new server, out of rotation (a git
 *               site is deployed there too, as a warm standby). The old server
 *               serves as before.
 *   copying     the site's databases on the old server become read-only (its app
 *               reads, its writes fail), and a full backup is taken there.
 *   files       its shared files (and public/ without git) from that backup.
 *   databases   its databases from that backup, on the new server.
 *   switching   the new server becomes the site's first server: databases,
 *               Redis and the scheduler. DB_PORT and the passwords follow;
 *               the new server joins the rotation.
 *   deploying   a git site: the live commit is deployed again, so an app that
 *               caches its configuration picks up the new settings.
 *   done        the old server is drained and the site removed from it; the
 *               old copies of its databases stay read-only for a day, then go.
 *
 * Until the switch a failure undoes the move: the old databases are writable
 * again and the site comes off the new server. The site serves throughout;
 * only writes to its databases wait, from the copy to the switch.
 */
final class SiteMove
{
    public const ACTIVE = ['installing', 'copying', 'files', 'databases', 'switching', 'deploying'];
    /** States after which the new server holds the databases: a failure is no longer undone. */
    private const SWITCHED = ['switching', 'deploying'];

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
        private readonly ?Client $cf = null,
    ) {
    }

    /**
     * Why the site can't be moved to that server, or null when it can.
     * @param array<string, mixed> $site
     */
    public function refusal(array $site, int $toServerId): ?string
    {
        $siteId = (int) $site['id'];
        $to = $this->db->first('SELECT * FROM servers WHERE id = ?', [$toServerId]);
        if ($to === null || $to['status'] !== 'active' || ($to['kind'] ?? 'web') !== 'web') {
            return 'That server is not an active web server';
        }
        if (!$to['public_key']) {
            return "{$to['name']} has not been approved yet";
        }
        if ($to['user_id'] !== null && (int) $to['user_id'] !== (int) $site['user_id']) {
            return "{$to['name']} is dedicated to another customer";
        }
        if (!empty($to['isolated_at'])) {
            return "{$to['name']} is isolated";
        }
        if ($site['status'] !== 'active') {
            return "The site is {$site['status']}";
        }
        if (!empty($site['frozen_at'])) {
            return 'The site is frozen after a security event';
        }
        $placements = (new Placements($this->db))->forSite($siteId);
        if (count($placements) !== 1) {
            return $placements === []
                ? 'The site is on no server'
                : 'The site is on several servers: take it off the others first (Servers on its page), then move it';
        }
        if ((int) $placements[0]['server_id'] === $toServerId) {
            return "The site is already on {$to['name']}";
        }
        if ($placements[0]['status'] !== 'active' || $placements[0]['server_status'] !== 'active') {
            return 'The server it is on is not active';
        }
        if (($site['shared_storage'] ?? 'local') === 'network' && (!$to['shared_storage_path'] || (int) $to['shared_storage_ok'] !== 1)) {
            return "{$to['name']} has no network storage mounted, and this site keeps files there";
        }
        if ($site['current_release'] === null && ($site['shared_storage'] ?? 'local') === 'network') {
            return 'The site keeps its whole public folder on network storage without git: deploy it from git first';
        }
        if ($this->needsBackup($site, (int) $placements[0]['server_id']) && !Config::get('backups.enabled', false)) {
            return 'Backups are off: a move copies the site through a backup';
        }
        if ($this->db->scalar("SELECT 1 FROM site_moves WHERE site_id = ? AND state IN ('" . implode("','", self::ACTIVE) . "') LIMIT 1", [$siteId])) {
            return 'The site is already moving';
        }
        if ($this->db->scalar("SELECT 1 FROM site_recoveries WHERE site_id = ? AND state IN ('" . implode("','", Recovery::ACTIVE) . "') LIMIT 1", [$siteId])) {
            return 'The site is being recovered';
        }
        if ($this->db->scalar("SELECT 1 FROM deployments WHERE site_id = ? AND status IN ('queued','building','built') LIMIT 1", [$siteId])) {
            return 'A deployment is running: wait for it to finish';
        }
        return null;
    }

    /** Starts the move. Returns its id. */
    public function start(int $siteId, int $toServerId, ?int $actor): int
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        $why = $this->refusal($site, $toServerId);
        if ($why !== null) {
            throw new ProvisioningException($why);
        }
        $fromId = (new Placements($this->db))->primaryServerId($siteId);
        $now = gmdate('Y-m-d H:i:s');
        $id = (int) $this->db->insert('site_moves', [
            'site_id' => $siteId, 'from_server_id' => $fromId, 'to_server_id' => $toServerId, 'state' => 'installing',
            'message' => 'installing the site on the new server', 'created_by' => $actor, 'started_at' => $now, 'updated_at' => $now,
        ]);
        $this->jobs->dispatch('site.move', ['move_id' => $id], $actor, $siteId, null, null, null, 0, 10);
        $this->audit($actor, 'site.move', "{$site['domain']}: from server #{$fromId} to server #{$toServerId}");
        return $id;
    }

    /** The move's next step (the site.move job; it comes back until the move is over). */
    public function step(int $moveId, ?int $actor = null): void
    {
        $m = $this->db->first('SELECT * FROM site_moves WHERE id = ?', [$moveId]) ?? throw new ProvisioningException("Move {$moveId} not found");
        if (!in_array($m['state'], self::ACTIVE, true)) {
            return;
        }
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$m['site_id']]);
        if ($site === null) {
            $this->finish($m, 'cancelled', 'The site no longer exists');
            return;
        }
        $timeout = max(30, (int) Config::get('moves.timeout_minutes', 240));
        if (strtotime((string) $m['started_at'] . ' UTC') < time() - $timeout * 60) {
            $this->failed($m, $site, "Not finished within {$timeout} minutes (stopped at: {$m['state']})", $actor);
            return;
        }
        try {
            match ((string) $m['state']) {
                'installing' => $this->waitForInstall($m, $site, $actor),
                'copying' => $this->waitForBackup($m, $site, $actor),
                'files' => $this->waitForFiles($m, $site, $actor),
                'databases' => $this->waitForDatabases($m, $site, $actor),
                'switching' => $this->switchOver($m, $site, $actor),
                'deploying' => $this->waitForDeploy($m, $site, $actor),
            };
        } catch (DeferJob $e) {
            throw $e;
        } catch (\ManageHost\Cloudflare\CloudflareException $e) {
            if ($e->httpStatus === 0 || $e->httpStatus === 429 || $e->httpStatus >= 500) {
                throw new DeferJob(30, 'Cloudflare is not answering: trying again shortly (' . $e->getMessage() . ')');
            }
            $this->failed($m, $site, $e->getMessage(), $actor);
            throw $e;
        } catch (\Throwable $e) {
            $this->failed($m, $site, $e->getMessage(), $actor);
            throw $e;
        }
    }

    /** Stop a move before the switch (an admin, from the site's page): undone as after a failure. */
    public function cancel(int $moveId, ?int $actor): void
    {
        $m = $this->db->first('SELECT * FROM site_moves WHERE id = ?', [$moveId]) ?? throw new ProvisioningException("Move {$moveId} not found");
        if (!in_array($m['state'], self::ACTIVE, true)) {
            throw new ProvisioningException('The move is over');
        }
        if (in_array($m['state'], self::SWITCHED, true)) {
            throw new ProvisioningException('The new server already holds the site: it can only finish (move it back afterwards if needed)');
        }
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$m['site_id']]) ?? throw new ProvisioningException('The site no longer exists');
        $this->undo($m, $site, $actor);
        $this->finish($m, 'cancelled', "{$site['domain']}: move cancelled, the site stays where it was");
        $this->audit($actor, 'site.move_cancel', "{$site['domain']}: move #{$moveId}");
    }

    // ------------------------------------------------------------------- steps

    /** @param array<string, mixed> $site */
    private function install(array $site, int $toServerId, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        if ($site['current_release'] !== null) {
            // Installed and deployed there, kept out of rotation (a warm standby).
            (new Clusters($this->db, $this->jobs, $this->system, $this->cf))->addPlacement($siteId, $toServerId, $actor, true);
            return;
        }
        // Without git, public/ comes from the backup taken at the copy.
        (new Placements($this->db))->add($siteId, $toServerId);
        $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'warming', 'status' => 'pending'], 'site_id = ? AND server_id = ?', [$siteId, $toServerId]);
        (new \ManageHost\Backup\BackupKeys($this->db))->sync();
        $then = (new SiteService($this->db, $this->jobs))->appSyncThen($site);
        if ($this->db->scalar('SELECT 1 FROM site_env WHERE site_id = ? LIMIT 1', [$siteId])) {
            $then[] = ['type' => 'site.env_sync', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId]];
        }
        $this->control()->extendToServer($siteId, $toServerId, $actor, $then);
    }

    /** @param array<string, mixed> $m @param array<string, mixed> $site */
    private function waitForInstall(array $m, array $site, ?int $actor): void
    {
        $data = $this->data($m);
        if (empty($data['installed'])) {
            $this->install($site, (int) $m['to_server_id'], $actor);
            $data['installed'] = true;
            $this->save($m, $data);
            [, $to] = $this->names($m);
            $this->update($m, 'installing', $site['current_release'] !== null
                ? "installing and deploying {$site['domain']} on {$to}, out of rotation"
                : "installing {$site['domain']} on {$to}, out of rotation");
            throw new DeferJob(20, 'installing the site on the new server');
        }
        $p = $this->placement((int) $site['id'], (int) $m['to_server_id'])
            ?? throw new ProvisioningException('The site is no longer on the new server');
        if ($p['status'] === 'error') {
            throw new ProvisioningException('Installing on the new server failed: ' . ($p['status_message'] ?? 'see its job'));
        }
        if ($site['current_release'] !== null) {
            $failed = $this->db->scalar("SELECT id FROM deployments WHERE site_id = ? AND status = 'failed' AND created_at >= ? ORDER BY id DESC LIMIT 1", [(int) $site['id'], $m['started_at']]);
            if ($failed !== null && $p['rotation_hold'] !== 'warm') {
                throw new ProvisioningException("Deployment #{$failed} to the new server failed: look at it, then move again");
            }
            if ($p['status'] !== 'active' || $p['rotation_hold'] !== 'warm') {
                throw new DeferJob(20, 'installing and deploying the site on the new server');
            }
        } elseif ($p['status'] !== 'active') {
            throw new DeferJob(15, 'installing the site on the new server');
        }
        $this->copy($m, $site, $actor);
    }

    /**
     * Writes stop here: the databases on the old server become read-only (the app keeps
     * reading), then a full backup is taken there, which is what the new server receives.
     * @param array<string, mixed> $m @param array<string, mixed> $site
     */
    private function copy(array $m, array $site, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $from = (int) $m['from_server_id'];
        if (!$this->needsBackup($site, $from)) {
            $this->update($m, 'switching', 'nothing to copy (no databases, files on network storage): switching');
            $this->switchOver($this->reload($m), $site, $actor);
            return;
        }
        $data = $this->data($m);
        foreach ($this->databasesOn($siteId, $from) as $d) {
            $this->db->update('databases', ['frozen' => 1], 'id = ?', [$d['id']]);
            $data['frozen'][] = (int) $d['id'];
            $data['freeze_jobs'][] = $this->jobs->dispatch('database.grants', ['database_id' => (int) $d['id']], $actor, $siteId, (int) $d['id'], $from, null, 0, 10);
        }
        $this->save($m, $data);
        $this->update($m, 'copying', !empty($data['frozen'])
            ? 'making its databases read-only, then taking the backup the new server is filled from'
            : 'taking the backup the new server is filled from');
        $this->waitForBackup($this->reload($m), $site, $actor);
    }

    /** @param array<string, mixed> $m @param array<string, mixed> $site */
    private function waitForBackup(array $m, array $site, ?int $actor): void
    {
        $data = $this->data($m);
        if (!isset($data['backup_job'])) {
            // The backup starts once the old copies are read-only: nothing written after it is lost.
            $jobs = array_map('intval', $data['freeze_jobs'] ?? []);
            if ($jobs !== []) {
                $states = array_column($this->db->all('SELECT status FROM jobs WHERE id IN (' . implode(',', $jobs) . ')'), 'status');
                if (in_array('failed', $states, true)) {
                    throw new ProvisioningException('Its databases could not be made read-only on the old server: see the job');
                }
                if (array_diff($states, ['done']) !== []) {
                    throw new DeferJob(5, 'making its databases read-only');
                }
            }
            $data['backup_after'] = (int) $this->db->scalar('SELECT COALESCE(MAX(id), 0) FROM backups');
            $data['backup_job'] = $this->jobs->dispatch('site.backup', ['site_id' => (int) $site['id']], $actor, (int) $site['id'], null, (int) $m['from_server_id'], null, 0, 10);
            $this->save($m, $data);
            $this->update($m, 'copying', ($jobs !== [] ? 'its databases are read-only now; ' : '') . 'taking the backup the new server is filled from');
            throw new DeferJob(20, 'taking the backup');
        }
        $status = (string) $this->db->scalar('SELECT status FROM jobs WHERE id = ?', [(int) $data['backup_job']]);
        if ($status === 'failed') {
            throw new ProvisioningException('The backup on the old server failed: see its job');
        }
        $backup = $this->db->scalar(
            "SELECT id FROM backups WHERE kind = 'site' AND scope = 'full' AND site_id = ? AND server_id = ? AND id > ? AND verified_at IS NOT NULL ORDER BY id DESC LIMIT 1",
            [(int) $site['id'], (int) $m['from_server_id'], (int) ($data['backup_after'] ?? 0)],
        );
        if ($backup === null) {
            throw new DeferJob(15, 'taking the backup');
        }
        $data['backup_id'] = (int) $backup;
        $this->save($m, $data);
        $local = ($site['shared_storage'] ?? 'local') !== 'network';
        if ($local) {
            $data['files_job'] = $this->jobs->dispatch('site.recover_files', ['site_id' => (int) $site['id'], 'from_server_id' => (int) $m['from_server_id'], 'public' => $site['current_release'] === null], $actor, (int) $site['id'], null, (int) $m['to_server_id'], null, 0, 10);
            $this->save($m, $data);
            $this->update($m, 'files', "copying its files from backup #{$backup}");
            throw new DeferJob(15, 'copying files');
        }
        $this->update($m, 'files', 'its files are on network storage: nothing to copy');
        $this->waitForFiles($this->reload($m), $site, $actor);
    }

    /** @param array<string, mixed> $m @param array<string, mixed> $site */
    private function waitForFiles(array $m, array $site, ?int $actor): void
    {
        $data = $this->data($m);
        if (isset($data['files_job'])) {
            $status = (string) $this->db->scalar('SELECT status FROM jobs WHERE id = ?', [(int) $data['files_job']]);
            if ($status === 'failed') {
                throw new ProvisioningException('Copying its files to the new server failed: see the job');
            }
            if ($status !== 'done') {
                throw new DeferJob(15, 'copying files');
            }
        }
        $siteId = (int) $site['id'];
        $to = (int) $m['to_server_id'];
        $data['databases'] = $data['database_jobs'] = [];
        foreach ($this->databasesOn($siteId, (int) $m['from_server_id']) as $d) {
            $password = random_password(28);
            $data['databases'][(string) $d['id']] = Sealer::toVault($password);
            // The row keeps naming the old server (and read-only) until the switch, so nothing
            // repoints the site or gives the old copy its rights back in between. 'pending' keeps
            // backups and host syncs off it meanwhile.
            $this->db->update('databases', ['status' => 'pending', 'schema_open_until' => null], 'id = ?', [$d['id']]);
            $data['database_jobs'][(string) $d['id']] = $this->jobs->dispatch('database.recover', ['database_id' => (int) $d['id'], 'from_server_id' => (int) $m['from_server_id'], 'password' => $password], $actor, $siteId, (int) $d['id'], $to, null, 0, 10);
        }
        $this->save($m, $data);
        $this->update($m, 'databases', $data['databases'] === [] ? 'no databases to copy' : 'copying its databases to the new server');
        $this->waitForDatabases($this->reload($m), $site, $actor);
    }

    /** @param array<string, mixed> $m @param array<string, mixed> $site */
    private function waitForDatabases(array $m, array $site, ?int $actor): void
    {
        $data = $this->data($m);
        $jobs = array_map('intval', array_values($data['database_jobs'] ?? []));
        if ($jobs !== []) {
            $states = array_column($this->db->all('SELECT status FROM jobs WHERE id IN (' . implode(',', $jobs) . ')'), 'status');
            if (in_array('failed', $states, true) || count($states) < count($jobs)) {
                throw new ProvisioningException('A database could not be copied to the new server: see its job');
            }
            if (array_diff($states, ['done']) !== []) {
                throw new DeferJob(15, 'copying the databases');
            }
        }
        $this->update($m, 'switching', 'switching the site to the new server');
        $this->switchOver($this->reload($m), $site, $actor);
    }

    /**
     * The new server takes over: first server (databases, Redis, scheduler), the database
     * settings follow, it joins the rotation. A git site is then deployed again.
     * @param array<string, mixed> $m @param array<string, mixed> $site
     */
    private function switchOver(array $m, array $site, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $to = (int) $m['to_server_id'];
        $data = $this->data($m);
        if (empty($data['switched'])) {
            $this->db->query('UPDATE site_placements SET is_first = (server_id = ?) WHERE site_id = ?', [$to, $siteId]);
            $service = new DatabaseService($this->db, $this->jobs);
            foreach ($data['databases'] ?? [] as $id => $sealed) {
                // The new copy is the live one: the site's rights there; the old copy stays read-only.
                $this->db->update('databases', ['server_id' => $to, 'status' => 'active', 'frozen' => 0], 'id = ?', [(int) $id]);
                $this->jobs->dispatch('database.grants', ['database_id' => (int) $id], $actor, $siteId, (int) $id, $to, null, 0, 10);
                $d = $this->db->first('SELECT * FROM `databases` WHERE id = ?', [(int) $id]);
                if ($d !== null && is_string($sealed)) {
                    $changed = $service->passwordToSite($d, Sealer::fromVault($sealed), $actor);
                    $this->system->log($changed !== []
                        ? "{$d['name']}: new password in the site's " . implode(', ', $changed)
                        : "{$d['name']}: new password, but no setting of the site names it: put it in the app's settings by hand (Databases → reset password)");
                }
                $data['databases'][$id] = true;
            }
            if ((int) $site['redis_enabled'] === 1) {
                // The new server has been a replica since it was installed: promoted, it keeps the data.
                (new Applications($this->db, $this->jobs, $this->system))->moveRedis($siteId, $to, $actor);
            }
            $clusters = new Clusters($this->db, $this->jobs, $this->system, $this->cf);
            $clusters->syncDatabaseHosts($siteId, $actor);
            (new DbClusters($this->db, $this->jobs, $this->system))->syncAccess($actor, false);
            $this->db->update('site_placements', ['in_rotation' => 1, 'rotation_hold' => null], 'site_id = ? AND server_id = ?', [$siteId, $to]);
            if (($site['dns_state'] ?? 'live') === 'live') {
                $clusters->syncRotation($siteId);
            }
            $data['switched'] = true;
            $this->save($m, $data);
            $this->system->log("{$site['domain']} now runs on server #{$to}, with its databases");
        }
        if ($site['current_release'] !== null) {
            $commit = $this->db->scalar('SELECT commit_sha FROM deployments WHERE site_id = ? AND release_id = ? AND commit_sha IS NOT NULL ORDER BY id DESC LIMIT 1', [$siteId, $site['current_release']]);
            try {
                $id = (new DeployService($this->db, $this->jobs))->deploy($site, $actor, 'panel', $commit !== null ? (string) $commit : null);
            } catch (\ManageHost\Core\ValidationException $e) {
                throw new DeferJob(30, 'another deployment is running; trying again shortly');
            }
            $this->db->update('site_moves', ['deployment_id' => $id], 'id = ?', [$m['id']]);
            $this->update($m, 'deploying', "deployment #{$id} puts the live commit out again with the new settings");
            throw new DeferJob(30, 'deploying');
        }
        $this->leave($this->reload($m), $site, $actor);
    }

    /** @param array<string, mixed> $m @param array<string, mixed> $site */
    private function waitForDeploy(array $m, array $site, ?int $actor): void
    {
        $status = (string) $this->db->scalar('SELECT status FROM deployments WHERE id = ?', [(int) $m['deployment_id']]);
        if (!in_array($status, ['active', 'superseded', 'failed'], true)) {
            throw new DeferJob(20, 'deploying');
        }
        if ($status === 'failed') {
            // The site runs on the new server with the release it had: the move goes on.
            $this->system->log("deployment #{$m['deployment_id']} failed: the new server keeps the release it had. Deploy again once the move is done");
        }
        $this->leave($m, $site, $actor);
    }

    /**
     * The old server is drained and the site removed from it. The old copies of its databases
     * stay there read-only for a while (moves.keep_old_databases_hours), then are dropped.
     * @param array<string, mixed> $m @param array<string, mixed> $site
     */
    private function leave(array $m, array $site, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $from = (int) $m['from_server_id'];
        if ($this->placement($siteId, $from) !== null) {
            (new Clusters($this->db, $this->jobs, $this->system, $this->cf))->removePlacement($siteId, $from, $actor);
        }
        $hours = max(1, (int) Config::get('moves.keep_old_databases_hours', 24));
        foreach (array_keys($this->data($m)['databases'] ?? []) as $id) {
            $this->jobs->dispatch('database.drop_copy', ['database_id' => (int) $id], $actor, $siteId, (int) $id, $from, null, $hours * 3600);
        }
        $names = $this->names($m);
        $minutes = (int) round((time() - strtotime((string) $m['started_at'] . ' UTC')) / 60);
        $this->finish($m, 'done', "{$site['domain']} moved from {$names[0]} to {$names[1]} ({$minutes} min)");
    }

    // ---------------------------------------------------------------- undoing

    /**
     * A move that stopped: before the switch it's undone (old databases writable again,
     * site off the new server); after it, the new server keeps the site.
     * @param array<string, mixed> $m @param array<string, mixed> $site
     */
    private function failed(array $m, array $site, string $message, ?int $actor): void
    {
        if (in_array($m['state'], self::SWITCHED, true)) {
            $this->finish($m, 'failed', "{$site['domain']}: {$message}. The site already runs on the new server: finish by hand (remove the old server from it on its page).");
            return;
        }
        try {
            $this->undo($m, $site, $actor);
            $this->finish($m, 'failed', "{$site['domain']}: {$message}. Undone: the site stays where it was.");
        } catch (\Throwable $e) {
            $this->finish($m, 'failed', "{$site['domain']}: {$message}. Undoing it failed too ({$e->getMessage()}): check its databases and servers.");
        }
    }

    /** @param array<string, mixed> $m @param array<string, mixed> $site */
    private function undo(array $m, array $site, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $from = (int) $m['from_server_id'];
        $to = (int) $m['to_server_id'];
        $data = $this->data($m);
        $ids = array_values(array_unique([...array_map('intval', $data['frozen'] ?? []), ...array_map('intval', array_keys($data['databases'] ?? []))]));
        foreach ($ids as $id) {
            $this->db->update('databases', ['server_id' => $from, 'status' => 'active', 'frozen' => 0], 'id = ?', [$id]);
            $this->jobs->dispatch('database.grants', ['database_id' => $id], $actor, $siteId, $id, $from, null, 0, 10);
            if (isset($data['database_jobs'][(string) $id])) {
                // The half-made copy on the new server (after its copy job, which may still be running).
                $this->jobs->dispatch('database.drop_copy', ['database_id' => $id], $actor, $siteId, $id, $to, null, 300);
            }
        }
        $this->db->query('UPDATE site_placements SET is_first = 0 WHERE site_id = ?', [$siteId]);
        if ($this->placement($siteId, $to) !== null) {
            (new Clusters($this->db, $this->jobs, $this->system, $this->cf))->removePlacement($siteId, $to, $actor);
        }
    }

    // ----------------------------------------------------------------- helpers

    /** Whether the site needs a backup to move: databases on the old server, or files on its disk. */
    private function needsBackup(array $site, int $fromId): bool
    {
        return $this->databasesOn((int) $site['id'], $fromId) !== [] || ($site['shared_storage'] ?? 'local') !== 'network';
    }

    /**
     * The site's databases on a server outside a database cluster (clustered ones stay put).
     * @return list<array<string, mixed>>
     */
    private function databasesOn(int $siteId, int $serverId): array
    {
        return $this->db->all(
            "SELECT d.* FROM `databases` d JOIN servers s ON s.id = d.server_id WHERE d.site_id = ? AND d.server_id = ? AND d.status = 'active' AND s.db_cluster_id IS NULL ORDER BY d.id",
            [$siteId, $serverId],
        );
    }

    /** @return array<string, mixed>|null */
    private function placement(int $siteId, int $serverId): ?array
    {
        return $this->db->first("SELECT * FROM site_placements WHERE site_id = ? AND server_id = ? AND status <> 'removing'", [$siteId, $serverId]);
    }

    /** @param array<string, mixed> $m @return array<string, mixed> */
    private function data(array $m): array
    {
        return json_decode((string) ($m['data'] ?? ''), true) ?: [];
    }

    /** @param array<string, mixed> $m @param array<string, mixed> $data */
    private function save(array $m, array $data): void
    {
        $this->db->update('site_moves', ['data' => json_encode($data, JSON_THROW_ON_ERROR)], 'id = ?', [$m['id']]);
    }

    /** @param array<string, mixed> $m @return array<string, mixed> */
    private function reload(array $m): array
    {
        return $this->db->first('SELECT * FROM site_moves WHERE id = ?', [$m['id']]) ?? $m;
    }

    /** @param array<string, mixed> $m @return array{string, string} */
    private function names(array $m): array
    {
        $name = fn (int $id): string => (string) ($this->db->scalar('SELECT name FROM servers WHERE id = ?', [$id]) ?? "server #{$id}");
        return [$name((int) $m['from_server_id']), $name((int) $m['to_server_id'])];
    }

    /** @param array<string, mixed> $m */
    private function update(array $m, string $state, string $message): void
    {
        $this->db->update('site_moves', ['state' => $state, 'message' => mb_substr($message, 0, 500), 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$m['id']]);
        $this->system->log($message);
    }

    /** @param array<string, mixed> $m */
    private function finish(array $m, string $state, string $message): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->update('site_moves', ['state' => $state, 'message' => mb_substr($message, 0, 500), 'updated_at' => $now, 'finished_at' => $now], 'id = ?', [$m['id']]);
        $this->audit(null, "site.move_{$state}", "site #{$m['site_id']}: {$message}");
        $this->system->log($message);
    }

    private function audit(?int $actor, string $action, string $details): void
    {
        $this->db->insert('audit_log', ['user_id' => $actor, 'action' => $action, 'details' => mb_substr($details, 0, 500), 'ip' => 'move', 'created_at' => gmdate('Y-m-d H:i:s')]);
    }

    private function control(): ControlProvisioner
    {
        $cf = $this->cf ?? throw new ProvisioningException('Cloudflare is not configured');
        return new ControlProvisioner($this->db, $cf, $this->system, $this->jobs, new OriginCertificates($cf, $this->system));
    }
}
