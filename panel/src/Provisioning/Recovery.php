<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloud\CloudNodes;
use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\DatabaseService;
use ManageHost\Services\DeployService;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;
use ManageHost\Services\SharedHosting;
use ManageHost\Services\SiteService;

/**
 * Automatic recovery when a server fails.
 *
 * A node that has sent no heartbeat for recovery.after_minutes (10), isn't
 * being patched, isn't a stopped cloud server, and doesn't answer on the
 * network either, is treated as failed. Each site on it is then recovered,
 * one site_recoveries row and one control job (site.recover) per site, the
 * job stepping through:
 *
 *   planned     the failed server leaves the site's rotation (DNS / load
 *               balancer) and will uninstall the site if it ever comes back.
 *               A site still served elsewhere carries on there (a warm
 *               standby is brought in); if its databases were on the failed
 *               server, they are recovered on one of its other servers.
 *               Otherwise a spare server is chosen: the customer's own, a
 *               shared host or pool server with room, or a new one at Katapult.
 *   installing  the site is installed on the spare (certificate, settings).
 *   databases   each database that was on the failed server is recreated on
 *               the new one with a new password, loaded from the newest backup
 *               plus every binary log segment shipped since, and the password
 *               is put in the site's settings.
 *   files       shared files (and public/ for a site without git) come from
 *               the newest full backup, unless they live on network storage.
 *   deploying   the live commit is deployed; the server joins the rotation
 *               when it's live, and the deploy guard watches it as usual.
 *
 * What can be lost: database changes after the last shipped binary log
 * segment (a few minutes), and, for a site keeping files on the server's own
 * disk, files changed since its last full backup. The control server itself
 * can't be recovered this way: it runs the recovery.
 */
final class Recovery
{
    public const ACTIVE = ['planned', 'held', 'waiting_server', 'installing', 'databases', 'files', 'deploying'];

    /** @var callable(string $ip): bool */
    private $answers;

    /** @param (callable(string): bool)|null $answers whether an address answers on the network (tests replace it) */
    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
        private readonly ?Client $cf = null,
        ?callable $answers = null,
    ) {
        $this->answers = $answers ?? self::probe(...);
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('recovery.enabled', true);
    }

    public static function afterMinutes(): int
    {
        return max(5, (int) Config::get('recovery.after_minutes', 10));
    }

    // ------------------------------------------------------------- detection

    /**
     * Every minute on the control server: start recovering the sites of nodes
     * that have failed. Returns how many recoveries were started.
     */
    public function scan(?int $now = null): int
    {
        if (!self::enabled()) {
            return 0;
        }
        $now ??= time();
        $this->fence();
        $started = 0;
        foreach ($this->failedServers($now) as $server) {
            foreach ($this->sitesOn((int) $server['id']) as $siteId) {
                if ($this->db->scalar("SELECT 1 FROM site_recoveries WHERE site_id = ? AND state IN ('" . implode("','", self::ACTIVE) . "') LIMIT 1", [$siteId])) {
                    continue;
                }
                $id = (int) $this->db->insert('site_recoveries', [
                    'site_id' => $siteId, 'from_server_id' => (int) $server['id'], 'state' => 'planned',
                    'message' => "{$server['name']} has sent nothing since {$server['last_seen_at']} UTC",
                    'started_at' => gmdate('Y-m-d H:i:s', $now), 'updated_at' => gmdate('Y-m-d H:i:s', $now),
                ]);
                $this->jobs->dispatch('site.recover', ['recovery_id' => $id], null, $siteId, null, null, null, 0, 10);
                $started++;
            }
        }
        return $started;
    }

    /**
     * A failed server that comes back still has the sites moved off it: they
     * are uninstalled there (their files archived, their old databases left
     * untouched for anyone looking for changes the recovery couldn't bring).
     * A server removed from the panel takes them with it.
     */
    public function fence(): int
    {
        $n = 0;
        foreach ($this->db->all(
            "SELECT p.site_id, p.server_id, s.status FROM site_placements p JOIN servers s ON s.id = p.server_id
              WHERE p.rotation_hold = 'server_down' AND p.status = 'removing' AND s.status IN ('active','retired')",
        ) as $p) {
            if ($p['status'] === 'retired') {
                $this->db->query('DELETE FROM site_placements WHERE site_id = ? AND server_id = ?', [$p['site_id'], $p['server_id']]);
                continue;
            }
            // One at a time, and not again within the hour if it failed (its job says why).
            if ($this->db->scalar("SELECT 1 FROM jobs WHERE type = 'site.uninstall' AND site_id = ? AND server_id = ? AND (status IN ('queued','running') OR created_at > UTC_TIMESTAMP() - INTERVAL 1 HOUR) LIMIT 1", [$p['site_id'], $p['server_id']])) {
                continue;
            }
            $this->jobs->dispatch('site.uninstall', ['site_id' => (int) $p['site_id'], 'archive' => true], null, (int) $p['site_id'], null, (int) $p['server_id'], null, 0, 10);
            $n++;
        }
        return $n;
    }

    /**
     * Nodes silent for longer than the recovery delay, not being patched and
     * not stopped on purpose.
     * @return list<array<string, mixed>>
     */
    public function failedServers(int $now): array
    {
        return $this->db->all(
            "SELECT s.* FROM servers s
              WHERE s.role = 'node' AND s.kind <> 'email' AND s.status = 'offline' AND s.last_seen_at IS NOT NULL AND s.last_seen_at < ?
                AND (s.provider_state IS NULL OR s.provider_state = 'ready')
                AND NOT EXISTS (SELECT 1 FROM patch_runs r WHERE r.server_id = s.id AND r.status IN ('draining','running','waiting'))
              ORDER BY s.id",
            [gmdate('Y-m-d H:i:s', $now - self::afterMinutes() * 60)],
        );
    }

    /**
     * Sites served from a server, or keeping databases on it (outside a
     * database cluster, which fails over by itself).
     * @return list<int>
     */
    public function sitesOn(int $serverId): array
    {
        $ids = array_map('intval', array_column($this->db->all(
            "SELECT DISTINCT p.site_id FROM site_placements p JOIN sites x ON x.id = p.site_id
              WHERE p.server_id = ? AND p.status <> 'removing' AND x.status IN ('active','suspended') AND x.environment <> 'restore_test'
             UNION
             SELECT DISTINCT d.site_id FROM `databases` d JOIN sites x ON x.id = d.site_id JOIN servers s ON s.id = d.server_id
              WHERE d.server_id = ? AND d.status = 'active' AND s.db_cluster_id IS NULL AND x.status IN ('active','suspended') AND x.environment <> 'restore_test'",
            [$serverId, $serverId],
        ), 'site_id'));
        sort($ids);
        return array_values(array_unique($ids));
    }

    // ------------------------------------------------------------- the steps

    /** One step of a recovery (the site.recover job): throws DeferJob until it's finished. */
    public function step(int $recoveryId, ?int $actor = null): void
    {
        $r = $this->db->first('SELECT * FROM site_recoveries WHERE id = ?', [$recoveryId]) ?? throw new ProvisioningException("Recovery {$recoveryId} not found");
        if (!in_array($r['state'], self::ACTIVE, true)) {
            return;
        }
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$r['site_id']]);
        if ($site === null) {
            $this->finish($r, 'cancelled', 'The site no longer exists');
            return;
        }
        $timeout = max(30, (int) Config::get('recovery.timeout_minutes', 90));
        if (strtotime((string) $r['started_at'] . ' UTC') < time() - $timeout * 60) {
            $this->fail($r, $site, "Not finished within {$timeout} minutes (stopped at: {$r['state']}). Finish by hand from the site's page.");
            return;
        }
        try {
            match ((string) $r['state']) {
                'planned', 'held' => $this->plan($r, $site, $actor),
                'waiting_server' => $this->waitForServer($r, $site, $actor),
                'installing' => $this->waitForInstall($r, $site, $actor),
                'databases' => $this->databases($r, $site, $actor),
                'files' => $this->files($r, $site, $actor),
                'deploying' => $this->deploying($r, $site, $actor),
            };
        } catch (DeferJob $e) {
            throw $e;
        } catch (\ManageHost\Cloudflare\CloudflareException $e) {
            if ($e->httpStatus === 0 || $e->httpStatus === 429 || $e->httpStatus >= 500) {
                throw new DeferJob(30, 'Cloudflare is not answering: trying again shortly (' . $e->getMessage() . ')');
            }
            $this->fail($r, $site, $e->getMessage());
            throw $e;
        } catch (\Throwable $e) {
            $this->fail($r, $site, $e->getMessage());
            throw $e;
        }
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function plan(array $r, array $site, ?int $actor): void
    {
        $from = $this->db->first('SELECT * FROM servers WHERE id = ?', [(int) $r['from_server_id']]) ?? throw new ProvisioningException('The failed server is gone from the panel');
        if ($from['status'] === 'active') {
            $this->finish($r, 'cancelled', "{$from['name']} came back before anything was moved");
            return;
        }
        $address = (string) ($from['public_ipv4'] ?: $from['private_ip']);
        if ($address !== '' && ($this->answers)($address)) {
            // Up, but not reporting: moving the site now would split it in two.
            $this->update($r, 'held', "{$from['name']} still answers on the network but isn't reporting to the control server: nothing is moved while it answers. Check its worker and heartbeat (systemctl status managehost-worker managehost-heartbeat).");
            throw new DeferJob(60, 'the failed server still answers on the network');
        }

        $siteId = (int) $site['id'];
        $fromId = (int) $from['id'];
        $databases = $this->databasesOn($siteId, $fromId);
        $public = $site['current_release'] === null; // no git: public/ comes from a backup
        if ($public && ($site['shared_storage'] ?? 'local') === 'network') {
            throw new ProvisioningException("{$site['domain']} keeps its whole public folder on network storage without git: recover it by hand (add a server to it)");
        }
        if (($databases !== [] || ($site['shared_storage'] ?? 'local') !== 'network') && !Config::get('backups.enabled', false)) {
            throw new ProvisioningException('Backups are off, so there is nothing to recover its databases and files from');
        }

        // The failed server leaves the rotation (it uninstalls the site if it comes back: fence()).
        $wasOn = (bool) $this->db->scalar("SELECT 1 FROM site_placements WHERE site_id = ? AND server_id = ? AND status <> 'removing'", [$siteId, $fromId]);
        if ($wasOn) {
            $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'server_down', 'status' => 'removing'], 'site_id = ? AND server_id = ?', [$siteId, $fromId]);
            if ((int) $site['redis_primary_server_id'] === $fromId) {
                $this->db->update('sites', ['redis_primary_server_id' => null], 'id = ?', [$siteId]);
            }
        }

        $others = array_values(array_filter((new Placements($this->db))->forSite($siteId), static fn ($p) => $p['server_status'] === 'active' && $p['status'] === 'active'));
        usort($others, static fn ($a, $b) => (int) $b['in_rotation'] <=> (int) $a['in_rotation']); // a serving one first
        $serving = array_values(array_filter($others, static fn ($p) => (int) $p['in_rotation'] === 1));
        if ($serving === []) {
            // A warm standby is ready to take the traffic.
            foreach ($others as $p) {
                if ($p['rotation_hold'] === 'warm' && $databases === []) {
                    $this->db->update('site_placements', ['in_rotation' => 1, 'rotation_hold' => null], 'id = ?', [$p['id']]);
                    $serving = [$p];
                    $this->system->log("the warm standby on {$p['server_name']} takes the traffic");
                    break;
                }
            }
        }
        if ($wasOn && $serving !== [] && ($site['dns_state'] ?? 'live') === 'live') {
            $this->control()->syncDns($siteId);
        }
        if ($databases === [] && $serving !== []) {
            (new DbClusters($this->db, $this->jobs, $this->system))->syncAccess($actor, false);
            $this->finish($r, 'done', sprintf('%s is served from %s without %s', $site['domain'], implode(', ', array_column($serving, 'server_name')), $from['name']), (int) $serving[0]['server_id']);
            return;
        }

        // Its databases go to one of its other servers, or everything to a spare.
        if ($others !== []) {
            $this->db->update('site_recoveries', ['to_server_id' => (int) $others[0]['server_id']], 'id = ?', [$r['id']]);
            $this->update($r, 'databases', "recovering the databases on {$others[0]['server_name']}");
            throw new DeferJob(1, 'recovering the databases');
        }
        $target = $this->pickSpare($site, $fromId);
        if ($target === null) {
            $why = null;
            $new = CloudNodes::enabled()
                ? (new CloudNodes($this->db, $this->jobs, $this->system))->request($actor, "Recovering {$site['domain']} from {$from['name']}", $why)
                : null;
            if ($new === null) {
                // Another site's recovery may already be bringing one: wait for it.
                $coming = $this->db->scalar("SELECT id FROM servers WHERE provider = 'katapult' AND provider_state IN ('creating','building','enrolling','starting','refreshing') ORDER BY id LIMIT 1");
                if ($coming === null) {
                    throw new ProvisioningException('No spare server has room for it' . ($why ? " and none can be added ({$why})" : '') . ': add a server, then recover it by hand');
                }
                $new = (int) $coming;
            }
            $this->db->update('site_recoveries', ['to_server_id' => $new], 'id = ?', [$r['id']]);
            $this->update($r, 'waiting_server', 'waiting for a new server at Katapult');
            throw new DeferJob(30, 'waiting for a new server');
        }
        $this->install($r, $site, $target, $actor);
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function waitForServer(array $r, array $site, ?int $actor): void
    {
        $s = $this->db->first('SELECT * FROM servers WHERE id = ?', [(int) $r['to_server_id']]);
        if ($s === null || in_array($s['provider_state'], ['failed', 'destroying', 'destroyed'], true)) {
            $this->update($r, 'planned', 'the new server failed: looking again');
            throw new DeferJob(5, 'looking for another server');
        }
        if ($s['status'] !== 'active' || ($s['provider_state'] !== null && $s['provider_state'] !== 'ready')) {
            throw new DeferJob(30, "waiting for {$s['name']} to be ready");
        }
        if (($site['shared_storage'] ?? 'local') === 'network' && (!$s['shared_storage_path'] || (int) $s['shared_storage_ok'] !== 1)) {
            throw new DeferJob(30, "waiting for {$s['name']} to mount the network storage");
        }
        $this->install($r, $site, (int) $s['id'], $actor);
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function install(array $r, array $site, int $serverId, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $server = $this->db->first('SELECT * FROM servers WHERE id = ?', [$serverId]) ?? throw new ProvisioningException('The spare server is gone');
        (new Placements($this->db))->add($siteId, $serverId);
        $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'joining', 'status' => 'pending'], 'site_id = ? AND server_id = ?', [$siteId, $serverId]);
        $this->db->update('site_recoveries', ['to_server_id' => $serverId], 'id = ?', [$r['id']]);
        // The account's backup key reaches the new server with the site.
        (new \ManageHost\Backup\BackupKeys($this->db))->sync();
        $then = (new SiteService($this->db, $this->jobs))->appSyncThen($site);
        if ($this->db->scalar('SELECT 1 FROM site_env WHERE site_id = ? LIMIT 1', [$siteId])) {
            $then[] = ['type' => 'site.env_sync', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId]];
        }
        $this->control()->extendToServer($siteId, $serverId, $actor, $then);
        $this->update($r, 'installing', "installing {$site['domain']} on {$server['name']}");
        throw new DeferJob(20, 'installing the site on the spare server');
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function waitForInstall(array $r, array $site, ?int $actor): void
    {
        $p = $this->db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = ?', [(int) $site['id'], (int) $r['to_server_id']])
            ?? throw new ProvisioningException('The site is no longer on the spare server');
        if ($p['status'] === 'error') {
            throw new ProvisioningException('Installing on the spare server failed: ' . ($p['status_message'] ?? 'see its job'));
        }
        if ($p['status'] !== 'active') {
            throw new DeferJob(15, 'installing the site on the spare server');
        }
        $this->update($r, 'databases', 'recovering the databases');
        $this->databases($this->db->first('SELECT * FROM site_recoveries WHERE id = ?', [$r['id']]), $site, $actor);
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function databases(array $r, array $site, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $to = (int) $r['to_server_id'];
        $data = json_decode((string) ($r['data'] ?? ''), true) ?: [];
        if (!isset($data['databases'])) {
            $data['databases'] = [];
            foreach ($this->databasesOn($siteId, (int) $r['from_server_id']) as $d) {
                $password = random_password(28);
                $data['databases'][(string) $d['id']] = Sealer::toVault($password);
                $this->db->update('databases', ['server_id' => $to, 'status' => 'pending', 'schema_open_until' => null], 'id = ?', [$d['id']]);
                $this->jobs->dispatch('database.recover', ['database_id' => (int) $d['id'], 'from_server_id' => (int) $r['from_server_id'], 'password' => $password], $actor, $siteId, (int) $d['id'], $to, null, 0, 10);
            }
            $this->db->update('site_recoveries', ['data' => json_encode($data, JSON_THROW_ON_ERROR)], 'id = ?', [$r['id']]);
        }
        $ids = array_map('intval', array_keys($data['databases']));
        if ($ids !== []) {
            $states = array_column($this->db->all('SELECT status FROM `databases` WHERE id IN (' . implode(',', $ids) . ')'), 'status');
            if (in_array('error', $states, true)) {
                throw new ProvisioningException('A database could not be recovered: see its job');
            }
            if (array_diff($states, ['active']) !== []) {
                throw new DeferJob(20, 'recovering the databases');
            }
            // The new passwords go into the site's settings, then out of here.
            $service = new DatabaseService($this->db, $this->jobs);
            foreach ($data['databases'] as $id => $sealed) {
                $d = $this->db->first('SELECT * FROM `databases` WHERE id = ?', [(int) $id]);
                if ($d !== null && is_string($sealed)) {
                    $changed = $service->passwordToSite($d, Sealer::fromVault($sealed), $actor);
                    $this->system->log($changed !== []
                        ? "{$d['name']}: new password in the site's " . implode(', ', $changed)
                        : "{$d['name']}: new password, but no setting of the site names it: put it in the app's settings by hand (Databases → reset password)");
                }
                $data['databases'][$id] = true;
            }
            $this->db->update('site_recoveries', ['data' => json_encode($data, JSON_THROW_ON_ERROR)], 'id = ?', [$r['id']]);
            (new Clusters($this->db, $this->jobs, $this->system, $this->cf))->syncDatabaseHosts($siteId, $actor);
            (new DbClusters($this->db, $this->jobs, $this->system))->syncAccess($actor, false);
        }
        $this->update($r, 'files', 'restoring files');
        $this->files($this->db->first('SELECT * FROM site_recoveries WHERE id = ?', [$r['id']]), $site, $actor);
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function files(array $r, array $site, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $data = json_decode((string) ($r['data'] ?? ''), true) ?: [];
        $newServer = (bool) $this->db->scalar("SELECT 1 FROM site_placements WHERE site_id = ? AND server_id = ? AND rotation_hold = 'joining'", [$siteId, (int) $r['to_server_id']]);
        $network = ($site['shared_storage'] ?? 'local') === 'network';
        if ($newServer && !$network) {
            if (!isset($data['files_job'])) {
                $data['files_job'] = $this->jobs->dispatch('site.recover_files', ['site_id' => $siteId, 'from_server_id' => (int) $r['from_server_id'], 'public' => $site['current_release'] === null], $actor, $siteId, null, (int) $r['to_server_id'], null, 0, 10);
                $this->db->update('site_recoveries', ['data' => json_encode($data, JSON_THROW_ON_ERROR)], 'id = ?', [$r['id']]);
            }
            $status = (string) $this->db->scalar('SELECT status FROM jobs WHERE id = ?', [(int) $data['files_job']]);
            if ($status === 'failed') {
                throw new ProvisioningException('Restoring its files failed: see the job');
            }
            if ($status !== 'done') {
                throw new DeferJob(15, 'restoring files from the last backup');
            }
        }
        $this->update($r, 'deploying', $site['current_release'] !== null ? 'deploying the live commit' : 'putting the server in rotation');
        $this->deploying($this->db->first('SELECT * FROM site_recoveries WHERE id = ?', [$r['id']]), $site, $actor);
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function deploying(array $r, array $site, ?int $actor): void
    {
        $siteId = (int) $site['id'];
        $to = (int) $r['to_server_id'];
        $joining = (bool) $this->db->scalar("SELECT 1 FROM site_placements WHERE site_id = ? AND server_id = ? AND rotation_hold = 'joining'", [$siteId, $to]);
        if ($site['current_release'] === null || !$joining) {
            // No git (the files came from the backup), or a server already running the live
            // release (only its databases moved): it serves now.
            $this->serve($siteId, $to);
            $this->goLive($site);
            $this->finish($r, 'done', $this->summary($site, $r), $to);
            return;
        }
        if ($r['deployment_id'] === null) {
            $commit = $this->db->scalar('SELECT commit_sha FROM deployments WHERE site_id = ? AND release_id = ? AND commit_sha IS NOT NULL ORDER BY id DESC LIMIT 1', [$siteId, $site['current_release']]);
            try {
                $id = (new DeployService($this->db, $this->jobs))->deploy($site, $actor, 'panel', $commit !== null ? (string) $commit : null);
            } catch (\ManageHost\Core\ValidationException $e) {
                throw new DeferJob(30, 'another deployment is running; trying again shortly');
            }
            $this->db->update('site_recoveries', ['deployment_id' => $id], 'id = ?', [$r['id']]);
            $this->system->log("deployment #{$id} puts the live commit on the recovered server; it joins the rotation when it's live");
            throw new DeferJob(30, 'deploying');
        }
        $status = (string) $this->db->scalar('SELECT status FROM deployments WHERE id = ?', [(int) $r['deployment_id']]);
        if ($status === 'failed') {
            throw new ProvisioningException("Deployment #{$r['deployment_id']} failed: the site isn't serving yet. Look at the deployment, fix and deploy again");
        }
        if (!in_array($status, ['active', 'superseded'], true)) {
            throw new DeferJob(20, 'deploying');
        }
        // Deployments put joining servers in rotation themselves; this covers the rest.
        $this->serve($siteId, $to);
        $this->goLive($site);
        $this->finish($r, 'done', $this->summary($site, $r), $to);
    }

    // ------------------------------------------------------------- choosing a spare

    /**
     * Where a site without another server goes: the customer's own server, a
     * shared host or pool server with room (and network storage if the site
     * keeps its files there). Null when none can take it.
     * @param array<string, mixed> $site
     */
    public function pickSpare(array $site, int $failedId): ?int
    {
        $network = ($site['shared_storage'] ?? 'local') === 'network';
        $ok = function (int $id) use ($network, $failedId): bool {
            if ($id === $failedId) {
                return false;
            }
            $s = $this->db->first("SELECT * FROM servers WHERE id = ? AND status = 'active' AND kind <> 'email' AND public_key IS NOT NULL", [$id]);
            return $s !== null && ($s['provider_state'] === null || $s['provider_state'] === 'ready')
                && (!$network || ($s['shared_storage_path'] && (int) $s['shared_storage_ok'] === 1));
        };
        foreach ($this->db->all("SELECT id FROM servers WHERE user_id = ? AND role = 'node' ORDER BY id", [(int) $site['user_id']]) as $s) {
            if ($ok((int) $s['id'])) {
                return (int) $s['id'];
            }
        }
        foreach ((new SharedHosting($this->db))->hosts() as $h) {
            if ($h['room'] > 0 && $ok($h['id'])) {
                return $h['id'];
            }
        }
        $per = max(1, (int) Config::get('hosting.sites_per_server', 40));
        foreach ($this->db->all(
            "SELECT s.id, (SELECT COUNT(*) FROM site_placements p WHERE p.server_id = s.id AND p.status <> 'removing') AS n
               FROM servers s WHERE s.autoscale_pool = 1 AND s.user_id IS NULL AND s.status = 'active' ORDER BY n, s.id",
        ) as $s) {
            if ((int) $s['n'] < $per && $ok((int) $s['id'])) {
                return (int) $s['id'];
            }
        }
        return null;
    }

    // ------------------------------------------------------------- helpers

    /**
     * The site's databases on a server outside a database cluster.
     * @return list<array<string, mixed>>
     */
    private function databasesOn(int $siteId, int $serverId): array
    {
        return $this->db->all(
            "SELECT d.* FROM `databases` d JOIN servers s ON s.id = d.server_id WHERE d.site_id = ? AND d.server_id = ? AND d.status = 'active' AND s.db_cluster_id IS NULL ORDER BY d.id",
            [$siteId, $serverId],
        );
    }

    /** When nothing else serves the site, the recovered server does, whatever held it back. */
    private function serve(int $siteId, int $serverId): void
    {
        if (!$this->db->scalar("SELECT 1 FROM site_placements WHERE site_id = ? AND in_rotation = 1 AND status = 'active' AND server_id <> ? LIMIT 1", [$siteId, $serverId])
            || $this->db->scalar("SELECT 1 FROM site_placements WHERE site_id = ? AND server_id = ? AND rotation_hold = 'joining'", [$siteId, $serverId])) {
            $this->db->update('site_placements', ['in_rotation' => 1, 'rotation_hold' => null], 'site_id = ? AND server_id = ?', [$siteId, $serverId]);
        }
    }

    /** @param array<string, mixed> $site */
    private function goLive(array $site): void
    {
        if (($site['dns_state'] ?? 'live') === 'live') {
            $this->control()->syncDns((int) $site['id']);
        }
    }

    /** @param array<string, mixed> $site @param array<string, mixed> $r */
    private function summary(array $site, array $r): string
    {
        $to = (string) $this->db->scalar('SELECT name FROM servers WHERE id = ?', [(int) $r['to_server_id']]);
        $from = (string) $this->db->scalar('SELECT name FROM servers WHERE id = ?', [(int) $r['from_server_id']]);
        $minutes = (int) round((time() - strtotime((string) $r['started_at'] . ' UTC')) / 60);
        return "{$site['domain']} is back, on {$to} instead of {$from} ({$minutes} min)";
    }

    /** @param array<string, mixed> $r */
    private function update(array $r, string $state, string $message): void
    {
        $this->db->update('site_recoveries', ['state' => $state, 'message' => mb_substr($message, 0, 500), 'updated_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$r['id']]);
        $this->system->log($message);
    }

    /** @param array<string, mixed> $r */
    private function finish(array $r, string $state, string $message, ?int $to = null): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->update('site_recoveries', ['state' => $state, 'message' => mb_substr($message, 0, 500), 'updated_at' => $now, 'finished_at' => $now] + ($to !== null ? ['to_server_id' => $to] : []), 'id = ?', [$r['id']]);
        $this->db->insert('audit_log', ['user_id' => null, 'action' => "site.recovery_{$state}", 'details' => mb_substr("site #{$r['site_id']}: {$message}", 0, 500), 'ip' => 'recovery', 'created_at' => $now]);
        $this->system->log($message);
    }

    /** @param array<string, mixed> $r @param array<string, mixed> $site */
    private function fail(array $r, array $site, string $message): void
    {
        $this->finish($r, 'failed', "{$site['domain']}: {$message}");
    }

    private function control(): ControlProvisioner
    {
        $cf = $this->cf ?? throw new ProvisioningException('Cloudflare is not configured');
        return new ControlProvisioner($this->db, $cf, $this->system, $this->jobs, new OriginCertificates($cf, $this->system));
    }

    /**
     * Does anything answer at this address? A refused connection counts as an
     * answer (the machine is up); only silence on every port means it's gone.
     */
    public static function probe(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        foreach ((array) Config::get('recovery.probe_ports', [22, 443]) as $port) {
            $errno = 0;
            $error = '';
            $fh = @fsockopen($ip, (int) $port, $errno, $error, 3.0);
            if ($fh !== false) {
                fclose($fh);
                return true;
            }
            if ($errno === 111 || stripos($error, 'refused') !== false) {
                return true;
            }
        }
        return false;
    }
}
