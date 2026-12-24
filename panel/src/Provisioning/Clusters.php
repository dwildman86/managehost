<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Database;
use ManageHost\Services\DeployService;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;
use ManageHost\Services\SiteService;

/**
 * High availability: serving a site from several servers.
 *
 * Adding a server installs the site there (out of rotation), publishes its
 * environment and services, opens the site's databases to it over the private
 * network, then redeploys the live commit so every server runs identical code.
 * Only when that deployment is live everywhere does the new server join the
 * load balancer / DNS. Removing a server drains it first, then uninstalls.
 *
 * Databases and Redis stay on the first server: the web and worker tier is
 * redundant; the data tier is not (yet).
 */
final class Clusters
{
    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
        private readonly ?Client $cf = null,
    ) {
    }

    /** $warm: prepare it as a warm standby, kept out of rotation once deployed. */
    public function addPlacement(int $siteId, int $serverId, ?int $actor, bool $warm = false): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        $server = $this->db->first("SELECT * FROM servers WHERE id = ? AND status = 'active' AND kind <> 'email'", [$serverId]) ?? throw new ProvisioningException('That server is not active, or is an email server (sites can\'t run there)');
        if (!$server['public_key']) {
            throw new ProvisioningException("Server {$server['name']} has not been approved yet");
        }
        if ($server['user_id'] !== null && (int) $server['user_id'] !== (int) $site['user_id']) {
            throw new ProvisioningException("Server {$server['name']} is dedicated to another customer");
        }
        if (!$site['current_release']) {
            throw new ProvisioningException('Serving a site from several servers needs git deployments: deploy it once first');
        }
        if (($site['shared_storage'] ?? 'local') === 'network' && (!$server['shared_storage_path'] || (int) $server['shared_storage_ok'] !== 1)) {
            throw new ProvisioningException("{$server['name']} has no network storage mounted, and this site keeps its shared files there");
        }
        if (in_array($serverId, (new Placements($this->db))->serverIds($siteId), true)) {
            throw new ProvisioningException("The site is already on {$server['name']}");
        }
        (new Placements($this->db))->add($siteId, $serverId);
        $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => $warm ? 'warming' : 'joining', 'status' => 'pending'], 'site_id = ? AND server_id = ?', [$siteId, $serverId]);
        // Local database endpoints on every server serving it (the new one included) before the
        // environment and the live release reach it.
        (new DbClusters($this->db, $this->jobs, $this->system))->syncAccess($actor, false);

        $then = (new SiteService($this->db, $this->jobs))->appSyncThen($site);
        if ($this->db->scalar('SELECT 1 FROM site_env WHERE site_id = ? LIMIT 1', [$siteId])) {
            $then[] = ['type' => 'site.env_sync', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId]];
        }
        $then[] = ['type' => 'site.placement_ready', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId, 'server_id' => $serverId]];
        $this->control()->extendToServer($siteId, $serverId, $actor, $then);
        $this->system->log($warm
            ? "preparing {$site['domain']} on {$server['name']} as a warm standby (installed and deployed, kept out of rotation)"
            : "installing {$site['domain']} on {$server['name']} (out of rotation until the live release is deployed there)");
    }

    /** The new server is installed: open databases to it and roll out the live commit everywhere. */
    public function placementReady(int $siteId, int $serverId, ?int $actor): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        $this->syncDatabaseHosts($siteId, $actor);
        $commit = $this->db->scalar("SELECT commit_sha FROM deployments WHERE site_id = ? AND release_id = ? AND commit_sha IS NOT NULL ORDER BY id DESC LIMIT 1", [$siteId, $site['current_release']]);
        try {
            $id = (new DeployService($this->db, $this->jobs))->deploy($site, $actor, 'panel', $commit !== null ? (string) $commit : null);
        } catch (\ManageHost\Core\ValidationException $e) {
            throw new DeferJob(30, 'another deployment is running; trying again shortly');
        }
        $this->system->log("deployment #{$id} rolls the live commit out to every server; the new server joins the rotation when it is live");
    }

    /** After a successful deployment: servers that were joining start receiving traffic. */
    public function releaseJoining(int $siteId): void
    {
        // A warm standby that now has the live release is ready, and stays out of rotation.
        $warmed = $this->db->query("UPDATE site_placements SET rotation_hold = 'warm' WHERE site_id = ? AND rotation_hold = 'warming' AND status = 'active'", [$siteId])->rowCount();
        if ($warmed > 0) {
            $this->system->log('warm standby ready (out of rotation)');
        }
        $changed = $this->db->query(
            "UPDATE site_placements SET in_rotation = 1, rotation_hold = NULL WHERE site_id = ? AND rotation_hold = 'joining' AND status = 'active'",
            [$siteId],
        )->rowCount();
        if ($changed > 0) {
            $this->jobs->dispatch('site.dns_sync', ['site_id' => $siteId], null, $siteId);
            $this->system->log("{$changed} server(s) joined the rotation");
        }
    }

    /** Put the site's in-rotation servers into DNS / the load balancer now (seconds, not a queued job). */
    public function syncRotation(int $siteId): void
    {
        $this->control()->syncDns($siteId);
    }

    public function removePlacement(int $siteId, int $serverId, ?int $actor): void
    {
        $placements = new Placements($this->db);
        $ids = $placements->serverIds($siteId);
        if (!in_array($serverId, $ids, true)) {
            throw new ProvisioningException('The site is not on that server');
        }
        if (count($ids) < 2) {
            throw new ProvisioningException('A site needs at least one server');
        }
        if ($ids[0] === $serverId) {
            throw new ProvisioningException('This is the site’s first server: it holds the databases, Redis and the scheduler, so it can’t be removed');
        }
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
        if ((int) $site['redis_primary_server_id'] === $serverId) {
            $this->db->update('sites', ['redis_primary_server_id' => null], 'id = ?', [$siteId]); // back to the first server
        }
        // Drain first, so no request is in flight when the files go.
        $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'manual'], 'site_id = ? AND server_id = ?', [$siteId, $serverId]);
        $this->control()->syncDns($siteId);
        $this->db->update('site_placements', ['status' => 'removing'], 'site_id = ? AND server_id = ?', [$siteId, $serverId]);
        $this->syncDatabaseHosts($siteId, $actor);
        (new DbClusters($this->db, $this->jobs, $this->system))->syncAccess($actor, false);
        $this->jobs->fanOut(
            [['type' => 'site.uninstall', 'server_id' => $serverId, 'site_id' => $siteId, 'payload' => ['site_id' => $siteId, 'archive' => false], 'delay' => 30]],
            (new SiteService($this->db, $this->jobs))->appSyncThen($site),
            $actor,
        );
        $this->system->log('server drained; the site is removed from it in 30 seconds');
    }

    /** Databases of a multi-server site accept connections from every server serving it. */
    public function syncDatabaseHosts(int $siteId, ?int $actor): void
    {
        $placements = (new Placements($this->db))->forSite($siteId);
        $hosts = [];
        // Clustered databases are reached through each server's local endpoint, which connects from
        // that server's own address, so even a single-server site needs its address allowed.
        $clustered = (bool) $this->db->scalar("SELECT 1 FROM `databases` d JOIN servers s ON s.id = d.server_id WHERE d.site_id = ? AND s.db_cluster_id IS NOT NULL LIMIT 1", [$siteId]);
        if (count($placements) > 1 || $clustered) {
            foreach ($placements as $p) {
                $hosts[] = (string) ($p['private_ip'] ?: Placements::addresses($p)['ipv4']);
            }
        }
        foreach ($this->db->all("SELECT id, server_id FROM `databases` WHERE site_id = ? AND status = 'active'", [$siteId]) as $d) {
            $this->jobs->dispatch('database.allow_hosts', ['database_id' => (int) $d['id'], 'hosts' => array_values(array_filter($hosts))], $actor, $siteId, (int) $d['id'], (int) $d['server_id']);
        }
    }

    private function control(): ControlProvisioner
    {
        $cf = $this->cf ?? throw new ProvisioningException('Cloudflare is not configured');
        return new ControlProvisioner($this->db, $cf, $this->system, $this->jobs, new OriginCertificates($cf, $this->system));
    }
}
