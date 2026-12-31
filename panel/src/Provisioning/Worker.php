<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;
use PDO;

/**
 * The agent that runs on every server (systemd unit managehost-worker).
 *
 * On a node it claims jobs addressed to that node and applies them locally.
 * On the control plane it additionally runs control jobs (server_id NULL):
 * Cloudflare, certificates and orchestration across nodes. Every agent
 * reports a heartbeat with basic health figures.
 */
final class Worker
{
    /** Jobs that only the control plane can run (they need the Cloudflare API). */
    public const CONTROL_JOBS = [
        'site.create', 'site.activated', 'site.delete', 'site.finalize_delete', 'site.reissue_certificate',
        'certificate.revoke', 'site.dns_sync', 'site.deploy', 'site.deploy_activate', 'site.deploy_finish',
        'site.rollback', 'site.env_sync', 'site.app_sync', 'site.placement_add', 'site.placement_remove', 'site.placement_ready', 'server.patch_rolling', 'server.patch_finish', 'db.cluster_step', 'db.cluster_sync', 'db.cluster_action', 'autoscale.evaluate', 'site.redeploy',
        'cloud.provision', 'cloud.destroy', 'cloud.stop', 'alerts.test', 'alerts.webpush_test', 'site.public_network_done', 'site.go_live', 'backup.prepare_download',
        'backup.restore_test_done', 'backup.restore_test_failed', 'vulnscan.finish', 'cisscan.finish', 'site.deploy_build', 'job.unhold', 'checkout.check',
        'site.recover', 'site.move', 'site.edge_switch', 'site.edge_settle', 'zone.dns_move', 'edge.provision', 'edge.destroy',
    ];

    private bool $stop = false;
    private int $lastMaintenance = 0;
    private int $lastHeartbeat = 0;
    private PDO|\Closure|null $mysql;
    private readonly int $serverId;
    private readonly bool $control;
    private ?Heartbeat $heartbeat = null;
    /** 'all' | 'control' (control-plane jobs only) | 'node' (this server's own jobs only) */
    private string $scope = 'all';

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $queue,
        private readonly System $system,
        private ?Client $cloudflare = null,
        PDO|\Closure|null $mysql = null,
        ?int $serverId = null,
        ?bool $control = null,
    ) {
        $this->mysql = $mysql;
        $this->serverId = $serverId ?? Placements::localServerId();
        $this->control = $control ?? Placements::isControl();
    }

    public function setScope(string $scope): void
    {
        $this->scope = in_array($scope, ['all', 'control', 'node'], true) ? $scope : 'all';
    }

    public function serverId(): int
    {
        return $this->serverId;
    }

    public function run(bool $once = false): void
    {
        if (function_exists('pcntl_async_signals')) {
            pcntl_async_signals(true);
            pcntl_signal(SIGTERM, fn () => $this->stop = true);
            pcntl_signal(SIGINT, fn () => $this->stop = true);
        }
        $recovered = $this->queue->recoverStale(30, $this->serverId, $this->control);
        if ($recovered > 0) {
            fwrite(STDOUT, "recovered {$recovered} stale job(s)\n");
        }
        while (!$this->stop) {
            if (Config::reloadIfChanged()) {
                fwrite(STDOUT, sprintf("[%s] configuration changed: reloaded\n", gmdate('c')));
            }
            $this->heartbeat();
            $this->maintenance();
            $job = $this->claim();
            if ($job === null) {
                if ($once) {
                    return;
                }
                sleep(2);
                continue;
            }
            $this->process($job);
            if ($once) {
                return;
            }
        }
    }

    /** @return array<string, mixed>|null */
    public function claim(): ?array
    {
        $control = $this->control && $this->scope !== 'node';
        if ($control) {
            $this->queue->releaseBarriers();
        }
        return $this->queue->claim($this->serverId, $control, $this->scope !== 'control');
    }

    /** @param array<string, mixed> $job */
    public function process(array $job): void
    {
        $id = (int) $job['id'];
        $this->system->setLogger(fn (string $line) => $this->queue->log($id, $line));
        fwrite(STDOUT, sprintf("[%s] job #%d %s (attempt %d)\n", gmdate('c'), $id, $job['type'], $job['attempts']));

        try {
            $this->handle((string) $job['type'], (array) $job['payload'], $job);
            $this->queue->complete($id);
            $this->scrubSecrets($id, (string) $job['type']);
        } catch (DeferJob $e) {
            $this->queue->defer($id, $e->seconds, $e->getMessage());
        } catch (\Throwable $e) {
            // Retry transient failures (Cloudflare/network); fail fast on validation problems.
            $transient = $e instanceof CloudflareException && ($e->httpStatus === 0 || $e->httpStatus === 429 || $e->httpStatus >= 500);
            $retry = $transient && $job['attempts'] < JobQueue::MAX_ATTEMPTS;
            $this->queue->fail($id, $e->getMessage(), $retry);
            if (!$retry) {
                $this->scrubSecrets($id, (string) $job['type']);
            }
            fwrite(STDERR, "job #{$id} failed: {$e->getMessage()}\n");
            if ($retry) {
                sleep(5 * $job['attempts']);
            }
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $job
     */
    private function handle(string $type, array $payload, array $job): void
    {
        $actor = $job['created_by'] !== null ? (int) $job['created_by'] : null;
        if (in_array($type, self::CONTROL_JOBS, true) && !$this->control) {
            throw new ProvisioningException("{$type} can only run on the control plane");
        }
        $site = (int) ($payload['site_id'] ?? 0);

        switch ($type) {
            // -------------------------------------------------- control plane
            case 'site.create':
                $this->controlPlane()->createSite($site, $actor);
                break;
            case 'site.activated':
                $this->controlPlane()->activateSite($site);
                $row = $this->db->first('SELECT id, deploy_repo, shared_storage, network_requested, copy_from_parent, restore_test_id FROM sites WHERE id = ?', [$site]);
                if ($row !== null && $row['restore_test_id'] !== null) {
                    // A restore test's copy: the backup goes in now.
                    (new \ManageHost\Backup\RestoreTests($this->db, $this->queue))->restore($row, $actor);
                    $this->system->log('restoring the backup into the restore test copy');
                    break;
                }
                if ($row !== null && (int) $row['copy_from_parent'] === 1) {
                    // A staging copy of a site without git: production's files go in now.
                    $this->db->update('sites', ['copy_from_parent' => 0], 'id = ?', [$site]);
                    (new \ManageHost\Services\Placements($this->db))->fanOut($this->queue, $site, 'site.copy_from_parent', [], $actor);
                    $this->system->log("copying production's files into the staging site");
                }
                if ($row !== null && (int) $row['network_requested'] === 1 && empty($row['deploy_repo']) && $row['shared_storage'] !== 'network') {
                    // Asked for at creation: the files go onto network storage now, while there is only the placeholder.
                    (new \ManageHost\Services\Placements($this->db))->fanOut($this->queue, $site, 'site.public_to_network', [], $actor, [
                        ['type' => 'site.public_network_done', 'site_id' => $site, 'payload' => ['site_id' => $site]],
                    ]);
                    $this->system->log('moving the new site\'s files onto network storage');
                }
                break;
            case 'site.delete':
                $this->controlPlane()->deleteSite($site, $actor);
                break;
            case 'site.finalize_delete':
                $this->controlPlane()->finalizeDelete($site);
                break;
            case 'site.reissue_certificate':
                $this->controlPlane()->reissueCertificate($site, $actor);
                break;
            case 'certificate.revoke':
                (new OriginCertificates($this->cf(), $this->system))->revokeId((string) $payload['cert_id']);
                break;
            case 'site.dns_sync':
                $this->controlPlane()->syncDns($site);
                break;
            case 'site.edge_switch':
                (new \ManageHost\Edge\EdgeSwitch($this->db, $this->queue, $this->system, $this->controlPlane()))->step($site, $payload, $actor);
                break;
            case 'site.edge_settle':
                (new \ManageHost\Edge\EdgeSwitch($this->db, $this->queue, $this->system))->settle($site, $actor);
                break;
            case 'server.logins':
                // Administrators' own Linux logins (Account page), made to match the list exactly.
                \ManageHost\Security\ServerLogins::apply($this->system, (array) ($payload['users'] ?? []));
                break;
            case 'server.edge_trust':
                \ManageHost\Edge\EdgeTrust::apply($this->system, $this->db, (string) $payload['key'], array_map('strval', (array) ($payload['edges'] ?? [])));
                break;
            case 'site.deploy':
                $this->deployer()->start((int) $payload['deployment_id'], $actor);
                break;
            case 'site.deploy_build':
                $this->deployer()->build($site, (int) $payload['deployment_id'], (array) $payload['children'], $actor);
                break;
            case 'site.deploy_activate':
                $this->deployer()->activateAll((int) $payload['deployment_id'], $actor);
                break;
            case 'site.deploy_finish':
                $this->deployer()->finish((int) $payload['deployment_id'], (bool) ($payload['ok'] ?? false), (string) ($payload['phase'] ?? ''), isset($payload['previous']) ? (string) $payload['previous'] : null, $actor);
                break;
            case 'site.rollback':
                $this->deployer()->activateAll((int) $payload['deployment_id'], $actor);
                break;
            case 'site.app_sync':
                (new Applications($this->db, $this->queue, $this->system))->sync($site, $actor);
                break;
            case 'site.env_sync':
                (new Environments($this->db, $this->queue, $this->system))->sync($site, $actor);
                break;
            case 'site.desk_cloud_publish':
                (new \ManageHost\Services\DeskCloudService($this->db, $this->queue))->publish($site, (string) ($payload['what'] ?? ''), $actor, $this->system);
                break;
            case 'site.placement_add':
                (new Clusters($this->db, $this->queue, $this->system, $this->cf()))->addPlacement($site, (int) $payload['server_id'], $actor);
                break;
            case 'site.placement_ready':
                (new Clusters($this->db, $this->queue, $this->system, $this->cf()))->placementReady($site, (int) $payload['server_id'], $actor);
                break;
            case 'site.recover':
                (new Recovery($this->db, $this->queue, $this->system, $this->cf()))->step((int) $payload['recovery_id'], $actor);
                break;
            case 'site.move':
                (new SiteMove($this->db, $this->queue, $this->system, $this->cf()))->step((int) $payload['move_id'], $actor);
                break;
            case 'site.placement_remove':
                (new Clusters($this->db, $this->queue, $this->system, $this->cf()))->removePlacement($site, (int) $payload['server_id'], $actor);
                break;
            case 'server.patch_rolling':
                (new Patching($this->db, $this->queue, $this->system))->planRolling((int) $payload['server_id'], (string) $payload['mode'], (string) ($payload['trigger'] ?? 'manual'), $actor, (bool) ($payload['reboot'] ?? true), array_map('intval', (array) ($payload['queue'] ?? [])));
                break;
            case 'server.patch_finish':
                (new Patching($this->db, $this->queue, $this->system))->finish($payload, $actor);
                break;

            // -------------------------------------------------- this node
            case 'site.install':
                $this->node()->install($site, (string) $payload['certificate']);
                break;
            case 'site.install_certificate':
                $this->node()->installCertificate($site, (string) $payload['certificate']);
                break;
            case 'site.go_live':
                $this->controlPlane()->goLive($site, true);
                $this->system->log('the site is live: its DNS points at its servers');
                break;
            case 'site.copy_from_parent':
                $this->node()->copyFromParent($site);
                break;
            case 'site.public_to_network':
                $this->node()->publicToNetwork($site);
                break;
            case 'site.public_network_done':
                $this->db->update('sites', ['shared_storage' => 'network', 'network_requested' => 0], 'id = ?', [$site]);
                $this->system->log('the site now keeps its public folder on network storage');
                break;
            case 'site.uninstall':
                $this->node()->uninstall($site, (bool) ($payload['purge_storage'] ?? false), (bool) ($payload['archive'] ?? true));
                break;
            case 'site.php_version':
                $this->node()->changePhpVersion($site, (string) $payload['to']);
                break;
            case 'site.suspend':
                $this->node()->setSuspended($site, true);
                break;
            case 'site.unsuspend':
                $this->node()->setSuspended($site, false);
                break;
            case 'site.code_lock':
                $row = $this->db->first('SELECT * FROM sites WHERE id = ?', [$site]);
                if ($row) {
                    (new \ManageHost\Security\CodeLock($this->system))->apply($row);
                }
                break;
            case 'site.freeze':
                $this->node()->applyFrozen($site);
                break;
            case 'site.vhost':
                $this->node()->refreshVhost($site, isset($payload['htpasswd']) ? (string) $payload['htpasswd'] : null, !empty($payload['php_refresh']));
                break;
            case 'site.egress':
                $did = (new Egress($this->db, $this->system))->apply($this->serverId);
                if ($did !== '') {
                    $this->system->log($did);
                }
                break;
            case 'site.ssh_sync':
                $this->node()->syncSsh($site);
                break;
            case 'site.ssh_password':
                $this->node()->setSshPassword($site, isset($payload['hash']) && is_string($payload['hash']) ? $payload['hash'] : null);
                break;
            case 'site.app_services':
                (new AppServices($this->db, $this->system))->sync($site, ['scheduler' => (bool) ($payload['scheduler'] ?? false), 'redis' => $payload['redis'] ?? null, 'redis_proxy' => $payload['redis_proxy'] ?? null]);
                break;
            case 'site.write_env':
                (new Environments($this->db, $this->queue, $this->system))->write($site, (string) $payload['env']);
                break;
            case 'site.desk_cloud':
                $siteRow = $this->db->first('SELECT * FROM sites WHERE id = ?', [$site]) ?? throw new ProvisioningException('Site not found');
                $cloud = new DeskCloudNode($this->system);
                if (($payload['what'] ?? '') === 'code') {
                    $key = (string) ($payload['key'] ?? '') !== '' ? Sealer::fromNode((string) $payload['key']) : null;
                    try {
                        $sha = $cloud->updateCode($siteRow, (string) $payload['repo'], (string) $payload['branch'], $key);
                    } finally {
                        if ($key !== null) {
                            sodium_memzero($key);
                        }
                    }
                    $this->system->log("desk-cloud is at {$sha}");
                } else {
                    $files = json_decode(Sealer::fromNode((string) $payload['files']), true, 4, JSON_THROW_ON_ERROR);
                    $cloud->writeSettings($siteRow, ['config' => (string) ($files['config'] ?? ''), 'admin' => (string) ($files['admin'] ?? ''), 'key' => (string) ($files['key'] ?? '')]);
                }
                break;
            case 'release.build':
                $this->releases()->build((int) $payload['deployment_id'], $site, (string) $payload['release_id'], (string) $payload['commit'], (string) ($payload['deploy_key'] ?? ''), (bool) ($payload['run_release_commands'] ?? false));
                break;
            case 'release.activate':
                $this->releases()->activate(isset($payload['deployment_id']) ? (int) $payload['deployment_id'] : null, $site, (string) $payload['release_id']);
                break;
            case 'site.drift_check':
                $siteRow = $this->db->first('SELECT id, system_user FROM sites WHERE id = ?', [$site]) ?? throw new ProvisioningException('No such site');
                $row = (new \ManageHost\Security\CodeDrift($this->db))->check($siteRow, $this->serverId, Paths::siteHome((string) $siteRow['system_user']), (bool) ($payload['accept'] ?? false));
                $this->system->log($row === null ? 'not deployed from git on this server: nothing to compare' : ((bool) ($payload['accept'] ?? false) ? 'the live files are now the reference' : "live code: {$row['status']} ({$row['added']} added, {$row['changed']} changed, {$row['removed']} removed)"));
                break;
            case 'release.discard':
                $this->releases()->discard($site, (string) $payload['release_id']);
                break;
            case 'server.patch':
                (new Patching($this->db, $this->queue, $this->system))->apply((int) $payload['patch_run_id'], (string) $payload['mode'], (bool) ($payload['reboot'] ?? false));
                break;
            case 'server.patch_check':
                (new Patching($this->db, $this->queue, $this->system))->check();
                break;
            case 'db.cluster_step':
                (new DbClusters($this->db, $this->queue, $this->system))->step((int) $payload['cluster_id'], (string) $payload['step'], $payload, $actor);
                break;
            case 'db.cluster_action':
                $clusters = new DbClusters($this->db, $this->queue, $this->system);
                match ((string) $payload['action']) {
                    'create' => $clusters->create((string) $payload['name'], (int) $payload['primary'], (int) $payload['replica'], $actor),
                    'switchover' => $clusters->switchover((int) $payload['cluster_id'], $actor),
                    'failover' => $clusters->failover((int) $payload['cluster_id'], 'requested by an administrator', $actor),
                    'rejoin' => $clusters->rejoin((int) $payload['cluster_id'], (int) $payload['server_id'], $actor),
                    'remove' => $clusters->remove((int) $payload['cluster_id'], $actor),
                    default => throw new ProvisioningException('Unknown cluster action'),
                };
                break;
            case 'site.fix_uid':
                $this->node()->fixUid($site);
                break;
            case 'site.redeploy':
                $siteRow = $this->db->first('SELECT * FROM sites WHERE id = ?', [$site]) ?? throw new ProvisioningException('Site not found');
                $commit = $this->db->scalar('SELECT commit_sha FROM deployments WHERE site_id = ? AND release_id = ? AND commit_sha IS NOT NULL ORDER BY id DESC LIMIT 1', [$site, (string) $siteRow['current_release']]);
                try {
                    (new \ManageHost\Services\DeployService($this->db, $this->queue))->deploy($siteRow, $actor, 'panel', $commit !== null ? (string) $commit : null);
                } catch (\ManageHost\Core\ValidationException $e) {
                    throw new DeferJob(30, 'another deployment is running; trying again shortly');
                }
                break;
            case 'alerts.webpush_test':
                (new \ManageHost\Alerts\WebPush($this->db))->test((int) ($payload['subscription_id'] ?? 0));
                $this->system->log('test notification accepted by the push service');
                break;
            case 'alerts.test':
                $failed = [];
                try {
                    $this->system->log('test alert emailed to ' . (new \ManageHost\Alerts\Alerts($this->db))->sendTest());
                } catch (\Throwable $e) {
                    $failed[] = "email: {$e->getMessage()}";
                }
                if (\ManageHost\Alerts\Push::url() !== '') {
                    try {
                        (new \ManageHost\Alerts\Push($this->db))->test();
                        $this->system->log('test alert pushed to ' . \ManageHost\Alerts\Push::where());
                    } catch (\Throwable $e) {
                        $failed[] = "push: {$e->getMessage()}";
                    }
                }
                if ($failed !== []) {
                    throw new ProvisioningException('The test alert failed: ' . implode('; ', $failed));
                }
                break;
            case 'cloud.provision':
                $this->cloud()->step((int) $payload['server_id']);
                break;
            case 'zone.dns_move':
                (new \ManageHost\Dns\DnsMove($this->db, $this->queue, $this->cf(), $this->system))->copy((int) $payload['zone_id']);
                break;
            case 'edge.provision':
                (new \ManageHost\Edge\EdgeCloud($this->db, $this->queue, $this->system))->step((int) $payload['edge_id']);
                break;
            case 'edge.destroy':
                (new \ManageHost\Edge\EdgeCloud($this->db, $this->queue, $this->system))->destroy((int) $payload['edge_id']);
                break;
            case 'cloud.destroy':
                $this->cloud()->destroy((int) $payload['server_id']);
                break;
            case 'cloud.stop':
                $this->cloud()->stop((int) $payload['server_id']);
                break;
            case 'server.refresh':
                $this->refreshSelf((string) $payload['script_sealed']);
                break;
            case 'autoscale.evaluate':
                (new Autoscaler($this->db, $this->queue, $this->system, $this->cf()))->run();
                break;
            case 'db.cluster_sync':
                (new DbClusters($this->db, $this->queue, $this->system))->syncAccess($actor);
                break;
            case 'mysql.prepare_primary':
                $m = $this->mysqlAdmin();
                $m->ensureGtid($this->serverId);
                $m->ensureClonePlugin();
                $peers = array_map('strval', (array) $payload['peers']);
                $m->replicationUser($peers, Sealer::fromNode((string) $payload['password']));
                $this->firewallMysql($peers);
                break;
            case 'mysql.clone_from':
                $m = $this->mysqlAdmin();
                if (empty($payload['force']) && ($own = $m->userDatabases()) !== []) {
                    throw new ProvisioningException('This server already holds databases (' . implode(', ', array_slice($own, 0, 5)) . '); a standby is replaced by a copy of the primary');
                }
                $m->ensureGtid($this->serverId);
                $m->cloneFrom((string) $payload['source_ip'], (int) $payload['source_port'], Sealer::fromNode((string) $payload['password']), $this->serverId);
                $this->db->update('servers', ['db_fenced' => 0], 'id = ?', [$this->serverId]);
                break;
            case 'mysql.fence':
                $gtid = $this->mysqlAdmin()->fence();
                $this->db->update('servers', ['db_gtid_executed' => $gtid, 'db_read_only' => 1, 'db_fenced' => 1], 'id = ?', [$this->serverId]);
                break;
            case 'mysql.promote':
                $m = $this->mysqlAdmin();
                $gtid = $m->promote(isset($payload['wait_gtid']) ? (string) $payload['wait_gtid'] : null);
                $m->replicationUser(array_map('strval', (array) $payload['peers']), Sealer::fromNode((string) $payload['password']));
                $this->firewallMysql(array_map('strval', (array) $payload['peers']));
                $this->db->update('servers', ['db_gtid_executed' => $gtid, 'db_read_only' => 0, 'db_fenced' => 0, 'db_replica_io' => null, 'db_replica_sql' => null, 'db_lag_seconds' => null], 'id = ?', [$this->serverId]);
                break;
            case 'mysql.follow':
                $this->mysqlAdmin()->follow((string) $payload['source_ip'], (int) $payload['source_port'], Sealer::fromNode((string) $payload['password']));
                break;
            case 'mysql.leave':
                $this->mysqlAdmin()->leave();
                break;
            case 'mysql.firewall':
                $this->firewallMysql(array_map('strval', (array) ($payload['allow'] ?? [])));
                break;
            case 'vulnscan.host':
                $this->queue->setOutput((int) $job['id'], (new \ManageHost\Security\VulnScan($this->db, $this->system))->host((int) $payload['scan_id'], $this->serverId));
                break;
            case 'checkout.check':
                $this->queue->setOutput((int) $job['id'], (new \ManageHost\Security\CheckoutMonitor($this->db, $this->queue))->check((int) $payload['page_id'], (string) ($payload['trigger'] ?? 'scheduled')));
                break;
            case 'vulnscan.finish':
                (new \ManageHost\Security\VulnScan($this->db, $this->system))->finish((int) $payload['scan_id']);
                break;
            case 'cisscan.host':
                $this->queue->setOutput((int) $job['id'], (new \ManageHost\Security\CisScan($this->db, $this->system))->host((int) $payload['scan_id'], $this->serverId));
                break;
            case 'cisscan.finish':
                (new \ManageHost\Security\CisScan($this->db, $this->system))->finish((int) $payload['scan_id']);
                break;
            case 'node.db_tls':
                if ($this->control) {
                    $this->queue->setOutput((int) $job['id'], 'the control server connects locally; nothing to do');
                    break;
                }
                $this->queue->setOutput((int) $job['id'], \ManageHost\Nodes\DbTls::enableOnNode($this->system, (string) $payload['ca'], getenv('MH_CONFIG') ?: '/etc/managehost/config.php'));
                break;
            case 'server.dbproxy':
                (new DbProxy($this->system))->apply(array_values((array) ($payload['frontends'] ?? [])));
                break;
            case 'site.log_tail':
                $this->queue->setOutput((int) $job['id'], (new LogReader($this->system))->tail($site, (string) $payload['file'], (int) ($payload['lines'] ?? 200), (string) ($payload['filter'] ?? ''), $this->node()));
                break;
            case 'site.command':
                // Never run twice: a command left behind by a stopped worker is not repeated.
                if ((int) $job['attempts'] > 1) {
                    throw new ProvisioningException('Not run again: the worker stopped while it was running. Check the site, then run it again if needed.');
                }
                $siteRow = $this->db->first('SELECT * FROM sites WHERE id = ?', [$site]) ?? throw new ProvisioningException('Site not found');
                $jobId = (int) $job['id'];
                [$code] = (new SiteCommand($this->system))
                    ->onOutput(fn (string $out) => $this->queue->setOutput($jobId, $out))
                    ->run($siteRow, (string) $payload['command'], (string) ($payload['dir'] ?? ''), (int) ($payload['timeout'] ?? 0));
                if ($code !== 0) {
                    throw new ProvisioningException($code === 124 || $code === 137 ? 'The command ran out of time' : "The command exited with code {$code}");
                }
                break;
            case 'site.wordpress':
                // Never run twice: an install or update left behind by a stopped worker is not repeated blindly.
                if ((int) $job['attempts'] > 1 && in_array((string) ($payload['op'] ?? ''), ['install', 'adopt', 'core'], true)) {
                    throw new ProvisioningException('Not run again: the worker stopped while it was running. Check the site, then try again.');
                }
                (new WordPress($this->db, $this->system, $this->queue))->run($site, (string) ($payload['op'] ?? ''), (array) ($payload['params'] ?? []));
                break;
            case 'site.backup':
                try {
                    \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->backupSite($site, 'manual');
                } catch (\ManageHost\Backup\KeyNotReady $e) {
                    throw new DeferJob(30, $e->getMessage());
                }
                break;
            case 'backup.prepare_download':
                \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->prepareDownload((int) $payload['download_id']);
                break;
            case 'backup.restore_test':
                // Its database copies are created on this server just before; wait for them.
                $states = array_column($this->db->all('SELECT status FROM `databases` WHERE site_id = ?', [$site]), 'status');
                if (in_array('error', $states, true)) {
                    throw new ProvisioningException('A database copy could not be created');
                }
                if (array_diff($states, ['active']) !== []) {
                    if (strtotime((string) $job['created_at'] . ' UTC') < time() - 1800) {
                        throw new ProvisioningException('The database copies were not ready within 30 minutes');
                    }
                    throw new DeferJob(15, 'waiting for the database copies');
                }
                $checks = \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->restoreTest($site, $payload);
                $this->db->update('jobs', ['payload' => json_encode($payload + ['checks' => $checks], JSON_THROW_ON_ERROR)], 'id = ?', [(int) $job['id']]);
                break;
            case 'incident.collect':
                (new \ManageHost\Security\Evidence($this->db, $this->system))->collectOnServer($this->serverId, $payload);
                break;
            case 'incident.evidence':
                try {
                    $s3 = Config::get('backups.enabled', false) ? \ManageHost\Backup\S3Client::fromConfig((array) Config::get('backups.s3', [])) : null;
                    (new \ManageHost\Security\Evidence($this->db, $this->system))->assemble((int) $payload['incident_id'], \ManageHost\Security\LogArchive::fromConfig($this->db, $s3));
                } catch (DeferJob $e) {
                    throw $e;
                } catch (\Throwable $e) {
                    $this->db->update('incidents', ['evidence_status' => 'failed', 'evidence_error' => mb_substr($e->getMessage(), 0, 1000)], 'id = ?', [(int) $payload['incident_id']]);
                    throw $e;
                }
                break;
            case 'site.waf_test':
                (new WafLiveTest($this->db))->run((int) $payload['test_id'], fn (int $id) => $this->node()->refreshVhost($id));
                break;
            case 'site.staging_refresh':
                (new StagingData($this->db, $this->system, fn (): \PDO => $this->mysqlPdo(true)))->run($payload, (string) $job['created_at']);
                break;
            case 'backup.restore_test_done':
                (new \ManageHost\Backup\RestoreTests($this->db, $this->queue))->finish((int) $payload['test_id'], $actor);
                break;
            case 'backup.restore_test_failed':
                (new \ManageHost\Backup\RestoreTests($this->db, $this->queue))->failed((int) $payload['test_id'], $actor);
                break;
            case 'site.restore':
                \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->restoreSite((int) $payload['backup_id']);
                break;
            case 'server.backup':
                \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->backupServer('manual');
                break;
            case 'database.import':
                (new SqlImporter($this->db, $this->mysqlPdo(), $this->system, $this->serverId))->run((int) $payload['import_id'], isset($payload['token_sealed']) ? (string) $payload['token_sealed'] : null);
                break;
            case 'database.allow_hosts':
                $this->databases()->allowHosts((int) $payload['database_id'], array_map('strval', (array) ($payload['hosts'] ?? [])));
                break;
            case 'database.create':
                $this->databases()->create((int) $payload['database_id'], (string) $payload['password']);
                break;
            case 'database.desk_cloud_accounts':
                $this->databases()->deskCloudAccounts((int) $payload['database_id'], (string) $payload['prefix'], (string) $payload['reader_password'], (string) $payload['admin_password']);
                break;
            case 'database.password':
                $this->databases()->changePassword((int) $payload['database_id'], (string) $payload['password']);
                break;
            case 'database.schema_open':
                $this->databases()->openSchema((int) $payload['database_id'], (int) ($payload['minutes'] ?? 30));
                break;
            case 'database.schema_close':
            case 'database.grants':
                // Closing re-applies the database's rights from its setting ('always' keeps them).
                $this->databases()->closeSchema((int) $payload['database_id']);
                break;
            case 'database.recover':
                // Recovery: this server takes over a database from a server that failed.
                try {
                    $this->databases()->create((int) $payload['database_id'], (string) $payload['password']);
                    $this->db->update('databases', ['status' => 'pending'], 'id = ?', [(int) $payload['database_id']]);
                    $r = \ManageHost\Backup\PointInTime::fromConfig($this->db, $this->system)->recoverOnto((int) $payload['database_id'], (int) $payload['from_server_id']);
                } catch (\ManageHost\Backup\KeyNotReady $e) {
                    throw new DeferJob(30, 'waiting for the account\'s backup key to reach this server');
                } catch (\Throwable $e) {
                    if (str_contains($e->getMessage(), "doesn't hold backup key") && strtotime((string) $job['created_at'] . ' UTC') > time() - 900) {
                        throw new DeferJob(30, 'waiting for the account\'s backup key to reach this server');
                    }
                    $this->db->update('databases', ['status' => 'error'], 'id = ?', [(int) $payload['database_id']]);
                    throw $e;
                }
                $this->databases()->applyGrants($this->db->first('SELECT * FROM `databases` WHERE id = ?', [(int) $payload['database_id']]));
                $this->db->update('databases', ['status' => 'active'], 'id = ?', [(int) $payload['database_id']]);
                $this->system->log("recovered on top of backup #{$r['base']} with {$r['transactions']} transaction(s) from {$r['segments']} segment(s): as it was at {$r['until']} UTC");
                break;
            case 'site.recover_files':
                try {
                    \ManageHost\Backup\BackupManager::fromConfig($this->db, $this->system)->recoverFiles($site, (int) $payload['from_server_id'], (bool) ($payload['public'] ?? false));
                } catch (\Throwable $e) {
                    if (str_contains($e->getMessage(), "doesn't hold backup key") && strtotime((string) $job['created_at'] . ' UTC') > time() - 900) {
                        throw new DeferJob(30, 'waiting for the account\'s backup key to reach this server');
                    }
                    throw $e;
                }
                break;
            case 'database.rewind':
                // Point-in-time recovery, on the server holding the database.
                $r = \ManageHost\Backup\PointInTime::fromConfig($this->db, $this->system)->restore((int) $payload['database_id'], (int) $payload['at']);
                $this->system->log("replayed {$r['transactions']} transaction(s) on top of backup #{$r['base']}");
                break;
            case 'job.unhold':
                // A console command held until its schema windows opened.
                $this->db->query("UPDATE jobs SET run_after = NULL WHERE id = ? AND status = 'queued'", [(int) $payload['job_id']]);
                break;
            case 'server.isolate':
                \ManageHost\Security\Isolation::apply($this->system, $this->db);
                break;
            case 'server.release':
                \ManageHost\Security\Isolation::release($this->system);
                break;
            case 'server.unlock':
                // Control: a released server's database account works again.
                $this->nodeAccess()->setLocked((int) $payload['server_id'], false);
                break;
            case 'database.decoy':
                (new \ManageHost\Security\Decoys($this->db))->apply((int) $payload['decoy_id'], (string) $payload['action'], $this->mysqlPdo());
                break;
            case 'database.delete':
                $this->databases()->delete((int) $payload['database_id']);
                \ManageHost\Data\Browser::dropAccounts($this->mysqlPdo(), (int) $payload['database_id']);
                break;
            case 'database.drop_copy':
                // A move: the copy left on this server once the database lives on another.
                $this->databases()->dropCopy((int) $payload['database_id'], $this->serverId);
                break;
            case 'database.export':
                // The Data tab: a .sql.gz or CSV made here and sent to the panel (Data\Exporter).
                (new \ManageHost\Data\Exporter($this->db, $this->mysqlPdo(true), $this->system, $this->serverId, $this->control))
                    ->run((int) $payload['export_id'], isset($payload['token_sealed']) ? (string) $payload['token_sealed'] : null);
                break;
            default:
                throw new ProvisioningException("Unknown job type {$type}");
        }
    }

    /** @param list<string> $ips */
    private function firewallMysql(array $ips): void
    {
        if (!is_executable('/usr/sbin/ufw')) {
            return;
        }
        foreach ($ips as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                $this->system->run(['/usr/sbin/ufw', 'allow', 'proto', 'tcp', 'from', $ip, 'to', 'any', 'port', '3306', 'comment', 'managehost database cluster'], false);
            }
        }
    }

    private function scrubSecrets(int $id, string $type): void
    {
        $this->queue->scrub($id, ['password', 'reader_password', 'admin_password', 'hash', 'certificate', 'deploy_key', 'env', 'htpasswd', 'redis']);
    }

    // ------------------------------------------------------------ housekeeping

    /** Report this server's health and database state (also run by `mh heartbeat` every few seconds). */
    public function heartbeat(bool $force = false): void
    {
        if (!$force && time() - $this->lastHeartbeat < 60) {
            return;
        }
        $this->lastHeartbeat = time();
        $this->heartbeat ??= new Heartbeat($this->db, $this->mysqlAdmin(), $this->serverId, $this->control, $this->system);
        $this->heartbeat->beat();
    }

    private function nodeAccess(): \ManageHost\Nodes\NodeAccess
    {
        return new \ManageHost\Nodes\NodeAccess($this->mysqlPdo(), (string) Config::get('db.name', 'managehost'));
    }

    public function mysqlAdmin(): MysqlAdmin
    {
        return new MysqlAdmin(fn (): PDO => $this->mysqlPdo(true), $this->system);
    }

    private function mysqlPdo(bool $fresh = false): PDO
    {
        if ($this->mysql instanceof \Closure) {
            return ($this->mysql)();
        }
        if ($this->mysql === null || $fresh) {
            $socket = (string) Config::get('provisioner.mysql_socket', '/var/run/mysqld/mysqld.sock');
            $user = (string) Config::get('provisioner.mysql_user', 'root');
            $password = (string) Config::get('provisioner.mysql_password', '');
            $pdo = Database::connect('', 0, null, $user, $password, $socket)->pdo();
            if ($fresh) {
                return $pdo;
            }
            $this->mysql = $pdo;
        }
        return $this->mysql;
    }

    /** Periodic work: expire IP bans (control), metrics and patch schedules. */
    private function maintenance(): void
    {
        if (time() - $this->lastMaintenance < 60) {
            return;
        }
        $this->lastMaintenance = time();
        // On the control server two workers run (control and node scope): each chore runs in one of them only.
        if ($this->scope !== 'control') {
            try {
                (new Metrics($this->db, $this->system))->collect($this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "metrics: {$e->getMessage()}\n");
            }
            try {
                // Schema windows whose time is up: the app's user works with rows only again.
                $closed = $this->databases()->closeExpired($this->serverId);
                if ($closed > 0) {
                    fwrite(STDOUT, "closed {$closed} schema window(s)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "schema windows: {$e->getMessage()}\n");
            }
            try {
                NetworkBind::maintain($this->db, $this->system, $this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "network storage: {$e->getMessage()}\n");
            }
            if ((int) gmdate('i') === 17) {
                try {
                    \ManageHost\Reports\Capacity::databaseSizes($this->db, fn (): \PDO => $this->mysqlPdo(), $this->serverId);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "database sizes: {$e->getMessage()}\n");
                }
            }
            if ((int) gmdate('i') === ($this->serverId * 7 + 31) % 60) {
                // Hourly: each site's disk use, and its disk limit where quotas are on (SiteUsage).
                try {
                    (new SiteUsage($this->db, $this->system))->collect($this->serverId);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "site usage: {$e->getMessage()}\n");
                }
                try {
                    // Site mail goes through GhostParse (SiteMail); on shared hosts sites can't reach port 25.
                    SiteMail::ensureWrapper($this->system, dirname(__DIR__, 2));
                    if ((bool) $this->db->scalar('SELECT shared_host = 1 AND user_id IS NULL FROM servers WHERE id = ?', [$this->serverId])) {
                        SiteMail::applySmtpBlock($this->system);
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "site mail: {$e->getMessage()}\n");
                }
                try {
                    $this->databases()->applyLimits($this->serverId);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "database limits: {$e->getMessage()}\n");
                }
            }
            if ((int) gmdate('i') === ($this->serverId * 7) % 60) {
                // Each server at its own minute of the hour: is the live code still what was deployed?
                $drift = new \ManageHost\Security\CodeDrift($this->db);
                foreach ($this->db->all("SELECT s.id, s.system_user FROM sites s JOIN site_placements p ON p.site_id = s.id WHERE p.server_id = ? AND s.deploy_repo IS NOT NULL AND s.deploy_repo <> ''", [$this->serverId]) as $s) {
                    try {
                        $drift->check($s, $this->serverId, Paths::siteHome((string) $s['system_user']));
                    } catch (\Throwable $e) {
                        fwrite(STDERR, "code drift ({$s['id']}): {$e->getMessage()}\n");
                    }
                }
            }
            try {
                (new \ManageHost\Security\Packages($this->db, $this->system))->collect($this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "packages: {$e->getMessage()}\n");
            }
            try {
                (new AppHealth($this->db, $this->system, fn (): \PDO => $this->mysqlPdo()))->collect($this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "app health: {$e->getMessage()}\n");
            }
            if (\ManageHost\Security\DataWatch::enabled()) {
                try {
                    // Rows each site's database user read this minute, against its normal (DataWatch).
                    $statePath = rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/data-watch-db.json';
                    $watchState = json_decode((string) @file_get_contents($statePath), true) ?: [];
                    $n = (new \ManageHost\Security\DataWatch($this->db))->checkDatabase($this->serverId, $this->mysqlPdo(), $watchState);
                    file_put_contents($statePath, json_encode($watchState));
                    if ($n > 0) {
                        fwrite(STDOUT, "data watch: {$n} bulk read(s) reported\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "data watch: {$e->getMessage()}\n");
                }
            }
            try {
                (new \ManageHost\Apm\SlowQueries($this->db))->collect($this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "slow queries: {$e->getMessage()}\n");
            }
            try {
                (new WafEvents($this->db))->collect($this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "waf events: {$e->getMessage()}\n");
            }
            try {
                $kept = (new \ManageHost\Apm\Tracing($this->db))->collect($this->serverId);
                if ($kept > 0) {
                    fwrite(STDOUT, "traces: kept {$kept}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "traces: {$e->getMessage()}\n");
            }
            try {
                (new CspReports($this->db))->collect($this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "csp reports: {$e->getMessage()}\n");
            }
            try {
                $egress = new Egress($this->db, $this->system);
                $did = $egress->apply($this->serverId);
                if ($did !== '') {
                    fwrite(STDOUT, "egress: {$did}\n");
                }
                $egress->collect($this->serverId);
            } catch (\Throwable $e) {
                fwrite(STDERR, "egress: {$e->getMessage()}\n");
            }
            if ((int) gmdate('i') === 17) {
                try {
                    foreach (NodeProvisioner::pruneArchives() as $line) {
                        fwrite(STDOUT, "deleted-site archives: {$line}\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "deleted-site archives: {$e->getMessage()}\n");
                }
            }
            if (ProbeMonitor::enabled()) {
                try {
                    (new ProbeMonitor($this->db, $this->system))->collect($this->serverId);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "probe monitor: {$e->getMessage()}\n");
                }
            }
        }
        if (!$this->control || $this->scope === 'node') {
            return;
        }
        try {
            // Sites on a server that has failed move to a spare (Recovery).
            $started = (new Recovery($this->db, $this->queue, $this->system))->scan();
            if ($started > 0) {
                fwrite(STDOUT, "recovery: started for {$started} site(s) on a failed server\n");
            }
        } catch (\Throwable $e) {
            fwrite(STDERR, "recovery: {$e->getMessage()}\n");
        }
        try {
            // Zones moving between Cloudflare and Katapult DNS: copied again, finished once the registrar points at the new one.
            if ($this->db->scalar('SELECT 1 FROM zones WHERE dns_target IS NOT NULL LIMIT 1')) {
                foreach ((new \ManageHost\Dns\DnsMove($this->db, $this->queue, $this->cf(), $this->system))->tick() as $line) {
                    fwrite(STDOUT, "dns: {$line}\n");
                }
            }
        } catch (\Throwable $e) {
            fwrite(STDERR, "dns: {$e->getMessage()}\n");
        }
        try {
            // The WILDYE edge: reports into the security tables, bans, servers' trust, certificate renewals.
            $edgeFirewall = Config::get('cloudflare.api_token') ? new \ManageHost\Security\Firewall($this->db, $this->cf()) : null;
            foreach ((new \ManageHost\Edge\EdgeTick($this->db, $this->queue, $this->system))->run($edgeFirewall) as $line) {
                fwrite(STDOUT, "edge: {$line}\n");
            }
            // Rules learned from what the edges and Cloudflare stopped (hourly).
            if ((int) gmdate('i') === 17 && $this->db->scalar("SELECT 1 FROM edge_nodes WHERE status <> 'retired' LIMIT 1")) {
                foreach ((new \ManageHost\Edge\EdgeLearn($this->db))->run() as $line) {
                    fwrite(STDOUT, "edge: {$line}\n");
                }
            }
            // Sites moving onto the edge one at a time: checked through each edge server, rolled back if failing.
            if ($this->db->scalar("SELECT 1 FROM edge_rollouts WHERE status IN ('queued','switching','monitoring') LIMIT 1")) {
                foreach ((new \ManageHost\Edge\EdgeRollout($this->db, $this->queue, $this->system))->tick() as $line) {
                    fwrite(STDOUT, "edge roll-out: {$line}\n");
                }
            }
        } catch (\Throwable $e) {
            fwrite(STDERR, "edge: {$e->getMessage()}\n");
        }
        try {
            if (Config::get('cloudflare.api_token')) {
                $firewall = new \ManageHost\Security\Firewall($this->db, $this->cf());
                $expired = $firewall->expire();
                if ($expired > 0) {
                    fwrite(STDOUT, "expired {$expired} IP ban(s)\n");
                }
                foreach ((new \ManageHost\Services\WafService($this->db, $this->queue))->autoban($firewall) as $ip) {
                    fwrite(STDOUT, "WAF: banned {$ip} at Cloudflare\n");
                }
                if (ProbeMonitor::enabled()) {
                    foreach ((new ProbeMonitor($this->db))->enforce($firewall) as $ip) {
                        fwrite(STDOUT, "probe monitor: banned {$ip} at Cloudflare\n");
                    }
                }
                try {
                    // What Cloudflare's edge blocked and challenged, a bucket every 15 minutes.
                    $edge = new \ManageHost\Security\EdgeAnalytics($this->db, $this->cf());
                    foreach ($edge->collect() as $line) {
                        fwrite(STDOUT, "edge analytics: {$line}\n");
                    }
                    foreach ($edge->enforce($firewall) as $line) {
                        fwrite(STDOUT, "edge analytics: banned {$line}\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "edge analytics: {$e->getMessage()}\n");
                }
                if (\ManageHost\Security\CloudflareWatch::enabled()) {
                    try {
                        // The Cloudflare account: changes made outside the panel (every 5 minutes),
                        // and zones whose settings or DNS drifted from what the panel set (hourly).
                        $watch = new \ManageHost\Security\CloudflareWatch($this->db, $this->cf());
                        if ((int) gmdate('i') % 5 === 2 && ($n = $watch->audit()) > 0) {
                            fwrite(STDOUT, "cloudflare watch: {$n} change(s) made outside the panel\n");
                        }
                        if ((int) gmdate('i') === 41) {
                            $watch->drift();
                        }
                        if ((int) gmdate('i') === 43 && ($n = (new \ManageHost\Security\SecurityManager($this->db, $this->cf()))->syncAppNeeds()) > 0) {
                            fwrite(STDOUT, "cloudflare: {$n} zone(s) synced for their applications' webhooks\n");
                        }
                    } catch (\Throwable $e) {
                        fwrite(STDERR, "cloudflare watch: {$e->getMessage()}\n");
                    }
                }
                if ((int) gmdate('i') % 2 === 1 && $this->db->scalar('SELECT 1 FROM site_hostnames LIMIT 1')) {
                    try {
                        // Extra domains (and Desk cloud organisations' own): waiting ones until they're live, live ones daily.
                        $n = (new \ManageHost\Services\ExtraDomains($this->db, $this->cf(), $this->queue))->checkDue();
                        if ($n > 0) {
                            fwrite(STDOUT, "extra domains: {$n} checked\n");
                        }
                    } catch (\Throwable $e) {
                        fwrite(STDERR, "extra domains: {$e->getMessage()}\n");
                    }
                }
                if (\ManageHost\Security\DomainWatch::enabled()) {
                    try {
                        // Domain registrations (expiry, nameservers, registrar) daily, a few an hour;
                        // certificates issued for them (Certificate Transparency) every six hours.
                        $domains = new \ManageHost\Security\DomainWatch($this->db);
                        if ((int) gmdate('i') === 23) {
                            $domains->sync();
                            $domains->checkRegistrations();
                        }
                        if ((int) gmdate('i') === 53 && ($n = $domains->checkCertificates()) > 0) {
                            fwrite(STDOUT, "domain watch: {$n} certificate(s) issued outside Cloudflare\n");
                        }
                    } catch (\Throwable $e) {
                        fwrite(STDERR, "domain watch: {$e->getMessage()}\n");
                    }
                }
                try {
                    // The same addresses seen across many sites and servers.
                    foreach ((new \ManageHost\Security\Correlator($this->db))->run($firewall) as $line) {
                        fwrite(STDOUT, "correlation: banned {$line}\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "correlation: {$e->getMessage()}\n");
                }
                try {
                    foreach ((new \ManageHost\Security\AttackMode($this->db, $this->cf()))->run() as $line) {
                        fwrite(STDOUT, "attack mode: {$line}\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "attack mode: {$e->getMessage()}\n");
                }
            }
            try {
                // A GhostParse install whose email server never finished it (replaced mid-install).
                (new \ManageHost\Email\EmailServers($this->db, $this->queue))->expireStale(time());
            } catch (\Throwable $e) {
                fwrite(STDERR, "email servers: {$e->getMessage()}\n");
            }
            if (\ManageHost\Backup\BackupTargets::allowed()) {
                try {
                    // Customers' own backup storage saved without a fresh secret: check it (needs the vault key).
                    (new \ManageHost\Backup\BackupTargets($this->db))->checkPending();
                } catch (\Throwable $e) {
                    fwrite(STDERR, "backup storage: {$e->getMessage()}\n");
                }
            }
            if (\ManageHost\Security\SshAllowlist::enabled()) {
                try {
                    // Customers' SSH addresses onto the Katapult list (and off it); a full check hourly.
                    foreach ((new \ManageHost\Security\SshAllowlist($this->db))->sync((int) gmdate('i') === 29) as $line) {
                        fwrite(STDOUT, "ssh allowlist: {$line}\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "ssh allowlist: {$e->getMessage()}\n");
                }
            }
            try {
                // Keys only since v0.75.0: passwords set before then are taken off the servers.
                if (($n = (new \ManageHost\Services\AccessService($this->db, $this->queue))->clearOldPasswords()) > 0) {
                    fwrite(STDOUT, "ssh: cleared {$n} old site password(s)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "ssh passwords: {$e->getMessage()}\n");
            }
            if (\ManageHost\Security\LogReview::enabled()) {
                try {
                    // The daily log review: read what arrived (the backup broker does too, before
                    // archiving), and once a day review the day before and email it.
                    $review = new \ManageHost\Security\LogReview($this->db);
                    $review->tally(null, 10);
                    if ((int) gmdate('i') % 10 === 7 && ($id = $review->run()) !== null) {
                        fwrite(STDOUT, "log review: reviewed the day before (#{$id})\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "log review: {$e->getMessage()}\n");
                }
            }
            try {
                // Isolated servers: their control database account is locked once they've had time to cut themselves off.
                $locked = (new \ManageHost\Security\Containment($this->db, $this->queue, $this->nodeAccess()))->lockIsolated();
                if ($locked > 0) {
                    fwrite(STDOUT, "containment: locked {$locked} isolated server account(s)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "containment: {$e->getMessage()}\n");
            }
            (new Patching($this->db, $this->queue, $this->system))->schedule();
            try {
                $due = (new \ManageHost\Security\CheckoutMonitor($this->db, $this->queue))->queueDue();
                if ($due > 0) {
                    fwrite(STDOUT, "checkout monitoring: checking {$due} page(s)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "checkout monitoring: {$e->getMessage()}\n");
            }
            try {
                if (($scan = \ManageHost\Security\VulnScan::startIfDue($this->db, $this->queue)) !== null) {
                    fwrite(STDOUT, "vulnerability scan #{$scan} started (scheduled)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "vulnerability scan: {$e->getMessage()}\n");
            }
            try {
                // The threat map's country database: DB-IP publishes a new one each month.
                if (($month = \ManageHost\Security\GeoIp::updateIfDue()) !== null) {
                    fwrite(STDOUT, "country database: now {$month}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "country database: {$e->getMessage()}\n");
            }
            try {
                // Networks (AS numbers, monthly) and Tor exits (every six hours), for the WILDYE firewall.
                if (($asn = \ManageHost\Security\AsnDb::updateIfDue()) !== null) {
                    fwrite(STDOUT, "network database: now {$asn}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "network database: {$e->getMessage()}\n");
            }
            try {
                if (($tor = \ManageHost\Security\TorExits::updateIfDue()) !== null) {
                    fwrite(STDOUT, "Tor exits: {$tor}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "Tor exits: {$e->getMessage()}\n");
            }
            try {
                // The copies the edges download (/edge/v1/data/*) are made here, as root: the
                // panel's web pool serves them but can't write in the data directory.
                \ManageHost\Edge\EdgeData::sums();
            } catch (\Throwable $e) {
                fwrite(STDERR, "edge data copies: {$e->getMessage()}\n");
            }
            try {
                if (($scan = \ManageHost\Security\CisScan::startIfDue($this->db, $this->queue)) !== null) {
                    fwrite(STDOUT, "CIS benchmark scan #{$scan} started (scheduled)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "CIS benchmark scan: {$e->getMessage()}\n");
            }
            try {
                // Each server gets the backup keys of the accounts it hosts, and loses the rest.
                $keys = (new \ManageHost\Backup\BackupKeys($this->db))->sync();
                if ($keys['added'] || $keys['removed']) {
                    fwrite(STDOUT, "backup keys: sent {$keys['added']}, withdrew {$keys['removed']}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "backup keys: {$e->getMessage()}\n");
            }
            try {
                // Decoy credentials for every site, and what happens when one is used.
                if (\ManageHost\Security\Canaries::enabled()) {
                    (new \ManageHost\Security\Canaries($this->db))->ensure();
                }
                $acted = (new \ManageHost\Security\SecurityEvents($this->db))->enforce(
                    Config::get('cloudflare.api_token') ? new \ManageHost\Security\Firewall($this->db, $this->cf()) : null,
                    null,
                    new \ManageHost\Security\Containment($this->db, $this->queue),
                );
                if ($acted > 0) {
                    fwrite(STDOUT, "security events: acted on {$acted}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "security events: {$e->getMessage()}\n");
            }
            try {
                $gone = (new \ManageHost\Backup\BackupDownloads($this->db))->expire();
                if ($gone > 0) {
                    fwrite(STDOUT, "backup downloads: removed {$gone} expired file(s)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "backup downloads: {$e->getMessage()}\n");
            }
            try {
                $gone = (new \ManageHost\Backup\RestoreTests($this->db, $this->queue))->expire();
                if ($gone > 0) {
                    fwrite(STDOUT, "restore tests: removed {$gone} expired copy(ies)\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "restore tests: {$e->getMessage()}\n");
            }
            \ManageHost\Services\ImportService::prune($this->db);
            try {
                \ManageHost\Data\Requests::prune($this->db);
                (new \ManageHost\Data\Exports($this->db))->expire();
            } catch (\Throwable $e) {
                fwrite(STDERR, "data tab: {$e->getMessage()}\n");
            }
            if ((int) gmdate('i') % 10 === 3) {
                try {
                    $queued = \ManageHost\Services\WordPressService::scheduleChecks($this->db, $this->queue);
                    if ($queued > 0) {
                        fwrite(STDOUT, "WordPress: checking the files of {$queued} site(s)\n");
                    }
                } catch (\Throwable $e) {
                    fwrite(STDERR, "wordpress checks: {$e->getMessage()}\n");
                }
            }
            try {
                // Monthly reports: each site's day rolled up (the first run reaches back a month), and on the 1st, last month's reports.
                if ((int) gmdate('i') === 17) {
                    $empty = !$this->db->scalar('SELECT 1 FROM site_daily LIMIT 1');
                    \ManageHost\Reports\ValueReport::rollup($this->db, null, $empty ? 31 : 3);
                }
                foreach ((new \ManageHost\Reports\ValueReport($this->db))->monthly() as $line) {
                    fwrite(STDOUT, "reports: {$line}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "reports: {$e->getMessage()}\n");
            }
            try {
                // What the servers found in their sites' error logs, into issues (before alerts look at them).
                (new \ManageHost\Apm\Errors($this->db))->fold(time());
            } catch (\Throwable $e) {
                fwrite(STDERR, "errors: {$e->getMessage()}\n");
            }
            if ((int) gmdate('i') === 19) {
                try {
                    (new \ManageHost\Reports\Capacity($this->db))->rollup(time());
                } catch (\Throwable $e) {
                    fwrite(STDERR, "capacity: {$e->getMessage()}\n");
                }
            }
            if ((int) gmdate('i') % 5 === 2 && \ManageHost\Security\PackageAudit::enabled()) {
                try {
                    // New package versions from deploys (and a share of the daily recheck) against advisories.
                    (new \ManageHost\Security\PackageAudit($this->db))->run(time(), 300);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "package audit: {$e->getMessage()}\n");
                }
            }
            try {
                // Releases that went live in the last few minutes: roll back any that made things clearly worse.
                foreach ((new \ManageHost\Apm\DeployGuard($this->db, $this->queue))->check(time()) as $line) {
                    fwrite(STDOUT, "deploy guard: {$line}\n");
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "deploy guard: {$e->getMessage()}\n");
            }
            try {
                \ManageHost\Billing\Billing::maintain($this->db);
            } catch (\Throwable $e) {
                fwrite(STDERR, "billing: {$e->getMessage()}\n");
            }
            try {
                // Hosted Desk: states (payments behind, paid, cancelled) that haven't reached desk-cloud yet.
                \ManageHost\Desk\HostedDesk::maintain($this->db);
            } catch (\Throwable $e) {
                fwrite(STDERR, "hosted desk: {$e->getMessage()}\n");
            }
            try {
                // Cards blocked here, waiting to reach GhostParse (sent straight away when it answers).
                \ManageHost\Billing\CardBlocklist::fromConfig($this->db)->sync();
            } catch (\Throwable $e) {
                fwrite(STDERR, "card blocklist: {$e->getMessage()}\n");
            }
            \ManageHost\Alerts\Alerts::workerAlive();
            try {
                (new \ManageHost\Alerts\Alerts($this->db))->run();
            } catch (\Throwable $e) {
                fwrite(STDERR, "alerts: {$e->getMessage()}\n");
            }
            try {
                // Retired edges' agents lose their database access and their way through the firewall.
                foreach ($this->db->all("SELECT id, public_ipv4, public_ipv6 FROM servers WHERE kind = 'edge' AND status = 'retired' AND provider_state = 'revoking'") as $gone) {
                    $this->nodeAccess()->revoke((int) $gone['id']);
                    foreach (array_filter([(string) $gone['public_ipv4'], (string) $gone['public_ipv6']]) as $ip) {
                        $this->system->run(['/usr/sbin/ufw', 'delete', 'allow', 'proto', 'tcp', 'from', $ip, 'to', 'any', 'port', (string) (int) Config::get('cluster.db_port', 3306)], false);
                    }
                    $this->db->update('servers', ['provider_state' => null, 'provider_message' => 'Edge retired: database access removed'], 'id = ?', [$gone['id']]);
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "retired edges: {$e->getMessage()}\n");
            }
            try {
                // Administrators' Linux logins: servers that don't have the current set (or just joined) get it.
                (new \ManageHost\Security\ServerLogins($this->db))->sync($this->queue);
            } catch (\Throwable $e) {
                fwrite(STDERR, "server logins: {$e->getMessage()}\n");
            }
            try {
                // Email the panel's web process queued (it can't read the GhostParse key).
                \ManageHost\Mail\Outbox::flush($this->db);
            } catch (\Throwable $e) {
                fwrite(STDERR, "mail outbox: {$e->getMessage()}\n");
            }
            try {
                // Emails to people about their own account (new sign-ins, security changes, exports).
                (new \ManageHost\Security\AccountNotices($this->db))->send();
            } catch (\Throwable $e) {
                fwrite(STDERR, "account notices: {$e->getMessage()}\n");
            }
            if (\ManageHost\Cloud\CloudNodes::enabled()) {
                foreach ($this->cloud()->reapIdle() as $id) {
                    fwrite(STDOUT, "cloud server #{$id} has been empty for a while: removing it\n");
                }
                // Shared hosting grows by itself: one more host when room for new sites runs low.
                if ((int) gmdate('i') % 5 === 0) {
                    try {
                        $cloud = $this->cloud();
                        $grew = (new \ManageHost\Services\SharedHosting($this->db))->grow(static function (string $reason, ?string &$why) use ($cloud): ?int {
                            return $cloud->request(null, $reason, $why, $how, true);
                        });
                        if ($grew['action'] === 'building') {
                            fwrite(STDOUT, "shared hosting: building host server #{$grew['server']}\n");
                        }
                    } catch (\Throwable $e) {
                        fwrite(STDERR, "shared hosting: {$e->getMessage()}\n");
                    }
                }
            }
            // Hourly: local database endpoints match where every site's databases are (catches sites that
            // were already on several servers, and anything a failed job left behind). Changes only.
            if ((int) gmdate('i') === 13) {
                try {
                    (new DbClusters($this->db, $this->queue, $this->system))->syncAccess(null, false);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "database endpoints: {$e->getMessage()}\n");
                }
            }
            if ((int) gmdate('i') === 7) {
                Metrics::prune($this->db);
                WafEvents::prune($this->db);
                WafLiveTest::prune($this->db);
                \ManageHost\Security\CheckoutMonitor::prune($this->db);
                \ManageHost\Security\EdgeAnalytics::prune($this->db);
                \ManageHost\Reports\ValueReport::prune($this->db);
                \ManageHost\Apm\Errors::prune($this->db);
                \ManageHost\Security\PackageAudit::prune($this->db);
                \ManageHost\Reports\Capacity::prune($this->db);
                AppHealth::prune($this->db);
                \ManageHost\Apm\Traces::prune($this->db);
                \ManageHost\Billing\CardBlocklist::prune($this->db);
                \ManageHost\Billing\Signup::prune($this->db);
                \ManageHost\Mail\Outbox::prune($this->db);
                ProbeMonitor::prune($this->db);
                Egress::prune($this->db);
                \ManageHost\Alerts\Alerts::prune($this->db);
                \ManageHost\Security\SecurityEvents::prune($this->db);
                \ManageHost\Security\DataWatch::prune($this->db);
                \ManageHost\Security\AccountNotices::prune($this->db);
                \ManageHost\Security\Firewall::pruneStrikes($this->db);
                if (!Config::get('backups.enabled', false)) {
                    // No bucket to archive logs to: they are kept here for the retention period.
                    (new \ManageHost\Security\LogArchive($this->db, null, null))->prune();
                }
                $this->db->query("UPDATE db_imports SET token_hash = NULL WHERE token_hash IS NOT NULL AND status IN ('done','failed','cancelled')");
            }
        } catch (\Throwable $e) {
            fwrite(STDERR, "maintenance: {$e->getMessage()}\n");
        }
    }

    // ------------------------------------------------------------ collaborators

    private function cf(): Client
    {
        return $this->cloudflare ??= Client::fromConfig();
    }

    private function controlPlane(): ControlProvisioner
    {
        $cf = $this->cf();
        return new ControlProvisioner($this->db, $cf, $this->system, $this->queue, new OriginCertificates($cf, $this->system));
    }

    /**
     * A cloud server just started again: run the refresh script the control
     * server sent (sealed to this server's key) in its own systemd unit, since
     * the update it runs restarts this worker.
     */
    private function refreshSelf(string $sealed): void
    {
        $script = \ManageHost\Nodes\Sealer::fromNode($sealed);
        if (!str_starts_with($script, "#!/bin/bash\n")) {
            throw new ProvisioningException('Not a refresh script');
        }
        $path = '/root/managehost-refresh.sh';
        $this->system->writeFile($path, $script, 0700, 'root', 'root');
        $this->system->run(['systemd-run', '--unit=managehost-refresh-' . time(), '--collect', '--no-block', '/bin/bash', $path]);
        $this->system->log('refresh started (log: /var/log/managehost-refresh.log)');
    }

    private function cloud(): \ManageHost\Cloud\CloudNodes
    {
        return new \ManageHost\Cloud\CloudNodes($this->db, $this->queue, $this->system, $this->mysqlPdo());
    }

    private function node(): NodeProvisioner
    {
        return new NodeProvisioner($this->db, $this->system);
    }

    private function deployer(): Deployer
    {
        return new Deployer($this->db, $this->queue, $this->system);
    }

    private function releases(): Releases
    {
        return new Releases($this->db, $this->system, $this->node());
    }

    private function databases(): DatabaseProvisioner
    {
        return new DatabaseProvisioner($this->db, $this->mysqlPdo(), $this->system);
    }
}
