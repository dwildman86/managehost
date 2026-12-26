<?php
declare(strict_types=1);

namespace ManageHost\Cloud;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\NodeManager;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\DeferJob;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;
use PDO;

/**
 * Pool servers created and removed automatically at Katapult.
 *
 * Lifecycle (control job `cloud.provision`, re-run every 30 s until done):
 *
 *   creating   a servers row exists; the VM is built from the configured
 *              package (4 GB by default) and Ubuntu 24.04, with a cloud-init
 *              script holding a single-use enrolment token.
 *   building   waiting for Katapult; then the VM's addresses are recorded,
 *              the node's database user is created (password derived from
 *              the token, so nothing secret is ever served), the control
 *              firewall is opened to it, and its install package is prepared.
 *   enrolling  the VM downloads the package and join bundle from the panel,
 *              installs itself as a node, and registers its public key.
 *              Every enrolment request must carry the token and come from
 *              the VM's own address; the token is spent once the key is in.
 *   ready      it has reported in: it joins the autoscaling pool.
 *
 * `cloud.destroy` removes a server that serves nothing (retire, close the
 * firewall, delete the VM). The control plane asks for a server when a busy
 * site finds no room in the pool, and removes servers left empty for
 * katapult.idle_minutes, within katapult.min_nodes / max_nodes.
 */
final class CloudNodes
{
    /** States that hold a VM at Katapult (stopped ones too: they keep their disk and addresses). */
    private const LIVE = ['creating', 'building', 'enrolling', 'ready', 'stopping', 'stopped', 'starting', 'refreshing'];
    /** States in which a server is on its way into the pool. */
    private const COMING = ['creating', 'building', 'enrolling', 'starting', 'refreshing'];

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
        private readonly ?PDO $admin = null,
        private ?KatapultClient $client = null,
    ) {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('katapult.enabled', false)
            && (string) Config::get('katapult.organization', '') !== ''
            && (string) Config::get('katapult.data_center', '') !== '';
    }

    /** Servers this provider currently holds (being created, or in service). */
    public function liveCount(): int
    {
        return (int) $this->db->scalar("SELECT COUNT(*) FROM servers WHERE provider = 'katapult' AND provider_state IN ('" . implode("','", self::LIVE) . "')");
    }

    /**
     * Ask for one more pool server: start a stopped one if there is one,
     * otherwise build a new one. Returns its server id, or null when one is
     * already on its way or the limit is reached (the reason is in $why).
     * $how says which: 'started' or 'built'.
     */
    public function request(?int $actor, string $reason, ?string &$why = null, ?string &$how = null, bool $host = false): ?int
    {
        if (!self::enabled()) {
            $why = 'Katapult is not configured';
            return null;
        }
        if ($this->db->scalar("SELECT 1 FROM servers WHERE provider = 'katapult' AND provider_state IN ('" . implode("','", self::COMING) . "') LIMIT 1")) {
            $why = 'another pool server is already on its way';
            return null;
        }
        $stopped = $this->db->scalar("SELECT id FROM servers WHERE provider = 'katapult' AND provider_state = 'stopped' ORDER BY provider_stopped_at DESC, id DESC LIMIT 1");
        if ($stopped) {
            // A shared host can be a stopped pool server brought back: it then keeps the sites it's given.
            $this->db->update('servers', ($host ? ['shared_host' => 1] : []) + ['provider_state' => 'starting', 'provider_message' => mb_substr("Starting again: {$reason}", 0, 255), 'enrol_expires_at' => null], 'id = ?', [$stopped]);
            $this->jobs->dispatch('cloud.provision', ['server_id' => (int) $stopped], $actor);
            $how = 'started';
            return (int) $stopped;
        }
        $how = 'built';
        $max = max(0, (int) Config::get('katapult.max_nodes', 4));
        if ($this->liveCount() >= $max) {
            $why = "the limit of {$max} cloud servers is reached";
            return null;
        }
        // Shared hosts leave a few servers for autoscaling to use in a rush.
        $keep = max(0, (int) Config::get('hosting.keep_for_bursts', 2));
        if ($host && $this->liveCount() >= $max - $keep) {
            $why = "the limit of {$max} cloud servers is nearly reached ({$keep} kept free for busy sites)";
            return null;
        }
        $id = (int) $this->db->insert('servers', [
            'name' => 'cloud-pending-' . bin2hex(random_bytes(4)),
            'role' => 'node',
            'provider' => 'katapult',
            'shared_host' => $host ? 1 : 0,
            'provider_state' => 'creating',
            'provider_message' => mb_substr($reason, 0, 255),
            'provider_created_at' => gmdate('Y-m-d H:i:s'),
            'status' => 'pending',
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $prefix = strtolower((string) Config::get($host ? 'katapult.host_prefix' : 'katapult.name_prefix', $host ? 'host' : 'pool'));
        $this->db->update('servers', ['name' => (preg_match('/^[a-z][a-z0-9-]{0,40}$/', $prefix) ? $prefix : ($host ? 'host' : 'pool')) . '-' . $id], 'id = ?', [$id]);
        $this->jobs->dispatch('cloud.provision', ['server_id' => $id], $actor);
        return $id;
    }

    /** One step of `cloud.provision`. Throws DeferJob to be called again. */
    public function step(int $serverId, ?int $now = null): void
    {
        $now ??= time();
        $s = $this->server($serverId);
        try {
            match ($s['provider_state']) {
                'creating' => $this->create($s, $now),
                'building' => $this->waitForBuild($s, $now),
                'enrolling' => $this->waitForEnrolment($s, $now),
                'starting' => $this->waitForStart($s, $now),
                'refreshing' => $this->waitForRefresh($s, $now),
                default => null, // ready, stopped, failed, destroyed: nothing to do
            };
        } catch (DeferJob $e) {
            throw $e;
        } catch (\Throwable $e) {
            if ($e instanceof KatapultException && in_array($e->status, [0, 429, 500, 502, 503, 504], true)) {
                throw new DeferJob(60, 'Katapult is unavailable, trying again: ' . $e->getMessage());
            }
            $this->fail($serverId, $e->getMessage());
            throw $e;
        }
    }

    /** @param array<string, mixed> $s */
    private function create(array $s, int $now): void
    {
        $org = (string) Config::get('katapult.organization');
        $api = $this->api();
        $token = bin2hex(random_bytes(24));
        $userData = self::bootstrapScript($s, $token);
        $res = $api->build($org, [
            'data_center' => ['permalink' => (string) Config::get('katapult.data_center')],
            'package' => $this->package($api, $org),
            'disk_template' => $this->diskTemplate($api, $org),
            'hostname' => (string) $s['name'],
            'cloud_init' => ['user_data' => $userData],
            'annotations' => [['key' => 'managehost', 'value' => (string) Config::get('app.panel_domain', '')], ['key' => 'managehost_server_id', 'value' => (string) $s['id']]],
        ]);
        $buildId = (string) ($res['virtual_machine_build']['id'] ?? $res['build']['id'] ?? '');
        if ($buildId === '') {
            throw new ProvisioningException('Katapult accepted the build but returned no build id');
        }
        $this->db->update('servers', [
            'provider_build_id' => $buildId,
            'provider_state' => 'building',
            'provider_message' => 'Katapult is building the server',
            'hostname' => (string) ($res['hostname'] ?? $s['name']),
            'enrol_token_hash' => hash('sha256', $token),
            'enrol_token_sealed' => Sealer::toVault($token),
            'enrol_expires_at' => gmdate('Y-m-d H:i:s', $now + 60 * max(15, (int) Config::get('katapult.enrol_timeout_minutes', 45))),
        ], 'id = ?', [$s['id']]);
        $this->system->log("Katapult build {$buildId} started for {$s['name']}");
        throw new DeferJob(30, 'waiting for Katapult to build the server');
    }

    /** @param array<string, mixed> $s */
    private function waitForBuild(array $s, int $now): void
    {
        $this->checkExpiry($s, $now);
        $api = $this->api();
        $build = $api->vmBuild((string) $s['provider_build_id']);
        $state = (string) ($build['state'] ?? '');
        if ($state === 'failed') {
            throw new ProvisioningException('Katapult could not build the server');
        }
        $vmId = (string) ($build['virtual_machine']['id'] ?? '');
        if ($state !== 'complete' || $vmId === '') {
            throw new DeferJob(30, "Katapult build is {$state}");
        }
        $this->db->update('servers', ['provider_vm_id' => $vmId], 'id = ?', [$s['id']]);
        [$ipv4, $ipv6, $private] = self::addresses((array) ($api->vm($vmId)['ip_addresses'] ?? []));
        if ($ipv4 === null) {
            throw new DeferJob(20, 'the server has no public IPv4 address yet');
        }
        if (!Config::get('katapult.private_network', false)) {
            $private = null; // reach the control database over the public address (TLS, firewalled to this server)
        }

        $volume = (string) Config::get('katapult.file_storage_volume', '');
        $mount = null;
        if ($volume !== '') {
            $v = $api->fileStorageVolume($volume);
            $assoc = array_map('strval', (array) ($v['associations'] ?? []));
            $api->setFileStorageAssociations($volume, (string) ($v['name'] ?? ''), [...$assoc, $vmId]);
            $mount = (string) ($v['nfs_location'] ?? '');
        }
        $this->allowAddress($api, $private ?: $ipv4, (string) $s['name']);
        foreach (self::securityGroups() as $group) {
            $g = $api->securityGroup($group);
            $api->setSecurityGroupAssociations($group, [...array_map('strval', (array) ($g['associations'] ?? [])), $vmId]);
        }

        $token = Sealer::fromVault((string) $s['enrol_token_sealed']);
        $bundle = (new NodeManager($this->db, $this->admin ?? throw new ProvisioningException('needs the MySQL administrator connection')))
            ->prepareEnrolment((int) $s['id'], $ipv4, $ipv6, $private, $token);
        $this->firewall('allow', $private ?: $ipv4, (int) $s['id']);
        $this->writePackage((int) $s['id'], $bundle, $mount);
        $this->db->update('servers', ['provider_state' => 'enrolling', 'provider_message' => "Built ({$ipv4}); installing ManageHost on it"], 'id = ?', [$s['id']]);
        $this->system->log("{$s['name']} built at {$ipv4}; waiting for it to enrol");
        throw new DeferJob(30, 'waiting for the server to install itself and enrol');
    }

    /** @param array<string, mixed> $s */
    private function waitForEnrolment(array $s, int $now): void
    {
        $fresh = $s['public_key'] !== null && $s['status'] === 'active' && $s['last_seen_at'] !== null
            && strtotime((string) $s['last_seen_at'] . ' UTC') > $now - 120;
        if (!$fresh) {
            $this->checkExpiry($s, $now);
            throw new DeferJob(30, $s['public_key'] === null ? 'waiting for the server to enrol' : 'enrolled; waiting for its first heartbeat');
        }
        $storage = (string) Config::get('katapult.file_storage_volume', '') !== '' ? (string) Config::get('katapult.storage_path', '/mnt/managehost-files') : null;
        $this->db->update('servers', [
            'provider_state' => 'ready',
            'provider_message' => (int) $s['shared_host'] === 1 ? 'Hosting shared sites' : 'In the autoscaling pool',
            'autoscale_pool' => Config::get('katapult.autoscale_pool', true) ? 1 : 0,
            'shared_storage_path' => $storage,
            'enrol_token_hash' => null, 'enrol_token_sealed' => null, 'enrol_expires_at' => null,
            'idle_since' => gmdate('Y-m-d H:i:s', $now),
        ], 'id = ?', [$s['id']]);
        $this->removePackage((int) $s['id']);
        $this->system->log("{$s['name']} is ready and in the pool");
    }

    /** @param array<string, mixed> $s */
    private function checkExpiry(array $s, int $now): void
    {
        if ($s['enrol_expires_at'] !== null && strtotime((string) $s['enrol_expires_at'] . ' UTC') < $now) {
            throw new ProvisioningException('The server did not finish setting itself up in time (see /var/log/managehost-bootstrap.log on it)');
        }
    }

    /** Record a failure; remove the half-made server unless told to keep it for inspection. */
    public function fail(int $serverId, string $message): void
    {
        $this->db->update('servers', ['provider_state' => 'failed', 'provider_message' => mb_substr($message, 0, 255), 'enrol_token_hash' => null, 'enrol_token_sealed' => null], 'id = ?', [$serverId]);
        $this->removePackage($serverId);
        if (Config::get('katapult.destroy_failed', true)) {
            $this->jobs->dispatch('cloud.destroy', ['server_id' => $serverId], null);
        }
    }

    /** Remove a cloud server that serves nothing: database access, firewall, VM. */
    public function destroy(int $serverId): void
    {
        $s = $this->server($serverId);
        if ($s['provider_state'] === 'destroyed') {
            return;
        }
        if ((int) $this->db->scalar("SELECT COUNT(*) FROM site_placements WHERE server_id = ?", [$serverId]) > 0) {
            throw new ProvisioningException("{$s['name']} still serves sites: remove them first");
        }
        if ($s['db_cluster_id'] !== null) {
            throw new ProvisioningException("{$s['name']} is in a database cluster");
        }
        $this->db->update('servers', ['provider_state' => 'destroying', 'autoscale_pool' => 0], 'id = ?', [$serverId]);
        (new NodeManager($this->db, $this->admin))->retire($serverId);
        if ($s['public_ipv4']) {
            $this->firewall('delete allow', (string) ($s['private_ip'] ?: $s['public_ipv4']), $serverId);
        }
        $this->removePackage($serverId);
        if ($s['provider_vm_id']) {
            $api = $this->api();
            $volume = (string) Config::get('katapult.file_storage_volume', '');
            if ($volume !== '') {
                try {
                    $v = $api->fileStorageVolume($volume);
                    $api->setFileStorageAssociations($volume, (string) ($v['name'] ?? ''), array_values(array_diff(array_map('strval', (array) ($v['associations'] ?? [])), [(string) $s['provider_vm_id']])));
                } catch (KatapultException $e) {
                    $this->system->log("could not remove the file storage association: {$e->getMessage()}");
                }
            }
            try {
                $this->removeAddress($api, (string) ($s['private_ip'] ?: $s['public_ipv4']));
            } catch (KatapultException $e) {
                $this->system->log("could not remove the server from the address lists: {$e->getMessage()}");
            }
            foreach (self::securityGroups() as $group) {
                try {
                    $g = $api->securityGroup($group);
                    $api->setSecurityGroupAssociations($group, array_values(array_diff(array_map('strval', (array) ($g['associations'] ?? [])), [(string) $s['provider_vm_id']])));
                } catch (KatapultException $e) {
                    $this->system->log("could not remove the server from security group {$group}: {$e->getMessage()}");
                }
            }
            try {
                $trash = $api->deleteVm((string) $s['provider_vm_id']);
                if ($trash !== null && Config::get('katapult.purge_trash', false)) {
                    $api->purgeTrash($trash);
                }
            } catch (KatapultException $e) {
                if (!in_array($e->errorCode, ['virtual_machine_not_found', 'object_in_trash'], true)) {
                    throw $e;
                }
            }
        } elseif ($s['provider_build_id'] && $s['provider_state'] !== 'failed') {
            throw new DeferJob(30, 'waiting for the build to finish before removing it');
        }
        $this->db->update('servers', ['provider_state' => 'destroyed', 'provider_message' => 'Removed at Katapult ' . gmdate('Y-m-d H:i')], 'id = ?', [$serverId]);
        $this->system->log("{$s['name']} removed at Katapult");
    }

    /**
     * `cloud.stop`: shut an empty server down at Katapult instead of deleting
     * it. Its sites are already gone (they leave on scale-in); its disk, its
     * addresses and its database access stay, so it comes back in minutes.
     */
    public function stop(int $serverId, ?int $now = null): void
    {
        $now ??= time();
        $s = $this->server($serverId);
        if ($s['provider_state'] === 'stopped') {
            return;
        }
        if ($s['provider_state'] !== 'stopping') {
            throw new ProvisioningException("{$s['name']} is {$s['provider_state']}, not being stopped");
        }
        if ((int) $this->db->scalar('SELECT COUNT(*) FROM site_placements WHERE server_id = ?', [$serverId]) > 0) {
            $this->db->update('servers', ['provider_state' => 'ready', 'provider_message' => 'Serves sites again: not stopped', 'autoscale_pool' => 1], 'id = ?', [$serverId]);
            return;
        }
        $api = $this->api();
        $vmId = (string) $s['provider_vm_id'];
        if ($s['provider_stopped_at'] === null) {
            $api->shutdownVm($vmId);
            $this->db->update('servers', ['provider_stopped_at' => gmdate('Y-m-d H:i:s', $now), 'provider_message' => 'Shutting down'], 'id = ?', [$serverId]);
            throw new DeferJob(20, 'waiting for the server to shut down');
        }
        $state = (string) ($api->vm($vmId)['state'] ?? '');
        if ($state === 'stopped') {
            $this->db->update('servers', [
                'provider_state' => 'stopped', 'status' => 'offline', 'autoscale_pool' => 0, 'idle_since' => null,
                'provider_stopped_at' => gmdate('Y-m-d H:i:s', $now),
                'provider_message' => 'Shut down while not needed; started again when a site needs room',
            ], 'id = ?', [$serverId]);
            $this->system->log("{$s['name']} shut down at Katapult");
            return;
        }
        if (strtotime((string) $s['provider_stopped_at'] . ' UTC') < $now - 300 && !in_array($state, ['stopping', 'shutting_down'], true) || strtotime((string) $s['provider_stopped_at'] . ' UTC') < $now - 600) {
            $api->stopVm($vmId); // the shutdown didn't finish: power it off
            $this->db->update('servers', ['provider_stopped_at' => gmdate('Y-m-d H:i:s', $now - 240), 'provider_message' => 'Shutdown took too long: powering off'], 'id = ?', [$serverId]);
        }
        throw new DeferJob(20, "waiting for the server to stop ({$state})");
    }

    /** Start a stopped server, check it kept its addresses, then send it its refresh. @param array<string, mixed> $s */
    private function waitForStart(array $s, int $now): void
    {
        $api = $this->api();
        $vmId = (string) $s['provider_vm_id'];
        $vm = $api->vm($vmId);
        $state = (string) ($vm['state'] ?? '');
        if ($s['enrol_expires_at'] === null) {
            if ($state === 'stopped') {
                $api->startVm($vmId);
            }
            $this->db->update('servers', ['enrol_expires_at' => gmdate('Y-m-d H:i:s', $now + 60 * max(15, (int) Config::get('katapult.enrol_timeout_minutes', 45))), 'provider_message' => 'Starting at Katapult'], 'id = ?', [$s['id']]);
            throw new DeferJob(20, 'waiting for the server to start');
        }
        $this->checkExpiry($s, $now);
        if ($state !== 'started') {
            throw new DeferJob(20, "waiting for the server to start ({$state})");
        }
        [$ipv4] = self::addresses((array) ($vm['ip_addresses'] ?? []));
        if ($ipv4 !== $s['public_ipv4']) {
            throw new ProvisioningException("{$s['name']} came back with a different address ({$ipv4}, was {$s['public_ipv4']})");
        }
        if (empty($s['public_key'])) {
            throw new ProvisioningException("{$s['name']} has no node key");
        }
        $token = bin2hex(random_bytes(24));
        $this->writePackage((int) $s['id'], '', null);
        $this->db->update('servers', [
            'provider_state' => 'refreshing', 'provider_refreshed_at' => null, 'provider_refresh_reboot' => 0,
            'enrol_token_hash' => hash('sha256', $token), 'enrol_token_sealed' => Sealer::toVault($token),
            'provider_message' => 'Started; installing updates, PHP versions and the current ManageHost',
        ], 'id = ?', [$s['id']]);
        // Queued for the server's own worker, which runs as soon as it has booted.
        $this->jobs->dispatch('server.refresh', ['script_sealed' => Sealer::seal(self::refreshScript($s, $token), (string) $s['public_key'])], null, null, null, (int) $s['id']);
        $this->system->log("{$s['name']} started at Katapult; refresh sent");
        throw new DeferJob(30, 'waiting for the server to refresh itself');
    }

    /**
     * Back in the pool once it has reported its refresh, is running this
     * version of ManageHost and has heartbeated since (after its reboot, if
     * the updates needed one). @param array<string, mixed> $s
     */
    private function waitForRefresh(array $s, int $now): void
    {
        $this->checkExpiry($s, $now);
        if ($s['provider_refreshed_at'] === null) {
            throw new DeferJob(30, 'waiting for the server to finish updating');
        }
        $done = strtotime((string) $s['provider_refreshed_at'] . ' UTC');
        $seen = $s['last_seen_at'] !== null ? strtotime((string) $s['last_seen_at'] . ' UTC') : 0;
        $booted = $s['booted_at'] !== null ? strtotime((string) $s['booted_at'] . ' UTC') : 0;
        if ($s['status'] !== 'active' || $seen <= $done || $seen < $now - 120) {
            throw new DeferJob(20, 'waiting for its heartbeat');
        }
        if ((int) $s['provider_refresh_reboot'] === 1 && $booted <= $done) {
            throw new DeferJob(20, 'waiting for it to come back from its reboot');
        }
        if ((string) $s['agent_version'] !== MH_VERSION) {
            throw new ProvisioningException("{$s['name']} runs ManageHost {$s['agent_version']} after its refresh, not " . MH_VERSION . ' (see /var/log/managehost-refresh.log on it)');
        }
        $this->db->update('servers', [
            'provider_state' => 'ready', 'autoscale_pool' => Config::get('katapult.autoscale_pool', true) ? 1 : 0,
            'enrol_token_hash' => null, 'enrol_token_sealed' => null, 'enrol_expires_at' => null,
            'provider_stopped_at' => null, 'idle_since' => gmdate('Y-m-d H:i:s', $now),
            'provider_message' => 'Back in the pool: updated, patched, ManageHost ' . MH_VERSION,
        ], 'id = ?', [$s['id']]);
        $this->removePackage((int) $s['id']);
        $this->system->log("{$s['name']} is refreshed and back in the pool");
    }

    /**
     * What a restarted server runs (as root, in its own systemd unit): OS
     * updates, any PHP version the platform has added since, the control
     * server's current ManageHost (re-applying all managed config), config
     * checks, then it reports back with its one-time token and reboots if
     * the updates need it. Logged to /var/log/managehost-refresh.log.
     * @param array<string, mixed> $s
     */
    public static function refreshScript(array $s, string $token): string
    {
        $panel = (string) Config::get('app.panel_domain', '');
        if ($panel === '') {
            throw new ProvisioningException('app.panel_domain is not set');
        }
        $base = (string) Config::get('katapult.enrol_base', "https://{$panel}") . "/enrol/{$s['id']}/{$token}";
        $versions = array_values(array_filter(array_map('strval', (array) Config::get('php.versions', ['8.4'])), static fn ($v) => preg_match('/^\d\.\d$/', $v) === 1));
        $php = implode(' ', $versions);
        $phpArray = var_export($versions, true);
        $q = static fn (string $v) => "'" . str_replace("'", "'\\''", $v) . "'";
        $setVersions = '$f = "/etc/managehost/config.php"; $c = require $f; $c["php"]["versions"] = ' . str_replace("\n", '', $phpArray) . '; file_put_contents($f, "<?php\n// ManageHost node agent.\nreturn " . var_export($c, true) . ";\n");';
        return <<<SH
#!/bin/bash
# ManageHost: refresh pool server #{$s['id']} ({$s['name']}) after starting it again.
set -euo pipefail
exec >> /var/log/managehost-refresh.log 2>&1
echo "== \$(date -u) refreshing"
export DEBIAN_FRONTEND=noninteractive
BASE={$q($base)}
fetch() { curl -4 -fsS --retry 5 --retry-delay 5 "\$@"; }

# 1. Operating system updates (nothing is hosted here while it was off).
apt-get update -qq
apt-get -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade

# 2. PHP versions the platform uses now.
for v in {$php}; do
    if ! dpkg -s "php\$v-fpm" > /dev/null 2>&1; then
        echo "installing PHP \$v"
        apt-get install -y -qq php\$v-{fpm,cli,common,mysql,curl,mbstring,xml,zip,gd,intl,bcmath,readline,soap}
        # OPcache is built into PHP 8.5 and later (no separate package).
        if apt-cache show "php\$v-opcache" > /dev/null 2>&1; then apt-get install -y -qq "php\$v-opcache"; fi
        apt-get install -y -qq "php\$v-redis" "php\$v-imagick" || echo "note: php\$v-redis/imagick not available"
        rm -f "/etc/php/\$v/fpm/pool.d/www.conf"
        sed -i 's/^;\\?expose_php.*/expose_php = Off/' "/etc/php/\$v/fpm/php.ini"
    fi
done
php -r {$q($setVersions)}
sed -i "s|^PHP_VERSIONS=.*|\$(printf 'PHP_VERSIONS=%q' {$q($php)})|" /etc/managehost/install.env

# 3. The control server's current ManageHost (re-applies and validates all managed config).
fetch -o /root/managehost.tar.gz "\$BASE/package"
rm -rf /root/managehost && mkdir -p /root/managehost
tar -xzf /root/managehost.tar.gz -C /root/managehost
bash /root/managehost/installer/update.sh --no-fetch --force

# 4. Checks.
nginx -t
for v in {$php}; do "php-fpm\$v" -t; done

REBOOT=0
[[ -f /var/run/reboot-required ]] && REBOOT=1
fetch -X POST --data "reboot=\$REBOOT" "\$BASE/refreshed"
rm -f /root/managehost.tar.gz
echo "== \$(date -u) refreshed (reboot: \$REBOOT)"
if [[ "\$REBOOT" == 1 ]]; then systemctl reboot; fi
SH;
    }

    /**
     * Control maintenance: remove cloud servers left empty for
     * katapult.idle_minutes (keeping katapult.min_nodes). Returns ids queued.
     * @return list<int>
     */
    public function reapIdle(?int $now = null): array
    {
        if (!self::enabled()) {
            return [];
        }
        $now ??= time();
        $ready = $this->db->all(
            "SELECT s.id, s.idle_since, (SELECT COUNT(*) FROM site_placements p WHERE p.server_id = s.id) AS sites
               FROM servers s WHERE s.provider = 'katapult' AND s.provider_state = 'ready' AND s.shared_host = 0 ORDER BY s.id DESC",
        );
        $keep = max(0, (int) Config::get('katapult.min_nodes', 0));
        $idleFor = 60 * max(10, (int) Config::get('katapult.idle_minutes', 60));
        $remaining = count($ready);
        $queued = [];
        foreach ($ready as $r) {
            if ((int) $r['sites'] > 0) {
                $this->db->update('servers', ['idle_since' => null], 'id = ?', [$r['id']]);
                continue;
            }
            if ($r['idle_since'] === null) {
                $this->db->update('servers', ['idle_since' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$r['id']]);
                continue;
            }
            if ($remaining > $keep && strtotime((string) $r['idle_since'] . ' UTC') <= $now - $idleFor
                && !$this->db->scalar("SELECT 1 FROM jobs WHERE type IN ('cloud.destroy','cloud.stop') AND status IN ('queued','running') AND JSON_EXTRACT(payload, '$.server_id') = CAST(? AS UNSIGNED) LIMIT 1", [$r['id']])) {
                if (Config::get('katapult.idle_action', 'stop') === 'stop') {
                    $this->db->update('servers', ['autoscale_pool' => 0, 'provider_state' => 'stopping', 'provider_stopped_at' => null, 'provider_message' => 'Empty for a while: shutting down'], 'id = ?', [$r['id']]);
                    $this->jobs->dispatch('cloud.stop', ['server_id' => (int) $r['id']], null);
                } else {
                    $this->db->update('servers', ['autoscale_pool' => 0, 'provider_message' => 'Empty for a while: removing'], 'id = ?', [$r['id']]);
                    $this->jobs->dispatch('cloud.destroy', ['server_id' => (int) $r['id']], null);
                }
                $queued[] = (int) $r['id'];
                $remaining--;
            }
        }
        // Stopped for a long time: delete it (a new one is built if ever needed).
        $days = (int) Config::get('katapult.stopped_days', 30);
        if ($days > 0) {
            foreach ($this->db->all("SELECT id FROM servers WHERE provider = 'katapult' AND provider_state = 'stopped' AND provider_stopped_at < ?", [gmdate('Y-m-d H:i:s', $now - $days * 86400)]) as $r) {
                if (!$this->db->scalar("SELECT 1 FROM jobs WHERE type = 'cloud.destroy' AND status IN ('queued','running') AND JSON_EXTRACT(payload, '$.server_id') = CAST(? AS UNSIGNED) LIMIT 1", [$r['id']])) {
                    $this->db->update('servers', ['provider_message' => "Stopped for {$days} days: removing"], 'id = ?', [$r['id']]);
                    $this->jobs->dispatch('cloud.destroy', ['server_id' => (int) $r['id']], null);
                    $queued[] = (int) $r['id'];
                }
            }
        }
        return $queued;
    }

    // ------------------------------------------------------------ enrolment

    /**
     * The cloud-init script: fetch the install package and join bundle from
     * the panel with the single-use token, install as a node, register the
     * node key. Everything is logged to /var/log/managehost-bootstrap.log.
     * @param array<string, mixed> $s
     */
    public static function bootstrapScript(array $s, string $token): string
    {
        $panel = (string) Config::get('app.panel_domain', '');
        if ($panel === '') {
            throw new ProvisioningException('app.panel_domain is not set');
        }
        $base = (string) Config::get('katapult.enrol_base', "https://{$panel}") . "/enrol/{$s['id']}/{$token}";
        $php = implode(' ', array_map('strval', (array) Config::get('php.versions', ['8.4'])));
        $path = (string) Config::get('katapult.storage_path', '/mnt/managehost-files');
        $q = static fn (string $v) => "'" . str_replace("'", "'\\''", $v) . "'";
        return <<<SH
#!/bin/bash
# ManageHost: enrol this server as node #{$s['id']} ({$s['name']}).
# The token below works once, only from this server's address, and expires.
set -euo pipefail
exec >> /var/log/managehost-bootstrap.log 2>&1
echo "== \$(date -u) starting"
BASE={$q($base)}
fetch() { curl -4 -fsS --retry 3 --retry-delay 5 "\$@"; }
for i in \$(seq 1 120); do
    if fetch -o /root/managehost.tar.gz "\$BASE/package"; then break; fi
    echo "panel not ready for us yet (\$i)"; sleep 15
done
rm -rf /root/managehost && mkdir -p /root/managehost
tar -xzf /root/managehost.tar.gz -C /root/managehost
BUNDLE="\$(fetch "\$BASE/bundle")"
MH_ENROL_TOKEN={$q($token)} bash /root/managehost/installer/install.sh --join="\$BUNDLE" --php-versions {$q($php)}
if [[ -s /root/managehost/storage-source ]]; then
    mh storage mount --source="\$(cat /root/managehost/storage-source)" --path={$q($path)} || echo "storage mount failed"
fi
# The node key needs the control database. Firewall and address list changes
# at Katapult can take a while to apply, so keep trying for ten minutes.
KEY=""
for i in \$(seq 1 40); do
    if OUT="\$(mh vault 2>&1)"; then
        KEY="\$(sed -n 's/^node public key: *//p' <<< "\$OUT")"
        [[ -n "\$KEY" ]] && break
    fi
    echo "control database not reachable yet (\$i): \$(tail -n 1 <<< "\$OUT")"; sleep 15
done
if [[ -z "\$KEY" ]]; then
    echo "could not reach the control database: check port 3306 from this server (security group, address list, ufw on the control server)"
    exit 1
fi
fetch -X POST --data-urlencode "key=\$KEY" "\$BASE/key"
rm -f /root/managehost.tar.gz
echo "== \$(date -u) enrolled"
SH;
    }

    /**
     * Add the address a server reaches the databases from to each
     * katapult.address_lists list (security group rules allow MySQL from
     * them), unless it is already there.
     */
    private function allowAddress(KatapultClient $api, string $address, string $name): void
    {
        foreach (self::listIds('address_lists') as $list) {
            $present = array_filter($api->addressListEntries($list), static fn (array $e) => self::sameAddress((string) ($e['address'] ?? ''), $address));
            if ($present === []) {
                $api->addAddressListEntry($list, $address, "ManageHost {$name}");
                $this->system->log("{$address} ({$name}) added to address list {$list}");
            }
        }
    }

    /** Take a removed server's address off each katapult.address_lists list. */
    private function removeAddress(KatapultClient $api, string $address): void
    {
        if ($address === '') {
            return;
        }
        foreach (self::listIds('address_lists') as $list) {
            foreach ($api->addressListEntries($list) as $e) {
                if (self::sameAddress((string) ($e['address'] ?? ''), $address) && isset($e['id'])) {
                    $api->deleteAddressListEntry((string) $e['id']);
                    $this->system->log("{$address} removed from address list {$list}");
                }
            }
        }
    }

    /** "198.51.100.40" and "198.51.100.40/32" are the same entry. */
    public static function sameAddress(string $entry, string $address): bool
    {
        $strip = static fn (string $a): string => (string) preg_replace('~/(32|128)$~', '', strtolower(trim($a)));
        return $strip($entry) === $strip($address);
    }

    /** @return list<string> IDs from a katapult.* setting that takes one ID or a list */
    private static function listIds(string $key): array
    {
        $ids = Config::get("katapult.{$key}", []);
        $ids = is_array($ids) ? $ids : [$ids];
        return array_values(array_unique(array_filter(array_map(static fn ($v) => trim((string) $v), $ids), static fn (string $v) => $v !== '')));
    }

    /**
     * Katapult security groups every new server joins (katapult.security_groups:
     * one ID or a list). @return list<string>
     */
    public static function securityGroups(): array
    {
        return self::listIds('security_groups');
    }

    public static function enrolDir(): string
    {
        return rtrim((string) Config::get('paths.enrol', '/var/lib/managehost/enrol'), '/');
    }

    /** The install package (installer + panel code) and join bundle the new server downloads. */
    private function writePackage(int $serverId, string $bundle, ?string $storageSource): void
    {
        $source = self::sourceDir();
        $dir = self::enrolDir();
        $this->system->ensureDir($dir, 0750, 'root', self::webGroup());
        $stage = "{$dir}/{$serverId}.stage";
        $this->system->run(['rm', '-rf', $stage], false);
        $this->system->ensureDir($stage, 0700, 'root', 'root');
        $this->system->run(['cp', '-a', "{$source}/installer", "{$source}/panel", $stage]);
        $this->system->run(['rm', '-rf', "{$stage}/panel/tests", "{$stage}/panel/config/config.php"], false);
        if ($storageSource) {
            file_put_contents("{$stage}/storage-source", $storageSource . "\n");
        }
        $this->system->run(['tar', '-czf', "{$dir}/{$serverId}.tar.gz", '-C', $stage, '.']);
        $this->system->run(['rm', '-rf', $stage], false);
        if ($bundle !== '') {
            $this->system->writeFile("{$dir}/{$serverId}.bundle", $bundle, 0640, 'root', self::webGroup());
        }
        @chmod("{$dir}/{$serverId}.tar.gz", 0640);
        @chgrp("{$dir}/{$serverId}.tar.gz", self::webGroup());
    }

    private function removePackage(int $serverId): void
    {
        foreach (['tar.gz', 'bundle'] as $ext) {
            $this->system->removeFile(self::enrolDir() . "/{$serverId}.{$ext}");
        }
    }

    /** Where the control server's installer and panel source live (the checkout updates run from). */
    public static function sourceDir(): string
    {
        $configured = (string) Config::get('katapult.source_dir', '');
        $candidates = $configured !== '' ? [$configured] : [];
        $env = @file_get_contents('/etc/managehost/install.env');
        if ($env !== false && preg_match("/^REPO_DIR=(.+)$/m", $env, $m)) {
            $candidates[] = trim($m[1], "'\" \t");
        }
        $candidates[] = dirname(MH_ROOT);
        foreach ($candidates as $dir) {
            if (is_file("{$dir}/installer/install.sh") && is_file("{$dir}/panel/bin/mh")) {
                return $dir;
            }
        }
        throw new ProvisioningException('Cannot find the ManageHost source (installer/ and panel/) to give the new server: set katapult.source_dir');
    }

    private static function webGroup(): string
    {
        return (string) Config::get('katapult.web_group', 'managehost');
    }

    // ------------------------------------------------------------ helpers

    /**
     * Public IPv4, public IPv6 and private (RFC 1918) IPv4 from Katapult's ip_addresses.
     * @param list<array<string, mixed>> $ips
     * @return array{0: ?string, 1: ?string, 2: ?string}
     */
    public static function addresses(array $ips): array
    {
        $v4 = $v6 = $private = null;
        foreach ($ips as $ip) {
            $addr = (string) ($ip['address'] ?? '');
            if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    $v4 ??= $addr;
                } elseif (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE)) {
                    $private ??= $addr;
                }
            } elseif (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                $v6 ??= $addr;
            }
        }
        return [$v4, $v6, $private];
    }

    /**
     * The configured package, or the smallest shared-CPU package with
     * katapult.memory_gb of memory. @return array{id?: string, permalink?: string}
     */
    private function package(KatapultClient $api, string $org): array
    {
        return self::packageFor($api, $org, (string) Config::get('katapult.package', ''), (float) Config::get('katapult.memory_gb', 4));
    }

    /** A package by permalink, or the smallest shared-CPU one with $want GB of memory. @return array{id?: string, permalink?: string} */
    public static function packageFor(KatapultClient $api, string $org, string $configured, float $want): array
    {
        // The exact size when Katapult has it, otherwise the next one up.
        return self::packageAtLeast($api, $org, $configured, $want, 1);
    }

    /**
     * The configured package, or the smallest one with at least this much memory and these
     * cores: shared CPU first, then least memory, fewest cores and least disk. For organisations
     * whose packages don't come in the exact size asked for.
     * @return array{id?: string, permalink?: string}
     */
    public static function packageAtLeast(KatapultClient $api, string $org, string $configured, float $memoryGb, int $cores): array
    {
        if ($configured !== '') {
            return ['permalink' => $configured];
        }
        $packages = $api->packages($org);
        $match = array_values(array_filter($packages, static fn ($p) => (float) ($p['memory_in_gb'] ?? 0) + 0.01 >= $memoryGb && (int) ($p['cpu_cores'] ?? 0) >= $cores));
        usort($match, static fn ($a, $b) => [(int) !empty($a['use_dedicated_cpus']), (float) ($a['memory_in_gb'] ?? 0), (int) ($a['cpu_cores'] ?? 0), (int) ($a['storage_in_gb'] ?? 0)]
            <=> [(int) !empty($b['use_dedicated_cpus']), (float) ($b['memory_in_gb'] ?? 0), (int) ($b['cpu_cores'] ?? 0), (int) ($b['storage_in_gb'] ?? 0)]);
        if ($match === []) {
            $have = implode(', ', array_map(static fn ($p) => ($p['permalink'] ?? $p['name'] ?? '?') . ' (' . (float) ($p['memory_in_gb'] ?? 0) . ' GB, ' . (int) ($p['cpu_cores'] ?? 0) . ' cores)', array_slice($packages, 0, 12)));
            throw new ProvisioningException("No Katapult package has at least {$memoryGb} GB and {$cores} cores" . ($have !== '' ? ". Available: {$have}" : '') . '. Set a package permalink, or lower memory_gb or cpu_cores');
        }
        return ['id' => (string) $match[0]['id']];
    }

    /**
     * The configured disk template, or the newest supported Ubuntu LTS:
     * 26.04 (OpenSSL 3.5, post-quantum TLS at the origin) when Katapult
     * offers it, otherwise 24.04.
     * @return array{id?: string, permalink?: string}
     */
    private function diskTemplate(KatapultClient $api, string $org): array
    {
        return self::diskTemplateFor($api, $org);
    }

    /** @return array{id?: string, permalink?: string} */
    public static function diskTemplateFor(KatapultClient $api, string $org): array
    {
        $configured = (string) Config::get('katapult.disk_template', '');
        if ($configured !== '') {
            return ['permalink' => $configured];
        }
        $templates = $api->diskTemplates($org);
        foreach (['/26\.04|26-04|resolute/i', '/24\.04|24-04|noble/i'] as $release) {
            foreach ($templates as $t) {
                $label = ($t['name'] ?? '') . ' ' . ($t['operating_system']['name'] ?? '') . ' ' . ($t['permalink'] ?? '');
                if (preg_match('/ubuntu/i', $label) && preg_match($release, $label) && empty($t['end_of_life'])) {
                    return ['id' => (string) $t['id']];
                }
            }
        }
        throw new ProvisioningException('No Ubuntu 26.04 or 24.04 disk template found: set katapult.disk_template');
    }

    private function firewall(string $action, string $from, int $serverId): void
    {
        if (!is_executable('/usr/sbin/ufw') || !Config::get('katapult.manage_firewall', true)) {
            return;
        }
        $args = ['/usr/sbin/ufw', ...explode(' ', $action), 'proto', 'tcp', 'from', $from, 'to', 'any', 'port', (string) (int) Config::get('cluster.db_port', 3306)];
        if ($action === 'allow') {
            array_push($args, 'comment', "managehost node {$serverId}");
        }
        $this->system->run($args, false);
    }

    private function api(): KatapultClient
    {
        return $this->client ??= KatapultClient::fromConfig();
    }

    /** @return array<string, mixed> */
    private function server(int $id): array
    {
        return $this->db->first("SELECT * FROM servers WHERE id = ? AND provider = 'katapult'", [$id]) ?? throw new ProvisioningException("No cloud server #{$id}");
    }
}
