<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Cloud\CloudNodes;
use ManageHost\Cloud\KatapultClient;
use ManageHost\Cloud\KatapultException;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\HttpException;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\DeferJob;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/**
 * WILDYE edge servers the panel creates on Katapult, as it does pool servers.
 *
 * Lifecycle (control job `edge.provision`, run again every 30 s until done):
 *  creating   → Katapult is asked for a VM, with a cloud-init script that
 *               holds a single-use token
 *  building   → the VM is built; its addresses are recorded, it joins the
 *               edge security groups, its IPv4 and IPv6 go on the address
 *               lists the servers' security group lets in on 80/443, and its
 *               install package is written
 *  installing → the VM fetches the package (wildye-firewall's program and
 *               deploy files) and its key with the token, installs itself and
 *               starts asking for its config
 *  ready      → it has fetched its config; put in service when asked to
 *
 * The program comes from a wildye-firewall build on the control server
 * (edge_firewall.build_dir: dist/wfw-linux-amd64 and deploy/).
 */
final class EdgeCloud
{
    private ?KatapultClient $client = null;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
        ?KatapultClient $client = null,
    ) {
        $this->client = $client;
    }

    /** Katapult address list the servers' security group lets in on 80 and 443 (Cloudflare and the edges). */
    public const WEB_ADDRESS_LIST = 'adlst_BoYUifyZeUNG8Dhl';
    /** The edges' own Katapult security group: 80/443 from anywhere (never the site servers' group). */
    public const EDGE_SECURITY_GROUP = 'sg_ULbidAC51vNqLHge';

    /** @return array{data_centers: list<string>, package: string, memory_gb: float, cpu_cores: int, security_groups: list<string>, address_lists: list<string>, count: int, build_dir: string} */
    public static function settings(): array
    {
        $c = (array) (EdgeNodes::config()['katapult'] ?? []);
        $list = static fn ($v): array => array_values(array_filter(array_map(static fn ($x) => trim((string) $x), is_array($v) ? $v : [$v]), static fn (string $x) => $x !== ''));
        $dcs = $list($c['data_centers'] ?? []);
        if ($dcs === [] && (string) Config::get('katapult.data_center', '') !== '') {
            $dcs = [(string) Config::get('katapult.data_center')];
        }
        return [
            'data_centers' => $dcs,
            'package' => (string) ($c['package'] ?? ''),
            'memory_gb' => (float) ($c['memory_gb'] ?? 2),     // at least: the smallest package with this much
            'cpu_cores' => max(1, (int) ($c['cpu_cores'] ?? 2)), // and at least this many cores
            'security_groups' => $list($c['security_groups'] ?? self::EDGE_SECURITY_GROUP),
            // each edge's IPv4 and IPv6 go on these, so the servers' security group lets the edges in
            'address_lists' => $list($c['address_lists'] ?? self::WEB_ADDRESS_LIST),
            // "Build edge firewalls" builds up to this many edges
            'count' => max(1, (int) ($c['count'] ?? 2)),
            'build_dir' => rtrim((string) ($c['build_dir'] ?? '/opt/wildye-firewall'), '/'),
        ];
    }

    /** Why edges can't be created here, or null. */
    public static function unavailable(): ?string
    {
        // The API token is in secrets.php, which pages can't read: only check it where it can be.
        if (!Config::secretSetOrHidden('katapult.api_token') || !Config::secretSetOrHidden('katapult.organization')) {
            return 'Katapult isn\'t set up (katapult.api_token and katapult.organization).';
        }
        if ((string) Config::get('app.panel_domain', '') === '') {
            return 'app.panel_domain isn\'t set, so a new server can\'t find the panel.';
        }
        $s = self::settings();
        if ($s['data_centers'] === []) {
            return 'No data centre is set: add edge_firewall.katapult.data_centers, for example uk-lon-01.';
        }
        if (!is_file("{$s['build_dir']}/dist/wfw-linux-amd64") || !is_file("{$s['build_dir']}/deploy/install.sh")) {
            return "No wildye-firewall build in {$s['build_dir']}: clone the repository there and run sh deploy/build.sh (needs Go), or copy dist/ and deploy/ from a build.";
        }
        return null;
    }

    /**
     * A new edge server in a data centre (the one with fewest edges, if not given).
     * @return array<string, mixed> the edge_nodes row
     */
    public function request(?string $dataCenter, bool $putInService, ?int $actor): array
    {
        if ($why = self::unavailable()) {
            throw new ValidationException(['edge' => $why]);
        }
        $dcs = self::settings()['data_centers'];
        if ($dataCenter === null || $dataCenter === '') {
            $dataCenter = $this->quietestDataCenter();
        } elseif (!in_array($dataCenter, $dcs, true)) {
            throw new ValidationException(['data_center' => 'Choose one of the configured data centres.']);
        }
        if ($this->db->scalar("SELECT 1 FROM edge_nodes WHERE provider = 'katapult' AND provider_state IN ('creating','building','installing') LIMIT 1")) {
            throw new ValidationException(['edge' => 'An edge server is being created already. Wait for it to finish.']);
        }
        return $this->newEdge($dataCenter, $putInService, $actor);
    }

    /**
     * "Build edge firewalls": every edge still missing to reach
     * edge_firewall.katapult.count, built at once, spread over the data
     * centres, and put in service once each is ready.
     * @return list<array<string, mixed>> the new edge_nodes rows
     */
    public function buildSet(?int $actor): array
    {
        if ($why = self::unavailable()) {
            throw new ValidationException(['edge' => $why]);
        }
        $target = self::settings()['count'];
        $have = (int) $this->db->scalar("SELECT COUNT(*) FROM edge_nodes WHERE status <> 'retired' AND (provider_state IS NULL OR provider_state NOT IN ('failed','destroying','destroyed'))");
        if ($have >= $target) {
            throw new ValidationException(['edge' => "There are already {$have} edge server(s), and {$target} are wanted. Remove one to build a replacement, or raise edge_firewall.katapult.count."]);
        }
        $built = [];
        for ($i = $have; $i < $target; $i++) {
            $built[] = $this->newEdge($this->quietestDataCenter(), true, $actor);
        }
        return $built;
    }

    /**
     * Replace an edge with a fresh build (newest firewall, up-to-date system) in the same data
     * centre. The old one serves until the new one is in service, then leaves DNS; its server is
     * deleted 15 minutes later, once resolvers have stopped handing out its address.
     * @return array<string, mixed> the new edge_nodes row
     */
    public function replace(int $oldId, ?int $actor): array
    {
        if ($why = self::unavailable()) {
            throw new ValidationException(['edge' => $why]);
        }
        $old = $this->node($oldId);
        if ($old['provider'] !== 'katapult' || $old['status'] === 'retired' || in_array($old['provider_state'], ['creating', 'building', 'installing', 'destroying', 'destroyed'], true)) {
            throw new ValidationException(['edge' => "{$old['name']} can't be replaced from here."]);
        }
        if ($this->db->scalar("SELECT 1 FROM edge_nodes WHERE provider = 'katapult' AND provider_state IN ('creating','building','installing') LIMIT 1")) {
            throw new ValidationException(['edge' => 'An edge server is being built already. Replace one at a time.']);
        }
        $dc = in_array((string) $old['data_center'], self::settings()['data_centers'], true) ? (string) $old['data_center'] : $this->quietestDataCenter();
        $new = $this->newEdge($dc, true, $actor);
        $this->db->update('edge_nodes', ['replaces_id' => $oldId], 'id = ?', [$new['id']]);
        $this->system->log("edge {$new['name']} is replacing {$old['name']}");
        return $this->node((int) $new['id']);
    }

    /** The configured data centre with the fewest edges. */
    private function quietestDataCenter(): string
    {
        $counts = [];
        foreach (self::settings()['data_centers'] as $dc) {
            $counts[$dc] = (int) $this->db->scalar("SELECT COUNT(*) FROM edge_nodes WHERE data_center = ? AND status <> 'retired' AND (provider_state IS NULL OR provider_state NOT IN ('failed','destroying','destroyed'))", [$dc]);
        }
        asort($counts);
        return (string) array_key_first($counts);
    }

    /** @return array<string, mixed> a new edge_nodes row, with its build queued */
    private function newEdge(string $dataCenter, bool $putInService, ?int $actor): array
    {
        $short = strtolower((string) preg_replace('/[^a-z0-9]+/i', '-', (string) preg_replace('/^[a-z]{2}-/i', '', $dataCenter)));
        $short = trim((string) preg_replace('/-?0*(\d+)$/', '', $short), '-') ?: 'kat';
        $n = 1;
        while ($this->db->scalar('SELECT 1 FROM edge_nodes WHERE name = ?', ["edge-{$short}-{$n}"])) {
            $n++;
        }
        $now = gmdate('Y-m-d H:i:s');
        $id = $this->db->insert('edge_nodes', [
            'name' => "edge-{$short}-{$n}", 'ipv4' => '', 'node_key' => bin2hex(random_bytes(32)), 'status' => 'new',
            'provider' => 'katapult', 'provider_state' => 'creating', 'provider_message' => 'Asking Katapult for a server',
            'data_center' => $dataCenter, 'put_in_service' => $putInService ? 1 : 0, 'created_at' => $now,
        ]);
        (new EdgeNodes($this->db))->settings();
        $this->jobs->dispatch('edge.provision', ['edge_id' => $id], $actor);
        $this->system->log("edge server edge-{$short}-{$n} requested in {$dataCenter}");
        return $this->node($id);
    }

    /** One step of `edge.provision`. Throws DeferJob to be called again. */
    public function step(int $id, ?int $now = null): void
    {
        $now ??= time();
        $e = $this->node($id);
        try {
            match ($e['provider_state']) {
                'creating' => $this->create($e, $now),
                'building' => $this->waitForBuild($e, $now),
                'installing' => $this->waitForInstall($e, $now),
                default => null,
            };
        } catch (DeferJob $d) {
            throw $d;
        } catch (\Throwable $t) {
            if ($t instanceof KatapultException && in_array($t->status, [0, 429, 500, 502, 503, 504], true)) {
                throw new DeferJob(60, 'Katapult is unavailable, trying again: ' . $t->getMessage());
            }
            $this->fail($id, $t->getMessage());
            throw $t;
        }
    }

    /** @param array<string, mixed> $e */
    private function create(array $e, int $now): void
    {
        $org = (string) Config::get('katapult.organization');
        if ($org === '') {
            throw new ProvisioningException('Katapult isn\'t set up: set katapult.organization');
        }
        $api = $this->api();
        $set = self::settings();
        $token = bin2hex(random_bytes(24));
        $res = $api->build($org, [
            'data_center' => ['permalink' => (string) $e['data_center']],
            'package' => CloudNodes::packageAtLeast($api, $org, $set['package'], $set['memory_gb'], $set['cpu_cores']),
            'disk_template' => CloudNodes::diskTemplateFor($api, $org),
            'hostname' => (string) $e['name'],
            'cloud_init' => ['user_data' => self::bootstrapScript($e, $token)],
            'annotations' => [['key' => 'managehost', 'value' => (string) Config::get('app.panel_domain', '')], ['key' => 'managehost_edge_id', 'value' => (string) $e['id']]],
        ]);
        $buildId = (string) ($res['virtual_machine_build']['id'] ?? $res['build']['id'] ?? '');
        if ($buildId === '') {
            throw new ProvisioningException('Katapult accepted the build but returned no build id');
        }
        $this->db->update('edge_nodes', [
            'provider_build_id' => $buildId, 'provider_state' => 'building', 'provider_message' => 'Katapult is building the server',
            'enrol_token_hash' => hash('sha256', $token),
            'enrol_expires_at' => gmdate('Y-m-d H:i:s', $now + 60 * max(15, (int) Config::get('katapult.enrol_timeout_minutes', 45))),
        ], 'id = ?', [$e['id']]);
        $this->system->log("Katapult build {$buildId} started for edge {$e['name']}");
        throw new DeferJob(30, 'waiting for Katapult to build the edge server');
    }

    /** @param array<string, mixed> $e */
    private function waitForBuild(array $e, int $now): void
    {
        $this->checkExpiry($e, $now);
        $api = $this->api();
        $build = $api->vmBuild((string) $e['provider_build_id']);
        $state = (string) ($build['state'] ?? '');
        if ($state === 'failed') {
            throw new ProvisioningException('Katapult could not build the server');
        }
        $vmId = (string) ($build['virtual_machine']['id'] ?? '');
        if ($state !== 'complete' || $vmId === '') {
            throw new DeferJob(30, "Katapult build is {$state}");
        }
        $this->db->update('edge_nodes', ['provider_vm_id' => $vmId], 'id = ?', [$e['id']]);
        [$ipv4, $ipv6] = CloudNodes::addresses((array) ($api->vm($vmId)['ip_addresses'] ?? []));
        if ($ipv4 === null) {
            throw new DeferJob(20, 'the server has no public IPv4 address yet');
        }
        foreach (self::edgeGroups() as $group) {
            $g = $api->securityGroup($group);
            $api->setSecurityGroupAssociations($group, [...array_map('strval', (array) ($g['associations'] ?? [])), $vmId]);
        }
        $this->allowEdge($api, (string) $e['name'], array_values(array_filter([$ipv4, $ipv6])));
        $this->writePackage((int) $e['id']);
        $this->db->update('edge_nodes', [
            'ipv4' => $ipv4, 'ipv6' => $ipv6, 'provider_state' => 'installing',
            'provider_message' => "Built ({$ipv4}); installing the WILDYE firewall on it",
        ], 'id = ?', [$e['id']]);
        $this->system->log("edge {$e['name']} built at {$ipv4}; waiting for it to install itself");
        throw new DeferJob(30, 'waiting for the edge server to install itself');
    }

    /** @param array<string, mixed> $e */
    private function waitForInstall(array $e, int $now): void
    {
        if ($e['last_seen_at'] === null || $e['enrol_token_hash'] !== null) {
            $this->checkExpiry($e, $now);
            throw new DeferJob(30, $e['enrol_token_hash'] !== null ? 'waiting for the edge server to install itself' : 'installed; waiting for it to fetch its config');
        }
        $this->removePackage((int) $e['id']);
        $this->db->update('edge_nodes', [
            'provider_state' => 'ready', 'enrol_expires_at' => null,
            'provider_message' => (int) $e['put_in_service'] === 1 ? 'Ready, and put in service' : 'Ready: put it in service when you want visitors sent to it',
        ], 'id = ?', [$e['id']]);
        if ((int) $e['put_in_service'] === 1) {
            (new EdgeNodes($this->db))->setStatus((int) $e['id'], 'active');
            $old = $e['replaces_id'] ? $this->db->first("SELECT * FROM edge_nodes WHERE id = ? AND status <> 'retired'", [$e['replaces_id']]) : null;
            if ($old !== null) {
                // The new edge is in DNS in the same change that takes the old one out. Customers whose own
                // DNS points at the old one can't be changed by us: it keeps serving (out of our DNS) until they move.
                $own = new OwnDns();
                $pointing = $own->pointingAt($this->db, $old);
                if ($pointing !== []) {
                    (new EdgeNodes($this->db))->setStatus((int) $old['id'], 'paused');
                    $this->db->update('edge_nodes', ['held_reason' => self::heldReason($pointing)], 'id = ?', [$old['id']]);
                    $own->tellCustomers($this->db, $old, $pointing);
                } else {
                    (new EdgeNodes($this->db))->setStatus((int) $old['id'], 'retired');
                }
                if ($old['provider'] === 'katapult') {
                    $this->jobs->dispatch('edge.destroy', ['edge_id' => (int) $old['id']], null, delaySeconds: 900);
                }
                $this->system->log("edge {$old['name']} replaced by {$e['name']}: out of DNS, deleted in 15 minutes");
            }
            (new EdgeSwitch($this->db, $this->jobs, $this->system))->edgesChanged(null);
        }
        $this->system->log("edge {$e['name']} is ready");
    }

    /** @param array<string, mixed> $e */
    private function checkExpiry(array $e, int $now): void
    {
        if ($e['enrol_expires_at'] !== null && strtotime((string) $e['enrol_expires_at'] . ' UTC') < $now) {
            throw new ProvisioningException('The edge server did not finish setting itself up in time (see /var/log/wildye-bootstrap.log on it)');
        }
    }

    public function fail(int $id, string $message): void
    {
        $this->db->update('edge_nodes', ['provider_state' => 'failed', 'provider_message' => mb_substr($message, 0, 255), 'enrol_token_hash' => null], 'id = ?', [$id]);
        $this->removePackage($id);
        if (Config::get('katapult.destroy_failed', true)) {
            $this->jobs->dispatch('edge.destroy', ['edge_id' => $id], null);
        }
    }

    /** @param list<array<string, mixed>> $sites */
    private static function heldReason(array $sites): string
    {
        $names = array_column($sites, 'domain');
        return mb_substr(count($names) . ' domain(s) on their owners\' own DNS still point at it (' . implode(', ', array_slice($names, 0, 5)) . (count($names) > 5 ? ', …' : '')
            . '). Their owners have been emailed the new records; it is removed once none points at it.', 0, 500);
    }

    /** Take an edge out of service (if it can be) and delete its VM: `edge.destroy`. */
    public function destroy(int $id): void
    {
        $e = $this->node($id);
        if ($e['provider_state'] === 'destroyed') {
            return;
        }
        if ($e['status'] !== 'new' && $e['provider_state'] !== 'failed') {
            // Domains on their owners' own DNS still pointing at it: it keeps serving them until they move.
            $own = new OwnDns();
            $pointing = $own->pointingAt($this->db, $e);
            if ($pointing !== []) {
                if ($e['held_reason'] === null) {
                    $own->tellCustomers($this->db, $e, $pointing);
                }
                if ($e['status'] === 'active') {
                    (new EdgeNodes($this->db))->setStatus($id, 'paused');
                    (new EdgeSwitch($this->db, $this->jobs, $this->system))->edgesChanged(null);
                }
                $this->db->update('edge_nodes', ['held_reason' => self::heldReason($pointing)], 'id = ?', [$id]);
                throw new DeferJob(3600, 'kept running: ' . self::heldReason($pointing));
            }
            $this->db->update('edge_nodes', ['held_reason' => null], 'id = ?', [$id]);
        }
        if ($e['status'] !== 'retired') {
            (new EdgeNodes($this->db))->setStatus($id, 'retired'); // refuses if it's the last one sites rely on
            (new EdgeSwitch($this->db, $this->jobs, $this->system))->edgesChanged(null);
        }
        $this->db->update('edge_nodes', ['provider_state' => 'destroying', 'enrol_token_hash' => null], 'id = ?', [$id]);
        $this->removePackage($id);
        if ($e['provider_vm_id']) {
            $api = $this->api();
            foreach (array_unique([...self::edgeGroups(), ...self::settings()['security_groups']]) as $group) {
                try {
                    $g = $api->securityGroup($group);
                    $api->setSecurityGroupAssociations($group, array_values(array_diff(array_map('strval', (array) ($g['associations'] ?? [])), [(string) $e['provider_vm_id']])));
                } catch (KatapultException $x) {
                    $this->system->log("could not remove the edge from security group {$group}: {$x->getMessage()}");
                }
            }
            try {
                $this->removeEdgeAddresses($api, (string) $e['name']);
            } catch (KatapultException $x) {
                $this->system->log("could not take the edge's addresses off the address lists: {$x->getMessage()}");
            }
            try {
                $trash = $api->deleteVm((string) $e['provider_vm_id']);
                if ($trash !== null && Config::get('katapult.purge_trash', false)) {
                    $api->purgeTrash($trash);
                }
            } catch (KatapultException $x) {
                if (!in_array($x->errorCode, ['virtual_machine_not_found', 'object_in_trash'], true)) {
                    throw $x;
                }
            }
        } elseif ($e['provider_build_id'] && $e['provider_state'] !== 'failed') {
            throw new DeferJob(30, 'waiting for the build to finish before removing it');
        }
        $this->db->update('edge_nodes', ['provider_state' => 'destroyed', 'provider_message' => 'Removed at Katapult ' . gmdate('Y-m-d H:i')], 'id = ?', [$id]);
        $this->system->log("edge {$e['name']} removed at Katapult");
    }

    /**
     * Put an edge's addresses on each address list the servers' security
     * group lets in on 80 and 443, unless they are there already. Entries are
     * named "ManageHost edge <name>", so only ours are ever removed.
     * @param list<string> $addresses
     */
    private function allowEdge(KatapultClient $api, string $name, array $addresses): void
    {
        foreach (self::settings()['address_lists'] as $list) {
            $entries = $api->addressListEntries($list);
            foreach ($addresses as $address) {
                foreach ($entries as $x) {
                    if (CloudNodes::sameAddress((string) ($x['address'] ?? ''), $address)) {
                        continue 2;
                    }
                }
                $api->addAddressListEntry($list, $address, "ManageHost edge {$name}");
                $this->system->log("edge {$name}: {$address} added to address list {$list}");
            }
        }
    }

    /** Take an edge's own entries off the address lists. */
    private function removeEdgeAddresses(KatapultClient $api, string $name): void
    {
        foreach (self::settings()['address_lists'] as $list) {
            foreach ($api->addressListEntries($list) as $x) {
                if ((string) ($x['name'] ?? '') === "ManageHost edge {$name}" && isset($x['id'])) {
                    $api->deleteAddressListEntry((string) $x['id']);
                    $this->system->log("edge {$name}: {$x['address']} removed from address list {$list}");
                }
            }
        }
    }

    // ------------------------------------------------------------ the new server's side

    /** @return array<string, mixed> the edge, once its token and address check out */
    public function verify(int $id, string $token, string $ip): array
    {
        $e = $this->db->first("SELECT * FROM edge_nodes WHERE id = ? AND provider = 'katapult'", [$id]);
        if ($e === null || !preg_match('/^[0-9a-f]{48}$/D', $token) || $e['enrol_token_hash'] === null
            || !hash_equals((string) $e['enrol_token_hash'], hash('sha256', $token))) {
            throw new HttpException(404, 'Not found');
        }
        if ($e['enrol_expires_at'] !== null && strtotime((string) $e['enrol_expires_at'] . ' UTC') < time()) {
            throw new HttpException(410, 'This enrolment has expired');
        }
        if ($e['provider_state'] !== 'installing') {
            throw new HttpException(425, 'Not ready yet: try again shortly');
        }
        if (!in_array($ip, array_filter([$e['ipv4'], $e['ipv6']]), true)) {
            throw new HttpException(403, 'Enrolment must come from the new server itself');
        }
        return $e;
    }

    public function package(int $id, string $token, string $ip): string
    {
        $this->verify($id, $token, $ip);
        $data = @file_get_contents(self::packagePath($id));
        if ($data === false) {
            throw new HttpException(425, 'Not ready yet: try again shortly');
        }
        return $data;
    }

    /** The node's key and starting config. Spends the token. @return array{key: string, config: string} */
    public function credentials(int $id, string $token, string $ip): array
    {
        $e = $this->verify($id, $token, $ip);
        $this->db->update('edge_nodes', ['enrol_token_hash' => null, 'provider_message' => 'Installed; waiting for it to fetch its config'], 'id = ?', [$id]);
        $config = ['node' => (string) $e['name'], 'control' => ['url' => EdgeNodes::controlUrl(), 'interval_seconds' => (int) EdgeNodes::config()['interval_seconds']]];
        $acme = (string) EdgeNodes::config()['acme_email'];
        if ($acme !== '') {
            $config['acme'] = ['email' => $acme];
        }
        return [
            'key' => (string) $e['node_key'],
            'config' => (string) json_encode($config, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT),
            // The key update packages are signed with: the edge installs only what it checks.
            'update_pub' => EdgeUpdates::publicKey() ?? '',
        ];
    }

    /**
     * The cloud-init script. Everything is logged to /var/log/wildye-bootstrap.log.
     * @param array<string, mixed> $e
     */
    public static function bootstrapScript(array $e, string $token): string
    {
        $panel = (string) Config::get('app.panel_domain', '');
        if ($panel === '') {
            throw new ProvisioningException('app.panel_domain is not set');
        }
        $base = (string) Config::get('katapult.enrol_base', "https://{$panel}") . "/enrol/edge/{$e['id']}/{$token}";
        $q = static fn (string $v) => "'" . str_replace("'", "'\\''", $v) . "'";
        return <<<SH
#!/bin/bash
# ManageHost: set this server up as WILDYE edge #{$e['id']} ({$e['name']}).
# The token below works once, only from this server's address, and expires.
set -euo pipefail
exec >> /var/log/wildye-bootstrap.log 2>&1
echo "== \$(date -u) starting"
BASE={$q($base)}
fetch() { curl -fsS --retry 3 --retry-delay 5 "\$@"; }
for i in \$(seq 1 120); do
    if fetch -o /root/wildye-firewall.tar.gz "\$BASE/package"; then break; fi
    echo "panel not ready for us yet (\$i)"; sleep 15
done
rm -rf /root/wildye-firewall && mkdir -p /root/wildye-firewall
tar -xzf /root/wildye-firewall.tar.gz -C /root/wildye-firewall
export DEBIAN_FRONTEND=noninteractive
apt-get update -q && apt-get install -y -q unattended-upgrades jq
sh /root/wildye-firewall/deploy/install.sh /root/wildye-firewall/dist/wfw-linux-amd64
CREDS="\$(fetch -X POST "\$BASE/credentials")"
umask 077
jq -r .key <<< "\$CREDS" > /etc/wildye-firewall/control.key
jq -r .config <<< "\$CREDS" > /etc/wildye-firewall/config.json
chown wfw:wfw /etc/wildye-firewall/control.key /etc/wildye-firewall/config.json
umask 022
PUB="\$(jq -r '.update_pub // empty' <<< "\$CREDS")"
if [ -n "\$PUB" ]; then printf '%s\\n' "\$PUB" > /etc/wildye-firewall-update.pub; chmod 0644 /etc/wildye-firewall-update.pub; fi
umask 077
systemctl restart wildye-firewall
rm -f /root/wildye-firewall.tar.gz
echo "== \$(date -u) installed: \$(wfw version)"
SH;
    }

    /**
     * The groups edges join: the configured ones, never a site servers' group (that one only lets
     * the edges and admins in, so visitors couldn't reach an edge in it). @return list<string>
     */
    public static function edgeGroups(): array
    {
        return array_values(array_unique([self::EDGE_SECURITY_GROUP, ...array_diff(self::settings()['security_groups'], CloudNodes::securityGroups())]));
    }

    /**
     * Keeps each Katapult edge in the edges' security groups, and out of the site
     * servers' groups (katapult.security_groups), which don't let visitors in.
     * Runs every 10 minutes from EdgeTick. @return list<string>
     */
    public function reconcileGroups(): array
    {
        $edges = $this->db->all("SELECT name, provider_vm_id FROM edge_nodes WHERE provider = 'katapult' AND provider_vm_id IS NOT NULL
            AND status <> 'retired' AND (provider_state IS NULL OR provider_state NOT IN ('destroying','destroyed'))");
        $vms = array_column($edges, 'name', 'provider_vm_id');
        if ($vms === [] || self::unavailable() !== null) {
            return [];
        }
        $want = self::edgeGroups();
        $log = [];
        $api = $this->api();
        foreach (array_unique([...$want, ...CloudNodes::securityGroups()]) as $group) {
            $member = in_array($group, $want, true);
            try {
                $now = array_map('strval', (array) ($api->securityGroup($group)['associations'] ?? []));
                $next = $member ? array_values(array_unique([...$now, ...array_map('strval', array_keys($vms))])) : array_values(array_diff($now, array_map('strval', array_keys($vms))));
                sort($now);
                $sorted = $next;
                sort($sorted);
                if ($sorted !== $now) {
                    $api->setSecurityGroupAssociations($group, $next);
                    $changed = $member ? array_diff($next, $now) : array_diff($now, $next);
                    $names = implode(', ', array_map(static fn ($id) => $vms[$id] ?? $id, $changed));
                    $log[] = $member ? "edge server(s) {$names} put in security group {$group}" : "edge server(s) {$names} taken out of the site servers' security group {$group}";
                }
            } catch (KatapultException $x) {
                $log[] = "security group {$group}: {$x->getMessage()}";
            }
        }
        foreach ($log as $line) {
            $this->system->log($line);
        }
        return $log;
    }

    // ------------------------------------------------------------ helpers

    public static function packagePath(int $id): string
    {
        return CloudNodes::enrolDir() . "/edge-{$id}.tar.gz";
    }

    /** dist/wfw-linux-amd64 and deploy/ from the wildye-firewall build. */
    private function writePackage(int $id): void
    {
        $build = self::settings()['build_dir'];
        if (!is_file("{$build}/dist/wfw-linux-amd64") || !is_file("{$build}/deploy/install.sh")) {
            throw new ProvisioningException("No wildye-firewall build in {$build} (dist/wfw-linux-amd64 and deploy/)");
        }
        $dir = CloudNodes::enrolDir();
        $this->system->ensureDir($dir, 0750, 'root', (string) Config::get('katapult.web_group', 'managehost'));
        $this->system->run(['tar', '-czf', self::packagePath($id), '-C', $build, 'dist/wfw-linux-amd64', 'deploy']);
        EdgeUpdates::ensureKey(); // the new edge is given its public half, for updates in place
        @chmod(self::packagePath($id), 0640);
        @chgrp(self::packagePath($id), (string) Config::get('katapult.web_group', 'managehost'));
    }

    private function removePackage(int $id): void
    {
        $this->system->removeFile(self::packagePath($id));
    }

    private function api(): KatapultClient
    {
        return $this->client ??= KatapultClient::fromConfig();
    }

    /** @return array<string, mixed> */
    private function node(int $id): array
    {
        return $this->db->first("SELECT * FROM edge_nodes WHERE id = ? AND provider = 'katapult'", [$id]) ?? throw new ProvisioningException("No Katapult edge server #{$id}");
    }
}
