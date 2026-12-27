<?php
declare(strict_types=1);

use ManageHost\Cloud\CloudNodes;
use ManageHost\Cloud\KatapultClient;
use ManageHost\Cloud\KatapultException;
use ManageHost\Nodes\NodeManager;

/** An in-memory Katapult Core API, enough for provisioning. */
final class FakeKatapult
{
    /** @var list<string> */
    public array $calls = [];
    /** @var list<array<string, mixed>> */
    public array $builds = [];
    public string $buildState = 'pending';
    /** @var list<array<string, mixed>> */
    public array $ips = [['address' => '198.51.100.40'], ['address' => '2a03:2800:1::40'], ['address' => '10.10.0.40']];
    /** @var list<string> */
    public array $deleted = [];
    /** @var array<string, mixed> */
    public array $volume = ['id' => 'fsv_1', 'name' => 'uploads', 'associations' => ['vm_web1'], 'nfs_location' => '10.20.0.5:/exports/uploads', 'state' => 'ready'];
    /** @var array<string, mixed> */
    /** @var array<string, array<string, mixed>> more security groups, by id */
    public array $groups = ['sg_ULbidAC51vNqLHge' => ['id' => 'sg_ULbidAC51vNqLHge', 'associations' => []]];
    public array $group = ['id' => 'sg_1', 'name' => 'web', 'allow_all_inbound' => false, 'allow_all_outbound' => true, 'associations' => ['vm_web1']];
    /** @var list<array{id: string, address: string, name: string}> */
    public array $entries = [['id' => 'adle_1', 'address' => '203.0.113.9/32', 'name' => 'office']];
    public ?int $failWith = null;
    public string $vmState = 'started';

    public function client(): KatapultClient
    {
        return new KatapultClient('test-token', 'https://api.katapult.test/core/v1', fn (string $m, string $url, array $h, ?string $body) => $this->handle($m, $url, $h, $body));
    }

    /** @return array{int, string} */
    private function handle(string $method, string $url, array $headers, ?string $body): array
    {
        $parts = parse_url($url);
        $path = substr((string) $parts['path'], strlen('/core/v1'));
        parse_str((string) ($parts['query'] ?? ''), $q);
        $this->calls[] = "{$method} {$path}";
        assert_true(in_array('Authorization: Bearer test-token', $headers, true), 'bearer token sent');
        $data = $body !== null ? json_decode($body, true) : [];
        if ($this->failWith !== null) {
            return [$this->failWith, json_encode(['code' => 'service_unavailable', 'description' => 'Down for maintenance'])];
        }
        $ok = static fn (array $d) => [200, json_encode($d)];
        return match ("{$method} {$path}") {
            'GET /virtual_machine_packages' => $ok(['pagination' => ['current_page' => 1, 'total_pages' => 1], 'virtual_machine_packages' => [
                ['id' => 'vmpkg_2', 'name' => 'Rock 2', 'permalink' => 'rock-2', 'memory_in_gb' => 2, 'cpu_cores' => 1],
                ['id' => 'vmpkg_4d', 'name' => 'Dedicated 4', 'permalink' => 'ded-4', 'memory_in_gb' => 4, 'cpu_cores' => 2, 'use_dedicated_cpus' => true],
                ['id' => 'vmpkg_4b', 'name' => 'Rock 4 big', 'permalink' => 'rock-4-big', 'memory_in_gb' => 4, 'cpu_cores' => 4],
                ['id' => 'vmpkg_4', 'name' => 'Rock 4', 'permalink' => 'rock-4', 'memory_in_gb' => 4, 'cpu_cores' => 2],
            ]]),
            'GET /organizations/_/disk_templates' => $ok(['pagination' => ['total_pages' => 1], 'disk_templates' => [
                ['id' => 'dtpl_2204', 'name' => 'Ubuntu 22.04', 'permalink' => 'templates/ubuntu-22-04', 'operating_system' => ['name' => 'Ubuntu']],
                ['id' => 'dtpl_2404', 'name' => 'Ubuntu 24.04', 'permalink' => 'templates/ubuntu-24-04', 'operating_system' => ['name' => 'Ubuntu']],
            ]]),
            'POST /organizations/_/virtual_machines/build' => (function () use ($data) {
                $this->builds[] = $data;
                return [201, json_encode(['task' => ['id' => 'task_1', 'status' => 'pending'], 'virtual_machine_build' => ['id' => 'vmbuild_' . count($this->builds), 'state' => 'pending'], 'hostname' => $data['hostname']])];
            })(),
            'GET /virtual_machines/builds/_' => $ok(['virtual_machine_build' => ['id' => $q['virtual_machine_build']['id'] ?? '', 'state' => $this->buildState,
                'virtual_machine' => $this->buildState === 'complete' ? ['id' => 'vm_new', 'hostname' => 'pool'] : null]]),
            'GET /virtual_machines/_' => $ok(['virtual_machine' => ['id' => $q['virtual_machine']['id'] ?? '', 'state' => $this->vmState, 'ip_addresses' => $this->ips]]),
            'POST /virtual_machines/_/shutdown', 'POST /virtual_machines/_/stop' => (function () { $this->vmState = 'stopped'; return [200, json_encode(['task' => ['id' => 'task_s', 'status' => 'pending']])]; })(),
            'POST /virtual_machines/_/start' => (function () { $this->vmState = 'started'; return [200, json_encode(['task' => ['id' => 'task_st', 'status' => 'pending']])]; })(),
            'DELETE /virtual_machines/_' => (function () use ($data) {
                $this->deleted[] = (string) $data['virtual_machine']['id'];
                return [200, json_encode(['trash_object' => ['id' => 'trsh_1', 'keep_until' => time() + 86400]])];
            })(),
            'DELETE /trash_objects/_' => $ok(['trash_object' => ['id' => 'trsh_1']]),
            'GET /file_storage_volumes/_' => $ok(['file_storage_volume' => $this->volume]),
            'PATCH /file_storage_volumes/_' => (function () use ($data) {
                $this->volume['associations'] = $data['properties']['associations'];
                return [200, json_encode(['file_storage_volume' => $this->volume])];
            })(),
            'GET /security_groups/_' => isset($this->groups[$q['security_group']['id'] ?? ''])
                ? $ok(['security_group' => $this->groups[$q['security_group']['id']]])
                : (($q['security_group']['id'] ?? '') === $this->group['id']
                ? $ok(['security_group' => $this->group])
                : [404, json_encode(['code' => 'security_group_not_found', 'description' => 'No security group'])]),
            'PATCH /security_groups/_' => (function () use ($data) {
                assert_same(['associations'], array_keys($data['properties']), 'only the associations change');
                $id = (string) ($data['security_group']['id'] ?? '');
                if (isset($this->groups[$id])) {
                    $this->groups[$id]['associations'] = $data['properties']['associations'];
                    return [200, json_encode(['security_group' => $this->groups[$id]])];
                }
                $this->group['associations'] = $data['properties']['associations'];
                return [200, json_encode(['security_group' => $this->group])];
            })(),
            'GET /address_lists/_/entries' => ($q['address_list']['id'] ?? '') === 'adlst_1'
                ? $ok(['pagination' => ['total_pages' => 1], 'address_list_entries' => $this->entries])
                : [404, json_encode(['code' => 'address_list_not_found', 'description' => 'No address list'])],
            'POST /address_lists/_/entries' => (function () use ($data) {
                assert_same('adlst_1', $data['address_list']['id']);
                $entry = ['id' => 'adle_' . (count($this->entries) + 10), 'address' => (string) $data['properties']['address'], 'name' => (string) $data['properties']['name']];
                $this->entries[] = $entry;
                return [201, json_encode(['address_list_entry' => $entry])];
            })(),
            'DELETE /address_list_entries/_' => (function () use ($data) {
                $this->entries = array_values(array_filter($this->entries, fn (array $e) => $e['id'] !== $data['address_list_entry']['id']));
                return [200, json_encode(['address_list_entry' => ['id' => $data['address_list_entry']['id']]])];
            })(),
            default => [404, json_encode(['code' => 'route_not_found', 'description' => "No route {$method} {$path}"])],
        };
    }
}

test('katapult: picks public, IPv6 and private addresses from a VM', function () {
    assert_same(['198.51.100.40', '2a03:2800:1::40', '10.10.0.40'], CloudNodes::addresses([['address' => '10.10.0.40'], ['address' => '198.51.100.40'], ['address' => '2a03:2800:1::40'], ['address' => 'fe80::1'], ['address' => '127.0.0.1']]));
    assert_same([null, null, null], CloudNodes::addresses([]));
});

test('katapult: API errors carry the code; requests go to the documented paths', function () {
    $fake = new FakeKatapult();
    $api = $fake->client();
    assert_same(4, count($api->packages('acme')));
    $fake->failWith = 503;
    $e = assert_throws(KatapultException::class, fn () => $api->vm('vm_1'));
    assert_same([503, 'service_unavailable'], [$e->status, $e->errorCode]);
    assert_true(str_contains($e->getMessage(), 'Down for maintenance'));
    assert_same(['GET /virtual_machine_packages', 'GET /virtual_machines/_'], $fake->calls);
});

test('katapult: an enrolment bundle carries no password; only the token holder can derive it', function () {
    $token = str_repeat('ab', 24);
    $bundle = base64_encode(json_encode(['v' => 1, 'server_id' => 9, 'name' => 'pool-9', 'panel_domain' => 'panel.test', 'ipv4' => '198.51.100.40', 'ipv6' => '',
        'db' => ['host' => '192.0.2.10', 'port' => 3306, 'name' => 'mh_node_9', 'user' => 'mh_node_9', 'password' => null, 'password_from_token' => true, 'ca' => ''], 'backups' => null]));
    assert_throws(InvalidArgumentException::class, fn () => NodeManager::configFromBundle($bundle, '/x/ca.pem', '/x/node.key'));
    $config = NodeManager::configFromBundle($bundle, '/x/ca.pem', '/x/node.key', [], $token)['config'];
    assert_true(str_contains($config, "'password' => '" . NodeManager::enrolPassword($token) . "'"));
    assert_same(32, strlen(NodeManager::enrolPassword($token)));
    assert_true(NodeManager::enrolPassword($token) !== NodeManager::enrolPassword(str_repeat('cd', 24)));
});

test('katapult: the cloud-init script is valid bash and uses the token only against our panel', function () {
    $saved = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(['app' => ['panel_domain' => 'panel.example.com'], 'php' => ['versions' => ['8.4', '8.3']]]);
    try {
        $script = CloudNodes::bootstrapScript(['id' => 12, 'name' => 'pool-12'], str_repeat('0f', 24));
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
    $file = tempnam(sys_get_temp_dir(), 'boot');
    file_put_contents($file, $script);
    exec('bash -n ' . escapeshellarg($file) . ' 2>&1', $out, $code);
    unlink($file);
    assert_same(0, $code, implode("\n", $out));
    assert_true(str_starts_with($script, "#!/bin/bash\n"));
    assert_true(str_contains($script, "BASE='https://panel.example.com/enrol/12/" . str_repeat('0f', 24) . "'"));
    assert_true(str_contains($script, "install.sh --join=\"\$BUNDLE\" --php-versions '8.4 8.3'"));
    assert_true(str_contains($script, 'curl -4 -fsS'), 'IPv4, so the panel sees the address Katapult gave it');
});

test('katapult: the refresh script for a restarted server is valid bash and does updates, PHP versions and ManageHost', function () {
    $saved = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(['app' => ['panel_domain' => 'panel.example.com'], 'php' => ['versions' => ['8.5', '8.4']]]);
    try {
        $script = CloudNodes::refreshScript(['id' => 12, 'name' => 'pool-12'], str_repeat('0f', 24));
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
    $file = tempnam(sys_get_temp_dir(), 'refresh');
    file_put_contents($file, $script);
    exec('bash -n ' . escapeshellarg($file) . ' 2>&1', $out, $code);
    unlink($file);
    assert_same(0, $code, implode("\n", $out));
    foreach (['apt-get -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade', 'for v in 8.5 8.4; do', 'bash /root/managehost/installer/update.sh --no-fetch --force', 'nginx -t', "BASE='https://panel.example.com/enrol/12/" . str_repeat('0f', 24) . "'", '"$BASE/refreshed"', 'systemctl reboot'] as $needle) {
        assert_true(str_contains($script, $needle), $needle);
    }
    // The node config gets the platform's PHP versions (the embedded PHP must itself be valid).
    preg_match("/php -r '(.*)'\n/", $script, $m);
    $code = str_replace("'\\''", "'", $m[1] ?? '');
    $tmp = tempnam(sys_get_temp_dir(), 'cfg');
    file_put_contents($tmp, "<?php\nreturn ['node' => ['role' => 'node'], 'php' => ['versions' => ['8.3']]];\n");
    exec('php -r ' . escapeshellarg(str_replace('/etc/managehost/config.php', $tmp, $code)) . ' 2>&1', $o, $rc);
    assert_same(0, $rc, implode("\n", $o));
    $cfg = require $tmp;
    unlink($tmp);
    assert_same(['8.5', '8.4'], $cfg['php']['versions']);
    assert_same('node', $cfg['node']['role'], 'the rest of the config is kept');
});

test('katapult: new pool servers use Ubuntu 26.04 when offered (OpenSSL 3.5), else 24.04; end-of-life templates are skipped', function () {
    $pick = static function (array $templates): array {
        $api = new KatapultClient('t', 'https://api.katapult.test/core/v1', fn () => [200, json_encode(['pagination' => ['total_pages' => 1], 'disk_templates' => $templates])]);
        $nodes = (new ReflectionClass(\ManageHost\Cloud\CloudNodes::class))->newInstanceWithoutConstructor();
        $m = new ReflectionMethod($nodes, 'diskTemplate');
        return $m->invoke($nodes, $api, 'org');
    };
    $t2404 = ['id' => 'dtpl_2404', 'name' => 'Ubuntu 24.04', 'permalink' => 'templates/ubuntu-24-04', 'operating_system' => ['name' => 'Ubuntu']];
    $t2604 = ['id' => 'dtpl_2604', 'name' => 'Ubuntu 26.04', 'permalink' => 'templates/ubuntu-26-04', 'operating_system' => ['name' => 'Ubuntu']];
    assert_same(['id' => 'dtpl_2604'], $pick([$t2404, $t2604]));
    assert_same(['id' => 'dtpl_2404'], $pick([$t2404]));
    assert_same(['id' => 'dtpl_2404'], $pick([$t2404, $t2604 + ['end_of_life' => true]]));
});

test('katapult: security groups come from one ID or a list; the client reads the group and replaces only its VM list', function () {
    $saved = \ManageHost\Core\Config::all();
    try {
        \ManageHost\Core\Config::set(['katapult' => ['security_groups' => 'sg_vKsTtkBmn6epRbhp']]);
        assert_same(['sg_vKsTtkBmn6epRbhp'], CloudNodes::securityGroups());
        \ManageHost\Core\Config::set(['katapult' => ['security_groups' => [' sg_a ', '', 'sg_b', 'sg_a']]]);
        assert_same(['sg_a', 'sg_b'], CloudNodes::securityGroups());
        \ManageHost\Core\Config::set(['katapult' => []]);
        assert_same([], CloudNodes::securityGroups());
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
    $fake = new FakeKatapult();
    $api = $fake->client();
    assert_same(['vm_web1'], $api->securityGroup('sg_1')['associations']);
    $api->setSecurityGroupAssociations('sg_1', ['vm_web1', 'vm_new', 'vm_new']);
    assert_same(['vm_web1', 'vm_new'], $fake->group['associations']);
    $e = assert_throws(KatapultException::class, fn () => $api->securityGroup('sg_missing'));
    assert_same('security_group_not_found', $e->errorCode);
    assert_same(['GET /security_groups/_', 'PATCH /security_groups/_', 'GET /security_groups/_'], $fake->calls);
});

test('katapult: address list entries match with or without a /32 or /128 suffix', function () {
    assert_true(CloudNodes::sameAddress('198.51.100.40/32', '198.51.100.40'));
    assert_true(CloudNodes::sameAddress('198.51.100.40', '198.51.100.40'));
    assert_true(CloudNodes::sameAddress('2A03:2800:1::40/128', '2a03:2800:1::40'));
    assert_true(!CloudNodes::sameAddress('198.51.100.0/24', '198.51.100.40'), 'a network is not this server');
    assert_true(!CloudNodes::sameAddress('198.51.100.4', '198.51.100.40'));
    $fake = new FakeKatapult();
    $api = $fake->client();
    $api->addAddressListEntry('adlst_1', '198.51.100.40', 'ManageHost pool-1');
    assert_same(['203.0.113.9/32', '198.51.100.40'], array_column($api->addressListEntries('adlst_1'), 'address'));
    $api->deleteAddressListEntry('adle_11');
    assert_same(['office'], array_column($fake->entries, 'name'));
});
