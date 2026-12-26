<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\HttpException;
use ManageHost\Core\ValidationException;
use ManageHost\Edge\EdgeCloud;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Provisioning\DeferJob;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

test('edge servers on Katapult: built, installed with a single-use token from their own address, put in service, removed', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $saved = Config::all();
    $tmp = sys_get_temp_dir() . '/mh-edgecloud-' . bin2hex(random_bytes(4));
    mkdir("{$tmp}/build/dist", 0755, true);
    mkdir("{$tmp}/build/deploy", 0755, true);
    file_put_contents("{$tmp}/build/dist/wfw-linux-amd64", "binary\n");
    file_put_contents("{$tmp}/build/deploy/install.sh", "#!/bin/sh\n");
    try {
        $base = array_replace_recursive($saved, [
            'app' => ['panel_domain' => 'panel.example.test'],
            'katapult' => ['api_token' => 'test-token', 'organization' => 'org', 'web_group' => 'root', 'destroy_failed' => true],
            'paths' => ['enrol' => "{$tmp}/enrol"],
            'edge_firewall' => ['acme_email' => 'ops@example.test', 'katapult' => ['data_centers' => ['uk-lon-01', 'uk-man-01'], 'memory_gb' => 2, 'security_groups' => ['sg_1'], 'address_lists' => ['adlst_1'], 'build_dir' => "{$tmp}/nowhere"]],
        ]);
        Config::set($base);
        assert_true(str_contains((string) EdgeCloud::unavailable(), 'No wildye-firewall build'));
        $base['edge_firewall']['katapult']['build_dir'] = "{$tmp}/build";
        Config::set($base);
        assert_same(null, EdgeCloud::unavailable());

        $fake = new FakeKatapult();
        $fake->ips = [['address' => '198.51.100.60'], ['address' => '2a03:2800:1::60']];
        $fake->entries = [['id' => 'adle_cf', 'address' => '173.245.48.0/20', 'name' => 'Cloudflare']];
        $jobs = new JobQueue($db);
        $cloud = new EdgeCloud($db, $jobs, new System(static fn () => null), $fake->client());
        $e = $cloud->request(null, true, 1);
        assert_same('edge-lon-1', $e['name']);
        assert_same('uk-lon-01', $e['data_center']);
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'edge.provision'"));
        assert_throws(ValidationException::class, fn () => $cloud->request(null, false, 1), 'one at a time');

        // Katapult builds it, with a script that installs it.
        assert_throws(DeferJob::class, fn () => $cloud->step((int) $e['id']));
        $build = $fake->builds[0];
        assert_same('uk-lon-01', $build['data_center']['permalink']);
        assert_same(['id' => 'vmpkg_4'], $build['package'], 'no 2 GB package with 2 cores: the next one up');
        $script = (string) $build['cloud_init']['user_data'];
        assert_true(str_contains($script, "https://panel.example.test/enrol/edge/{$e['id']}/"));
        $path = "{$tmp}/boot.sh";
        file_put_contents($path, $script);
        exec('bash -n ' . escapeshellarg($path) . ' 2>&1', $out, $rc);
        assert_same(0, $rc, implode("\n", $out));
        preg_match('~/enrol/edge/\d+/([0-9a-f]{48})~', $script, $m);
        $token = $m[1];

        $fake->buildState = 'complete';
        assert_throws(DeferJob::class, fn () => $cloud->step((int) $e['id']));
        $row = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$e['id']]);
        assert_same('installing', $row['provider_state']);
        assert_same('198.51.100.60', $row['ipv4']);
        assert_same('2a03:2800:1::60', $row['ipv6']);
        assert_true(in_array('vm_new', $fake->group['associations'], true), 'joins the edge security group');
        $listed = array_column($fake->entries, 'name', 'address');
        assert_same('ManageHost edge edge-lon-1', $listed['198.51.100.60'] ?? null, 'its IPv4 goes on the allowlist');
        assert_same('ManageHost edge edge-lon-1', $listed['2a03:2800:1::60'] ?? null, 'and its IPv6');
        assert_same('Cloudflare', $listed['173.245.48.0/20'] ?? null);
        assert_true(is_file(EdgeCloud::packagePath((int) $e['id'])));
        exec('tar -tzf ' . escapeshellarg(EdgeCloud::packagePath((int) $e['id'])), $list);
        assert_true(in_array('dist/wfw-linux-amd64', $list, true) && in_array('deploy/install.sh', $list, true), implode(',', $list));

        // Only the server itself, with the token, gets the package and its key; the key once.
        assert_throws(HttpException::class, fn () => $cloud->package((int) $e['id'], $token, '203.0.113.99'));
        assert_throws(HttpException::class, fn () => $cloud->package((int) $e['id'], str_repeat('0', 48), '198.51.100.60'));
        assert_same(file_get_contents(EdgeCloud::packagePath((int) $e['id'])), $cloud->package((int) $e['id'], $token, '198.51.100.60'));
        $creds = $cloud->credentials((int) $e['id'], $token, '2a03:2800:1::60');
        assert_same($row['node_key'], $creds['key']);
        $config = json_decode($creds['config'], true);
        assert_same('edge-lon-1', $config['node']);
        assert_same('https://panel.example.test/edge/v1', $config['control']['url']);
        assert_same('ops@example.test', $config['acme']['email']);
        assert_throws(HttpException::class, fn () => $cloud->credentials((int) $e['id'], $token, '198.51.100.60'), 'spent');

        // It fetches its config: ready, and in service as asked.
        assert_throws(DeferJob::class, fn () => $cloud->step((int) $e['id']));
        $db->update('edge_nodes', ['last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$e['id']]);
        $cloud->step((int) $e['id']);
        $row = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$e['id']]);
        assert_same('ready', $row['provider_state']);
        assert_same('active', $row['status']);
        assert_true(!is_file(EdgeCloud::packagePath((int) $e['id'])), 'package removed');

        // The next goes to the other data centre, and stays out of service.
        $e2 = $cloud->request(null, false, 1);
        assert_same('edge-man-1', $e2['name']);
        assert_throws(DeferJob::class, fn () => $cloud->step((int) $e2['id']));
        assert_same('uk-man-01', $fake->builds[1]['data_center']['permalink']);
        $fake->buildState = 'failed';
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $cloud->step((int) $e2['id']));
        assert_same('failed', $db->scalar('SELECT provider_state FROM edge_nodes WHERE id = ?', [$e2['id']]));
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'edge.destroy'"), 'a failed build is removed');
        $keys = array_column((new \ManageHost\Alerts\Alerts($db))->conditions(time()), 'key');
        assert_true(in_array("edge.create_failed.{$e2['id']}", $keys, true));

        // Removing: refused while sites rely on it alone; then out of DNS and deleted.
        wfw_site($db, 'edge-only.example', 'wildye');
        assert_throws(ValidationException::class, fn () => $cloud->destroy((int) $e['id']));
        $db->query("UPDATE sites SET edge = 'direct'");
        $cloud->destroy((int) $e['id']);
        $row = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$e['id']]);
        assert_same('retired', $row['status']);
        assert_same('destroyed', $row['provider_state']);
        assert_same(['vm_new'], $fake->deleted);
        assert_true(!in_array('vm_new', $fake->group['associations'], true));
        assert_same(['173.245.48.0/20'], array_column($fake->entries, 'address'), 'its addresses come off the allowlist; others stay');
    } finally {
        Config::set($saved);
        exec('rm -rf ' . escapeshellarg($tmp));
    }
});

test('edge cloud: the smallest Katapult package with at least the memory and cores asked for', function () {
    $packages = [
        ['id' => 'p1', 'permalink' => 'rock-1', 'memory_in_gb' => 1, 'cpu_cores' => 1, 'storage_in_gb' => 20],
        ['id' => 'p3', 'permalink' => 'rock-4', 'memory_in_gb' => 4, 'cpu_cores' => 2, 'storage_in_gb' => 60],
        ['id' => 'p5', 'permalink' => 'rock-3', 'memory_in_gb' => 3, 'cpu_cores' => 1, 'storage_in_gb' => 40],
        ['id' => 'p6', 'permalink' => 'iron-4', 'memory_in_gb' => 4, 'cpu_cores' => 2, 'storage_in_gb' => 60, 'use_dedicated_cpus' => true],
        ['id' => 'p7', 'permalink' => 'rock-8', 'memory_in_gb' => 8, 'cpu_cores' => 4, 'storage_in_gb' => 100],
    ];
    $api = new \ManageHost\Cloud\KatapultClient('t', 'https://api.katapult.test/core/v1', fn () => [200, json_encode(['pagination' => ['total_pages' => 1], 'virtual_machine_packages' => $packages])]);
    assert_same(['id' => 'p3'], \ManageHost\Cloud\CloudNodes::packageAtLeast($api, 'acme', '', 2, 2), 'no 2 GB / 2 core package: the next one up, shared CPU');
    assert_same(['id' => 'p5'], \ManageHost\Cloud\CloudNodes::packageAtLeast($api, 'acme', '', 2, 1));
    assert_same(['permalink' => 'rock-8'], \ManageHost\Cloud\CloudNodes::packageAtLeast($api, 'acme', 'rock-8', 2, 2), 'a configured package wins');
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => \ManageHost\Cloud\CloudNodes::packageAtLeast($api, 'acme', '', 16, 2));
});

test('edge cloud: "Build edge firewalls" builds every missing edge at once, spread over the data centres, and put in service', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $saved = Config::all();
    $tmp = sys_get_temp_dir() . '/mh-edgeset-' . bin2hex(random_bytes(4));
    mkdir("{$tmp}/build/dist", 0755, true);
    mkdir("{$tmp}/build/deploy", 0755, true);
    file_put_contents("{$tmp}/build/dist/wfw-linux-amd64", "binary\n");
    file_put_contents("{$tmp}/build/deploy/install.sh", "#!/bin/sh\n");
    try {
        Config::set(array_replace_recursive($saved, [
            'app' => ['panel_domain' => 'panel.example.test'],
            'katapult' => ['api_token' => 'test-token', 'organization' => 'org'],
            'paths' => ['enrol' => "{$tmp}/enrol"],
            'edge_firewall' => ['katapult' => ['data_centers' => ['uk-lon-01'], 'build_dir' => "{$tmp}/build"]],
        ]));
        assert_same(['adlst_BoYUifyZeUNG8Dhl'], EdgeCloud::settings()['address_lists'], 'the servers\' web allowlist by default');
        assert_same(2, EdgeCloud::settings()['count']);
        $db->query('DELETE FROM edge_nodes');
        $cloud = new EdgeCloud($db, new JobQueue($db), new System(static fn () => null), (new FakeKatapult())->client());
        $built = $cloud->buildSet(1);
        assert_same(['edge-lon-1', 'edge-lon-2'], array_column($built, 'name'));
        assert_same([1, 1], array_map('intval', array_column($built, 'put_in_service')), 'put in service once ready');
        assert_same(2, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'edge.provision'"));
        assert_throws(ValidationException::class, fn () => $cloud->buildSet(1), 'nothing missing');

        // A failed one doesn't count: the next click replaces it.
        $db->update('edge_nodes', ['provider_state' => 'failed'], 'id = ?', [$built[1]['id']]);
        assert_same(['edge-lon-3'], array_column($cloud->buildSet(1), 'name'));
    } finally {
        Config::set($saved);
        $db->query('DELETE FROM edge_nodes');
        exec('rm -rf ' . escapeshellarg($tmp));
    }
});

test('edge cloud: pages can\'t read secrets.php, so a token kept there doesn\'t read as missing', function () {
    $saved = Config::all();
    $path = Config::path();
    $dir = sys_get_temp_dir() . '/mh-secrets-' . bin2hex(random_bytes(4));
    mkdir($dir);
    try {
        file_put_contents("{$dir}/config.php", "<?php return ['katapult' => ['organization' => 'org']];");
        Config::load("{$dir}/config.php");
        assert_true(!Config::secretSetOrHidden('katapult.api_token'), 'no secrets.php and no token: missing');
        assert_true(str_contains((string) EdgeCloud::unavailable(), 'katapult.api_token'));
        file_put_contents("{$dir}/secrets.php", "<?php return ['katapult' => ['api_token' => 'kt']];");
        Config::load("{$dir}/config.php");
        assert_true(Config::secretSetOrHidden('katapult.api_token'), 'readable and set');
        // The panel's pool: open_basedir leaves secrets.php out, so it can't even see it's there.
        $probe = "{$dir}/probe.php";
        file_put_contents($probe, '<?php define("MH_ROOT", ' . var_export(MH_ROOT, true) . '); require MH_ROOT . "/src/Core/Config.php"; \\ManageHost\\Core\\Config::load($argv[1]); echo \\ManageHost\\Core\\Config::secretSetOrHidden("katapult.api_token") ? "hidden" : "missing";');
        $run = static fn (string $basedir): string => (string) shell_exec(PHP_BINARY . ' -d open_basedir=' . escapeshellarg($basedir) . ' ' . escapeshellarg($probe) . ' ' . escapeshellarg("{$dir}/config.php") . ' 2>&1');
        assert_same('hidden', $run("{$dir}/config.php:{$dir}/probe.php:" . MH_ROOT . '/'), 'secrets.php outside open_basedir: not reported missing');
        unlink("{$dir}/secrets.php");
        assert_same('missing', $run("{$dir}/config.php:{$dir}/probe.php:{$dir}/secrets.php:" . MH_ROOT . '/'), 'allowed to look, and no file: missing');
        if (posix_geteuid() !== 0) { // root reads anything; the panel's pool can't
            chmod("{$dir}/secrets.php", 0);
            Config::load("{$dir}/config.php");
            assert_true(Config::secretSetOrHidden('katapult.api_token'), 'unreadable: not reported missing');
        }
    } finally {
        if ($path !== null) {
            Config::load($path);
        }
        Config::set($saved);
        exec('rm -rf ' . escapeshellarg($dir));
    }
});

test('edge cloud: the panel\'s pool may read the firewall build, so the page can tell it is there', function () {
    $root = dirname(__DIR__, 2);
    $pool = (string) file_get_contents("{$root}/installer/templates/php-fpm-panel.conf");
    assert_true((bool) preg_match('/^php_admin_value\[open_basedir\] = .*:\{\{EDGE_BUILD_DIR\}\}\/:/m', $pool), 'build dir in open_basedir');
    assert_true(str_contains((string) file_get_contents("{$root}/installer/lib.sh"), '"EDGE_BUILD_DIR=${edge_build%/}"'), 'and the installer fills it in');
    assert_true(!str_contains($pool, 'secrets.php'), 'secrets.php stays out of reach');
});

