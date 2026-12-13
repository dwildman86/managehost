<?php
declare(strict_types=1);

use ManageHost\Provisioning\Applications;
use ManageHost\Provisioning\AppServices;
use ManageHost\Provisioning\Environments;
use ManageHost\Provisioning\Releases;
use ManageHost\Services\EnvironmentService;

test('apps: one Redis primary with replicas elsewhere, the endpoint tries the primary first, the scheduler follows it', function () {
    $site = ['id' => 7, 'scheduler_command' => 'php artisan schedule:run', 'redis_maxmemory_mb' => 128];
    $one = [['server_id' => 1, 'private_ip' => null, 'public_ipv4' => '192.0.2.10', 'server_role' => 'control']];
    $plan = Applications::plan($site, $one, str_repeat('a', 48));
    assert_same(true, $plan[0]['scheduler']);
    assert_same(['primary', null, 20007, ['127.0.0.1'], []], [$plan[0]['redis']['role'], $plan[0]['redis']['replica_of'], $plan[0]['redis']['port'], $plan[0]['redis']['bind'], $plan[0]['redis']['allow_from']]);
    assert_same(null, $plan[0]['redis_proxy'], 'single server: no endpoint needed');
    assert_same(['host' => '127.0.0.1', 'port' => 20007, 'password' => str_repeat('a', 48)], $plan[0]['env']);

    $three = [
        ['server_id' => 2, 'private_ip' => '10.0.0.2', 'public_ipv4' => '192.0.2.20', 'server_role' => 'node'],
        ['server_id' => 3, 'private_ip' => '10.0.0.3', 'public_ipv4' => '192.0.2.30', 'server_role' => 'node'],
        ['server_id' => 4, 'private_ip' => null, 'public_ipv4' => '192.0.2.40', 'server_role' => 'node'],
    ];
    $plan = Applications::plan($site, $three, str_repeat('b', 48));
    assert_same([true, false, false], array_column($plan, 'scheduler'), 'scheduler runs once');
    assert_same(['primary', 'replica', 'replica'], array_map(fn ($p) => $p['redis']['role'], $plan));
    assert_same(['host' => '10.0.0.2', 'port' => 20007], $plan[2]['redis']['replica_of']);
    assert_same(['127.0.0.1', '10.0.0.3'], $plan[1]['redis']['bind']);
    assert_same(['10.0.0.2', '192.0.2.40'], $plan[1]['redis']['allow_from'], 'firewall opened only to the other servers');
    assert_same([['host' => '10.0.0.2', 'port' => 20007], ['host' => '10.0.0.3', 'port' => 20007], ['host' => '192.0.2.40', 'port' => 20007]], $plan[1]['redis_proxy']['servers']);
    assert_same(['host' => '127.0.0.1', 'port' => 45007], array_slice($plan[0]['env'], 0, 2), 'apps use the local endpoint');

    // After a failover to server 3: it is primary, holds the scheduler, and the endpoint tries it first.
    $plan = Applications::plan($site, $three, str_repeat('b', 48), 3);
    assert_same([false, true, false], array_column($plan, 'scheduler'));
    assert_same(['replica', 'primary', 'replica'], array_map(fn ($p) => $p['redis']['role'], $plan));
    assert_same(['host' => '10.0.0.3', 'port' => 20007], $plan[0]['redis']['replica_of']);
    assert_same('10.0.0.3', $plan[0]['redis_proxy']['servers'][0]['host']);

    $plan = Applications::plan(['scheduler_command' => ''] + $site, $one, null);
    assert_same([false, null, null], [$plan[0]['scheduler'], $plan[0]['redis'], $plan[0]['redis_proxy']]);
});

test('env: values are quoted for dotenv and secrets are recognised by name', function () {
    assert_same('"plain"', Environments::quote('plain'));
    assert_same('"a \\"quoted\\" \\$HOME \\\\ path\\nnext"', Environments::quote("a \"quoted\" \$HOME \\ path\nnext"));
    foreach (['APP_KEY', 'STRIPE_SECRET', 'DB_PASSWORD', 'GITHUB_TOKEN', 'DATABASE_URL', 'MAIL_PASS'] as $n) {
        assert_true(EnvironmentService::looksSecret($n), $n);
    }
    foreach (['APP_NAME', 'APP_URL', 'LOG_LEVEL', 'APP_DEBUG'] as $n) {
        assert_true(!EnvironmentService::looksSecret($n), $n);
    }
});

test('apps: commands and shared paths are validated', function () {
    assert_same('php artisan queue:work', AppServices::validCommand('  php artisan queue:work '));
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => AppServices::validCommand("php a\nrm -rf /"));
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => AppServices::validCommand(''));
    assert_same(['storage', 'public/uploads', '.env'], Releases::sharedPaths("storage\n/public/uploads/, .env\nstorage"));
    foreach (['../etc', 'a/../../b', '.git', 'x/.git/hooks', 'a;b', '/'] as $bad) {
        if ($bad === '/') {
            assert_same([], Releases::sharedPaths($bad));
            continue;
        }
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => Releases::sharedPaths($bad), $bad);
    }
    $hash = EnvironmentService::hashPassword('s3cret-pass');
    assert_true(str_starts_with($hash, '$6$rounds=50000$') && hash_equals($hash, crypt('s3cret-pass', $hash)));
});

test('metrics: summarise counts status classes, bytes and percentiles', function () {
    $entries = [];
    foreach (range(1, 100) as $i) {
        $entries[] = [$i <= 90 ? 200 : ($i <= 95 ? 404 : 502), $i / 1000, 1000];
    }
    $s = \ManageHost\Provisioning\Metrics::summarise($entries);
    assert_same([100, 90, 0, 5, 5, 100000], [$s['requests'], $s['s2xx'], $s['s3xx'], $s['s4xx'], $s['s5xx'], $s['bytes']]);
    assert_same([50, 95], [$s['p50'], $s['p95']]);
    assert_same([0, null, null], [\ManageHost\Provisioning\Metrics::summarise([])['requests'], \ManageHost\Provisioning\Metrics::summarise([])['p50'], \ManageHost\Provisioning\Metrics::summarise([])['p95']]);
});

test('charts: clean ticks, compact numbers, legend only for several series, a table always', function () {
    assert_same([100.0, [0.0, 25.0, 50.0, 75.0, 100.0]], \ManageHost\Core\Chart::niceScale(87));
    assert_same([8.0, [0.0, 2.0, 4.0, 6.0, 8.0]], \ManageHost\Core\Chart::niceScale(7.2));
    assert_same(['950', '12.5K', '1.2M', '0.25'], array_map([\ManageHost\Core\Chart::class, 'compact'], [950.0, 12500.0, 1200000.0, 0.25]));
    $times = [0, 60, 120];
    $one = \ManageHost\Core\Chart::line($times, [['name' => 'Requests', 'values' => [1, null, 3]]], ['title' => 'Requests']);
    assert_true(!str_contains($one, 'chart-legend') && str_contains($one, 'chart-area') && str_contains($one, 'Data table'));
    $two = \ManageHost\Core\Chart::line($times, [['name' => 'p95', 'values' => [10, 20, 30]], ['name' => 'p50', 'values' => [5, 6, 7]]], ['title' => 'Latency', 'unit' => ' ms']);
    assert_true(str_contains($two, 'chart-legend') && !str_contains($two, 'chart-area'), 'two series: legend, no area wash');
    assert_true(str_contains($two, 'p95 30 ms') && str_contains($two, 'p50 7 ms'), 'direct end labels');
    $empty = \ManageHost\Core\Chart::line($times, [['name' => 'x', 'values' => [null, null, null]]], ['title' => 'Nothing']);
    assert_true(str_contains($empty, 'No data in this period yet'));
    assert_true(!str_contains(\ManageHost\Core\Chart::line($times, [['name' => '<b>', 'values' => [1, 2, 3]]], ['title' => '<script>']), '<script>'), 'escaped');
});

test('patching: apt upgradable output is parsed and security updates recognised', function () {
    $out = "Listing... Done\nopenssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\n"
        . "nginx/noble-updates 1.24.0-2ubuntu7.1 amd64 [upgradable from: 1.24.0-2ubuntu7]\nlinux-image-6.8.0-45-generic/noble-security 6.8.0-45.45 amd64 [upgradable from: 6.8.0-44.44]\nWARNING: apt does not have a stable CLI interface.\n";
    $list = \ManageHost\Provisioning\Patching::parseUpgradable($out);
    assert_same(['openssl', 'nginx', 'linux-image-6.8.0-45-generic'], array_column($list, 'name'));
    assert_same([true, false, true], array_column($list, 'security'));
});

test('db clusters: failover only when the primary is gone, a standby is caught up, and not twice in ten minutes', function () {
    $now = 1_800_000_000;
    $t = static fn (int $ago) => gmdate('Y-m-d H:i:s', $now - $ago);
    $c = ['status' => 'healthy', 'primary_server_id' => 1, 'auto_failover' => 1, 'failover_after_seconds' => 90, 'max_lag_seconds' => 30, 'last_failover_at' => null, 'status_message' => null];
    $primary = ['id' => 1, 'name' => 'db1', 'db_role' => 'primary', 'last_seen_at' => $t(5), 'db_healthy' => 1, 'db_unhealthy_since' => null];
    $standby = ['id' => 2, 'name' => 'db2', 'db_role' => 'replica', 'last_seen_at' => $t(5), 'db_healthy' => 1, 'db_replica_io' => 'Yes', 'db_replica_sql' => 'Yes', 'db_lag_seconds' => 0, 'db_last_error' => null];
    $d = \ManageHost\Provisioning\DbClusters::decide(...);
    assert_same(['action' => 'status', 'status' => 'healthy', 'reason' => null], $d($c, [$primary, $standby], $now));
    assert_same('degraded', $d($c, [$primary, ['db_replica_io' => 'Connecting'] + $standby], $now)['status']);
    assert_same('degraded', $d($c, [$primary, ['db_lag_seconds' => 120] + $standby], $now)['status']);
    assert_same('degraded', $d($c, [$primary], $now)['status'], 'no standby');

    $gone = ['last_seen_at' => $t(60)] + $primary;
    assert_same('status', $d($c, [$gone, $standby], $now)['action'], 'not before the delay');
    $gone = ['last_seen_at' => $t(120)] + $primary;
    assert_same('failover', $d($c, [$gone, $standby], $now)['action']);
    $dbDown = ['db_unhealthy_since' => $t(100)] + $primary;
    assert_same('failover', $d($c, [$dbDown, $standby], $now)['action'], 'MySQL down on a live server counts too');
    assert_same('status', $d($c, [$gone, ['db_lag_seconds' => 45] + $standby], $now)['action'], 'standby too far behind');
    assert_same('status', $d($c, [$gone, ['last_seen_at' => $t(90)] + $standby], $now)['action'], 'standby not reporting');
    assert_same('status', $d(['auto_failover' => 0] + $c, [$gone, $standby], $now)['action'], 'manual mode');
    assert_same('status', $d(['last_failover_at' => $t(300)] + $c, [$gone, $standby], $now)['action'], 'no flapping');
    assert_same('none', $d(['status' => 'switching'] + $c, [$gone, $standby], $now)['action']);

    $back = ['db_role' => 'failed'] + $standby;
    assert_same(['action' => 'rejoin', 'server_id' => 2], $d($c, [$primary, $back], $now));
});

test('db proxy: one local endpoint per cluster, connections cut when a primary goes down', function () {
    $cfg = \ManageHost\Provisioning\DbProxy::render([
        ['cluster_id' => 4, 'name' => 'Acme DB', 'host' => '10.0.0.5', 'port' => 3306],
        ['cluster_id' => 7, 'name' => 'v6', 'host' => 'fd00::7', 'port' => 3307],
    ]);
    assert_true(str_contains($cfg, "listen mh-db-4\n    bind 127.0.0.1:13304"));
    assert_true(str_contains($cfg, 'server primary 10.0.0.5:3306 check') && str_contains($cfg, 'on-marked-down shutdown-sessions'));
    assert_true(str_contains($cfg, 'server primary [fd00::7]:3307'));
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => \ManageHost\Provisioning\DbProxy::render([['cluster_id' => 1, 'name' => 'x', 'host' => 'evil.example\n', 'port' => 3306]]));
    file_put_contents('/tmp/mh-dbproxy-test.cfg', \ManageHost\Provisioning\DbProxy::renderGlobal() . $cfg . \ManageHost\Provisioning\DbProxy::renderRedis(['site_id' => 9, 'password' => str_repeat('a', 48), 'servers' => [['host' => '10.0.0.1', 'port' => 20009], ['host' => '10.0.0.2', 'port' => 20009]]]));
    exec('haproxy -c -q -f /tmp/mh-dbproxy-test.cfg 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));
    unlink('/tmp/mh-dbproxy-test.cfg');
});

test('autoscaling: scale out when busy, never past the maximum, scale in only servers it added once quiet, with a cooldown', function () {
    $now = 1_800_000_000;
    $site = ['autoscale_min' => 1, 'autoscale_max' => 3, 'autoscale_rpm' => 600, 'autoscale_cpu' => 150, 'autoscale_p95_ms' => 0, 'autoscale_cooldown' => 300, 'autoscaled_at' => null];
    $load = static fn (float $rpm, float $cpu, int $p95 = 100, int $minutes = 3) => ['rpm' => $rpm, 'cpu' => $cpu, 'p95' => $p95, 'minutes' => $minutes];
    $d = \ManageHost\Provisioning\Autoscaler::decide(...);
    $quiet15 = $load(50, 10, 100, 15);
    assert_same('out', $d($site, 1, 0, $load(900, 40), $quiet15, $now)['action'], 'requests');
    assert_same('out', $d($site, 1, 0, $load(100, 220), $quiet15, $now)['action'], 'CPU');
    assert_same('none', $d($site, 1, 0, $load(100, 40), $quiet15, $now)['action']);
    assert_same('out', $d(['autoscale_p95_ms' => 500] + $site, 1, 0, $load(100, 40, 900), $quiet15, $now)['action'], 'p95 when set');
    assert_same('none', $d($site, 1, 0, $load(900, 40, 100, 1), $quiet15, $now)['action'], 'needs a sustained window');
    assert_same('none', $d($site, 3, 2, $load(900, 40), $quiet15, $now)['action'], 'at the maximum');
    assert_true(str_contains($d($site, 3, 2, $load(900, 40), $quiet15, $now)['reason'], 'maximum'));
    assert_same('none', $d(['autoscaled_at' => gmdate('Y-m-d H:i:s', $now - 100)] + $site, 1, 0, $load(900, 40), $quiet15, $now)['action'], 'cooldown');
    assert_same('out', $d(['autoscale_min' => 2] + $site, 1, 0, $load(10, 5), $quiet15, $now)['action'], 'below the minimum');

    assert_same('in', $d($site, 2, 1, $load(50, 10), $load(120, 30, 100, 15), $now)['action'], '2 → 1 would be 240/min, under half of 600');
    assert_same('none', $d($site, 2, 1, $load(50, 10), $load(200, 30, 100, 15), $now)['action'], '2 → 1 would be 400/min: over half, keep both');
    assert_same('none', $d($site, 2, 1, $load(50, 10), $load(120, 30, 100, 5), $now)['action'], 'needs the long window');
    assert_same('none', $d($site, 2, 1, $load(50, 10), $load(120, 80, 100, 15), $now)['action'], 'CPU would be 160% on one server');
    assert_same('none', $d($site, 2, 0, $load(50, 10), $quiet15, $now)['action'], 'never removes servers it didn\'t add');
    assert_same('none', $d(['autoscale_min' => 2] + $site, 2, 1, $load(50, 10), $quiet15, $now)['action'], 'never below the minimum');
});

test('autoscaling: picks the least-loaded pool server with headroom', function () {
    $s = static fn (int $id, float $load, int $cpus, int $memUsed, int $sites = 0, float $disk = 10) => ['id' => $id, 'load1' => $load, 'cpu_count' => $cpus, 'mem_used_mb' => $memUsed, 'mem_total_mb' => 8000, 'disk_used_gb' => $disk, 'disk_total_gb' => 100, 'sites' => $sites];
    $choose = \ManageHost\Provisioning\Autoscaler::choose(...);
    assert_same(3, $choose([$s(2, 2.0, 4, 2000), $s(3, 0.4, 4, 2000), $s(4, 0.1, 4, 7500)], []), 'server 4 is out of memory');
    assert_same(2, $choose([$s(2, 2.0, 4, 2000), $s(3, 0.4, 4, 2000)], [3]), 'already serving the site');
    assert_same(null, $choose([$s(2, 3.6, 4, 2000), $s(3, 0.1, 4, 2000, 0, 95)], []), 'no headroom anywhere');
});

test('db proxy: a database server outside any cluster gets its own local endpoint, without health checks', function () {
    $cfg = \ManageHost\Provisioning\DbProxy::render([
        ['cluster_id' => 4, 'name' => 'Acme DB', 'host' => '10.0.0.5', 'port' => 3306],
        ['server_id' => 12, 'name' => 'host-12', 'host' => '10.0.0.12', 'port' => 3306],
        ['server_id' => 1, 'name' => 'control', 'host' => '127.0.0.1', 'port' => 3306],
    ]);
    assert_same(23312, \ManageHost\Provisioning\DbProxy::serverPort(12));
    assert_true(\ManageHost\Provisioning\DbProxy::isServerPort(23312) && !\ManageHost\Provisioning\DbProxy::isServerPort(13304) && !\ManageHost\Provisioning\DbProxy::isServerPort(3306));
    assert_true(str_contains($cfg, "listen mh-dbs-12\n    bind 127.0.0.1:23312\n    server db 10.0.0.12:3306\n"), $cfg);
    assert_true(str_contains($cfg, "listen mh-dbs-1\n    bind 127.0.0.1:23301\n    server db 127.0.0.1:3306\n"), $cfg);
    assert_true(str_contains($cfg, 'server primary 10.0.0.5:3306 check'), 'clusters keep their checks');
    file_put_contents('/tmp/mh-dbproxy-test2.cfg', \ManageHost\Provisioning\DbProxy::renderGlobal() . $cfg);
    exec('haproxy -c -q -f /tmp/mh-dbproxy-test2.cfg 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));
    unlink('/tmp/mh-dbproxy-test2.cfg');
});
