<?php
declare(strict_types=1);

use ManageHost\Provisioning\Applications;
use ManageHost\Provisioning\AppServices;
use ManageHost\Provisioning\Environments;
use ManageHost\Provisioning\Releases;
use ManageHost\Services\EnvironmentService;

test('apps: scheduler and Redis run on the first server only; Redis goes private-network with several servers', function () {
    $site = ['id' => 7, 'scheduler_command' => 'php artisan schedule:run', 'redis_maxmemory_mb' => 128];
    $one = [['server_id' => 1, 'private_ip' => null, 'public_ipv4' => '192.0.2.10', 'server_role' => 'control']];
    $plan = Applications::plan($site, $one, str_repeat('a', 48));
    assert_same(true, $plan[0]['scheduler']);
    assert_same(['127.0.0.1'], $plan[0]['redis']['bind']);
    assert_same(20007, $plan[0]['redis']['port']);
    assert_same('127.0.0.1', $plan[0]['redis_host']);
    assert_same([], $plan[0]['redis']['allow_from']);

    $three = [
        ['server_id' => 2, 'private_ip' => '10.0.0.2', 'public_ipv4' => '192.0.2.20', 'server_role' => 'node'],
        ['server_id' => 3, 'private_ip' => '10.0.0.3', 'public_ipv4' => '192.0.2.30', 'server_role' => 'node'],
        ['server_id' => 4, 'private_ip' => null, 'public_ipv4' => '192.0.2.40', 'server_role' => 'node'],
    ];
    $plan = Applications::plan($site, $three, str_repeat('b', 48));
    assert_same([true, false, false], array_column($plan, 'scheduler'), 'scheduler runs once');
    assert_same(['127.0.0.1', '10.0.0.2'], $plan[0]['redis']['bind']);
    assert_same(['10.0.0.3', '192.0.2.40'], $plan[0]['redis']['allow_from'], 'firewall opened only to the other servers');
    assert_same([null, null], [$plan[1]['redis'], $plan[2]['redis']]);
    assert_same('10.0.0.2', $plan[0]['redis_host']);

    $plan = Applications::plan(['scheduler_command' => ''] + $site, $one, null);
    assert_same([false, null], [$plan[0]['scheduler'], $plan[0]['redis']]);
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
