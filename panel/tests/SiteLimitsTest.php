<?php
declare(strict_types=1);

use ManageHost\Provisioning\SiteLimits;
use ManageHost\Provisioning\Templates;

test('site limits: on a shared host PHP memory is fixed by the panel, not the site, and the pool has the site\'s workers', function () {
    $base = ['domain' => 'example.com', 'user' => 'mh_site1', 'home' => '/home/sites/mh_site1', 'socket' => '/run/php/x.sock', 'phpVersion' => '8.5'];
    $shared = Templates::render('fpm-pool.conf', $base + ['maxChildren' => 4, 'phpMemoryMb' => 192, 'memoryLocked' => true]);
    assert_true(str_contains($shared, "pm.max_children = 4\n"), $shared);
    assert_true(str_contains($shared, "\nphp_admin_value[memory_limit] = 192M\n"), 'ini_set can\'t raise it');
    assert_true(!str_contains($shared, 'php_value[memory_limit]'));
    $own = Templates::render('fpm-pool.conf', $base + ['maxChildren' => 10]);
    assert_true(str_contains($own, "\nphp_value[memory_limit] = 256M\n"), 'on customers\' own servers apps may raise it, as before');
});

test('site limits: the slice caps memory, CPU and processes; no limits, no slice', function () {
    $unit = SiteLimits::sliceUnit('example.com', SiteLimits::SHARED);
    assert_true(str_contains($unit, "[Slice]\nMemoryMax=1024M\nMemoryHigh=921M\nMemorySwapMax=0\nCPUQuota=100%\nTasksMax=256\n"), (string) $unit);
    assert_same(null, SiteLimits::sliceUnit('example.com', SiteLimits::DEDICATED));
    assert_same('mh-site-mh-site1.slice', SiteLimits::slice('mh_site1'));
});

test('site limits: with systemd, workers and the scheduler start in the slice as the site\'s user', function () {
    $saved = \ManageHost\Core\Config::all();
    try {
        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['hosting' => ['slices' => true]]));
        assert_same('/usr/bin/systemd-run --scope --quiet --collect --slice=mh-site-mh-site1.slice --uid=mh_site1 --gid=mh_site1 --', SiteLimits::runAs('mh_site1'));
        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['hosting' => ['slices' => false]]));
        assert_same(null, SiteLimits::runAs('mh_site1'), 'without systemd (containers), supervisord and cron drop to the user as before');
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
});
