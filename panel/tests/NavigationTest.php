<?php
declare(strict_types=1);

use ManageHost\Core\Navigation;
use ManageHost\Provisioning\AppPresets;

$navAll = ['email' => true, 'desk' => true, 'email_ops' => true, 'billing' => true];
$hrefs = static fn (array $groups): array => array_merge(...array_map(static fn ($g) => array_column($g[1], 0), $groups));

test('navigation: customers see their own pages in groups and none of the admin ones', function () use ($navAll, $hrefs) {
    $customer = $hrefs(Navigation::groups(['role' => 'customer'], $navAll));
    foreach (['/', '/jobs', '/sites', '/databases', '/dns', '/usage', '/email', '/desk', '/billing', '/reports'] as $h) {
        assert_true(in_array($h, $customer, true), "customer is missing {$h}");
    }
    foreach (['/alerts', '/backups', '/security', '/security/edge', '/firewall', '/customers', '/servers', '/users', '/settings', '/audit', '/admin/email'] as $h) {
        assert_true(!in_array($h, $customer, true), "customer can see {$h}");
    }

    $admin = $hrefs(Navigation::groups(['role' => 'admin'], $navAll));
    foreach (['/alerts', '/backups', '/security/edge', '/firewall', '/customers', '/servers', '/users', '/settings', '/admin/email'] as $h) {
        assert_true(in_array($h, $admin, true), "admin is missing {$h}");
    }
    assert_true(!in_array('/billing', $admin, true), 'billing is the customer page; admins bill from Customers');

    // Switched-off features drop their links, and empty groups go with them.
    $none = Navigation::groups(['role' => 'customer'], ['email' => false, 'desk' => false, 'email_ops' => false, 'billing' => false]);
    assert_true(!in_array('/email', $hrefs($none), true));
    assert_same([], array_values(array_filter($none, static fn ($g) => $g[1] === [])));
});

test('navigation: the longest matching link is the current page', function () use ($navAll) {
    $groups = Navigation::groups(['role' => 'admin'], $navAll);
    assert_same('/', Navigation::active($groups, '/'));
    assert_same('/sites', Navigation::active($groups, '/sites/12/metrics'));
    assert_same('/security/edge', Navigation::active($groups, '/security/edge'));
    assert_same('/security', Navigation::active($groups, '/security'));
    assert_true(Navigation::active($groups, '/sitesx') !== '/sites', 'a prefix only matches at a path boundary');
});

test('navigation: a site\'s pages fall into five sections, with admin-only pages hidden from customers', function () {
    $site = ['id' => 7, 'app_preset' => ''];
    $admin = Navigation::siteSections($site, true);
    assert_same(['overview', 'deploy', 'observe', 'protect', 'configure'], array_keys($admin));
    assert_same('/sites/7/metrics', $admin['observe']['pages']['metrics'][0]);
    assert_same('/sites/7', $admin['overview']['pages']['overview'][0]);
    assert_true(isset($admin['deploy']['pages']['console'], $admin['protect']['pages']['incident']));
    assert_true(!isset($admin['configure']['pages']['desk-cloud']), 'Desk cloud is only on the Desk cloud site');

    $customer = Navigation::siteSections($site, false);
    $keys = array_merge(...array_values(array_map(static fn ($s) => array_keys($s["pages"]), $customer)));
    foreach (['console', 'incident', 'desk-cloud', 'hostnames'] as $k) {
        assert_true(!in_array($k, $keys, true), "customer can see {$k}");
    }
    assert_true(in_array('wordpress', $keys, true), 'a plain site can still become a WordPress site');

    $desk = Navigation::siteSections(['id' => 9, 'app_preset' => AppPresets::DESK_CLOUD], true);
    assert_true(isset($desk['configure']['pages']['desk-cloud'], $desk['configure']['pages']['hostnames']));
    assert_true(!isset($desk['configure']['pages']['wordpress']), 'preset sites are not offered WordPress');
    assert_true(!isset(Navigation::siteSections(['id' => 9, 'app_preset' => AppPresets::DESK_CLOUD], false)['configure']['pages']['desk-cloud']));
});

test('navigation: every page a site view marks as current is in a section', function () {
    $all = [];
    foreach ([['id' => 1, 'app_preset' => ''], ['id' => 1, 'app_preset' => AppPresets::DESK_CLOUD]] as $site) {
        $all = array_merge($all, ...array_values(array_map(static fn ($s) => array_keys($s['pages']), Navigation::siteSections($site, true))));
    }
    foreach (glob(MH_ROOT . '/views/sites/*.php') as $file) {
        if (preg_match_all("/partials\\/site-tabs', \\[[^\\]]*'active' => '([a-z-]+)'/", (string) file_get_contents($file), $m)) {
            foreach ($m[1] as $page) {
                assert_true(in_array($page, $all, true), basename($file) . " marks unknown page {$page}");
                assert_true($page === 'overview' || Navigation::sectionOf($page) !== 'overview', "{$page} has no section");
            }
        }
    }
});

test('navigation: the phone tab bar has four places and puts Security first for admins', function () use ($navAll) {
    $admin = array_column(Navigation::tabs(['role' => 'admin'], $navAll), 0);
    $customer = array_column(Navigation::tabs(['role' => 'customer'], $navAll), 0);
    assert_same(4, count($admin));
    assert_same(4, count($customer));
    assert_same(['/', '/sites', '/security/edge'], array_slice($admin, 0, 3));
    assert_true(!in_array('/security/edge', $customer, true));
});
