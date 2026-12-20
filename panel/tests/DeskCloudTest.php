<?php
declare(strict_types=1);

use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Provisioning\NodeProvisioner;
use ManageHost\Provisioning\Templates;
use ManageHost\Services\CustomHostnames;

function cloud_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, name TEXT, cf_zone_id TEXT, saas_fallback TEXT)');
    $pdo->exec('CREATE TABLE sites (id INTEGER PRIMARY KEY, domain TEXT, zone_id INTEGER, app_preset TEXT)');
    $pdo->exec('CREATE TABLE site_hostnames (id INTEGER PRIMARY KEY, site_id INTEGER, hostname TEXT UNIQUE, cf_id TEXT, status TEXT, ssl_status TEXT, records TEXT,
        error TEXT, note TEXT, created_by INTEGER, created_at TEXT, checked_at TEXT, active_at TEXT)');
    return new \ManageHost\Core\Database($pdo);
}

function cloud_vhost(array $site, array $names, ?array $billing): string
{
    return Templates::render('nginx-site.conf', [
        'domain' => 'desk.example', 'serverNames' => $names, 'root' => '/home/sites/mh_site7/current', 'socket' => '/run/php/mh_site7.sock',
        'certificate' => '/etc/c.pem', 'privateKey' => '/etc/k.pem', 'logDir' => '/home/sites/mh_site7/logs', 'originPulls' => true, 'originPullCa' => '/etc/ca.pem',
        'suspended' => false, 'preset' => AppPresets::nginx($site), 'billing' => $billing,
    ]);
}

test('desk cloud: the preset is Desk, in hosted mode, for every organisation under the domain', function () {
    $site = ['app_preset' => AppPresets::DESK_CLOUD, 'domain' => 'Desk.Example'];
    assert_true(AppPresets::valid(AppPresets::DESK_CLOUD) && AppPresets::isDesk($site) && AppPresets::isDesk(['app_preset' => AppPresets::DESK]));
    assert_same(['*.desk.example'], AppPresets::wildcardNames($site));
    assert_same(['*.desk.example', 'customers.desk.example'], AppPresets::extraDnsNames($site));
    assert_same([], AppPresets::extraDnsNames(['app_preset' => AppPresets::DESK, 'domain' => 'desk.example']), 'plain Desk: just its own name');
    assert_same('billing.desk.example', AppPresets::billingHost($site));
    $env = AppPresets::phpEnv($site, '/home/sites/mh_site7');
    assert_same('/home/sites/mh_site7/shared/desk-cloud/code/resolver.php', $env['DESK_HOSTED']);
    assert_same('/home/sites/mh_site7/shared/desk-cloud/config.php', $env['DESK_CLOUD_CONFIG']);
    assert_true(!isset($env['WEBMAIL_CONFIG']), 'each organisation\'s settings come from the registry');
    assert_same(['shared/desk-cloud'], AppPresets::privateDirs($site));
    assert_same('php "$DESK_CLOUD_DIR/bin/desk-cloud" due', AppPresets::deploy(AppPresets::DESK_CLOUD)['scheduler']);
    // Desk's rules, and Stripe's signed webhook.
    $paths = array_column(AppPresets::wafExclusions(AppPresets::DESK_CLOUD), 0);
    assert_true(in_array('/webhook.php', $paths, true) && in_array('/stripe-webhook.php', $paths, true));
    foreach (AppPresets::wafExclusions(AppPresets::DESK_CLOUD) as [$path, $ids]) {
        assert_true(\ManageHost\Provisioning\Waf::validPath($path) && \ManageHost\Provisioning\Waf::validRules($ids), "{$path} {$ids}");
    }
    $hooks = \ManageHost\Security\SecurityManager::forApps([], [AppPresets::DESK_CLOUD]);
    assert_true(in_array('Stripe billing events', $hooks['webhooks'], true) && $hooks['bot_fight_mode'] === false);
});

test('desk cloud: nginx answers for the wildcard and live domains, and billing.{domain} is desk-cloud\'s own app', function () {
    $site = ['app_preset' => AppPresets::DESK_CLOUD, 'domain' => 'desk.example'];
    $billing = AppPresets::billingServer($site, '/home/sites/mh_site7');
    assert_same(['host' => 'billing.desk.example', 'root' => '/home/sites/mh_site7/shared/desk-cloud/code/public'], $billing);
    $vhost = cloud_vhost($site, ['desk.example', '*.desk.example', 'desk.acme.test'], $billing);
    assert_true(str_contains($vhost, 'server_name desk.example *.desk.example desk.acme.test;'), $vhost);
    assert_true(str_contains($vhost, "server_name billing.desk.example;\n"), 'an exact name wins over the wildcard');
    assert_true(str_contains($vhost, 'root /home/sites/mh_site7/shared/desk-cloud/code/public;'));
    assert_true(str_contains($vhost, 'fastcgi_param SCRIPT_FILENAME $realpath_root/index.php;'), 'every path is index.php');
    assert_true(str_contains($vhost, "location = /stripe-webhook.php {\n        limit_except POST { deny all; }"));
    assert_same(2, substr_count($vhost, 'ssl_verify_client on;'), 'origin pulls on both');
    assert_true(!str_contains(cloud_vhost(['app_preset' => AppPresets::DESK, 'domain' => 'desk.example'], ['desk.example'], null), 'billing.'), 'plain Desk has none');
    assert_throws(\Exception::class, fn () => cloud_vhost($site, ['desk.example; return 200'], null));
    assert_throws(\Exception::class, fn () => cloud_vhost($site, ['desk.example'], ['host' => 'billing.desk.example', 'root' => '/x; y']));

    $db = cloud_db();
    $db->insert('sites', ['id' => 7, 'domain' => 'desk.example', 'zone_id' => 1, 'app_preset' => AppPresets::DESK_CLOUD]);
    $db->insert('site_hostnames', ['site_id' => 7, 'hostname' => 'desk.acme.test', 'status' => 'active', 'ssl_status' => 'active', 'created_at' => '2026-01-01 00:00:00', 'active_at' => '2026-01-01 00:10:00']);
    $db->insert('site_hostnames', ['site_id' => 7, 'hostname' => 'mail.waiting.test', 'status' => 'pending', 'ssl_status' => 'pending_validation', 'created_at' => '2026-01-01 00:00:00']);
    assert_same(['desk.acme.test'], NodeProvisioner::liveHostnames($db, ['id' => 7] + $site), 'only live names');
    assert_same([], NodeProvisioner::liveHostnames($db, ['id' => 7, 'app_preset' => AppPresets::DESK, 'domain' => 'desk.example']));
});

test('desk cloud: a customer\'s domain is added at Cloudflare, shown with its records, and goes live once checked', function () {
    $fake = new FakeCloudflare();
    $zoneId = $fake->addZone('desk.example');
    $db = cloud_db();
    $db->insert('zones', ['id' => 1, 'name' => 'desk.example', 'cf_zone_id' => $zoneId]);
    $db->insert('zones', ['id' => 2, 'name' => 'other.example', 'cf_zone_id' => 'z2']);
    $db->insert('sites', ['id' => 7, 'domain' => 'desk.example', 'zone_id' => 1, 'app_preset' => AppPresets::DESK_CLOUD]);
    $site = $db->first('SELECT * FROM sites WHERE id = 7');
    $svc = new CustomHostnames($db, $fake->client());

    foreach (['not a name', 'acme.desk.example', 'desk.example', 'shop.other.example'] as $bad) {
        assert_throws(ValidationException::class, fn () => $svc->add($site, $bad, null, 1), $bad);
    }
    assert_throws(ValidationException::class, fn () => $svc->add(['app_preset' => AppPresets::DESK] + $site, 'desk.acme.test', null, 1), 'Desk cloud only');

    $row = $svc->add($site, 'HTTPS://Desk.Acme.Test/', 'acme', 1);
    assert_same('desk.acme.test', $row['hostname']);
    assert_same('customers.desk.example', $fake->fallbackOrigins[$zoneId]);
    assert_same('customers.desk.example', $db->scalar('SELECT saas_fallback FROM zones WHERE id = 1'));
    $rule = $fake->rulesets[$zoneId]['http_config_settings'][0];
    assert_same(CustomHostnames::RULE_REF, $rule['ref']);
    assert_same('(http.host ne "desk.example" and not ends_with(http.host, ".desk.example"))', $rule['expression']);
    assert_same(['ssl' => 'full'], $rule['action_parameters']);
    $records = $svc->forSite(7)[0]['records'];
    assert_same(['CNAME', 'TXT', 'TXT'], array_column($records, 'type'));
    assert_same(['desk.acme.test', 'customers.desk.example'], [$records[0]['name'], $records[0]['value']]);
    assert_same(['traffic', 'ownership', 'certificate'], array_column($records, 'purpose'));
    assert_throws(ValidationException::class, fn () => $svc->add($site, 'desk.acme.test', null, 1), 'once');

    // A rule someone added by hand in the same phase stays.
    $fake->rulesets[$zoneId]['http_config_settings'][] = ['ref' => 'mine', 'expression' => 'true', 'action' => 'set_config', 'action_parameters' => ['rocket_loader' => false]];
    $svc->ensureFallback($site, $db->first('SELECT * FROM zones WHERE id = 1'));
    assert_same([CustomHostnames::RULE_REF, 'mine'], array_column($fake->rulesets[$zoneId]['http_config_settings'], 'ref'));

    assert_same('pending', $svc->check($db->first('SELECT * FROM site_hostnames')));
    assert_same(null, $db->scalar('SELECT active_at FROM site_hostnames'));
    $fake->activateHostname('desk.acme.test');
    assert_same(1, $svc->checkDue(time() + 600));
    $live = $svc->forSite(7)[0];
    assert_true($live['live'] && $live['status'] === 'active' && $live['ssl_status'] === 'active');
    assert_same(['CNAME'], array_column($live['records'], 'type'), 'only the CNAME once proved');

    // Removed at Cloudflare by hand: added back on the next check, so the customer's records keep working.
    $fake->customHostnames[$zoneId] = [];
    $svc->check($db->first('SELECT * FROM site_hostnames'));
    assert_same(1, count($fake->customHostnames[$zoneId]));

    $svc->remove($db->first('SELECT * FROM site_hostnames'));
    assert_same(0, count($fake->customHostnames[$zoneId]));
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM site_hostnames'));
});
