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
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, cf_zone_id TEXT, saas_fallback TEXT, dns_provider TEXT DEFAULT \'cloudflare\', dns_target TEXT)');
    $pdo->exec('CREATE TABLE edge_rollouts (id INTEGER PRIMARY KEY, site_id INTEGER, status TEXT)');
    $pdo->exec('CREATE TABLE sites (id INTEGER PRIMARY KEY, domain TEXT, zone_id INTEGER, app_preset TEXT, system_user TEXT, desk_cloud_repo TEXT, desk_cloud_branch TEXT,
        desk_cloud_key_public TEXT, desk_cloud_key_sealed TEXT, desk_cloud_config TEXT, desk_cloud_admin_sealed TEXT, desk_cloud_platform_key_sealed TEXT, desk_cloud_settings_at TEXT)');
    $pdo->exec('CREATE TABLE jobs (id INTEGER PRIMARY KEY, type TEXT, payload TEXT, status TEXT DEFAULT \'queued\', attempts INTEGER DEFAULT 0, log TEXT, created_by INTEGER, site_id INTEGER,
        database_id INTEGER, server_id INTEGER, next_jobs TEXT, barrier_id INTEGER, run_after TEXT, priority INTEGER DEFAULT 0, created_at TEXT, started_at TEXT, finished_at TEXT)');
    $pdo->exec('CREATE TABLE site_hostnames (id INTEGER PRIMARY KEY, site_id INTEGER, hostname TEXT UNIQUE, mode TEXT DEFAULT \'serve\', route TEXT DEFAULT \'cloudflare\', verify_token TEXT, zone_id INTEGER, cf_id TEXT, status TEXT, ssl_status TEXT, records TEXT, record_ids TEXT,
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
    $site = ['app_preset' => AppPresets::DESK_CLOUD, 'domain' => 'Desk.Example', 'system_user' => 'mh_site7'];
    assert_true(AppPresets::valid(AppPresets::DESK_CLOUD) && AppPresets::isDesk($site) && AppPresets::isDesk(['app_preset' => AppPresets::DESK]));
    assert_same(['*.desk.example'], AppPresets::wildcardNames($site));
    assert_same(['*.desk.example', 'customers.desk.example'], AppPresets::extraDnsNames($site));
    assert_same([], AppPresets::extraDnsNames(['app_preset' => AppPresets::DESK, 'domain' => 'desk.example']), 'plain Desk: just its own name');
    assert_same('billing.desk.example', AppPresets::billingHost($site));
    $env = AppPresets::phpEnv($site, '/home/sites/mh_site7');
    assert_same('/home/sites/mh_site7/desk-cloud/code/resolver.php', $env['DESK_HOSTED']);
    assert_same('/home/sites/mh_site7/desk-cloud/config.php', $env['DESK_CLOUD_CONFIG']);
    assert_true(!isset($env['WEBMAIL_CONFIG']), 'each organisation\'s settings come from the registry');
    assert_same([], AppPresets::privateDirs($site), 'root makes desk-cloud\'s folder, not the site');
    assert_same('php "$DESK_CLOUD_DIR/bin/desk-cloud" due --orgs', AppPresets::deploy(AppPresets::DESK_CLOUD)['scheduler']);
    // desk-cloud's own account, beside the site's.
    assert_same('mh_dc7', AppPresets::cloudUser($site));
    assert_same(null, AppPresets::cloudUser(['app_preset' => AppPresets::DESK, 'system_user' => 'mh_site7']));
    assert_same(null, AppPresets::cloudUser(['app_preset' => AppPresets::DESK_CLOUD, 'system_user' => 'root']));
    assert_true(\ManageHost\Core\Validator::cloudUser('mh_dc7') && !\ManageHost\Core\Validator::cloudUser('mh_site7') && !\ManageHost\Core\Validator::systemUser('mh_dc7'));
    assert_same(['DESK_CLOUD_DIR' => '/home/sites/mh_site7/desk-cloud/code', 'DESK_CLOUD_CONFIG' => '/home/sites/mh_site7/desk-cloud/config.php'], AppPresets::cloudEnv($site, '/home/sites/mh_site7'));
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
    $site = ['app_preset' => AppPresets::DESK_CLOUD, 'domain' => 'desk.example', 'system_user' => 'mh_site7'];
    $billing = AppPresets::billingServer($site, '/home/sites/mh_site7');
    assert_same(['host' => 'billing.desk.example', 'root' => '/home/sites/mh_site7/desk-cloud/code/public', 'socket' => '/run/php/managehost-mh_dc7.sock'], $billing);
    $vhost = cloud_vhost($site, ['desk.example', '*.desk.example', 'desk.acme.test'], $billing);
    assert_true(str_contains($vhost, 'server_name desk.example *.desk.example desk.acme.test;'), $vhost);
    assert_true(str_contains($vhost, "server_name billing.desk.example;\n"), 'an exact name wins over the wildcard');
    assert_true(str_contains($vhost, 'root /home/sites/mh_site7/desk-cloud/code/public;'));
    assert_same(2, substr_count($vhost, 'fastcgi_pass unix:/run/php/managehost-mh_dc7.sock;'), 'billing runs in desk-cloud\'s own pool');
    assert_true(str_contains($vhost, 'fastcgi_pass unix:/run/php/mh_site7.sock;'), 'Desk in the site\'s');
    assert_true(str_contains($vhost, 'fastcgi_param SCRIPT_FILENAME $realpath_root/index.php;'), 'every path is index.php');
    assert_true(str_contains($vhost, "location = /stripe-webhook.php {\n        limit_except POST { deny all; }"));
    assert_same(2, substr_count($vhost, 'ssl_verify_client on;'), 'origin pulls on both');
    assert_true(!str_contains(cloud_vhost(['app_preset' => AppPresets::DESK, 'domain' => 'desk.example'], ['desk.example'], null), 'billing.'), 'plain Desk has none');
    assert_throws(\Exception::class, fn () => cloud_vhost($site, ['desk.example; return 200'], null));
    assert_throws(\Exception::class, fn () => cloud_vhost($site, ['desk.example'], ['host' => 'billing.desk.example', 'root' => '/x; y', 'socket' => '/run/php/a.sock']));
    assert_throws(\Exception::class, fn () => cloud_vhost($site, ['desk.example'], ['host' => 'billing.desk.example', 'root' => '/x', 'socket' => '/tmp/a.sock; x']));

    $db = cloud_db();
    $db->insert('sites', ['id' => 7, 'domain' => 'desk.example', 'zone_id' => 1, 'app_preset' => AppPresets::DESK_CLOUD]);
    $db->insert('site_hostnames', ['site_id' => 7, 'hostname' => 'desk.acme.test', 'status' => 'active', 'ssl_status' => 'active', 'created_at' => '2026-01-01 00:00:00', 'active_at' => '2026-01-01 00:10:00']);
    $db->insert('site_hostnames', ['site_id' => 7, 'hostname' => 'mail.waiting.test', 'status' => 'pending', 'ssl_status' => 'pending_validation', 'created_at' => '2026-01-01 00:00:00']);
    assert_same(['desk.acme.test'], NodeProvisioner::liveHostnames($db, ['id' => 7] + $site), 'only live names');
    assert_same([], NodeProvisioner::liveHostnames($db, ['id' => 7] + $site, 'redirect'), 'organisations\' own domains are served, not redirected');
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
    // On the WILDYE firewall, or being moved to it: organisations' own domains need Cloudflare for SaaS.
    assert_throws(ValidationException::class, fn () => $svc->add(['edge' => 'wildye'] + $site, 'desk.acme.test', null, 1), 'on the WILDYE firewall');
    assert_throws(ValidationException::class, fn () => $svc->add(['edge_target' => 'wildye'] + $site, 'desk.acme.test', null, 1), 'moving to it');
    $db->insert('edge_rollouts', ['site_id' => 7, 'status' => 'monitoring']);
    assert_throws(ValidationException::class, fn () => $svc->add($site, 'desk.acme.test', null, 1), 'being tried on it');
    $db->query('DELETE FROM edge_rollouts');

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

test('desk cloud: desk-cloud runs as its own account (pool, scheduler line, console), and only it reads admin.php', function () {
    $site = ['id' => 7, 'app_preset' => AppPresets::DESK_CLOUD, 'domain' => 'desk.example', 'system_user' => 'mh_site7', 'php_version' => '8.3'];
    $pool = (new \ManageHost\Provisioning\DeskCloudNode(new \ManageHost\Provisioning\System()))->poolConfig($site, '8.3');
    foreach (["[managehost-mh_dc7]", "user = mh_dc7\n", 'listen = /run/php/managehost-mh_dc7.sock',
        'php_admin_value[open_basedir] = /home/sites/mh_site7/desk-cloud/:/home/sites/mh_site7/current/:/home/sites/mh_site7/releases/:/usr/share/php/:/dev/urandom',
        'php_admin_value[session.save_path] = /home/sites/mh_site7/desk-cloud/.home/tmp/sessions', 'error_log] = /home/sites/mh_site7/logs/desk-cloud-error.log',
        'env[DESK_CLOUD_CONFIG] = "/home/sites/mh_site7/desk-cloud/config.php"', 'disable_functions] = exec,passthru'] as $want) {
        assert_true(str_contains($pool, $want), "pool: {$want}\n{$pool}");
    }
    assert_true(!str_contains($pool, 'DESK_HOSTED'), 'the billing site isn\'t Desk');
    assert_throws(\Exception::class, fn () => Templates::render('fpm-pool.conf', ['domain' => 'x', 'user' => 'u', 'home' => '/h', 'socket' => '/run/php/x.sock', 'phpVersion' => '8.3', 'maxChildren' => 2, 'openBasedir' => '/h/:/etc/../x']));
    // The site's own pool is as it always was.
    $plain = Templates::render('fpm-pool.conf', ['domain' => 'x', 'user' => 'mh_site7', 'home' => '/home/sites/mh_site7', 'socket' => '/run/php/x.sock', 'phpVersion' => '8.3', 'maxChildren' => 2]);
    assert_true(str_contains($plain, "php_admin_value[open_basedir] = /home/sites/mh_site7/:/usr/share/php/:/dev/urandom\n") && str_contains($plain, "env[TMPDIR] = /home/sites/mh_site7/tmp\n") && str_contains($plain, 'logs/php-error.log'));

    // The scheduler: Desk's work as the site, the platform's as desk-cloud.
    $line = \ManageHost\Provisioning\AppServices::cloudCronLine($site, '/home/sites/mh_site7', '/opt/php83');
    assert_true(str_starts_with($line, '* * * * * mh_dc7 PATH=/opt/php83:') && str_contains($line, "exec php code/bin/desk-cloud due --platform") && str_contains($line, 'DESK_CLOUD_CONFIG=/home/sites/mh_site7/desk-cloud/config.php')
        && str_contains($line, '>> /home/sites/mh_site7/logs/desk-cloud.log 2>&1'), $line);
    assert_same('', \ManageHost\Provisioning\AppServices::cloudCronLine(['app_preset' => AppPresets::DESK] + $site, '/home/sites/mh_site7', '/opt/php83'));

    // Console: `desk-cloud …` runs as mh_dc7, never as the site, and only on Desk cloud sites.
    assert_same(['desk-cloud', 'org:list'], \ManageHost\Provisioning\SiteCommand::resolve('desk-cloud org:list', '8.3'));
    $cmd = \ManageHost\Provisioning\DeskCloudNode::command($site, ['health'], 60);
    $at = array_search('runuser', $cmd, true);
    assert_same(['runuser', '-u', 'mh_dc7', '--'], array_slice($cmd, $at, 4));
    assert_same(['/usr/bin/php8.3', '/home/sites/mh_site7/desk-cloud/code/bin/desk-cloud', 'health'], array_slice($cmd, -3));
    assert_true(in_array('HOME=/home/sites/mh_site7/desk-cloud/.home', $cmd, true));
    assert_throws(\Exception::class, fn () => \ManageHost\Provisioning\DeskCloudNode::command(['app_preset' => AppPresets::DESK] + $site, ['health'], 60));
});

test('desk cloud: the panel keeps admin.php and the platform key sealed, and sends them to each server sealed to it', function () {
    $db = cloud_db();
    $db->insert('sites', ['id' => 7, 'domain' => 'desk.example', 'zone_id' => 1, 'app_preset' => AppPresets::DESK_CLOUD, 'system_user' => 'mh_site7']);
    $site = $db->first('SELECT * FROM sites WHERE id = 7');
    $jobs = new \ManageHost\Services\JobQueue($db);
    $svc = new \ManageHost\Services\DeskCloudService($db, $jobs);
    $template = \ManageHost\Services\DeskCloudService::configTemplate($site);
    assert_true(str_contains($template, "'storage_root' => '/home/sites/mh_site7/desk-cloud/orgs'") && str_contains($template, "'url' => 'https://billing.desk.example/'"), $template);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $svc->saveSettings($site, 'not php', null));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $svc->setCode($site, 'not a repo', 'main'));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $svc->dispatch($site, 'code', null), 'repository');

    $svc->saveSettings($site, $template, "<?php\nreturn ['billing' => ['stripe' => ['secret_key' => 'rk_test_SECRET']]];\n");
    $row = $db->first('SELECT * FROM sites WHERE id = 7');
    assert_true(!str_contains((string) $row['desk_cloud_admin_sealed'], 'rk_test_SECRET'), 'sealed, not stored as it is');
    assert_true(str_contains(\ManageHost\Nodes\Sealer::fromVault((string) $row['desk_cloud_admin_sealed']), 'rk_test_SECRET'));
    $key = \ManageHost\Nodes\Sealer::fromVault((string) $row['desk_cloud_platform_key_sealed']);
    assert_same(32, strlen((string) base64_decode($key, true)));
    // Saved again without admin.php: kept; the platform key never changes.
    $svc->saveSettings($row, $template, null);
    $again = $db->first('SELECT * FROM sites WHERE id = 7');
    assert_same($row['desk_cloud_admin_sealed'], $again['desk_cloud_admin_sealed']);
    assert_same($key, \ManageHost\Nodes\Sealer::fromVault((string) $again['desk_cloud_platform_key_sealed']));

    $svc->setCode($again, 'git@github.com:acme/desk-cloud.git', 'main');
    $withKey = $db->first('SELECT * FROM sites WHERE id = 7');
    assert_true(str_starts_with((string) $withKey['desk_cloud_key_public'], 'ssh-ed25519 '));
    $svc->setCode($withKey, 'git@github.com:acme/desk-cloud.git', 'release');
    assert_same($withKey['desk_cloud_key_public'], $db->first('SELECT * FROM sites WHERE id = 7')['desk_cloud_key_public'], 'same repository, same key');
    assert_same('site.desk_cloud_publish', $db->first('SELECT type FROM jobs WHERE id = ?', [$svc->dispatch($withKey, 'settings', null)])['type']);
    assert_throws(\Exception::class, fn () => $svc->dispatch(['app_preset' => AppPresets::DESK] + $withKey, 'nonsense', null));
});

test('desk cloud: config.php\'s reader line is filled in with the registry\'s read-only user', function () {
    $site = ['id' => 7, 'domain' => 'desk.example', 'system_user' => 'mh_site7', 'app_preset' => AppPresets::DESK_CLOUD];
    $a = ['database' => 'u3_dcreg', 'reader' => 'dc7_ro', 'reader_pass' => "pa'ss", 'host' => '10.0.0.5'];
    $out = \ManageHost\Services\DeskCloudService::withReader(\ManageHost\Services\DeskCloudService::configTemplate($site), $a);
    assert_true(str_contains($out, "'reader' => ['host' => '10.0.0.5', 'port' => 3306, 'name' => 'u3_dcreg', 'user' => 'dc7_ro', 'pass' => 'pa\\'ss'],"), $out);
    assert_true(str_contains($out, "'org_db' => ['host' => '10.0.0.5', 'port' => 3306"), 'organisations\' databases are on the same server');
    $file = tempnam(sys_get_temp_dir(), 'dc');
    file_put_contents($file, $out);
    assert_same("pa'ss", (require $file)['reader']['pass'], 'still valid PHP');
    unlink($file);
    assert_same('dc7', \ManageHost\Services\DeskCloudService::accountPrefix($site));
});
