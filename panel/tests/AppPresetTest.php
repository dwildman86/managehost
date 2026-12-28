<?php
declare(strict_types=1);

use ManageHost\Provisioning\AppPresets;
use ManageHost\Provisioning\DeskImport;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\Templates;

function preset_vhost(array $site): string
{
    return Templates::render('nginx-site.conf', [
        'domain' => 'desk.example', 'serverNames' => ['desk.example'], 'root' => '/home/sites/mh_site7/current', 'socket' => '/run/php/mh_site7.sock',
        'certificate' => '/etc/c.pem', 'privateKey' => '/etc/k.pem', 'logDir' => '/home/sites/mh_site7/logs', 'originPulls' => false, 'originPullCa' => '',
        'suspended' => false, 'preset' => AppPresets::nginx($site),
    ]);
}

test('presets: GhostParse Desk serves its top folder with its private files blocked and its app shell never cached', function () {
    $vhost = preset_vhost(['app_preset' => AppPresets::DESK]);
    assert_true(str_contains($vhost, 'location ~ ^/(?:app|storage|tests|vendor|dist|node_modules)(?:/|$) { deny all; }'), $vhost);
    assert_true(str_contains($vhost, '(?:config\.php|config\.php\.tmp|setup-preset\.php|install-cli\.php|security-reset\.php|reseal\.php|export-mail\.php|composer\.json'), 'private files');
    assert_true(strpos($vhost, 'deny all; }') < strpos($vhost, 'location ~ \.php$'), 'blocked before PHP runs anything');
    assert_true(str_contains($vhost, "location = /sw.js {\n        include /etc/nginx/managehost/snippets/security-headers.conf;\n        add_header Cache-Control \"no-cache\" always;"), $vhost);
    assert_true(str_contains($vhost, 'location = /manifest.php {') && substr_count($vhost, 'fastcgi_pass unix:/run/php/mh_site7.sock;') === 2);
    $plain = preset_vhost([]);
    assert_true(!str_contains($plain, 'sw.js') && !str_contains($plain, 'app|storage'), 'other sites are unchanged');
});

test('presets: Desk gets its settings path and git updates in PHP-FPM, outside every release', function () {
    $pool = Templates::render('fpm-pool.conf', ['domain' => 'desk.example', 'user' => 'mh_site7', 'home' => '/home/sites/mh_site7', 'socket' => '/run/php/x.sock',
        'phpVersion' => '8.4', 'maxChildren' => 5, 'env' => AppPresets::phpEnv(['app_preset' => AppPresets::DESK], '/home/sites/mh_site7')]);
    assert_true(str_contains($pool, "env[WEBMAIL_CONFIG] = \"/home/sites/mh_site7/shared/desk/config.php\"\nenv[DESK_UPDATES] = \"git\"\n"), $pool);
    assert_same([], AppPresets::phpEnv(['app_preset' => 'unknown'], '/h'));
    assert_same(['shared/desk'], AppPresets::privateDirs(['app_preset' => AppPresets::DESK]));
    assert_same(['docroot' => '.', 'shared_paths' => ['storage'], 'scheduler' => 'php due.php'], AppPresets::deploy(AppPresets::DESK));
    assert_true(AppPresets::valid('') && AppPresets::valid(AppPresets::DESK) && !AppPresets::valid('drupal'));
    foreach (AppPresets::wafExclusions(AppPresets::DESK) as [$path, $ids, $fields, $note]) {
        assert_true(\ManageHost\Provisioning\Waf::validPath($path) && \ManageHost\Provisioning\Waf::validRules($ids), "{$path} {$ids}");
        assert_true($fields === '' || (\ManageHost\Provisioning\Waf::targets($fields) !== null && !\ManageHost\Provisioning\Waf::hasRange($ids)), "{$path} {$fields}");
        assert_true($note !== '' && strlen($note) <= 255);
    }
    // The preset's exclusions render, and the API is no longer exempt from the attack rules as a whole.
    $rows = array_map(static fn ($x, $i) => ['id' => $i + 1, 'path_prefix' => $x[0], 'rule_ids' => $x[1], 'target' => $x[2] ?: null], AppPresets::wafExclusions(AppPresets::DESK), array_keys(AppPresets::wafExclusions(AppPresets::DESK)));
    $conf = (string) \ManageHost\Provisioning\Waf::render(['id' => 1, 'domain' => 'desk.test', 'waf_mode' => 'block'], $rows);
    assert_true(!str_contains($conf, 'ruleRemoveById=930000-944999'));
    assert_true(str_contains($conf, 'SecRule ARGS_GET:a "@rx ^(?:send|draft|scheduled|templates/save|push/action)$" "t:none,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.html,'));
    assert_true(str_contains($conf, 'SecRule REQUEST_FILENAME "@beginsWith /webhook.php" "id:11001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920000-949999"'));
    assert_same([['/api.php', '930000-944999']], AppPresets::retiredWafExclusions(AppPresets::DESK));
});

test('desk import: settings keep the key and secrets and take the new database; dumps must stay in their database', function () {
    $old = ['key' => 'S2V5', 'db' => ['host' => 'localhost', 'port' => 3306, 'name' => 'acme_mail', 'user' => 'acme_mail', 'pass' => 'old', 'prefix' => 'wm_'],
        'ghostparse' => ['api_key' => 'ek_live_1', 'webhook_secret' => 'whsec_1'], 'base_url' => 'https://acme.example/mail'];
    $new = DeskImport::rewriteConfig($old, ['host' => '127.0.0.1', 'port' => 3306, 'name' => 'u3_desk', 'user' => 'u3_desk', 'pass' => 'new'], 'https://desk.acme.example/');
    assert_same(['host' => '127.0.0.1', 'port' => 3306, 'name' => 'u3_desk', 'user' => 'u3_desk', 'pass' => 'new', 'prefix' => 'wm_'], $new['db']);
    assert_same('S2V5', $new['key']);
    assert_same($old['ghostparse'], $new['ghostparse']);
    assert_same('https://desk.acme.example', $new['base_url']);
    assert_same('https://acme.example/mail', DeskImport::rewriteConfig($old, $new['db'])['base_url'], 'the address stays unless given');
    assert_throws(ProvisioningException::class, fn () => DeskImport::rewriteConfig($old, $new['db'], 'http://insecure.example'));
    assert_same($new, eval('?>' . DeskImport::render($new)));

    $dir = sys_get_temp_dir() . '/mh-desk-' . bin2hex(random_bytes(3));
    mkdir($dir);
    file_put_contents("{$dir}/ok.sql", "-- dump\nDROP TABLE IF EXISTS `wm_messages`;\nCREATE TABLE `wm_messages` (id INT);\nINSERT INTO `wm_messages` VALUES (1);\n");
    file_put_contents("{$dir}/use.sql", "CREATE DATABASE IF NOT EXISTS `acme_mail`;\nUSE `acme_mail`;\nCREATE TABLE t (id INT);\n");
    file_put_contents("{$dir}/junk.sql", "hello\n");
    $gz = gzopen("{$dir}/ok.sql.gz", 'wb');
    gzwrite($gz, (string) file_get_contents("{$dir}/ok.sql"));
    gzclose($gz);
    try {
        assert_same(null, DeskImport::dumpProblem("{$dir}/ok.sql"));
        assert_same(null, DeskImport::dumpProblem("{$dir}/ok.sql.gz"));
        assert_true(str_contains((string) DeskImport::dumpProblem("{$dir}/use.sql"), 'switches to its own database'));
        assert_true(str_contains((string) DeskImport::dumpProblem("{$dir}/junk.sql"), "doesn't look like"));
        assert_true(str_contains((string) DeskImport::dumpProblem("{$dir}/none.sql"), 'No dump'));
    } finally {
        exec('rm -rf ' . escapeshellarg($dir));
    }
});
