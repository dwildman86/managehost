<?php
declare(strict_types=1);

use ManageHost\Core\Config;

test('config: server values override defaults, maps merge deeply, lists are replaced', function () {
    $merged = Config::merge(
        ['php' => ['versions' => ['8.5', '8.4', '8.3'], 'max_children' => 10], 'backups' => ['enabled' => false, 'retention_days' => 14], 'firewall' => ['allowlist' => ['1.1.1.1']]],
        ['php' => ['versions' => ['8.4']], 'backups' => ['enabled' => true], 'firewall' => ['allowlist' => []], 'new' => 1],
    );
    assert_same(['8.4'], $merged['php']['versions'], 'list replaced, not merged by index');
    assert_same(10, $merged['php']['max_children'], 'missing key falls back to default');
    assert_same(['enabled' => true, 'retention_days' => 14], $merged['backups']);
    assert_same([], $merged['firewall']['allowlist']);
    assert_same(1, $merged['new']);
});

test('config: a first-release config file gains new settings from defaults.php', function () {
    $dir = sys_get_temp_dir() . '/mh-cfg-' . bin2hex(random_bytes(3));
    mkdir($dir);
    file_put_contents("{$dir}/config.php", "<?php return ['app' => ['panel_domain' => 'p.example.com'], 'php' => ['versions' => ['8.3']]];");
    Config::load("{$dir}/config.php");
    assert_same('p.example.com', Config::get('app.panel_domain'));
    assert_same(['8.3'], Config::get('php.versions'));
    assert_same('/var/log/managehost/panel-auth.log', Config::get('app.auth_log'));
    assert_same(false, Config::get('backups.enabled'));
    assert_same('/etc/ssh/managehost_keys', Config::get('paths.ssh_keys'));
    Config::set([]);
    exec('rm -rf ' . escapeshellarg($dir));
});

test('config: an edited config.php or secrets.php is picked up without a restart; a broken one is ignored', function () {
    $saved = Config::all();
    $dir = sys_get_temp_dir() . '/mh-cfg-' . bin2hex(random_bytes(3));
    mkdir($dir);
    file_put_contents("{$dir}/config.php", "<?php return ['backups' => ['enabled' => false]];");
    Config::load("{$dir}/config.php");
    assert_same(false, Config::reloadIfChanged(), 'nothing changed');
    file_put_contents("{$dir}/config.php", "<?php return ['backups' => ['enabled' => true]];");
    touch("{$dir}/config.php", time() + 5);
    assert_same(true, Config::reloadIfChanged());
    assert_same(true, Config::get('backups.enabled'));
    file_put_contents("{$dir}/secrets.php", "<?php return ['backups' => ['s3' => ['bucket' => 'b']]];");
    assert_same(true, Config::reloadIfChanged(), 'a new secrets.php counts');
    assert_same('b', Config::get('backups.s3.bucket'));
    file_put_contents("{$dir}/config.php", "<?php return ['backups' => ");
    touch("{$dir}/config.php", time() + 10);
    assert_same(false, Config::reloadIfChanged(), 'half-saved file');
    assert_same(true, Config::get('backups.enabled'), 'old settings kept');
    Config::set($saved);
    exec('rm -rf ' . escapeshellarg($dir));
});
