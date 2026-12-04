<?php
declare(strict_types=1);

use ManageHost\Provisioning\Migration;

/** A sqlite stand-in with the columns the migration reads. */
function migration_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, name TEXT, cf_zone_id TEXT)');
    $pdo->exec('CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT, role TEXT, status TEXT, public_ipv4 TEXT, public_ipv6 TEXT, shared_storage_path TEXT)');
    $pdo->exec("INSERT INTO servers (id, name, role, status, public_ipv4) VALUES (1, 'control', 'control', 'active', '81.2.69.10')");
    return new \ManageHost\Core\Database($pdo);
}

test('migration: the config takes the new addresses; other values and other keys are kept', function () {
    $config = <<<'PHP'
<?php
return [
    'db' => ['host' => '127.0.0.1'],
    'server' => [
        'ipv4' => '81.2.69.10',
        'ipv6' => '2a00:1098::10',
        'ssh_host' => '81.2.69.10',
        'ssh_port' => 22,
    ],
    'firewall' => ['allowlist' => ['81.2.69.10']],
    'php' => [
        'versions' => ['8.4', '8.3'],
        'max_children' => 10,
    ],
];
PHP;
    [$text, $changes] = Migration::rewriteConfig($config, '81.2.69.10', '81.2.69.20', '2a00:1098::10', '', ['8.4', '8.3', '8.6']);
    $c = eval('?>' . $text);
    assert_same('81.2.69.20', $c['server']['ipv4']);
    assert_same('', $c['server']['ipv6']);
    assert_same('81.2.69.20', $c['server']['ssh_host']);
    assert_same(['81.2.69.10'], $c['firewall']['allowlist'], 'only the server keys change');
    assert_same(['8.4', '8.3', '8.6'], $c['php']['versions']);
    assert_same('127.0.0.1', $c['db']['host']);
    assert_same(4, count($changes), implode("\n", $changes));

    // A hostname for SFTP stays as it is; an empty IPv6 is filled in.
    $config2 = str_replace(["'ssh_host' => '81.2.69.10'", "'ipv6' => '2a00:1098::10'"], ["'ssh_host' => 'sftp.example.com'", "'ipv6' => ''"], $config);
    [$text2] = Migration::rewriteConfig($config2, '81.2.69.10', '81.2.69.20', '', '2a00:1098::20', []);
    $c2 = eval('?>' . $text2);
    assert_same('sftp.example.com', $c2['server']['ssh_host']);
    assert_same('2a00:1098::20', $c2['server']['ipv6']);
    assert_same(['8.4', '8.3'], $c2['php']['versions']);
});

test('migration: DNS moves every record on the old address, in place, and leaves the rest', function () {
    $fake = new FakeCloudflare();
    $shop = $fake->addZone('shop.example');
    $panelZone = $fake->addZone('host.example');
    $cf = $fake->client();
    $a = $cf->createDnsRecord($shop, ['type' => 'A', 'name' => 'shop.example', 'content' => '81.2.69.10', 'proxied' => true, 'comment' => 'Managed by ManageHost'])['id'];
    $www = $cf->createDnsRecord($shop, ['type' => 'CNAME', 'name' => 'www.shop.example', 'content' => 'shop.example', 'proxied' => true])['id'];
    $mail = $cf->createDnsRecord($shop, ['type' => 'A', 'name' => 'mail.shop.example', 'content' => '81.2.69.99', 'proxied' => false])['id'];
    $aaaa = $cf->createDnsRecord($shop, ['type' => 'AAAA', 'name' => 'shop.example', 'content' => '2a00:1098::10', 'proxied' => true])['id'];
    $panel = $cf->createDnsRecord($panelZone, ['type' => 'A', 'name' => 'panel.host.example', 'content' => '81.2.69.10', 'proxied' => true])['id'];
    $db = migration_db();
    $db->insert('zones', ['name' => 'shop.example', 'cf_zone_id' => $shop]);
    $saved = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(['app' => ['panel_domain' => 'panel.host.example']]);
    try {
        $move = new Migration($db);
        $dry = $move->switchDns($cf, '81.2.69.10', '81.2.69.20', '2a00:1098::10', '', true);
        assert_same(3, count($dry), implode("\n", $dry));
        assert_same('81.2.69.10', $fake->records[$shop][$a]['content'], 'a dry run changes nothing');

        $changes = $move->switchDns($cf, '81.2.69.10', '81.2.69.20', '2a00:1098::10', '');
        assert_same(3, count($changes), implode("\n", $changes));
        assert_same('81.2.69.20', $fake->records[$shop][$a]['content']);
        assert_same(true, $fake->records[$shop][$a]['proxied']);
        assert_same('Managed by ManageHost', $fake->records[$shop][$a]['comment'] ?? null, 'edited in place');
        assert_same('81.2.69.20', $fake->records[$panelZone][$panel]['content'], 'the panel zone too');
        assert_same('81.2.69.99', $fake->records[$shop][$mail]['content'], 'another host is left alone');
        assert_same('shop.example', $fake->records[$shop][$www]['content']);
        assert_true(!isset($fake->records[$shop][$aaaa]), 'AAAA for the old address removed when the new server has no IPv6');
        assert_same([], $move->switchDns($cf, '81.2.69.10', '81.2.69.20', '2a00:1098::10', ''), 'running it again changes nothing');
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
});

test('migration: a site is happy when the new server answers as the old one did', function () {
    $old = [
        ['domain' => 'panel.host.example', 'status' => 302, 'bytes' => 0, 'error' => null],
        ['domain' => 'shop.example', 'status' => 200, 'bytes' => 900, 'error' => null],
        ['domain' => 'api.example', 'status' => 404, 'bytes' => 20, 'error' => null],
        ['domain' => 'static.example', 'status' => null, 'bytes' => 0, 'error' => 'static site (no index.php)'],
        ['domain' => 'broken.example', 'status' => null, 'bytes' => 0, 'error' => 'cannot connect'],
        ['domain' => 'gone.example', 'status' => 200, 'bytes' => 1, 'error' => null],
        ['domain' => 'fixed.example', 'status' => 503, 'bytes' => 1, 'error' => null],
    ];
    $new = [
        ['domain' => 'panel.host.example', 'status' => 302, 'bytes' => 0, 'error' => null],
        ['domain' => 'shop.example', 'status' => 500, 'bytes' => 90, 'error' => null],
        ['domain' => 'api.example', 'status' => 404, 'bytes' => 20, 'error' => null],
        ['domain' => 'static.example', 'status' => null, 'bytes' => 0, 'error' => 'static site (no index.php)'],
        ['domain' => 'broken.example', 'status' => 200, 'bytes' => 5, 'error' => null],
        ['domain' => 'fixed.example', 'status' => 200, 'bytes' => 5, 'error' => null],
    ];
    $rows = array_column(Migration::compare($old, $new), 'ok', 'domain');
    assert_same(['panel.host.example' => true, 'shop.example' => false, 'api.example' => true, 'static.example' => true, 'broken.example' => true, 'gone.example' => false, 'fixed.example' => true], $rows);
});

test('migration: the FastCGI check gets the status and body from a real PHP-FPM pool', function () {
    $fpm = trim((string) shell_exec('ls /usr/sbin/php-fpm* 2>/dev/null | head -n1'));
    if ($fpm === '') {
        echo "    (skipped: no php-fpm)\n";
        return;
    }
    $dir = sys_get_temp_dir() . '/mh-fcgi-' . bin2hex(random_bytes(3));
    mkdir("{$dir}/www", 0755, true);
    file_put_contents("{$dir}/www/index.php", '<?php if (($_SERVER["HTTP_HOST"] ?? "") !== "shop.example" || ($_SERVER["HTTPS"] ?? "") !== "on") { http_response_code(400); } else { http_response_code(201); } echo str_repeat("x", 70000);');
    $user = posix_getpwuid(posix_geteuid())['name'];
    file_put_contents("{$dir}/fpm.conf", "[global]\npid = {$dir}/fpm.pid\nerror_log = {$dir}/fpm.log\ndaemonize = yes\n[t]\n" . ($user === 'root' ? "user = nobody\ngroup = nogroup\n" : '') . "listen = {$dir}/fpm.sock\nlisten.mode = 0666\npm = static\npm.max_children = 1\n");
    exec(escapeshellarg($fpm) . ' ' . ($user === 'root' ? '-R ' : '') . '-y ' . escapeshellarg("{$dir}/fpm.conf") . ' 2>&1', $o, $code);
    try {
        assert_same(0, $code, implode("\n", $o));
        for ($i = 0; $i < 40 && !file_exists("{$dir}/fpm.sock"); $i++) {
            usleep(100_000);
        }
        $out = Migration::fastcgi("{$dir}/fpm.sock", ['REQUEST_METHOD' => 'GET', 'SCRIPT_FILENAME' => "{$dir}/www/index.php", 'HTTP_HOST' => 'shop.example', 'HTTPS' => 'on', 'SERVER_PROTOCOL' => 'HTTP/1.1']);
        assert_true(str_contains($out, 'Status: 201'), substr($out, 0, 200));
        assert_true(substr_count($out, 'x') >= 70000, 'a body larger than one record arrives whole');
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => Migration::fastcgi("{$dir}/missing.sock", []));
    } finally {
        if (is_file("{$dir}/fpm.pid")) {
            posix_kill((int) file_get_contents("{$dir}/fpm.pid"), SIGTERM);
            usleep(300_000);
        }
        exec('rm -rf ' . escapeshellarg($dir));
    }
});
