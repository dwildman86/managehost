<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Edge\EdgeApi;
use ManageHost\Edge\EdgeConfig;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Edge\EdgeReports;
use ManageHost\Edge\EdgeRules;
use ManageHost\Edge\EdgeTrust;
use ManageHost\Edge\Signature;

/** A fresh MySQL database with every migration, or null when MySQL isn't here (the test is skipped). */
function wfw_db(): ?Database
{
    static $pdo = null;
    if ($pdo === null) {
        try {
            $pdo = new PDO('mysql:unix_socket=/var/run/mysqld/mysqld.sock', 'root', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
        } catch (\Throwable) {
            $pdo = false;
        }
    }
    if ($pdo === false) {
        echo "    (MySQL not available: skipped)\n";
        return null;
    }
    $pdo->exec('DROP DATABASE IF EXISTS mh_unit_edge');
    $pdo->exec('CREATE DATABASE mh_unit_edge CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci');
    $pdo->exec('USE mh_unit_edge');
    $pdo->exec("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO', time_zone = '+00:00'");
    $files = glob(MH_ROOT . '/migrations/*.sql') ?: [];
    sort($files);
    foreach ($files as $file) {
        $sql = (string) preg_replace('/^\s*--.*$/m', '', (string) file_get_contents($file));
        foreach (array_filter(array_map('trim', explode(';', $sql))) as $statement) {
            $pdo->exec($statement);
        }
    }
    return new Database($pdo);
}

/** A live site on one server with a zone, on $edge. @return array{site: int, zone: int, server: int} */
function wfw_site(Database $db, string $domain = 'shop.example', string $edge = 'wildye'): array
{
    $now = gmdate('Y-m-d H:i:s');
    $user = (int) ($db->scalar("SELECT id FROM users WHERE email = 'owner@example.test'") ?: $db->insert('users', ['name' => 'Owner', 'email' => 'owner@example.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => $now]));
    $server = (int) ($db->scalar("SELECT id FROM servers WHERE name = 'web-1'") ?: $db->insert('servers', ['name' => 'web-1', 'public_ipv4' => '198.51.100.5', 'status' => 'active', 'created_at' => $now]));
    $zone = $db->insert('zones', ['user_id' => $user, 'name' => $domain, 'cf_zone_id' => 'cf-' . md5($domain), 'status' => 'active', 'created_at' => $now]);
    $site = $db->insert('sites', [
        'user_id' => $user, 'domain' => $domain, 'system_user' => 'u' . substr(md5($domain), 0, 8), 'php_version' => '8.3', 'zone_id' => $zone,
        'status' => 'active', 'edge' => $edge, 'cert_issuer' => $edge === 'cloudflare' ? 'cloudflare' : 'letsencrypt', 'created_at' => $now,
    ]);
    $db->insert('site_placements', ['site_id' => $site, 'server_id' => $server, 'status' => 'active', 'in_rotation' => 1, 'created_at' => $now]);
    return ['site' => $site, 'zone' => $zone, 'server' => $server];
}

/** A request signed as the edge signs it. @return array<string, string> */
function wfw_headers(string $node, string $key, string $method, string $path, int $t, string $body = ''): array
{
    return ['x-wfw-node' => $node, 'x-wfw-time' => (string) $t, 'x-wfw-signature' => Signature::sign($key, $method, $path, $t, $body)];
}

test('edge firewall: signatures match the edge (Go) and refuse old, changed or foreign requests', function () {
    $body = '{"node":"edge-1"}';
    // Computed by wildye-firewall's control.Sign with the same inputs.
    assert_same('6adba742a779c5319f3b0ec4abcbbb04cda69fafa91e100fb29e2989c158749a', Signature::sign('k3y-for-tests', 'POST', '/edge/v1/report', 1767225600, $body));
    $sig = Signature::sign('k3y-for-tests', 'POST', '/edge/v1/report', 1767225600, $body);
    assert_true(Signature::verify('k3y-for-tests', 'POST', '/edge/v1/report', 1767225600, $body, $sig, 1767225600 + 299));
    assert_true(!Signature::verify('k3y-for-tests', 'POST', '/edge/v1/report', 1767225600, $body, $sig, 1767225600 + 301), 'too old');
    assert_true(!Signature::verify('k3y-for-tests', 'POST', '/edge/v1/report', 1767225600, $body . ' ', $sig, 1767225600), 'body changed');
    assert_true(!Signature::verify('another-key', 'POST', '/edge/v1/report', 1767225600, $body, $sig, 1767225600), 'other key');
    assert_true(!Signature::verify('k3y-for-tests', 'GET', '/edge/v1/report', 1767225600, $body, $sig, 1767225600), 'other method');
});

test('edge firewall: a site\'s rules are checked and tidied before the edge sees them', function () {
    $r = EdgeRules::validate(['description' => ' Office only ', 'action' => 'allow', 'paths' => "/admin/\r\n\n/wp-login.php", 'ips' => "203.0.113.0/24\n2001:db8::/32", 'methods' => 'get, post', 'user_agent' => '']);
    assert_same(['Office only', 'allow', "/admin/\n/wp-login.php", "203.0.113.0/24\n2001:db8::/32", 'GET POST'], [$r['description'], $r['action'], $r['paths'], $r['ips'], $r['methods']]);
    $errors = fn (array $in) => array_keys(assert_throws(ValidationException::class, fn () => EdgeRules::validate($in))->errors);
    assert_same(['paths'], $errors(['description' => 'x', 'action' => 'block']), 'a block rule with nothing to match would block everything');
    assert_same(['paths'], $errors(['description' => 'x', 'action' => 'block', 'paths' => 'admin']), 'paths start with /');
    assert_same(['ips'], $errors(['description' => 'x', 'action' => 'block', 'ips' => '300.1.1.1']));
    assert_same(['methods'], $errors(['description' => 'x', 'action' => 'block', 'methods' => 'TRACE']));
    assert_same(['user_agent'], $errors(['description' => 'x', 'action' => 'challenge', 'user_agent' => '(?!curl)']), 'RE2 has no look-ahead');
    assert_same(['rate_rps'], $errors(['description' => 'x', 'action' => 'rate', 'paths' => '/login', 'rate_rps' => '0']));
    $rate = EdgeRules::validate(['description' => 'slow', 'action' => 'rate', 'paths' => '/login', 'rate_rps' => '0.2', 'rate_burst' => '5']);
    assert_same([0.2, 5], [$rate['rate_rps'], $rate['rate_burst']]);
    assert_same('challenge', EdgeRules::validate(['description' => 'everyone', 'action' => 'challenge'])['action'], 'a challenge for every request is allowed');
});

test('edge firewall: servers trust Cloudflare and the edges for the visitor address, and only the edge key gets in', function () {
    $key = str_repeat('ab', 32);
    $conf = EdgeTrust::keyConfig($key);
    assert_true(str_contains($conf, 'map $http_x_wfw_key $mh_edge_key_ok') && str_contains($conf, "\"{$key}\" 1;") && str_contains($conf, 'default 0;'));
    $realip = EdgeTrust::realipConfig(['173.245.48.0/20'], ['203.0.113.10', '2001:db8::10'], true);
    foreach (['set_real_ip_from 173.245.48.0/20;', 'set_real_ip_from 203.0.113.10;', 'set_real_ip_from 2001:db8::10;', 'real_ip_header CF-Connecting-IP;', 'include /etc/nginx/managehost/edge-key.conf;'] as $line) {
        assert_true(str_contains($realip, $line), "realip has {$line}");
    }
    $nokey = EdgeTrust::realipConfig(['173.245.48.0/20'], [], false);
    assert_true(!str_contains($nokey, 'edge-key.conf') && str_contains($nokey, '$mh_edge_key_ok') && str_contains($nokey, 'default 0;'), 'without a key every vhost still has the variable, and nobody passes');
    $closed = EdgeTrust::ufwRules(['173.245.48.0/20'], ['203.0.113.10'], false);
    $open = EdgeTrust::ufwRules(['173.245.48.0/20'], ['203.0.113.10'], true);
    $from = static fn (array $rules) => array_map(static fn ($r) => $r[4], $rules);
    assert_same(['173.245.48.0/20', '203.0.113.10'], $from($closed));
    assert_same('managehost-cf wildye edge', $closed[1][10]);
    assert_same(['any'], $from($open), 'a direct site opens 80/443 to everyone');
});

test('edge firewall: the site vhost refuses requests without the edge key once a site is settled on the edge', function () {
    $tpl = file_get_contents(MH_ROOT . '/templates/nginx-site.conf.php');
    assert_true(str_contains($tpl, 'if ($mh_edge_ok = 0) { return 403; }') && str_contains($tpl, 'if ($remote_addr = 127.0.0.1) { set $mh_edge_ok 1; }'));
    assert_true(str_contains($tpl, '<?php if (!empty($edgeOnly)): ?>'), 'only for sites on the edge');
});

test('edge firewall: edge servers, their config and the signed endpoints', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $saved = Config::all();
    Config::set(['app' => ['panel_domain' => 'panel.example'], 'edge_firewall' => ['acme_email' => 'ops@example.test']]);
    try {
        assert_same('https://panel.example/edge/v1', EdgeNodes::controlUrl());
        $nodes = new EdgeNodes($db);
        [$node, $key] = $nodes->add('edge-lon-1', '203.0.113.10', '2a03:2880:f10c::10');
        assert_same(64, strlen($key));
        assert_same('new', $node['status']);
        assert_throws(ValidationException::class, fn () => $nodes->add('edge-lon-1', '203.0.113.11'), 'names are unique');
        assert_throws(ValidationException::class, fn () => $nodes->add('edge-2', '10.0.0.1'), 'a private address can\'t be an edge');
        $ids = wfw_site($db);
        $cf = wfw_site($db, 'other.example', 'cloudflare');
        (new EdgeRules($db))->add($ids['site'], ['description' => 'no sign-in', 'action' => 'block', 'paths' => '/wp-login.php'], null);
        $db->insert('blocked_ips', ['ip' => '45.95.147.11', 'source' => 'manual', 'reason' => 'scanner', 'created_at' => gmdate('Y-m-d H:i:s')]);
        $db->update('edge_nodes', ['status' => 'active'], 'id = ?', [$node['id']]);
        $node = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]);

        $cfg = (new EdgeConfig($db))->build($node);
        assert_same('edge-lon-1', $cfg['node']);
        assert_same([$ids['site']], array_column($cfg['sites'], 'id'), 'only sites on the WILDYE firewall');
        $site = $cfg['sites'][0];
        assert_same(['shop.example', 'www.shop.example'], $site['hosts']);
        assert_same(['198.51.100.5:443'], $site['origins']);
        assert_same(['https', 'shop.example'], [$site['origin_scheme'], $site['origin_server_name']]);
        assert_same('block', $site['rules'][0]['action']);
        assert_same(['/wp-login.php'], $site['rules'][0]['path_prefix']);
        assert_same('45.95.147.11', $cfg['bans'][0]['cidr']);
        assert_same(64, strlen($cfg['origin_key']));
        assert_same('ops@example.test', $cfg['acme']['email']);

        $api = new EdgeApi($db);
        $t = time();
        assert_same(401, $api->handle('GET', '/edge/v1/config', ['x-wfw-node' => 'edge-lon-1', 'x-wfw-time' => (string) $t, 'x-wfw-signature' => 'nope'], '', $t)->status);
        assert_same(401, $api->handle('GET', '/edge/v1/config', wfw_headers('edge-lon-1', 'wrong', 'GET', '/edge/v1/config', $t), '', $t)->status);
        assert_same(401, $api->handle('GET', '/edge/v1/config', wfw_headers('edge-lon-1', $key, 'GET', '/edge/v1/config', $t - 3600), '', $t)->status, 'replayed an hour later');
        $res = $api->handle('GET', '/edge/v1/config', wfw_headers('edge-lon-1', $key, 'GET', '/edge/v1/config', $t), '', $t);
        assert_same(200, $res->status);
        $etag = trim((string) $res->headers['ETag'], '"');
        assert_true(Signature::verify($key, '200', '/config', (int) $res->headers['X-WFW-Time'], $res->body, (string) $res->headers['X-WFW-Signature'], $t), 'the answer is signed for the edge to check');
        assert_same('edge-lon-1', json_decode($res->body, true)['node']);
        $again = $api->handle('GET', '/edge/v1/config', wfw_headers('edge-lon-1', $key, 'GET', '/edge/v1/config', $t) + ['if-none-match' => "\"{$etag}\""], '', $t);
        assert_same(304, $again->status, 'unchanged config is not sent again');
        assert_true($db->scalar('SELECT last_seen_at FROM edge_nodes WHERE id = ?', [$node['id']]) !== null);

        // A new key: the old one stops working at once.
        $newKey = $nodes->rotateKey((int) $node['id']);
        assert_same(401, $api->handle('GET', '/edge/v1/config', wfw_headers('edge-lon-1', $key, 'GET', '/edge/v1/config', $t), '', $t)->status);
        assert_same(200, $api->handle('GET', '/edge/v1/config', wfw_headers('edge-lon-1', $newKey, 'GET', '/edge/v1/config', $t), '', $t)->status);
        assert_throws(ValidationException::class, fn () => $nodes->setStatus((int) $node['id'], 'paused'), 'the last edge in service can\'t be taken out while sites use it');
        assert_same(null, EdgeConfig::unsupported($db->first('SELECT * FROM sites WHERE id = ?', [$cf['site']]), 'wildye', $db));

        // Alerts: an edge in service that stops checking in, and a certificate that hasn't renewed.
        $db->update('sites', ['cert_expires_at' => gmdate('Y-m-d H:i:s', $t + 2 * 86400), 'cert_renew_error' => 'rateLimited'], 'id = ?', [$ids['site']]);
        $keys = static fn (int $at) => array_column((new \ManageHost\Alerts\Alerts($db))->conditions($at), 'severity', 'key');
        assert_true(!isset($keys($t)['edge.offline.edge-lon-1']), 'heard from just now');
        $later = $keys($t + 600);
        assert_same('critical', $later['edge.offline.edge-lon-1'] ?? null);
        assert_same('critical', $later["cert.letsencrypt.{$ids['site']}"] ?? null);
    } finally {
        Config::set($saved);
    }
});

test('edge firewall: reports become analytics, platform-wide bans and Under Attack notices', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $saved = Config::all();
    Config::set(['app' => ['panel_domain' => 'panel.example']]);
    try {
        [$node, $key] = (new EdgeNodes($db))->add('edge-lon-1', '203.0.113.10');
        $db->update('edge_nodes', ['status' => 'active'], 'id = ?', [$node['id']]);
        $ids = wfw_site($db);
        $t = strtotime('2026-12-12 10:03:00 UTC');
        $ev = fn (string $verdict, string $ip, int $at, array $more = []) => $more + ['at' => gmdate('Y-m-d\TH:i:s\Z', $at), 'node' => 'edge-lon-1', 'site_id' => $ids['site'], 'ip' => $ip, 'verdict' => $verdict, 'rule' => 'sqli', 'method' => 'GET', 'host' => 'shop.example', 'uri' => '/?id=1%27', 'ua' => 'sqlmap'];
        $report = ['node' => 'edge-lon-1', 'version' => '0.1.0', 'at' => gmdate('Y-m-d\TH:i:s\Z', $t), 'events' => [
            $ev('block', '81.2.69.1', $t - 60), $ev('block', '81.2.69.1', $t - 50), $ev('rate_limited', '81.2.69.2', $t - 40, ['rule' => 'rate']),
            $ev('challenge', '81.2.69.3', $t - 30, ['rule' => 'attack']), $ev('logged', '81.2.69.4', $t - 20),
            $ev('ban', '81.2.69.1', $t - 10, ['site_id' => 0, 'until' => gmdate('Y-m-d\TH:i:s\Z', $t + 3600)]),
            $ev('attack_on', '', $t - 5, ['reason' => '950 req/s']),
            $ev('block', 'not-an-ip', $t), $ev('block', '81.2.69.9', $t, ['site_id' => 999]),
        ], 'counts' => ['requests' => 1200, $ids['site'] . '|block' => 2], 'sites' => [['id' => $ids['site'], 'mode' => 'normal', 'under_attack' => '950 req/s', 'origins' => ['198.51.100.5:443' => true]]]];
        $body = json_encode($report);
        $api = new EdgeApi($db);
        $res = $api->handle('POST', '/edge/v1/report', wfw_headers('edge-lon-1', $key, 'POST', '/edge/v1/report', $t, $body), $body, $t);
        assert_same(200, $res->status, $res->body);
        assert_same(5, (int) $db->scalar('SELECT COUNT(*) FROM edge_pending'), 'blocks, limits, checks and the ban are kept; logged-only, junk and unknown sites are not');
        $attack = $db->first('SELECT * FROM attack_mode_events ORDER BY id DESC LIMIT 1');
        assert_true($attack !== null && str_starts_with((string) $attack['message'], 'WILDYE firewall:'), 'Under Attack switched on by the edge is noted');
        assert_same('0.1.0', $db->scalar('SELECT version FROM edge_nodes WHERE id = ?', [$node['id']]));

        $fake = new FakeCloudflare();
        $firewall = new \ManageHost\Security\Firewall($db, $fake->client());
        $log = (new EdgeReports($db))->tick($firewall, strtotime('2026-12-12 10:16:00 UTC'));
        $ban = $db->first("SELECT * FROM blocked_ips WHERE ip LIKE '81.2.69.1%'");
        assert_true($ban !== null && $ban['source'] === 'edge' && $ban['expires_at'] !== null, 'the edge\'s ban is applied platform-wide: ' . implode('; ', $log));
        $counts = $db->all("SELECT action, client_ip, events FROM edge_counts WHERE source = 'wildye' ORDER BY client_ip");
        assert_same([['block', '81.2.69.1', 2], ['block', '81.2.69.2', 1], ['managed_challenge', '81.2.69.3', 1]], array_map(static fn ($r) => [$r['action'], $r['client_ip'], (int) $r['events']], $counts));
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM edge_pending'), 'flushed once the 15 minutes are over');
        assert_true((int) $db->scalar("SELECT COUNT(*) FROM edge_events WHERE source = 'wildye'") >= 3, 'a sample of requests is kept for the Edge security page');
    } finally {
        Config::set($saved);
    }
});

test('edge firewall: Desk cloud moves without its own customers\' domains, every organisation\'s address under its wildcard', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $ids = wfw_site($db, 'deskcloud.example', 'cloudflare');
    $db->update('sites', ['app_preset' => \ManageHost\Provisioning\AppPresets::DESK_CLOUD, 'include_www' => 0], 'id = ?', [$ids['site']]);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$ids['site']]);
    assert_same(null, EdgeConfig::unsupported($site, 'wildye', $db), 'no organisation domains: it can move');
    $out = (new EdgeConfig($db))->site($site);
    assert_same(['deskcloud.example', '*.deskcloud.example'], $out['hosts'], 'the edges answer for every organisation\'s address');

    // The edges serve the panel's wildcard certificate, but only builds that say they can load it.
    $saved = \ManageHost\Core\Config::all();
    $dir = sys_get_temp_dir() . '/mh-edge-certs-' . getmypid();
    @mkdir($dir, 0700, true);
    \ManageHost\Core\Config::set(array_replace_recursive($saved, ['paths' => ['edge_certs' => $dir]]));
    try {
        file_put_contents(\ManageHost\Edge\EdgeCerts::path((int) $ids['site']), json_encode(['certificate' => "-----BEGIN CERTIFICATE-----\nx\n", 'private_key' => 'k']));
        [$node] = (new \ManageHost\Edge\EdgeNodes($db))->add('edge-certs-' . getmypid() % 1000, '203.0.113.' . (20 + getmypid() % 200));
        $siteIn = static fn (array $cfg) => array_values(array_filter($cfg['sites'], static fn ($s) => $s['id'] === (int) $ids['site']))[0] ?? [];
        $db->update('sites', ['edge' => 'wildye', 'cert_issuer' => 'letsencrypt'], 'id = ?', [$ids['site']]);
        assert_true(!isset($siteIn((new EdgeConfig($db))->build($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']])))['cert_pem']), 'an older build would refuse the field');
        $db->update('edge_nodes', ['report' => json_encode(['features' => ['cert_pem']])], 'id = ?', [$node['id']]);
        $s = $siteIn((new EdgeConfig($db))->build($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']])));
        assert_same(["-----BEGIN CERTIFICATE-----\nx\n", 'k'], [$s['cert_pem'] ?? null, $s['key_pem'] ?? null]);
        // Any site, not only a wildcard: a new edge serves the panel's certificate from the start.
        $plain = wfw_site($db, 'plain-cert.example');
        $db->update('sites', ['edge' => 'wildye', 'cert_issuer' => 'letsencrypt'], 'id = ?', [$plain['site']]);
        file_put_contents(\ManageHost\Edge\EdgeCerts::path((int) $plain['site']), json_encode(['certificate' => "-----BEGIN CERTIFICATE-----\ny\n", 'private_key' => 'k2']));
        $cfg = (new EdgeConfig($db))->build($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]));
        $p = array_values(array_filter($cfg['sites'], static fn ($x) => $x['id'] === (int) $plain['site']))[0] ?? [];
        assert_same('k2', $p['key_pem'] ?? null, 'every site on the edge gets the panel\'s certificate');
        $db->query('DELETE FROM edge_nodes WHERE id = ?', [$node['id']]);
        $db->update('sites', ['edge' => 'cloudflare', 'cert_issuer' => 'cloudflare'], 'id = ?', [$ids['site']]);
    } finally {
        \ManageHost\Core\Config::set($saved);
        array_map('unlink', glob("{$dir}/*") ?: []);
        @rmdir($dir);
    }

    $db->insert('site_hostnames', ['site_id' => $ids['site'], 'hostname' => 'help.acme.test', 'status' => 'pending', 'ssl_status' => 'initializing', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $why = (string) EdgeConfig::unsupported($site, 'wildye', $db);
    assert_true(str_contains($why, '1 organisation domain of their own'), $why);
    assert_same(null, EdgeConfig::unsupported($site, 'cloudflare', $db), 'Cloudflare is always fine');
    $db->query('DELETE FROM site_hostnames WHERE site_id = ?', [$ids['site']]);
});

test('edge firewall: a Let\'s Encrypt order leaves out names a wildcard in it already covers', function () {
    assert_same(['wildyedesk.com', '*.wildyedesk.com'], \ManageHost\Edge\LetsEncrypt::withoutCovered(['wildyedesk.com', 'www.wildyedesk.com', '*.wildyedesk.com']));
    assert_same(['shop.example', 'www.shop.example'], \ManageHost\Edge\LetsEncrypt::withoutCovered(['shop.example', 'www.shop.example']), 'no wildcard: all kept');
    assert_same(['a.b.example', '*.example'], \ManageHost\Edge\LetsEncrypt::withoutCovered(['A.b.example.', '*.example', 'x.example']), 'a wildcard covers one level only');
});

