<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Security\GeoIp;
use ManageHost\Security\ThreatMap;

/** The country database unpacked into a temporary folder (as on a fresh control server). */
function tm_geo_dir(): string
{
    static $dir = null;
    if ($dir === null) {
        $dir = sys_get_temp_dir() . '/mh-geo-test-' . getmypid();
        @mkdir($dir, 0700, true);
        Config::set(['paths' => ['geoip' => $dir]]);
    }
    return $dir;
}

function tm_db(): \ManageHost\Core\Database
{
    tm_geo_dir();
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, name TEXT)');
    $pdo->exec('CREATE TABLE sites (id INTEGER PRIMARY KEY, domain TEXT)');
    $pdo->exec('CREATE TABLE edge_counts (id INTEGER PRIMARY KEY, zone_id INT, bucket TEXT, action TEXT, source TEXT, rule_id TEXT, rule TEXT, client_ip TEXT, country TEXT, asn INT, as_name TEXT, events INT)');
    $pdo->exec('CREATE TABLE waf_events (id INTEGER PRIMARY KEY, site_id INT, occurred_at TEXT, action TEXT, client_ip TEXT, method TEXT, uri TEXT, rule_ids TEXT)');
    $pdo->exec('CREATE TABLE probe_alerts (id INTEGER PRIMARY KEY, site_id INT, occurred_at TEXT, action TEXT, client_ip TEXT, events INT)');
    $pdo->exec('CREATE TABLE blocked_ips (id INTEGER PRIMARY KEY, ip TEXT UNIQUE, source TEXT, reason TEXT, expires_at TEXT, created_at TEXT)');
    $pdo->exec("INSERT INTO zones VALUES (1, 'customer-zone.example')");
    $pdo->exec("INSERT INTO sites VALUES (1, 'customer-site.example')");
    return new \ManageHost\Core\Database($pdo);
}

test('threat map: the bundled country database answers, and private addresses have no country', function () {
    tm_geo_dir();
    assert_same('US', GeoIp::country('8.8.8.8'));
    assert_same('GB', GeoIp::country('81.2.69.142'));
    assert_same('US', GeoIp::country('::ffff:8.8.8.8'), 'IPv4 written as IPv6');
    assert_same('GB', GeoIp::country('2a00:1450:4009::1'));
    foreach (['10.1.2.3', '192.168.0.1', '127.0.0.1', '::1', 'fe80::1', 'not-an-address', ''] as $ip) {
        assert_same(null, GeoIp::country($ip), $ip);
    }
    $status = GeoIp::status();
    assert_same('bundled', $status['source']);
    assert_true((bool) preg_match('/^\d{4}-\d\d$/', (string) $status['month']));
});

test('threat map: DB-IP\'s CSV becomes our file, with gaps, joined ranges and IPv6 per /64', function () {
    $csv = implode("\n", [
        '1.0.0.0,1.0.0.255,AU',
        '1.0.1.0,1.0.3.255,CN',
        '1.0.4.0,1.0.7.255,CN',          // joined to the one before
        '1.0.16.0,1.0.16.255,JP',        // 1.0.8.0 - 1.0.15.255 missing: unknown
        '2a0a:db8::,2a0a:db8:0:ffff:ffff:ffff:ffff:ffff,FR',
        '2a0a:db8:1::,2a0a:db8:1::ff,DE', // starts a /64 ...
        '2a0a:db8:1::100,2a0a:db8:1:0:ffff:ffff:ffff:ffff,NL', // ... the rest of the same /64: the first country keeps it
    ]) . "\n";
    $file = tempnam(sys_get_temp_dir(), 'mhgeo');
    [$v4, $v6] = GeoIp::build((string) gzencode($csv), $file);
    assert_same(4, $v4, 'AU, CN (joined), the gap, JP');
    assert_same(2, $v6, 'FR, DE');
    $dir = sys_get_temp_dir() . '/mh-geo-build-' . getmypid();
    @mkdir($dir);
    rename($file, $dir . '/country.bin');
    $saved = Config::get('paths');
    Config::set(['paths' => ['geoip' => $dir]]);
    try {
        $lookup = static function (string $ip): ?string {
            $m = new ReflectionMethod(GeoIp::class, 'lookup');
            return $m->invoke(null, $ip);
        };
        assert_same('AU', $lookup('1.0.0.9'));
        assert_same('CN', $lookup('1.0.5.1'));
        assert_same(null, $lookup('1.0.9.1'), 'the gap');
        assert_same('JP', $lookup('1.0.16.1'));
        assert_same('FR', $lookup('2a0a:db8::5'));
        assert_same('DE', $lookup('2a0a:db8:1::200'));
    } finally {
        Config::set(['paths' => $saved]);
        @unlink($dir . '/country.bin');
        @rmdir($dir);
    }
});

test('threat map: the admin feed has what our servers blocked, with country and site, and each new Cloudflare batch once', function () {
    $db = tm_db();
    $now = strtotime('2026-12-24 12:00:00 UTC');
    $at = static fn (int $ago) => gmdate('Y-m-d H:i:s', $now - $ago);
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri, rule_ids) VALUES (1, ?, 'blocked', '81.2.69.142', 'GET', '/.env', '930130')", [$at(5)]);
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri, rule_ids) VALUES (1, ?, 'detected', '81.2.69.142', 'GET', '/x', '')", [$at(4)]);
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri, rule_ids) VALUES (1, ?, 'blocked', '8.8.8.8', 'GET', '/old', '')", [$at(400)]);
    $db->query("INSERT INTO probe_alerts (site_id, occurred_at, action, client_ip, events) VALUES (1, ?, 'banned', '8.8.8.8', 120)", [$at(3)]);
    $db->query("INSERT INTO probe_alerts (site_id, occurred_at, action, client_ip, events) VALUES (1, ?, 'observed', '8.8.8.8', 5)", [$at(3)]);
    $db->query("INSERT INTO blocked_ips (ip, source, reason, created_at) VALUES ('8.8.4.4', 'fail2ban', 'sshd', ?)", [$at(2)]);
    $db->query("INSERT INTO blocked_ips (ip, source, reason, created_at) VALUES ('203.0.113.0/24', 'manual', 'range', ?)", [$at(2)]);
    $bucket = gmdate('Y-m-d H:i:s', intdiv($now, 900) * 900 - 900);
    $db->query("INSERT INTO edge_counts (zone_id, bucket, action, source, rule, client_ip, country, as_name, events) VALUES (1, ?, 'block', 'firewallCustom', 'Block bots', '1.2.3.4', 'DE', 'NET-A', 50)", [$bucket]);
    $db->query("INSERT INTO edge_counts (zone_id, bucket, action, source, rule, client_ip, country, as_name, events) VALUES (1, ?, 'managed_challenge', 'securitylevel', '', '1.2.3.5', 'FR', NULL, 999)", [$bucket]); // Under Attack mode: real visitors too
    $db->query("INSERT INTO edge_counts (zone_id, bucket, action, source, rule, client_ip, country, as_name, events) VALUES (1, ?, 'log', 'firewallCustom', '', '1.2.3.6', 'FR', NULL, 7)", [$bucket]);

    $feed = (new ThreatMap($db))->feed($now - 60, 0, $now);
    $types = array_column($feed['events'], 'type');
    assert_same(['waf', 'probe', 'ssh'], $types, 'oldest first; detections, "observed" and ranges left out; the 400s-old block is before "since"');
    assert_same('GB', $feed['events'][0]['cc']);
    assert_same('customer-site.example', $feed['events'][0]['site']);
    assert_same('GET /.env', $feed['events'][0]['detail']);
    assert_same('US', $feed['events'][1]['cc']);
    assert_same($now - 5, $feed['events'][0]['t']);
    assert_true($feed['edge'] !== null && $feed['edge']['total'] === 50, 'only blocks and real challenges count');
    assert_same(['1.2.3.4'], array_column($feed['edge']['items'], 'ip'));
    assert_same('DE', $feed['edge']['items'][0]['cc']);
    assert_same(null, (new ThreatMap($db))->feed($now - 60, $feed['edge']['bucket'], $now)['edge'], 'a batch the page has is not sent again');
    assert_same('London', $feed['home']['label']);

    $t = $feed['totals'];
    assert_same(['edge' => 50, 'waf' => 2, 'probe' => 1, 'ban' => 1, 'ssh' => 1], $t['hour'], 'the totals count the whole hour, ranges included');
    assert_same(['DE', 'US', 'GB'], array_column($t['countries'], 'cc'), 'busiest first, unknown ones (the range) left out');
});

test('threat map: one country\'s addresses, with whether they are already banned', function () {
    $db = tm_db();
    $now = time();
    $at = gmdate('Y-m-d H:i:s', $now - 600);
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri) VALUES (1, ?, 'blocked', '8.8.8.8', 'GET', '/')", [$at]);
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri) VALUES (1, ?, 'blocked', '8.8.8.8', 'GET', '/')", [$at]);
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri) VALUES (1, ?, 'blocked', '81.2.69.142', 'GET', '/')", [$at]);
    $db->query("INSERT INTO edge_counts (zone_id, bucket, action, source, rule, client_ip, country, as_name, events) VALUES (1, ?, 'block', 'firewallCustom', '', '9.9.9.9', 'US', 'QUAD9', 40)", [$at]);
    $db->query("INSERT INTO blocked_ips (ip, source, reason, created_at, expires_at) VALUES ('8.8.8.8', 'waf', 'x', ?, ?)", [$at, gmdate('Y-m-d H:i:s', $now + 3600)]);
    $us = (new ThreatMap($db))->country('us', $now);
    assert_same('US', $us['cc']);
    assert_same(['9.9.9.9', '8.8.8.8'], array_column($us['addresses'], 'ip'), 'busiest first; the GB address is not here');
    assert_same('QUAD9', $us['addresses'][0]['network']);
    assert_same([false, true], array_column($us['addresses'], 'banned'));
    assert_same(40, $us['types']['edge']);
    assert_same(2, $us['types']['waf']);
    assert_same(1, $us['types']['ban']);
});

test('threat map: the public summary is countries and rounded counts from at least 15 minutes ago, nothing else', function () {
    $db = tm_db();
    $now = strtotime('2026-12-24 12:00:00 UTC');
    $at = static fn (int $ago) => gmdate('Y-m-d H:i:s', $now - $ago);
    for ($i = 0; $i < 3; $i++) {
        $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri) VALUES (1, ?, 'blocked', '81.2.69.142', 'GET', '/secret-path')", [$at(1800)]);
    }
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri) VALUES (1, ?, 'blocked', '8.8.8.8', 'GET', '/')", [$at(300)]);   // too recent
    $db->query("INSERT INTO waf_events (site_id, occurred_at, action, client_ip, method, uri) VALUES (1, ?, 'blocked', '8.8.8.8', 'GET', '/')", [$at(7200)]);  // too old
    $db->query("INSERT INTO edge_counts (zone_id, bucket, action, source, rule, client_ip, country, as_name, events) VALUES (1, ?, 'block', 'firewallCustom', 'Secret rule', '1.2.3.4', 'DE', 'NET-A', 12345)", [$at(1800)]);
    $db->query("INSERT INTO edge_counts (zone_id, bucket, action, source, rule, client_ip, country, as_name, events) VALUES (1, ?, 'block', 'firewallCustom', '', '1.2.3.5', 'XX', NULL, 50)", [$at(1800)]); // unknown country: left out

    $s = (new ThreatMap($db))->publicSummary($now);
    assert_same([['cc' => 'DE', 'edge' => 12000, 'firewall' => 0], ['cc' => 'GB', 'edge' => 0, 'firewall' => 3]], $s['countries']);
    assert_same(12003, $s['total']);
    assert_same('2026-12-24T11:45:00Z', $s['to']);
    assert_same('2026-12-24T10:45:00Z', $s['from']);
    $json = json_encode($s);
    foreach (['81.2.69.142', '1.2.3.4', 'customer-site', 'customer-zone', 'secret-path', 'Secret rule', 'NET-A'] as $leak) {
        assert_true(!str_contains($json, $leak), "nothing about a customer or an address: {$leak}");
    }

    $file = tempnam(sys_get_temp_dir(), 'mhmap');
    unlink($file);
    $first = (new ThreatMap($db))->publicCached($file, $now);
    $db->query("UPDATE edge_counts SET events = events * 10");
    assert_same($first, (new ThreatMap($db))->publicCached($file, $now + 200), 'cached for 5 minutes');
    assert_true((new ThreatMap($db))->publicCached($file, $now + 400)['total'] > $first['total'], 'then worked out again');
    @unlink($file);
});

test('threat map: the page script is the same on the panel and the website, and keeps to the panel CSP', function () {
    $root = dirname(__DIR__, 2);
    $panel = (string) file_get_contents($root . '/panel/public/assets/threat-map.js');
    assert_same(hash('sha256', $panel), hash_file('sha256', $root . '/website/assets/threat-map.js'), 'copy panel/public/assets/threat-map.js to website/assets/ (then run website/tools/stamp-assets.sh)');
    foreach (['world.svg', 'countries.json'] as $f) {
        assert_same(hash_file('sha256', $root . '/panel/public/assets/map/' . $f), hash_file('sha256', $root . '/website/assets/map/' . $f), $f);
    }
    assert_true(!str_contains($panel, 'innerHTML') && !str_contains($panel, "setAttribute('style'") && !str_contains($panel, 'eval('), 'no HTML strings, inline style attributes or eval');
    $view = (string) file_get_contents($root . '/panel/views/security-map.php');
    assert_true(!preg_match('/\sstyle=|<script/i', $view), 'no inline styles or scripts in the view');
    $countries = json_decode((string) file_get_contents($root . '/panel/public/assets/map/countries.json'), true);
    foreach (['GB', 'US', 'CN', 'RU', 'SG', 'HK', 'NL', 'DE'] as $cc) {
        assert_true(isset($countries['countries'][$cc]), "{$cc} has a point on the map");
    }
    $site = (string) file_get_contents($root . '/website/security.html');
    assert_true((bool) preg_match('#<script src="assets/threat-map\.js\?v=([0-9a-f]{8})" defer>#', $site, $m) && $m[1] === substr(hash('sha256', $panel), 0, 8), 'the website links the current script (stamp-assets.sh)');
});
