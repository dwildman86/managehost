<?php
declare(strict_types=1);

use ManageHost\Security\Correlator;

test('correlation: one address across 20 sites is banned; a /24 working together is banned as a range', function () {
    $sig = static fn (string $ip, int $site, float $score = 1.5) => ['ip' => $ip, 'site_id' => $site, 'score' => $score];
    $signals = [];
    for ($s = 1; $s <= 20; $s++) {
        $signals[] = $sig('81.2.69.5', $s);
    }
    for ($s = 1; $s <= 19; $s++) {
        $signals[] = $sig('81.2.70.9', $s); // one short
    }
    $found = Correlator::findings($signals);
    assert_same(1, count($found), json_encode($found));
    assert_same(['81.2.69.5', false, 20], [$found[0]['target'], $found[0]['range'], $found[0]['sites']]);

    // Three addresses in one /24, 8 sites each: none reaches 20, together they cover 24.
    $signals = [];
    foreach (['198.51.100.10', '198.51.100.11', '198.51.100.12'] as $n => $ip) {
        for ($s = 1; $s <= 8; $s++) {
            $signals[] = $sig($ip, $n * 8 + $s);
        }
    }
    $found = Correlator::findings($signals);
    assert_same([['target' => '198.51.100.0/24', 'range' => true, 'sites' => 24, 'addresses' => 3]], array_map(static fn ($f) => array_diff_key($f, ['score' => 1]), $found));
    assert_same([], Correlator::findings(array_slice($signals, 0, 16)), 'two addresses are not a range');
    assert_same('2001:db8:aa:bb::/64', Correlator::range('2001:db8:aa:bb:1:2:3:4'));
    assert_same('203.0.113.0/24', Correlator::range('203.0.113.77'));
    assert_same([], Correlator::findings([$sig('not an ip', 1)]));
});

test('firewall: automatic bans double each time an address comes back, up to 30 days, and strikes are forgotten', function () {
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE ban_strikes (ip TEXT PRIMARY KEY, strikes INT, last_at TEXT)');
    $db = new \ManageHost\Core\Database($pdo);
    $fw = new \ManageHost\Security\Firewall($db, new \ManageHost\Cloudflare\Client('t', 'a'));
    $t = 1_800_000_000;
    assert_same([3600, 7200, 14400, 28800], [$fw->escalate('81.2.69.5/32', 3600, $t), $fw->escalate('81.2.69.5/32', 3600, $t + 10), $fw->escalate('81.2.69.5/32', 3600, $t + 20), $fw->escalate('81.2.69.5/32', 3600, $t + 30)]);
    assert_same(3600, $fw->escalate('81.2.69.6/32', 3600, $t), 'per address');
    for ($i = 0; $i < 20; $i++) {
        $last = $fw->escalate('81.2.69.5/32', 3600, $t + 40 + $i);
    }
    assert_same(30 * 86400, $last, 'capped');
    assert_same(3600, $fw->escalate('81.2.69.5/32', 3600, $t + 100 + 31 * 86400), 'a month later it starts again');
    \ManageHost\Security\Firewall::pruneStrikes($db, $t + 100 + 62 * 86400);
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM ban_strikes'));
    assert_same('2 hours', \ManageHost\Security\Firewall::duration(7200));
    assert_same('1.5 days', \ManageHost\Security\Firewall::duration(129600));
});

test('panel gate: open by default; limited to listed addresses (and the server itself) when set', function () {
    $saved = \ManageHost\Core\Config::all();
    try {
        assert_true(\ManageHost\Security\PanelGate::allows('81.2.69.5'), 'open by default');
        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['panel' => ['allowed_ips' => ['203.0.113.7', '198.51.100.0/24', '2001:db8:1::/48']], 'server' => ['ipv4' => '192.0.2.10']]));
        $outside = static fn (string $method, string $path) => \ManageHost\Core\App::handle(new \ManageHost\Core\Request($method, $path, [], [], ['REMOTE_ADDR' => '81.2.69.5']));
        foreach ([['GET', '/login'], ['POST', '/login'], ['GET', '/'], ['GET', '/no-such-page'], ['GET', '/sites/1']] as [$m, $p]) {
            $r = $outside($m, $p);
            assert_same([404, "Not Found\n"], [$r->status, $r->body], "{$m} {$p}");
        }
        foreach (\ManageHost\Core\App::routes()->all() as [$m, $p, , , $opts]) {
            $open = ($opts['gate'] ?? true) === false;
            $expected = str_starts_with($p, '/hooks/') || str_starts_with($p, '/edge/v1/') || str_starts_with($p, '/enrol/') || str_starts_with($p, '/c/') || $p === '/imports/{id}/download' || $p === '/exports/{id}/upload'
                || $p === '/public/attack-stats' // rounded platform totals only (AttackStats)
                || $p === '/public/attack-map'; // countries and rounded counts only (ThreatMap::publicSummary)
            assert_same($expected, $open, "{$m} {$p}");
        }
        foreach (['203.0.113.7' => true, '203.0.113.8' => false, '198.51.100.200' => true, '2001:db8:1:5::9' => true, '2001:db8:2::1' => false, '127.0.0.1' => true, '192.0.2.10' => true] as $ip => $ok) {
            assert_same($ok, \ManageHost\Security\PanelGate::allows($ip), $ip);
        }
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
});

test('source maps: not served unless the site opts in, and the rule comes before static files', function () {
    $vars = ['domain' => 'shop.test', 'serverNames' => ['shop.test'], 'root' => '/home/sites/s/current/public', 'socket' => '/run/php/s.sock',
        'certificate' => '/c.pem', 'privateKey' => '/k.pem', 'logDir' => '/home/sites/s/logs', 'originPulls' => false, 'originPullCa' => '/ca.pem', 'suspended' => false];
    $off = \ManageHost\Provisioning\Templates::render('nginx-site.conf', $vars);
    $rule = 'location ~* \.map$ { access_log off; return 404; }';
    assert_true(str_contains($off, $rule));
    assert_true(strpos($off, $rule) < strpos($off, 'location ~* \.(?:css|js|mjs'), 'regex locations match in order');
    assert_true(!str_contains(\ManageHost\Provisioning\Templates::render('nginx-site.conf', $vars + ['sourceMaps' => true]), $rule), 'opted in');
    assert_true(!str_contains(\ManageHost\Provisioning\Templates::render('nginx-site.conf', ['suspended' => true] + $vars), $rule), 'a suspended site serves nothing anyway');
});

test('isolation: outbound traffic only to the control server, replies and loopback still allowed', function () {
    $rules = \ManageHost\Security\Isolation::ruleset(['203.0.113.5', '2001:db8::5', '203.0.113.5', 'not-an-ip', '10.0.0.2']);
    assert_true(str_contains($rules, 'type filter hook output priority -10; policy drop;'), $rules);
    assert_true(str_contains($rules, 'oif "lo" accept') && str_contains($rules, 'ct state established,related accept'));
    assert_true(str_contains($rules, 'ip daddr { 203.0.113.5, 10.0.0.2 } accept'), $rules);
    assert_true(str_contains($rules, 'ip6 daddr { 2001:db8::5 } accept'), $rules);
    assert_true(!str_contains($rules, 'not-an-ip'));
    // Re-running it replaces the table rather than failing or stacking a second one.
    assert_true(strpos($rules, 'delete table inet managehost_isolate') < strpos($rules, "table inet managehost_isolate {\n"));
    assert_true(!str_contains(\ManageHost\Security\Isolation::ruleset(['203.0.113.5']), 'ip6 daddr'));
});

test('sentinel: who signed in comes from the audit login uid; nobody for services and intruders who never signed in', function () {
    assert_same(null, \ManageHost\Security\SecuritySentinel::person(['syscall' => ['auid' => '4294967295']]));
    assert_same(null, \ManageHost\Security\SecuritySentinel::person(['syscall' => []]));
    assert_same('root', \ManageHost\Security\SecuritySentinel::person(['syscall' => ['auid' => '0']]));
});
