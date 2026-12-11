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
