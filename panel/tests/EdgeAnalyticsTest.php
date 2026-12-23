<?php
declare(strict_types=1);

use ManageHost\Security\AttackMode;
use ManageHost\Security\EdgeAnalytics;

function edge_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, name TEXT, cf_zone_id TEXT, status TEXT, security TEXT, edge_synced_until TEXT, edge_checked_at TEXT, edge_message TEXT)');
    $pdo->exec('CREATE TABLE edge_counts (id INTEGER PRIMARY KEY, zone_id INT, bucket TEXT, action TEXT, source TEXT, rule_id TEXT, rule TEXT, client_ip TEXT, country TEXT, asn INT, as_name TEXT, events INT)');
    $pdo->exec('CREATE TABLE edge_events (id INTEGER PRIMARY KEY, zone_id INT, occurred_at TEXT, action TEXT, source TEXT, rule TEXT, client_ip TEXT, country TEXT, asn INT, host TEXT, method TEXT, path TEXT, user_agent TEXT, ray TEXT)');
    $pdo->exec('CREATE TABLE blocked_ips (id INTEGER PRIMARY KEY, ip TEXT UNIQUE, source TEXT, reason TEXT, cf_item_id TEXT, expires_at TEXT, created_by INT, created_at TEXT)');
    $pdo->exec('CREATE TABLE ban_strikes (ip TEXT PRIMARY KEY, strikes INT, last_at TEXT)');
    return new \ManageHost\Core\Database($pdo);
}

/** A firewallEventsAdaptive row. */
function edge_event(string $at, string $ip, string $action = 'block', string $rule = '[ManageHost] Block known bad bots', string $source = 'firewallCustom', string $path = '/wp-login.php'): array
{
    return [
        'datetime' => gmdate('Y-m-d\TH:i:s\Z', strtotime($at . ' UTC')), 'action' => $action, 'source' => $source, 'ruleId' => md5($rule), 'description' => $rule,
        'rayName' => substr(md5($at . $ip . $path), 0, 16), 'clientIP' => $ip, 'clientCountryName' => 'NL', 'clientAsn' => '9009', 'clientASNDescription' => 'M247',
        'clientRequestHTTPHost' => 'shop.test', 'clientRequestHTTPMethodName' => 'GET', 'clientRequestPath' => $path, 'userAgent' => 'python-requests/2.31',
    ];
}

test('edge analytics: actions, rule names and counting per address', function () {
    assert_same('blocked', EdgeAnalytics::classify('block'));
    assert_same('challenged', EdgeAnalytics::classify('managed_challenge'));
    assert_same('challenged', EdgeAnalytics::classify('jschallenge'));
    assert_same('solved', EdgeAnalytics::classify('managed_challenge_interactive_solved'));
    assert_same('failed', EdgeAnalytics::classify('challenge_failed'));
    assert_same('other', EdgeAnalytics::classify('log'));
    assert_same('Block known bad bots', EdgeAnalytics::ruleName('[ManageHost] Block known bad bots', 'firewallCustom'));
    assert_same('Security level', EdgeAnalytics::ruleName('', 'securitylevel'));
    assert_same('Rate limiting: Rate-limit login endpoints', EdgeAnalytics::ruleName('[ManageHost] Rate-limit login endpoints', 'ratelimit'));
    assert_same('Bot Fight Mode', EdgeAnalytics::ruleName('', 'botFight'));

    $rows = [edge_event('2026-12-12 10:00:01', '81.2.69.1'), edge_event('2026-12-12 10:00:02', '81.2.69.1'), edge_event('2026-12-12 10:00:03', '81.2.69.2', 'managed_challenge', '[ManageHost] Challenged countries'), ['clientIP' => 'junk', 'action' => 'block']];
    $c = EdgeAnalytics::aggregate($rows);
    assert_same(2, count($c), 'bad addresses are dropped');
    assert_same(['81.2.69.1', 2, 9009, 'M247'], [$c[0]['client_ip'], $c[0]['events'], $c[0]['asn'], $c[0]['as_name']]);
    assert_same(3, count(EdgeAnalytics::sample(array_fill(0, 3, ['x']), 10)));
    assert_same(10, count(EdgeAnalytics::sample(array_fill(0, 1000, ['x']), 10)));
});

test('edge analytics: collects complete 15-minute buckets once, keeps counts and a sample, and resumes where it stopped', function () {
    $fake = new FakeCloudflare();
    $tag = $fake->addZone('shop.test');
    $db = edge_db();
    $db->insert('zones', ['id' => 1, 'name' => 'shop.test', 'cf_zone_id' => $tag, 'status' => 'active']);
    $now = strtotime('2026-12-12 10:21:00 UTC'); // the 10:00 bucket is ready (closed 10:15, plus 5 minutes)
    $fake->firewallEvents[$tag] = [
        edge_event('2026-12-12 09:59:59', '81.2.69.9'),                                   // before the first hour: not read
        ...array_map(static fn ($i) => edge_event('2026-12-12 10:0' . ($i % 10) . ':00', '81.2.69.1'), range(1, 12)),
        edge_event('2026-12-12 10:05:00', '81.2.69.2', 'managed_challenge', '[ManageHost] Challenged countries, networks, Tor, VPNs and empty user agents'),
        edge_event('2026-12-12 10:06:00', '81.2.69.3', 'log'),                            // not a block or challenge
        edge_event('2026-12-12 10:16:00', '81.2.69.4'),                                   // the next bucket: not complete yet
    ];
    $fake->firewallEvents[$tag][0]['datetime'] = '2026-12-12T09:14:59Z';
    $edge = new EdgeAnalytics($db, $fake->client());
    $log = $edge->collect($now);
    assert_true(str_contains(implode("\n", $log), 'shop.test: 13 event(s)'), implode("\n", $log));
    assert_same('2026-12-12 10:15:00', $db->first('SELECT edge_synced_until FROM zones')['edge_synced_until']);
    assert_same(13, (int) $db->scalar('SELECT SUM(events) FROM edge_counts'));
    assert_same(12, (int) $db->scalar("SELECT events FROM edge_counts WHERE client_ip = '81.2.69.1'"));
    assert_same(13, (int) $db->scalar('SELECT COUNT(*) FROM edge_events'));
    assert_same('shop.test', $db->first('SELECT host FROM edge_events LIMIT 1')['host']);

    assert_same([], $edge->collect($now + 60), 'nothing new until the next bucket is ready');
    $edge->collect($now + 15 * 60);
    assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM edge_counts WHERE client_ip = '81.2.69.4' AND bucket = '2026-12-12 10:15:00'"));
});

test('edge analytics: a token without analytics permission is reported on the zone and retried later', function () {
    $fake = new FakeCloudflare();
    $tag = $fake->addZone('shop.test');
    $db = edge_db();
    $db->insert('zones', ['id' => 1, 'name' => 'shop.test', 'cf_zone_id' => $tag, 'status' => 'active']);
    $fake->graphqlError = "authz: zone '{$tag}' does not have access to the path";
    $now = strtotime('2026-12-12 10:21:00 UTC');
    $edge = new EdgeAnalytics($db, $fake->client());
    $edge->collect($now);
    $z = $db->first('SELECT * FROM zones');
    assert_true(str_contains((string) $z['edge_message'], 'Zone · Analytics : Read'), (string) $z['edge_message']);
    assert_same(null, $z['edge_synced_until']);
    assert_true(str_contains((string) $edge->problem()['message'], 'Analytics : Read'));

    $fake->graphqlError = null;
    $calls = count($fake->calls);
    $edge->collect($now + 3600);
    assert_same($calls, count($fake->calls), 'not retried within six hours');
    $edge->collect($now + 7 * 3600);
    assert_same(null, $db->first('SELECT edge_message FROM zones')['edge_message'], 'cleared once it works');
    assert_true($db->first('SELECT edge_synced_until FROM zones')['edge_synced_until'] !== null);
});

test('edge analytics: falls back to the basic fields when Cloudflare refuses one', function () {
    $fake = new FakeCloudflare();
    $tag = $fake->addZone('shop.test');
    $db = edge_db();
    $db->insert('zones', ['id' => 1, 'name' => 'shop.test', 'cf_zone_id' => $tag, 'status' => 'active']);
    $fake->graphqlUnknownFields = ['clientASNDescription'];
    $fake->firewallEvents[$tag] = [edge_event('2026-12-12 10:01:00', '81.2.69.1')];
    (new EdgeAnalytics($db, $fake->client()))->collect(strtotime('2026-12-12 10:21:00 UTC'));
    assert_same(null, $db->first('SELECT edge_message FROM zones')['edge_message']);
    assert_same(1, (int) $db->scalar('SELECT SUM(events) FROM edge_counts'));
});

test('edge analytics: an address blocked on several zones is banned with a doubling ban; challenges and blocklist hits are not evidence', function () {
    $sig = static fn (string $ip, int $zone, string $action = 'block', string $rule = '[ManageHost] Block known bad bots', int $n = 5) => ['ip' => $ip, 'zone_id' => $zone, 'action' => $action, 'source' => 'firewallCustom', 'rule' => $rule, 'events' => $n];
    $found = EdgeAnalytics::offenders([$sig('81.2.69.1', 1), $sig('81.2.69.1', 2), $sig('81.2.69.1', 3), $sig('81.2.69.2', 1), $sig('81.2.69.2', 2)], 3, 10);
    assert_same([['ip' => '81.2.69.1', 'zones' => 3, 'events' => 15]], $found);
    assert_same([], EdgeAnalytics::offenders([$sig('81.2.69.1', 1, 'managed_challenge'), $sig('81.2.69.1', 2, 'managed_challenge'), $sig('81.2.69.1', 3, 'managed_challenge')], 3, 1), 'a VPN user is challenged everywhere');
    assert_same([], EdgeAnalytics::offenders([$sig('81.2.69.1', 1, 'block', '[ManageHost] Platform IP blocklist'), $sig('81.2.69.1', 2, 'block', '[ManageHost] Platform IP blocklist'), $sig('81.2.69.1', 3, 'block', '[ManageHost] Platform IP blocklist')], 3, 1), 'already banned');
    assert_same([], EdgeAnalytics::offenders([$sig('81.2.69.1', 1, 'block', '', 1), $sig('81.2.69.1', 2, 'block', '', 1), $sig('81.2.69.1', 3, 'block', '', 1)], 3, 10), 'too few requests');
    // Exploit probes on one zone: enough on their own.
    $probes = '[ManageHost] Block exploit probes, WordPress/Joomla probes and attack payloads';
    assert_same([['ip' => '193.47.62.32', 'zones' => 1, 'events' => 181]], EdgeAnalytics::offenders([$sig('193.47.62.32', 1, 'block', $probes, 181), $sig('193.47.62.32', 1, 'managed_challenge', '[ManageHost] Challenged countries', 313)], 3, 10, 50));
    assert_same([], EdgeAnalytics::offenders([$sig('193.47.62.32', 1, 'block', $probes, 49)], 3, 10, 50), 'under the count');
    assert_same([], EdgeAnalytics::offenders([$sig('193.47.62.32', 1, 'block', $probes, 181)], 3, 10, 0), 'switched off');
    assert_same([], EdgeAnalytics::offenders([$sig('81.2.69.3', 1, 'block', '[ManageHost] Block AI crawlers and scanners', 500)], 3, 10, 50), 'a crawler blocked by name on one zone');

    $fake = new FakeCloudflare();
    $db = edge_db();
    $now = strtotime('2026-12-12 10:21:00 UTC');
    foreach ([1, 2, 3] as $z) {
        $db->insert('zones', ['id' => $z, 'name' => "z{$z}.test", 'cf_zone_id' => "cf{$z}", 'status' => 'active']);
        $db->insert('edge_counts', ['zone_id' => $z, 'bucket' => '2026-12-12 10:00:00', 'action' => 'block', 'source' => 'firewallCustom', 'rule_id' => '', 'rule' => '[ManageHost] Block known bad bots', 'client_ip' => '81.2.69.1', 'country' => 'NL', 'asn' => 9009, 'as_name' => null, 'events' => 6]);
    }
    $fw = new \ManageHost\Security\Firewall($db, $fake->client());
    $edge = new EdgeAnalytics($db, $fake->client());
    $banned = $edge->enforce($fw, $now);
    assert_same(1, count($banned), implode("\n", $banned));
    $row = $db->first('SELECT * FROM blocked_ips');
    assert_same(['81.2.69.1', 'edge'], [$row['ip'], $row['source']]);
    assert_true(str_contains((string) $row['reason'], 'on 3 zones') && str_contains((string) $row['reason'], '[ban 1 days]'), (string) $row['reason']);
    assert_same([], $edge->enforce($fw, $now), 'not banned twice');
});

test('edge analytics: a spike against the zone\'s normal is an attack signal; the security level\'s own challenges are not', function () {
    $db = edge_db();
    $db->insert('zones', ['id' => 1, 'name' => 'shop.test', 'cf_zone_id' => 'cf1', 'status' => 'active']);
    $now = strtotime('2026-12-12 10:21:00 UTC');
    $put = static fn (string $bucket, int $n, string $source = 'firewallCustom', string $ip = '81.2.69.1') => $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => $bucket, 'action' => 'block', 'source' => $source, 'rule_id' => '', 'rule' => '', 'client_ip' => $ip, 'country' => '', 'asn' => null, 'as_name' => null, 'events' => $n]);
    for ($t = $now - 86400; $t < $now - 7200; $t += 900) {
        $put(gmdate('Y-m-d H:i:s', intdiv($t, 900) * 900), 10); // normally 10 a bucket
    }
    foreach (['81.2.69.10', '81.2.69.11', '81.2.69.12', '81.2.69.13'] as $ip) {
        $put('2026-12-12 10:00:00', 100, 'firewallCustom', $ip);
    }
    $put('2026-12-12 10:00:00', 5000, 'securitylevel');
    $edge = new EdgeAnalytics($db);
    $s = $edge->spikeSignal(1, $now);
    assert_same(400, $s['events'], 'security level challenges left out');
    assert_true(abs($s['baseline'] - 10.0) < 1.5, (string) $s['baseline']);
    assert_same([], $edge->spikes($now), '400 is under the 500 floor');
    foreach (['81.2.69.14', '81.2.69.15', '81.2.69.16'] as $ip) {
        $put('2026-12-12 10:00:00', 200, 'firewallCustom', $ip);
    }
    $spikes = $edge->spikes($now);
    assert_same([1, 1000], [$spikes[0]['zone_id'] ?? null, $spikes[0]['events'] ?? null]);
    assert_same([], $edge->spikes($now + 3600), 'an old bucket is not a current spike');

    // One address doing nearly all of it (an attack tool sweeping for backups): the edge is already stopping it
    // and it gets banned, so it's no reason for "I'm Under Attack".
    $db->query("DELETE FROM edge_counts WHERE bucket = '2026-12-12 10:00:00'");
    $put('2026-12-12 10:00:00', 4900, 'firewallCustom', '193.47.62.32');
    $put('2026-12-12 10:00:00', 30, 'firewallCustom', '81.2.69.20');
    assert_same(30, $edge->spikeSignal(1, $now)['events']);
    assert_same([], $edge->spikes($now));

    $calm = ['recent_rpm' => 5.0, 'baseline_rpm' => 5.0, 's5xx_share' => 0.0, 'p95_ms' => 80, 'attackers' => 0];
    assert_same(null, AttackMode::judge($calm + ['edge_events' => 400, 'edge_baseline' => 10.0]));
    assert_true(str_starts_with((string) AttackMode::judge($calm + ['edge_events' => 1000, 'edge_baseline' => 10.0]), 'attack at the edge: Cloudflare blocked or challenged 1000 requests'));
    assert_same(null, AttackMode::judge($calm + ['edge_events' => 1000, 'edge_baseline' => 200.0]), 'a zone that is always busy at the edge');
});

test('attack stats: 7 days of edge blocks, unsolved challenges, WAF blocks and stopped probes, rounded, totals only', function () {
    $db = edge_db();
    $pdo = (fn () => $this->pdo)->call($db);
    $pdo->exec('CREATE TABLE waf_events (id INTEGER PRIMARY KEY, site_id INT, action TEXT, client_ip TEXT, occurred_at TEXT)');
    $pdo->exec('CREATE TABLE probe_alerts (id INTEGER PRIMARY KEY, site_id INT, action TEXT, client_ip TEXT, occurred_at TEXT)');
    $now = strtotime('2026-12-23 12:00:00 UTC');
    $recent = gmdate('Y-m-d H:i:s', $now - 86400);
    $old = gmdate('Y-m-d H:i:s', $now - 8 * 86400);
    $edge = $pdo->prepare('INSERT INTO edge_counts (zone_id, bucket, action, source, client_ip, events) VALUES (1, ?, ?, ?, ?, ?)');
    foreach ([
        [$recent, 'block', 'firewallCustom', '1.1.1.1', 1234],
        [$recent, 'managed_challenge', 'firewallManaged', '2.2.2.2', 300],
        [$recent, 'managed_challenge_interactive_solved', 'firewallManaged', '2.2.2.3', 50],
        [$recent, 'managed_challenge', 'securitylevel', '3.3.3.3', 9999], // Under Attack mode: real visitors too
        [$recent, 'log', 'firewallCustom', '4.4.4.4', 500],
        [$old, 'block', 'firewallCustom', '5.5.5.5', 7777],
    ] as $row) {
        $edge->execute($row);
    }
    foreach ([[$recent, 'blocked'], [$recent, 'blocked'], [$recent, 'detected'], [$old, 'blocked']] as [$at, $a]) {
        $pdo->prepare("INSERT INTO waf_events (site_id, action, client_ip, occurred_at) VALUES (1, ?, '6.6.6.6', ?)")->execute([$a, $at]);
    }
    foreach ([[$recent, 'banned'], [$recent, 'throttled'], [$recent, 'observed']] as [$at, $a]) {
        $pdo->prepare("INSERT INTO probe_alerts (site_id, action, client_ip, occurred_at) VALUES (1, ?, '7.7.7.7', ?)")->execute([$a, $at]);
    }
    $pdo->prepare("INSERT INTO blocked_ips (ip, source, created_at) VALUES ('8.8.8.8', 'fail2ban', ?)")->execute([$recent]);

    $s = (new \ManageHost\Reports\AttackStats($db))->compute($now);
    assert_same(1400, $s['edge'], '1,234 blocked + 250 unsolved challenges = 1,484, shown as 1,400');
    assert_same(4, $s['firewall'], '2 WAF blocks + 2 probes stopped');
    assert_same(1404, $s['total']);
    assert_same(1, $s['bans']);
    assert_same(7, $s['days']);
    assert_same('2026-12-23T12:00:00Z', $s['updated']);
    $json = json_encode($s);
    foreach (['1.1.1.1', '6.6.6.6', 'zone', 'site'] as $leak) {
        assert_true(!str_contains($json, $leak), "nothing about one customer: {$leak}");
    }
    assert_same([0, 99, 120, 12000, 1200000], array_map([\ManageHost\Reports\AttackStats::class, 'round'], [0, 99, 129, 12345, 1234567]));

    $file = tempnam(sys_get_temp_dir(), 'mhstats');
    unlink($file);
    $first = (new \ManageHost\Reports\AttackStats($db))->cached($file, $now);
    $pdo->exec("UPDATE edge_counts SET events = events * 10");
    assert_same($first, (new \ManageHost\Reports\AttackStats($db))->cached($file, $now + 300), 'cached for 10 minutes');
    assert_true((new \ManageHost\Reports\AttackStats($db))->cached($file, $now + 700)['edge'] > $first['edge'], 'then worked out again');
    unlink($file);
});
