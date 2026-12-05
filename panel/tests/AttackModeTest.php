<?php
declare(strict_types=1);

use ManageHost\Security\AttackMode;

function attack_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec("CREATE TABLE zones (id INTEGER PRIMARY KEY, name TEXT, cf_zone_id TEXT, status TEXT, security TEXT, security_synced_at TEXT, security_message TEXT,
        attack_mode_since TEXT, attack_mode_last_seen TEXT, attack_mode_hold_minutes INTEGER, attack_mode_reason TEXT, attack_mode_snooze_until TEXT)");
    $pdo->exec('CREATE TABLE sites (id INTEGER PRIMARY KEY, zone_id INTEGER, status TEXT)');
    $pdo->exec('CREATE TABLE site_metrics (site_id INTEGER, server_id INTEGER, minute TEXT, requests INTEGER, s5xx INTEGER DEFAULT 0, p95_ms INTEGER)');
    $pdo->exec('CREATE TABLE waf_events (site_id INTEGER, client_ip TEXT, occurred_at TEXT)');
    $pdo->exec('CREATE TABLE probe_alerts (site_id INTEGER, client_ip TEXT, occurred_at TEXT)');
    $pdo->exec('CREATE TABLE attack_mode_events (id INTEGER PRIMARY KEY, zone_id INTEGER, action TEXT, message TEXT, created_at TEXT)');
    return new \ManageHost\Core\Database($pdo);
}

/** Per-minute origin requests for a site, from $from to $to (unix seconds, minute steps). */
function attack_traffic(\ManageHost\Core\Database $db, int $site, int $from, int $to, int $perMinute, int $errors = 0, int $p95 = 80): void
{
    for ($t = intdiv($from, 60) * 60; $t < $to; $t += 60) {
        $db->insert('site_metrics', ['site_id' => $site, 'server_id' => 1, 'minute' => gmdate('Y-m-d H:i:s', $t), 'requests' => $perMinute, 's5xx' => $errors, 'p95_ms' => $p95]);
    }
}

test('attack mode: judges surges, strain and distributed attacks; calm traffic is left alone', function () {
    $c = ['min_rpm' => 600, 'surge_factor' => 10, 'strain_factor' => 3, 'strain_5xx' => 0.2, 'strain_p95_ms' => 5000, 'attackers' => 30];
    $calm = ['recent_rpm' => 40.0, 'baseline_rpm' => 20.0, 's5xx_share' => 0.0, 'p95_ms' => 120, 'attackers' => 2];
    assert_same(null, AttackMode::judge($calm, $c));
    assert_true(str_starts_with((string) AttackMode::judge(['recent_rpm' => 2400.0] + $calm, $c), 'traffic surge: 2,400 requests a minute against a normal 20'));
    assert_same(null, AttackMode::judge(['recent_rpm' => 2400.0, 'baseline_rpm' => 400.0] + $calm, $c), 'a busy site 6x up is not a surge');
    assert_same(null, AttackMode::judge(['recent_rpm' => 500.0] + $calm, $c), 'under the floor, however small the normal rate');
    assert_true(str_starts_with((string) AttackMode::judge(['recent_rpm' => 400.0, 's5xx_share' => 0.35] + $calm, $c), 'sites struggling'), 'errors under raised traffic');
    assert_true(str_starts_with((string) AttackMode::judge(['recent_rpm' => 400.0, 'p95_ms' => 9000] + $calm, $c), 'sites struggling'), 'slow under raised traffic');
    assert_same(null, AttackMode::judge(['s5xx_share' => 0.9] + $calm, $c), 'errors at normal traffic are a fault, not an attack');
    assert_true(str_starts_with((string) AttackMode::judge(['attackers' => 45] + $calm, $c), 'distributed attack: 45 addresses'));
    assert_same(30, AttackMode::hold(0, ['hold_minutes' => 30, 'max_hold_minutes' => 360]));
    assert_same(120, AttackMode::hold(2, ['hold_minutes' => 30, 'max_hold_minutes' => 360]));
    assert_same(360, AttackMode::hold(5, ['hold_minutes' => 30, 'max_hold_minutes' => 360]));
});

test('attack mode: switches a zone on in a surge, holds it, then restores the saved level once calm', function () {
    $fake = new FakeCloudflare();
    $cfId = $fake->addZone('scouts.test');
    $db = attack_db();
    $db->insert('zones', ['id' => 1, 'name' => 'scouts.test', 'cf_zone_id' => $cfId, 'status' => 'active', 'security' => json_encode(['profile' => 'website', 'security_level' => 'medium'])]);
    $db->insert('sites', ['id' => 7, 'zone_id' => 1, 'status' => 'active']);
    $now = strtotime('2026-12-05 12:00:30 UTC');
    attack_traffic($db, 7, $now - 90000, $now - 600, 5);      // a quiet site: 5 a minute
    attack_traffic($db, 7, $now - 360, $now, 3000);            // then 3,000 a minute
    $mode = new AttackMode($db, $fake->client());

    $log = $mode->run($now);
    assert_same(1, count($log), implode("\n", $log));
    assert_true(str_contains($log[0], 'Under Attack mode on (traffic surge'));
    assert_same('under_attack', $fake->settings[$cfId]['security_level']);
    $z = $db->first('SELECT * FROM zones WHERE id = 1');
    assert_same(30, (int) $z['attack_mode_hold_minutes']);
    $events = $db->all('SELECT action, message FROM attack_mode_events');
    assert_same(['on'], array_column($events, 'action'));
    assert_true(str_contains($events[0]['message'], 'Held for at least 30 minutes'));

    // Saving the zone's settings mid-attack keeps it under attack.
    (new \ManageHost\Security\SecurityManager($db, $fake->client()))->sync($z);
    assert_same('under_attack', $fake->settings[$cfId]['security_level'], 'a settings save must not lift the mode');

    // The challenge works: traffic drops. Still held until 30 minutes have passed and 20 are calm.
    attack_traffic($db, 7, $now, $now + 7200, 5);
    assert_same([], $mode->run($now + 25 * 60));
    assert_same('under_attack', $fake->settings[$cfId]['security_level']);
    $log = $mode->run($now + 31 * 60);
    assert_true(str_contains($log[0] ?? '', 'Under Attack mode off (calm for 20 minutes)'), implode("\n", $log));
    assert_same('medium', $fake->settings[$cfId]['security_level'], 'back to the saved level');
    assert_same(null, $db->first('SELECT attack_mode_since FROM zones WHERE id = 1')['attack_mode_since']);
    assert_same(['on', 'off'], array_column($db->all('SELECT action FROM attack_mode_events ORDER BY id'), 'action'));

    // It comes back within six hours: the hold doubles.
    $later = $now + 3600;
    attack_traffic($db, 7, $later + 7200 - 360, $later + 7200, 3000);
    $mode->run($later + 7200 + 30);
    assert_same(60, (int) $db->first('SELECT attack_mode_hold_minutes FROM zones WHERE id = 1')['attack_mode_hold_minutes']);
});

test('attack mode: a distributed attack switches it on; API, opted-out and snoozed zones are only alerted', function () {
    $fake = new FakeCloudflare();
    $db = attack_db();
    $now = strtotime('2026-12-05 12:00:30 UTC');
    $zones = [1 => ['profile' => 'website'], 2 => ['profile' => 'api'], 3 => ['profile' => 'website', 'auto_under_attack' => false], 4 => ['profile' => 'website']];
    $cf = [];
    foreach ($zones as $id => $security) {
        $cf[$id] = $fake->addZone("z{$id}.test");
        $db->insert('zones', ['id' => $id, 'name' => "z{$id}.test", 'cf_zone_id' => $cf[$id], 'status' => 'active', 'security' => json_encode($security)]);
        $db->insert('sites', ['id' => $id, 'zone_id' => $id, 'status' => 'active']);
        for ($i = 1; $i <= 35; $i++) {
            $db->insert($i % 2 ? 'waf_events' : 'probe_alerts', ['site_id' => $id, 'client_ip' => "198.51.100.{$i}", 'occurred_at' => gmdate('Y-m-d H:i:s', $now - 120)]);
        }
    }
    $db->update('zones', ['attack_mode_snooze_until' => gmdate('Y-m-d H:i:s', $now + 600)], 'id = ?', [4]);
    $log = (new AttackMode($db, $fake->client()))->run($now);
    assert_same('under_attack', $fake->settings[$cf[1]]['security_level'] ?? null);
    foreach ([2, 3, 4] as $id) {
        assert_true(($fake->settings[$cf[$id]]['security_level'] ?? null) !== 'under_attack', "zone {$id} left alone");
    }
    $events = $db->all('SELECT zone_id, action, message FROM attack_mode_events ORDER BY zone_id');
    assert_same(['on', 'detected', 'detected', 'detected'], array_column($events, 'action'));
    assert_true(str_contains($events[1]['message'], 'API zone'));
    assert_true(str_contains($events[2]['message'], 'automatic switching is off'));
    assert_true(str_contains($events[3]['message'], 'an administrator ended it recently'));
    assert_same(4, count($log));

    // An administrator ends zone 1 by hand: back to its level, snoozed for an hour.
    $line = (new AttackMode($db, $fake->client()))->end($db->first('SELECT * FROM zones WHERE id = 1'), 'admin@example.test', $now + 60);
    assert_true(str_contains($line, 'ended by admin@example.test'), $line);
    assert_same('medium', $fake->settings[$cf[1]]['security_level']);
    (new AttackMode($db, $fake->client()))->run($now + 120);
    assert_same('medium', $fake->settings[$cf[1]]['security_level'], 'snoozed: not switched straight back on');
});
