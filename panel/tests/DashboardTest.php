<?php
declare(strict_types=1);

use ManageHost\Reports\Dashboard;

function dash_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    foreach ([
        'CREATE TABLE sites (id INTEGER PRIMARY KEY, user_id INT, domain TEXT, status TEXT, app_type TEXT, php_version TEXT)',
        'CREATE TABLE site_daily (site_id INT, day TEXT, requests INT, s5xx INT)',
        'CREATE TABLE site_metrics (site_id INT, server_id INT, minute TEXT, requests INT, s5xx INT, p95_ms INT)',
        'CREATE TABLE deployments (id INTEGER PRIMARY KEY, site_id INT, kind TEXT, status TEXT, commit_sha TEXT, commit_message TEXT, error TEXT, started_at TEXT, finished_at TEXT)',
        'CREATE TABLE backups (id INTEGER PRIMARY KEY, site_id INT, status TEXT, started_at TEXT, finished_at TEXT)',
        'CREATE TABLE edge_counts (id INTEGER PRIMARY KEY, zone_id INT, bucket TEXT, action TEXT, source TEXT, events INT)',
        'CREATE TABLE waf_events (id INTEGER PRIMARY KEY, site_id INT, occurred_at TEXT, action TEXT)',
        'CREATE TABLE probe_alerts (id INTEGER PRIMARY KEY, site_id INT, occurred_at TEXT, action TEXT)',
        'CREATE TABLE alerts (id INTEGER PRIMARY KEY, severity TEXT, subject TEXT, url TEXT, status TEXT, opened_at TEXT, resolved_at TEXT)',
        'CREATE TABLE jobs (id INTEGER PRIMARY KEY, type TEXT, status TEXT, created_by INT, site_id INT, created_at TEXT, finished_at TEXT)',
    ] as $sql) {
        $pdo->exec($sql);
    }
    $db = new \ManageHost\Core\Database($pdo);
    $db->insert('sites', ['id' => 1, 'user_id' => 2, 'domain' => 'mine.test', 'status' => 'active', 'app_type' => 'laravel', 'php_version' => '8.5']);
    $db->insert('sites', ['id' => 2, 'user_id' => 3, 'domain' => 'theirs.test', 'status' => 'active', 'app_type' => 'php', 'php_version' => '8.4']);
    return $db;
}

test('dashboard: attacks per day for one customer count only their zones and sites, and compare with the week before', function () {
    $db = dash_db();
    $now = strtotime('2026-12-20 12:00:00 UTC');
    $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-12-20 09:00:00', 'action' => 'block', 'source' => 'firewallCustom', 'events' => 100]);
    $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-12-19 09:00:00', 'action' => 'managed_challenge', 'source' => 'firewallCustom', 'events' => 30]);
    $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-12-19 09:00:00', 'action' => 'managed_challenge_interactive_solved', 'source' => 'firewallCustom', 'events' => 10]);
    $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-12-19 10:00:00', 'action' => 'managed_challenge', 'source' => 'securitylevel', 'events' => 500]); // Cloudflare's own, not ours
    $db->insert('edge_counts', ['zone_id' => 9, 'bucket' => '2026-12-20 09:00:00', 'action' => 'block', 'source' => 'firewallCustom', 'events' => 999]); // someone else's zone
    $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-12-10 09:00:00', 'action' => 'block', 'source' => 'firewallCustom', 'events' => 60]); // the week before
    $db->insert('waf_events', ['site_id' => 1, 'occurred_at' => '2026-12-18 08:00:00', 'action' => 'blocked']);
    $db->insert('waf_events', ['site_id' => 1, 'occurred_at' => '2026-12-18 08:01:00', 'action' => 'detected']);
    $db->insert('waf_events', ['site_id' => 2, 'occurred_at' => '2026-12-18 08:00:00', 'action' => 'blocked']);
    $db->insert('probe_alerts', ['site_id' => 1, 'occurred_at' => '2026-12-17 08:00:00', 'action' => 'banned']);

    $a = (new Dashboard($db, [1], [1], $now))->attacks();
    assert_same(120, $a['edge']);
    assert_same(2, $a['firewall']);
    assert_same(122, $a['total']);
    assert_same(['2026-12-14', '2026-12-15', '2026-12-16', '2026-12-17', '2026-12-18', '2026-12-19', '2026-12-20'], array_keys($a['daily']));
    assert_same([0, 0, 0, 1, 1, 20, 100], array_values($a['daily']));
    assert_same(60, $a['previous']);
    assert_same(103, Dashboard::change($a['total'], $a['previous']));
    assert_same(null, Dashboard::change(5, 0));

    $all = (new Dashboard($db, null, null, $now))->attacks();
    assert_same(1122, $all['total'], 'admins count everything');
    assert_same(0, (new Dashboard($db, [], [], $now))->attacks()['total'], 'a customer with no sites sees nothing');
});

test('dashboard: requests served without errors, backups and each site\'s last hour', function () {
    $db = dash_db();
    $now = strtotime('2026-12-20 12:00:00 UTC');
    $db->insert('site_daily', ['site_id' => 1, 'day' => '2026-12-19', 'requests' => 10000, 's5xx' => 10]);
    $db->insert('site_daily', ['site_id' => 1, 'day' => '2026-12-20', 'requests' => 10000, 's5xx' => 0]);
    $db->insert('site_daily', ['site_id' => 2, 'day' => '2026-12-20', 'requests' => 5000, 's5xx' => 5000]);
    $s = (new Dashboard($db, [1], [], $now))->served();
    assert_same(20000, $s['requests']);
    assert_same(10, $s['errors']);
    assert_true(abs($s['pct'] - 99.95) < 0.0001);
    assert_same(null, $s['daily']['2026-12-18'], 'no traffic is not 100%');
    assert_same(null, (new Dashboard($db, [], [], $now))->served()['pct']);

    $db->insert('backups', ['site_id' => 1, 'status' => 'done', 'started_at' => '2026-12-20 02:00:00', 'finished_at' => '2026-12-20 02:05:00']);
    $db->insert('backups', ['site_id' => 2, 'status' => 'done', 'started_at' => '2026-12-18 02:00:00', 'finished_at' => '2026-12-18 02:05:00']);
    $db->insert('backups', ['site_id' => 2, 'status' => 'failed', 'started_at' => '2026-12-20 02:00:00', 'finished_at' => null]);
    $b = (new Dashboard($db, null, null, $now))->backups();
    assert_same([1, 2, 1, ['theirs.test']], [$b['fresh'], $b['sites'], $b['failed'], $b['stale']]);
    assert_same([1, 1, []], array_slice(array_values((new Dashboard($db, [1], [], $now))->backups()), 0, 2) + [2 => (new Dashboard($db, [1], [], $now))->backups()['stale']]);

    $db->insert('site_metrics', ['site_id' => 1, 'server_id' => 1, 'minute' => '2026-12-20 11:30:00', 'requests' => 100, 's5xx' => 0, 'p95_ms' => 200]);
    $db->insert('site_metrics', ['site_id' => 1, 'server_id' => 2, 'minute' => '2026-12-20 11:30:00', 'requests' => 300, 's5xx' => 0, 'p95_ms' => 400]);
    $db->insert('site_metrics', ['site_id' => 1, 'server_id' => 1, 'minute' => '2026-12-20 10:00:00', 'requests' => 900, 's5xx' => 900, 'p95_ms' => 9000]); // over an hour ago
    $db->insert('site_metrics', ['site_id' => 2, 'server_id' => 1, 'minute' => '2026-12-20 11:50:00', 'requests' => 100, 's5xx' => 10, 'p95_ms' => 100]);
    $db->insert('deployments', ['site_id' => 1, 'kind' => 'deploy', 'status' => 'active', 'commit_sha' => str_repeat('a', 40), 'commit_message' => 'Ship it', 'started_at' => '2026-12-20 11:00:00', 'finished_at' => '2026-12-20 11:00:40']);
    $rows = (new Dashboard($db, null, null, $now))->siteRows($db->all('SELECT * FROM sites ORDER BY id'));
    assert_same(['requests' => 400, 'errors' => 0, 'p95' => 350], $rows[0]['hour'], 'p95 weighted by requests across servers');
    assert_same('Ship it', $rows[0]['release']['commit_message']);
    assert_same('good', $rows[0]['health']);
    assert_same('bad', $rows[1]['health'], '10% server errors');
    assert_same(null, $rows[1]['release']);
});

test('dashboard: health, what needs attention, and the activity feed', function () {
    assert_same('good', Dashboard::health(['status' => 'active', 'hour' => null]));
    assert_same('warn', Dashboard::health(['status' => 'pending', 'hour' => null]));
    assert_same('bad', Dashboard::health(['status' => 'error', 'hour' => null]));
    assert_same('warn', Dashboard::health(['status' => 'active', 'hour' => ['requests' => 100, 'errors' => 0, 'p95' => 2000]]));
    assert_same('warn', Dashboard::health(['status' => 'active', 'hour' => ['requests' => 100, 'errors' => 2, 'p95' => 100]]));
    assert_same('good', Dashboard::health(['status' => 'active', 'hour' => ['requests' => 5, 'errors' => 5, 'p95' => 100]]), 'too little traffic to judge');

    $db = dash_db();
    $now = strtotime('2026-12-20 12:00:00 UTC');
    $db->insert('alerts', ['severity' => 'warning', 'subject' => 'Disk 86% full', 'url' => '/servers', 'status' => 'open', 'opened_at' => '2026-12-20 11:00:00']);
    $db->insert('alerts', ['severity' => 'critical', 'subject' => 'Server offline', 'url' => null, 'status' => 'open', 'opened_at' => '2026-12-20 10:00:00']);
    $db->insert('alerts', ['severity' => 'info', 'subject' => 'FYI', 'url' => null, 'status' => 'open', 'opened_at' => '2026-12-20 11:30:00']);
    $d = new Dashboard($db, null, null, $now);
    $sites = [['id' => 2, 'domain' => 'theirs.test', 'status' => 'active', 'health' => 'bad']];
    $need = $d->attention(true, $sites, ['stale' => ['mine.test'], 'failed' => 0], 2);
    assert_same(['Server offline', 'theirs.test is answering with server errors', 'Disk 86% full', '2 jobs failed today', 'No backup of mine.test in the last day'], array_column($need, 'text'));
    assert_same('/alerts', $need[0]['url']);
    assert_same('/sites/2/errors', $need[1]['url']);
    $customer = (new Dashboard($db, [1], [], $now))->attention(false, [], ['stale' => [], 'failed' => 0], 0);
    assert_same([], $customer, 'customers never see platform alerts');

    $db->insert('deployments', ['site_id' => 1, 'kind' => 'deploy', 'status' => 'active', 'commit_message' => "Faster search\n\nlong body", 'started_at' => '2026-12-20 11:58:00', 'finished_at' => '2026-12-20 11:58:38']);
    $db->insert('deployments', ['site_id' => 2, 'kind' => 'rollback', 'status' => 'failed', 'error' => 'Build failed', 'started_at' => '2026-12-20 11:40:00', 'finished_at' => '2026-12-20 11:41:00']);
    $db->insert('jobs', ['type' => 'site.php_version', 'status' => 'done', 'created_by' => 2, 'site_id' => 1, 'created_at' => '2026-12-20 11:00:00', 'finished_at' => '2026-12-20 11:00:10']);
    $db->insert('jobs', ['type' => 'site.log_tail', 'status' => 'done', 'created_by' => 2, 'site_id' => 1, 'created_at' => '2026-12-20 11:59:00', 'finished_at' => '2026-12-20 11:59:10']);
    $db->insert('jobs', ['type' => 'site.deploy', 'status' => 'done', 'created_by' => 2, 'site_id' => 1, 'created_at' => '2026-12-20 11:58:00', 'finished_at' => '2026-12-20 11:58:38']);

    $mine = (new Dashboard($db, [1], [], $now))->feed(false, ['(j.created_by = ? OR j.site_id IN (?))', [2, 1]]);
    assert_same(['Deployed', 'Change PHP version'], array_column($mine, 'title'), 'no other customer\'s deploys, no noisy jobs, no deploy twice, no alerts');
    assert_same('Faster search · 38 s', $mine[0]['detail']);

    $all = (new Dashboard($db, null, null, $now))->feed(true, ['1 = 1', []]);
    assert_same(['Deployed', 'Roll back failed on', 'Change PHP version', 'Disk 86% full', 'Server offline'], array_column($all, 'title'));
    assert_same('bad', $all[1]['tone']);
});

test('dashboard: greeting, sparkline and durations', function () {
    assert_same(['Good evening', 'Good morning', 'Good afternoon', 'Good evening'], [Dashboard::greeting(2), Dashboard::greeting(9), Dashboard::greeting(13), Dashboard::greeting(20)]);
    assert_same('', Dashboard::sparkPath([5]));
    assert_same('M0 31 L100 3 L200 17', Dashboard::sparkPath([0, 10, 5], 200, 34, 3));
    assert_same('M0 17 L200 17', Dashboard::sparkPath([4, null, 4]));
    assert_same(['38 s', '3 min'], [Dashboard::duration(38), Dashboard::duration(170)]);
});
