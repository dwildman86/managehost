<?php
declare(strict_types=1);

use ManageHost\Reports\ValueReport;

function reports_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    foreach ([
        'CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, company TEXT, role TEXT, account_id INT, is_active INT DEFAULT 1, report_emails INT DEFAULT 1)',
        "CREATE TABLE sites (id INTEGER PRIMARY KEY, user_id INT, zone_id INT, domain TEXT, environment TEXT DEFAULT 'production', status TEXT DEFAULT 'active', created_at TEXT,
            waf_mode TEXT DEFAULT 'block', probe_mode TEXT DEFAULT 'enforce', backup_frequency TEXT DEFAULT 'daily', egress_mode TEXT DEFAULT 'off', code_lock INT DEFAULT 0, php_lock INT DEFAULT 0, checkout_csp_mode TEXT DEFAULT 'off')",
        'CREATE TABLE zones (id INTEGER PRIMARY KEY, name TEXT, attack_mode_since TEXT)',
        'CREATE TABLE edge_counts (id INTEGER PRIMARY KEY, zone_id INT, bucket TEXT, action TEXT, source TEXT, rule TEXT, client_ip TEXT, events INT)',
        'CREATE TABLE attack_mode_events (id INTEGER PRIMARY KEY, zone_id INT, action TEXT, created_at TEXT)',
        'CREATE TABLE site_metrics (site_id INT, server_id INT, minute TEXT, requests INT, s4xx INT DEFAULT 0, s5xx INT DEFAULT 0, bytes_out INT DEFAULT 0, p50_ms INT, p95_ms INT, waf_blocked INT DEFAULT 0, waf_detected INT DEFAULT 0)',
        'CREATE TABLE probe_alerts (id INTEGER PRIMARY KEY, site_id INT, occurred_at TEXT)',
        'CREATE TABLE site_daily (site_id INT, day TEXT, requests INT, s4xx INT, s5xx INT, bytes_out INT, p50_ms INT, p95_ms INT, waf_blocked INT, waf_detected INT, probes INT, PRIMARY KEY (site_id, day))',
        "CREATE TABLE backups (id INTEGER PRIMARY KEY, site_id INT, kind TEXT DEFAULT 'site', status TEXT, started_at TEXT, finished_at TEXT)",
        'CREATE TABLE restore_tests (id INTEGER PRIMARY KEY, site_id INT, status TEXT, verdict TEXT, created_at TEXT)',
        'CREATE TABLE deployments (id INTEGER PRIMARY KEY, site_id INT, status TEXT, started_at TEXT)',
        'CREATE TABLE wordpress_sites (site_id INT, core_version TEXT, core_update TEXT, integrity TEXT, checked_at TEXT)',
        'CREATE TABLE checkout_pages (id INTEGER PRIMARY KEY, site_id INT)',
        'CREATE TABLE checkout_checks (id INTEGER PRIMARY KEY, page_id INT, checked_at TEXT)',
        'CREATE TABLE patch_runs (id INTEGER PRIMARY KEY, server_id INT, status TEXT, package_count INT, finished_at TEXT)',
        'CREATE TABLE site_placements (site_id INT, server_id INT)',
        'CREATE TABLE blocked_ips (id INTEGER PRIMARY KEY, ip TEXT)',
        'CREATE TABLE vuln_scans (id INTEGER PRIMARY KEY, status TEXT, started_at TEXT)',
        'CREATE TABLE value_reports (id INTEGER PRIMARY KEY, account_id INT, period TEXT, data TEXT, created_at TEXT, emailed_at TEXT, email_error TEXT, UNIQUE (account_id, period))',
    ] as $sql) {
        $pdo->exec($sql);
    }
    $db = new \ManageHost\Core\Database($pdo);
    $db->insert('users', ['id' => 5, 'name' => 'Ann', 'email' => 'ann@agency.test', 'company' => 'Agency Ltd', 'role' => 'customer']);
    $db->insert('users', ['id' => 6, 'name' => 'Bob', 'email' => 'bob@agency.test', 'role' => 'member', 'account_id' => 5]);
    $db->insert('users', ['id' => 7, 'name' => 'Cat', 'email' => 'cat@agency.test', 'role' => 'member', 'account_id' => 5, 'report_emails' => 0]);
    $db->insert('zones', ['id' => 1, 'name' => 'scouts.test']);
    $db->insert('sites', ['id' => 10, 'user_id' => 5, 'zone_id' => 1, 'domain' => 'scouts.test', 'created_at' => '2026-10-01 00:00:00']);
    $db->insert('sites', ['id' => 11, 'user_id' => 5, 'zone_id' => null, 'domain' => 'shop.test', 'created_at' => '2026-10-01 00:00:00', 'waf_mode' => 'detect', 'code_lock' => 1]);
    $db->insert('sites', ['id' => 12, 'user_id' => 5, 'zone_id' => null, 'domain' => 'later.test', 'created_at' => '2026-12-05 00:00:00']);
    return $db;
}

test('reports: months and their bounds', function () {
    assert_same([gmmktime(0, 0, 0, 11, 1, 2026), gmmktime(0, 0, 0, 12, 1, 2026)], ValueReport::bounds('2026-11'));
    assert_same('2026-12', ValueReport::previousPeriod(strtotime('2027-01-01 07:00:00 UTC')));
    assert_same('November 2026', ValueReport::label('2026-11'));
    try {
        ValueReport::bounds('2026-13');
        assert_true(false, 'month 13 refused');
    } catch (\InvalidArgumentException) {
    }
});

test('reports: per-minute figures roll up into days, idempotently, with request-weighted times', function () {
    $db = reports_db();
    $db->insert('site_metrics', ['site_id' => 10, 'server_id' => 1, 'minute' => '2026-11-30 10:00:00', 'requests' => 100, 's5xx' => 1, 'bytes_out' => 1000, 'p50_ms' => 100, 'p95_ms' => 300, 'waf_blocked' => 4]);
    $db->insert('site_metrics', ['site_id' => 10, 'server_id' => 2, 'minute' => '2026-11-30 10:01:00', 'requests' => 300, 'bytes_out' => 3000, 'p50_ms' => 200, 'p95_ms' => 500, 'waf_blocked' => 1]);
    $db->insert('site_metrics', ['site_id' => 10, 'server_id' => 1, 'minute' => '2026-12-01 00:00:00', 'requests' => 7]); // today: not complete
    $db->insert('probe_alerts', ['site_id' => 11, 'occurred_at' => '2026-11-30 12:00:00']);
    $now = strtotime('2026-12-01 00:17:00 UTC');
    assert_same(2, ValueReport::rollup($db, $now));
    assert_same(2, ValueReport::rollup($db, $now), 'run again: replaced, not doubled');
    $d = $db->first("SELECT * FROM site_daily WHERE site_id = 10 AND day = '2026-11-30'");
    assert_same([400, 1, 4000, 175, 450, 5], [(int) $d['requests'], (int) $d['s5xx'], (int) $d['bytes_out'], (int) $d['p50_ms'], (int) $d['p95_ms'], (int) $d['waf_blocked']]);
    assert_same(1, (int) $db->scalar('SELECT probes FROM site_daily WHERE site_id = 11'));
    assert_same(2, (int) $db->scalar('SELECT COUNT(*) FROM site_daily'));
});

test('reports: a month\'s report adds up each site and the account, in plain words', function () {
    $db = reports_db();
    $db->insert('site_daily', ['site_id' => 10, 'day' => '2026-11-03', 'requests' => 9000, 's4xx' => 0, 's5xx' => 0, 'bytes_out' => 5_000_000, 'p50_ms' => 120, 'p95_ms' => 400, 'waf_blocked' => 40, 'waf_detected' => 0, 'probes' => 3]);
    $db->insert('site_daily', ['site_id' => 11, 'day' => '2026-11-04', 'requests' => 1000, 's4xx' => 0, 's5xx' => 50, 'bytes_out' => 0, 'p50_ms' => 220, 'p95_ms' => 900, 'waf_blocked' => 0, 'waf_detected' => 2, 'probes' => 0]);
    $db->insert('site_daily', ['site_id' => 10, 'day' => '2026-12-01', 'requests' => 99999, 's4xx' => 0, 's5xx' => 0, 'bytes_out' => 0, 'p50_ms' => 1, 'p95_ms' => 1, 'waf_blocked' => 0, 'waf_detected' => 0, 'probes' => 0]);
    foreach ([['block', 1200], ['managed_challenge', 300], ['managed_challenge_interactive_solved', 20]] as [$action, $n]) {
        $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-11-10 10:00:00', 'action' => $action, 'source' => 'firewallCustom', 'rule' => '', 'client_ip' => '81.2.69.1', 'events' => $n]);
    }
    foreach ([['block', 500], ['managed_challenge', 40]] as [$action, $n]) {
        $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-11-20 10:00:00', 'action' => $action, 'source' => 'wildye', 'rule' => '', 'client_ip' => '81.2.69.1', 'events' => $n]);
    }
    $db->insert('edge_counts', ['zone_id' => 1, 'bucket' => '2026-10-31 23:45:00', 'action' => 'block', 'source' => 'firewallCustom', 'rule' => '', 'client_ip' => '81.2.69.1', 'events' => 777]);
    $db->insert('attack_mode_events', ['zone_id' => 1, 'action' => 'on', 'created_at' => '2026-11-10 10:05:00']);
    foreach (range(1, 30) as $day) {
        $db->insert('backups', ['site_id' => 10, 'status' => 'done', 'started_at' => sprintf('2026-11-%02d 02:00:00', $day), 'finished_at' => sprintf('2026-11-%02d 02:03:00', $day)]);
    }
    $db->insert('backups', ['site_id' => 11, 'status' => 'failed', 'started_at' => '2026-11-02 02:00:00']);
    $db->insert('restore_tests', ['site_id' => 10, 'status' => 'removed', 'verdict' => 'works', 'created_at' => '2026-11-15 09:00:00']);
    $db->insert('deployments', ['site_id' => 11, 'status' => 'active', 'started_at' => '2026-11-20 09:00:00']);
    $db->insert('wordpress_sites', ['site_id' => 10, 'core_version' => '6.9', 'core_update' => null, 'integrity' => 'ok']);
    $db->insert('site_placements', ['site_id' => 10, 'server_id' => 3]);
    $db->insert('patch_runs', ['server_id' => 3, 'status' => 'done', 'package_count' => 42, 'finished_at' => '2026-11-12 03:00:00']);
    $db->insert('patch_runs', ['server_id' => 9, 'status' => 'done', 'package_count' => 99, 'finished_at' => '2026-11-12 03:00:00']); // not theirs
    $db->insert('blocked_ips', ['ip' => '81.2.69.1']);

    $r = (new ValueReport($db))->build(5, '2026-11');
    $t = $r['totals'];
    assert_same('Agency Ltd', $r['account']['name']);
    assert_same(['scouts.test', 'shop.test'], array_column($r['sites'], 'domain'), 'a site made after the month is left out');
    assert_same([10000, 1700, 340, 1, 40, 3, 30, 1, 1, 1, 42, 1], [$t['requests'], $t['edge_blocked'], $t['edge_challenged'], $t['attack_mode'], $t['waf_blocked'], $t['probes'], $t['backups'], $t['backups_failed'], $t['restore_tests'], $t['deploys'], $t['packages'], $t['blocklist']]);
    assert_same(130, $t['p50_ms'], 'request-weighted');
    assert_same(0.5, $t['error_rate']);
    $hl = implode("\n", $r['highlights']);
    assert_true(str_contains($hl, '2,080 malicious or suspicious requests were stopped'), $hl);
    assert_true(str_contains($hl, 'One attack was detected and held off automatically.'), $hl);
    assert_true(str_contains($hl, '30 encrypted backups taken. 1 restored to a test copy'), $hl);
    assert_true(str_contains($hl, '42 security and software updates'), $hl);

    $scouts = implode("\n", ValueReport::siteLines($r['sites'][0]));
    assert_true(str_contains($scouts, '9,000 requests served, typically in 120 ms, with almost no server errors.'), $scouts);
    assert_true(str_contains($scouts, 'The WILDYE Firewall stopped 500 requests and challenged 40 more.'), $scouts);
    assert_true(str_contains($scouts, 'Cloudflare, standing in, stopped 1,200 requests and challenged 300 more.'), $scouts);
    // A report saved before the split still reads as it did.
    $old = $r['sites'][0];
    $old['edge'] = ['blocked' => 9, 'challenged' => 1, 'attack_mode' => 0];
    assert_true(str_contains(implode("\n", ValueReport::siteLines($old)), 'Cloudflare stopped 9 requests and challenged 1 more.'));
    $only = $r['sites'][0];
    $only['edge']['cloudflare'] = ['blocked' => 0, 'challenged' => 0];
    assert_true(!str_contains(implode("\n", ValueReport::siteLines($only)), 'Cloudflare'), 'no Cloudflare line when it stopped nothing');
    assert_true(str_starts_with(ValueReport::protections(['edge' => 'wildye'])[0], 'The WILDYE Firewall in front of the site'));
    assert_true(str_contains(ValueReport::protections(['edge' => 'wildye', 'edge_mode' => 'monitor'])[0], 'watching before it starts blocking'));
    assert_true(str_starts_with(ValueReport::protections(['edge' => 'cloudflare'])[0], 'Cloudflare in front of the site'));
    assert_true(!str_contains(implode("\n", ValueReport::protections(['edge' => 'direct'])), 'in front of the site'));
    assert_true(str_contains($scouts, '3 addresses were caught scanning'), $scouts);
    assert_true(str_contains($scouts, 'latest on 30 Nov; 1 restored to a test copy'), $scouts);
    assert_true(str_contains($scouts, 'WordPress 6.9: core files checked against wordpress.org and unchanged.'), $scouts);
    $shop = $r['sites'][1];
    assert_same(null, $shop['edge']);
    assert_true(str_contains(implode("\n", ValueReport::siteLines($shop)), '5% server errors'));
    assert_true(in_array("Code lock: the site's code can't be changed by the site itself", $shop['protections'], true));
    assert_true(in_array('Web application firewall watching for attacks', $shop['protections'], true));
});

test('reports: the email is forwardable, escaped, and goes to the team members who want it', function () {
    $db = reports_db();
    $db->insert('site_daily', ['site_id' => 10, 'day' => '2026-11-03', 'requests' => 500, 's4xx' => 0, 's5xx' => 0, 'bytes_out' => 0, 'p50_ms' => 90, 'p95_ms' => 200, 'waf_blocked' => 7, 'waf_detected' => 0, 'probes' => 0]);
    $db->update('users', ['company' => '<b>Agency</b>'], 'id = 5');
    $saved = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(array_replace_recursive($saved, [
        'app' => ['name' => 'Wildye Hosting', 'panel_domain' => 'panel.wildye.test'],
        'alerts' => ['from' => 'alerts@wildye.test'],
        'mail' => ['ghostparse' => ['api_key' => 'ek_test']],
        'reports' => ['send_hour' => 7],
    ]));
    try {
        $mail = new FakeGhostParse();
        $reports = new ValueReport($db, $mail->transport());
        assert_same(['ann@agency.test', 'bob@agency.test'], $reports->recipients(5), 'Cat switched it off');

        assert_same([], $reports->monthly(strtotime('2026-12-01 06:59:00 UTC')), 'not before the send hour');
        assert_same([], $reports->monthly(strtotime('2026-12-04 08:00:00 UTC')), 'not after the 3rd');
        $log = $reports->monthly(strtotime('2026-12-01 07:00:00 UTC'));
        assert_same(['<b>Agency</b>: 2026-11 report made, emailed to 2'], $log);
        assert_same(1, count($mail->sent));
        $body = $mail->sent[0]['body'];
        assert_same(['ann@agency.test', 'bob@agency.test'], $body['to']);
        assert_same('Your sites in November 2026: 7 threats stopped', $body['subject']);
        assert_same(['address' => 'alerts@wildye.test', 'name' => 'Wildye Hosting'], $body['from']);
        assert_true(str_contains($body['html'], '&lt;b&gt;Agency&lt;/b&gt;') && !str_contains($body['html'], '<b>Agency'), 'escaped');
        assert_true(str_contains($body['text'], 'https://panel.wildye.test/reports/2026-11'));
        assert_true(str_contains($body['text'], 'The web application firewall blocked 7 attack requests.'), $body['text']);
        assert_true(str_contains($body['text'], 'You can forward this email'));
        assert_same([], $reports->monthly(strtotime('2026-12-01 08:00:00 UTC')), 'sent once');
        assert_true($db->scalar('SELECT emailed_at FROM value_reports') !== null);
        $found = $reports->find(5, '2026-11');
        assert_same('November 2026', $found['data']['label']);

        // An administrator remakes it: the same row, new figures.
        $db->insert('site_daily', ['site_id' => 11, 'day' => '2026-11-05', 'requests' => 100, 's4xx' => 0, 's5xx' => 0, 'bytes_out' => 0, 'p50_ms' => 90, 'p95_ms' => 200, 'waf_blocked' => 0, 'waf_detected' => 0, 'probes' => 0]);
        $id = $reports->generate(5, '2026-11', true);
        assert_same((int) $found['id'], $id);
        assert_same(600, $reports->find(5, '2026-11')['data']['totals']['requests']);
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
});
