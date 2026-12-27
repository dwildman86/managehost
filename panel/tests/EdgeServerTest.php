<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Core\View;
use ManageHost\Edge\EdgeCloud;
use ManageHost\Edge\EdgeMetrics;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Edge\EdgeReports;
use ManageHost\Provisioning\DeferJob;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;
use ManageHost\Security\EdgeAnalytics;

test('edge servers: reports keep the edge\'s performance, health and updates, for its page', function () {
    if (!$db = wfw_db()) {
        return;
    }
    [$node] = (new EdgeNodes($db))->add('edge-lon-1', '203.0.113.10');
    $ids = wfw_site($db);
    $t = 1798700000;
    $sys = static fn (int $rx, float $cpu) => ['cpus' => 2, 'cpu_percent' => $cpu, 'load1' => 0.4, 'mem_total' => 2000, 'mem_available' => 500, 'disk_total' => 1000, 'disk_free' => 750,
        'uptime_seconds' => 7200, 'rx_bytes' => $rx, 'tx_bytes' => 2 * $rx, 'os' => 'Ubuntu 24.04.1 LTS', 'kernel' => '6.8.0-45-generic', 'reboot_required' => true,
        'updates' => 3, 'security_updates' => 1, 'update_packages' => ['libssl3t64', 'tzdata', 'curl'], 'nested' => ['x' => ['y' => 1]], 'Bad Key' => 1];
    $reports = new EdgeReports($db);
    $reports->receive($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]), ['counts' => ['requests' => 1000, "{$ids['site']}|block" => 10], 'system' => $sys(1000000, 0), 'features' => ['cert_pem', 'system']], $t);
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM edge_node_metrics'), 'the first report has no span to count over');
    $reports->receive($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]), [
        'counts' => ['requests' => 1600, "{$ids['site']}|block" => 40, "{$ids['site']}|challenge" => 5, "{$ids['site']}|pass" => 500],
        'perf' => ['responses' => 550, 'p50_ms' => 42.5, 'p95_ms' => 180.0, 'p99_ms' => 400.0, 'status' => ['2xx' => 540, '5xx' => 10], 'origin_errors' => 2],
        'system' => $sys(1000000 + 30 * 125000, 37.5),
    ], $t + 30);
    $m = $db->first('SELECT * FROM edge_node_metrics');
    assert_same([30, 600, 35, 550], [(int) $m['seconds'], (int) $m['requests'], (int) $m['stopped'], (int) $m['responses']]);
    assert_same(['42.5', '180.0', '10', '2'], [$m['p50_ms'], $m['p95_ms'], (string) $m['errors_5xx'], (string) $m['origin_errors']]);
    assert_same(['37.5', '75.0', '25.0', 1000000], [$m['cpu_percent'], $m['mem_percent'], $m['disk_percent'], (int) $m['rx_bps']], '125 kB/s is 1 Mbit/s');
    $summary = json_decode((string) $db->scalar('SELECT report FROM edge_nodes WHERE id = ?', [$node['id']]), true);
    assert_same(1, $summary['system']['security_updates']);
    assert_true(!isset($summary['system']['Bad Key']) && $summary['system']['nested'] === ['x' => ''], 'only plain values are kept');

    // The edge restarted: its counters start again, so they're taken as they are.
    $reports->receive($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]), ['counts' => ['requests' => 90]], $t + 60);
    assert_same(90, (int) $db->scalar('SELECT requests FROM edge_node_metrics ORDER BY id DESC LIMIT 1'));

    $metrics = new EdgeMetrics($db);
    $s = $metrics->series((int) $node['id'], '1h', $t + 61);
    assert_same(60, count($s['times']));
    $i = array_search(intdiv($t + 30, 60) * 60, $s['times'], true);
    assert_same(20.0, $s['rps'][$i], '600 requests in 30 seconds');
    assert_same(['requests' => 690, 'stopped' => 35, 'p95' => 180.0, 'errors' => 12], $metrics->totals((int) $node['id'], '1h', $t + 61));
    assert_same(0, $metrics->prune($t + 61));
    assert_same(3, $metrics->prune($t + 15 * 86400) + 1, 'gone after 14 days');

    // The page: health, updates and the newest build.
    $db->update('edge_nodes', ['version' => 'f177b38aaaaa', 'report' => json_encode($summary)], 'id = ?', [$node['id']]);
    $html = View::capture('edge_server', [
        'node' => $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]), 'report' => $summary, 'range' => '24h',
        'series' => $metrics->series((int) $node['id'], '24h', $t + 61), 'totals' => $metrics->totals((int) $node['id'], '24h', $t + 61),
        'build' => '10ea3b9dbbbb', 'replacing' => null, 'replacement' => null, 'canReplace' => true,
        'updateBlocked' => \ManageHost\Edge\EdgeUpdates::cannot($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']])), 'updateSettings' => \ManageHost\Edge\EdgeUpdates::settings(),
    ]);
    foreach (['Update available', '3 waiting, 1 security', 'libssl3t64', 'Needed', 'Ubuntu 24.04.1 LTS', '/edge/servers/' . $node['id'] . '/replace', 'Origin response time'] as $want) {
        assert_true(str_contains($html, $want), "the page shows {$want}");
    }
    // A build that updates itself: buttons, and how the last attempt went.
    $summary['features'][] = 'self_update';
    $db->update('edge_nodes', ['status' => 'active', 'report' => json_encode($summary), 'update_state' => 'failed', 'update_message' => 'The edge refused or undid the update: boom'], 'id = ?', [$node['id']]);
    $n = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]);
    $html = View::capture('edge_server', [
        'node' => $n, 'report' => $summary, 'range' => '24h', 'series' => $metrics->series((int) $node['id'], '24h', $t + 61), 'totals' => $metrics->totals((int) $node['id'], '24h', $t + 61),
        'build' => '10ea3b9dbbbb', 'replacing' => null, 'replacement' => null, 'canReplace' => false,
        'updateBlocked' => \ManageHost\Edge\EdgeUpdates::cannot($n), 'updateSettings' => \ManageHost\Edge\EdgeUpdates::settings(),
    ]);
    foreach (['/edge/servers/' . $node['id'] . '/update', 'Update in place', 'Update and restart', 'refused or undid the update: boom', '/update/cancel'] as $want) {
        assert_true(str_contains($html, $want), "the page shows {$want}");
    }
});

test('edge servers: the edge page shows what the WILDYE edge stopped, apart from Cloudflare', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $ids = wfw_site($db);
    $at = gmdate('Y-m-d H:00:00');
    foreach ([['wildye', 7], ['firewallCustom', 100]] as [$source, $n]) {
        $db->insert('edge_counts', ['zone_id' => $ids['zone'], 'bucket' => $at, 'action' => 'block', 'source' => $source, 'rule' => "rule {$source}", 'client_ip' => '45.95.147.11', 'events' => $n]);
    }
    $a = new EdgeAnalytics($db);
    assert_same(7, $a->overview(null, '24h', null, 'wildye')['totals']['blocked']);
    assert_same(100, $a->overview(null, '24h', null, 'cloudflare')['totals']['blocked']);
    assert_same(107, $a->overview(null, '24h')['totals']['blocked']);
});

test('edge servers: an edge is replaced by a fresh build without a gap', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $saved = Config::all();
    $tmp = sys_get_temp_dir() . '/mh-edgereplace-' . bin2hex(random_bytes(4));
    mkdir("{$tmp}/build/dist", 0755, true);
    mkdir("{$tmp}/build/deploy", 0755, true);
    file_put_contents("{$tmp}/build/dist/wfw-linux-amd64", "binary\n");
    file_put_contents("{$tmp}/build/deploy/install.sh", "#!/bin/sh\n");
    file_put_contents("{$tmp}/build/.source", "10ea3b9dbbbb\n");
    try {
        Config::set(array_replace_recursive($saved, [
            'app' => ['panel_domain' => 'panel.example.test'],
            'katapult' => ['api_token' => 'test-token', 'organization' => 'org', 'web_group' => 'root'],
            'paths' => ['enrol' => "{$tmp}/enrol"],
            'edge_firewall' => ['acme_email' => 'ops@example.test', 'katapult' => ['data_centers' => ['uk-lon-01', 'uk-man-01'], 'memory_gb' => 2, 'security_groups' => ['sg_1'], 'address_lists' => ['adlst_1'], 'build_dir' => "{$tmp}/build"]],
        ]));
        assert_same('10ea3b9dbbbb', EdgeMetrics::currentBuild());
        $fake = new FakeKatapult();
        $fake->ips = [['address' => '198.51.100.60']];
        $cloud = new EdgeCloud($db, new JobQueue($db), new System(static fn () => null), $fake->client());
        $build = static function (array $e) use ($db, $cloud, $fake): void {
            $fake->buildState = 'pending';
            assert_throws(DeferJob::class, fn () => $cloud->step((int) $e['id']));
            $fake->buildState = 'complete';
            assert_throws(DeferJob::class, fn () => $cloud->step((int) $e['id']));
            $db->update('edge_nodes', ['last_seen_at' => gmdate('Y-m-d H:i:s'), 'enrol_token_hash' => null], 'id = ?', [$e['id']]);
            $cloud->step((int) $e['id']);
        };
        $old = $cloud->request('uk-man-01', true, 1);
        $build($old);
        wfw_site($db, 'edge-only.example', 'wildye');
        assert_same('active', $db->scalar('SELECT status FROM edge_nodes WHERE id = ?', [$old['id']]));

        $new = $cloud->replace((int) $old['id'], 1);
        assert_same('uk-man-01', $new['data_center'], 'in the same data centre');
        assert_same((int) $old['id'], (int) $new['replaces_id']);
        assert_throws(ValidationException::class, fn () => $cloud->replace((int) $old['id'], 1), 'one at a time');
        $fake->ips = [['address' => '198.51.100.61']];
        $fake->buildState = 'pending';
        assert_throws(DeferJob::class, fn () => $cloud->step((int) $new['id']));
        assert_same('active', $db->scalar('SELECT status FROM edge_nodes WHERE id = ?', [$old['id']]), 'the old one serves while the new one builds');
        $fake->buildState = 'complete';
        assert_throws(DeferJob::class, fn () => $cloud->step((int) $new['id']));
        $db->update('edge_nodes', ['last_seen_at' => gmdate('Y-m-d H:i:s'), 'enrol_token_hash' => null], 'id = ?', [$new['id']]);
        $cloud->step((int) $new['id']);
        assert_same('active', $db->scalar('SELECT status FROM edge_nodes WHERE id = ?', [$new['id']]));
        assert_same('retired', $db->scalar('SELECT status FROM edge_nodes WHERE id = ?', [$old['id']]), 'out of DNS once the new one is in');
        $job = $db->first("SELECT * FROM jobs WHERE type = 'edge.destroy' ORDER BY id DESC LIMIT 1");
        assert_same(['edge_id' => (int) $old['id']], json_decode((string) $job['payload'], true));
        assert_true(strtotime($job['run_after'] . ' UTC') >= time() + 800, 'deleted later, once resolvers have moved on');
        assert_throws(ValidationException::class, fn () => $cloud->replace((int) $old['id'], 1), 'a retired edge isn\'t replaced');

        // Edges belong in the edges' security group, never the site servers' (which keeps visitors out):
        // an edge built into the wrong one is moved.
        $all = Config::all();
        Config::set(array_replace_recursive($all, ['katapult' => ['security_groups' => ['sg_1']]]));
        assert_same(['sg_ULbidAC51vNqLHge'], EdgeCloud::edgeGroups(), 'the site servers\' group is never the edges\'');
        Config::set(array_replace_recursive($all, ['katapult' => ['security_groups' => ['sg_servers']]]));
        $all = Config::all();
        $all['edge_firewall']['katapult']['security_groups'] = ['sg_edges'];
        Config::set($all);
        $fake->groups = ['sg_servers' => ['id' => 'sg_servers', 'associations' => ['vm_web1', 'vm_new']], 'sg_edges' => ['id' => 'sg_edges', 'associations' => []], 'sg_ULbidAC51vNqLHge' => ['id' => 'sg_ULbidAC51vNqLHge', 'associations' => ['vm_new']]];
        $log = $cloud->reconcileGroups();
        assert_same(['vm_new'], $fake->groups['sg_edges']['associations'], 'the edge joins the edges\' group');
        assert_same(['vm_web1'], $fake->groups['sg_servers']['associations'], 'and leaves the site servers\' group, which keeps its servers');
        assert_same(2, count($log), implode('; ', $log));
        assert_same([], $cloud->reconcileGroups(), 'nothing to do the second time');
    } finally {
        Config::set($saved);
        exec('rm -rf ' . escapeshellarg($tmp));
    }
});

test('dns page: shows which sites are on the WILDYE edge, marks its records, and counts what each edge stopped', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $zone = ['id' => 999, 'name' => 'example.test', 'status' => 'active', 'dns_target' => null, 'dns_message' => null, 'managed_settings' => 1, 'tls13_at' => null, 'tls13_message' => null,
        'security_message' => null, 'security_synced_at' => null, 'attack_mode_since' => null, 'edge_message' => null, 'edge_synced_until' => '2026-12-27 04:00:00'];
    $page = static fn (string $provider) => View::capture('dns/show', ['user' => ['role' => 'admin'], 'zone' => $zone, 'security' => \ManageHost\Security\SecurityManager::settingsFor($zone),
        'records' => [
            ['id' => 'r1', 'type' => 'A', 'name' => 'shop.example.test', 'content' => '203.0.113.10', 'ttl' => 60, 'proxied' => false, 'proxiable' => true],
            ['id' => 'r2', 'type' => 'AAAA', 'name' => 'shop.example.test', 'content' => '2001:DB8::10', 'ttl' => 60, 'proxied' => false, 'proxiable' => true],
            ['id' => 'r3', 'type' => 'A', 'name' => 'old.example.test', 'content' => '198.51.100.7', 'ttl' => 1, 'proxied' => true, 'proxiable' => true],
        ],
        'error' => null, 'nameServers' => [], 'types' => ['A'], 'managedIds' => ['r1', 'r2'], 'errors' => [], 'old' => [], 'dnsProvider' => $provider, 'canProxy' => $provider === 'cloudflare',
        'moveTo' => 'katapult', 'moveBlocked' => null, 'drift' => [], 'edge' => ['blocked' => 3, 'challenged' => 1], 'wildyeStopped' => ['blocked' => 1234, 'challenged' => 9],
        'edgeSites' => [
            ['id' => 7, 'domain' => 'shop.example.test', 'edge' => 'wildye', 'edge_target' => null, 'edge_message' => null],
            ['id' => 8, 'domain' => 'old.example.test', 'edge' => 'cloudflare', 'edge_target' => 'wildye', 'edge_message' => 'Waiting for the edge servers'],
        ],
        'edgeNodes' => [['name' => 'edge-lon-1', 'ipv4' => '203.0.113.10', 'ipv6' => '2001:db8::10', 'status' => 'active']]]);
    $html = $page('cloudflare');
    assert_true(str_contains($html, '1 of 2 sites on the WILDYE firewall'));
    assert_true(str_contains($html, 'moving to WILDYE firewall'));
    assert_same(2, substr_count($html, '> WILDYE edge</span>'), 'both records pointing at the edge are marked, IPv6 whatever its case');
    assert_same(1, substr_count($html, 'Toggle Cloudflare proxy'), 'only the record still on Cloudflare can be proxied from here');
    assert_true(str_contains($html, '1,234') && str_contains($html, 'Cloudflare (backup)'));
    assert_true(str_contains($html, '/sites/7/edge'));
    $k = $page('katapult');
    assert_true(str_contains($k, '1,234') && !str_contains($k, 'Cloudflare (backup)'), 'a Katapult zone shows only the WILDYE edge');

    $edge = View::capture('dns/edge', ['zone' => $zone, 'range' => '7d', 'source' => 'wildye', 'o' => (new EdgeAnalytics($db))->overview(999, '7d', null, 'wildye')]);
    assert_true(str_contains($edge, 'Reported by our edge servers') && str_contains($edge, '?range=24h&amp;source=wildye'), 'the range links keep the WILDYE view');
});

test('edge fallback: an edge that stops answering leaves DNS, all down puts sites on Cloudflare, and they go back once healthy', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $now = gmdate('Y-m-d H:i:s');
    $a = $db->insert('edge_nodes', ['name' => 'edge-a', 'ipv4' => '203.0.113.1', 'ipv6' => '2001:db8::1', 'node_key' => str_repeat('a', 64), 'status' => 'active', 'last_seen_at' => $now, 'created_at' => $now]);
    $b = $db->insert('edge_nodes', ['name' => 'edge-b', 'ipv4' => '203.0.113.2', 'ipv6' => '2001:db8::2', 'node_key' => str_repeat('b', 64), 'status' => 'active', 'last_seen_at' => $now, 'created_at' => $now]);
    $shop = wfw_site($db, 'shop.example');
    $db->update('zones', ['aop_enabled' => 1], 'id = ?', [$shop['zone']]);
    $kept = wfw_site($db, 'own.example');
    $db->update('zones', ['aop_enabled' => 1, 'dns_provider' => 'external'], 'id = ?', [$kept['zone']]);
    $noAop = wfw_site($db, 'noaop.example');

    $answers = ['203.0.113.1' => 200, '203.0.113.2' => 200];
    \ManageHost\Edge\EdgeFailover::$probe = static function (array $checks, int $timeout) use (&$answers): array {
        $out = [];
        foreach ($checks as $c) {
            $out[$c['key']] = $answers[$c['ip']];
        }
        return $out;
    };
    try {
        $jobs = new JobQueue($db);
        $f = new \ManageHost\Edge\EdgeFailover($db, $jobs, new System(static fn () => null));
        $t = time();
        $f->tick($t);
        assert_same(2, count(\ManageHost\Edge\EdgeFailover::serving($db)));

        // edge-b stops answering: after three misses in a row it leaves DNS.
        $answers['203.0.113.2'] = 0;
        $f->tick($t + 60);
        $f->tick($t + 120);
        assert_same(null, $db->scalar('SELECT down_since FROM edge_nodes WHERE id = ?', [$b]), 'two misses are not enough');
        $syncs = (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.dns_sync'");
        $log = $f->tick($t + 180);
        assert_true(str_contains(implode("\n", $log), 'edge-b is down'));
        assert_same(['edge-a'], array_column(\ManageHost\Edge\EdgeFailover::serving($db), 'name'), 'only the edge that answers stays in DNS');
        assert_true((int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.dns_sync'") > $syncs, 'DNS of sites on the edge is resynced');
        assert_same('wildye', $db->scalar('SELECT edge FROM sites WHERE id = ?', [$shop['site']]), 'one edge left: sites stay on it');
        $alerts = (new \ManageHost\Alerts\Alerts($db, static fn () => true))->conditions($t + 180);
        assert_true(in_array('edge.down.edge-b', array_column($alerts, 'key'), true));

        // Both down: sites whose DNS is at Cloudflare (and accept its client certificate) go onto its proxy.
        $answers['203.0.113.1'] = 0;
        foreach ([240, 300, 360] as $s) {
            $f->tick($t + $s);
        }
        assert_same(2, count(\ManageHost\Edge\EdgeFailover::serving($db)), 'none answering: all stay in DNS, no worse than before');
        $site = $db->first('SELECT edge, edge_fallback_at FROM sites WHERE id = ?', [$shop['site']]);
        assert_same('cloudflare', $site['edge']);
        assert_true($site['edge_fallback_at'] !== null);
        assert_true(in_array('shop.example', array_column((new \ManageHost\Edge\EdgeConfig($db))->sites(), 'domain'), true), 'still loaded on the edges, so they can be checked and the site can come back');
        assert_same('wildye', $db->scalar('SELECT edge FROM sites WHERE id = ?', [$kept['site']]), 'the customer\'s own DNS can\'t fall back');
        assert_same('wildye', $db->scalar('SELECT edge FROM sites WHERE id = ?', [$noAop['site']]), 'servers that refuse Cloudflare aren\'t moved onto it');
        $alerts = (new \ManageHost\Alerts\Alerts($db, static fn () => true))->conditions($t + 360);
        assert_true(in_array('edge.fallback', array_column($alerts, 'key'), true));

        // Back up: sites stay on Cloudflare until every edge has answered for the wait, then switch back.
        $answers = ['203.0.113.1' => 200, '203.0.113.2' => 503];
        $f->tick($t + 420);
        assert_same(null, $db->scalar('SELECT edge_target FROM sites WHERE id = ?', [$shop['site']]), 'not straight away');
        $f->tick($t + 420 + 15 * 60);
        assert_same('wildye', $db->scalar('SELECT edge_target FROM sites WHERE id = ?', [$shop['site']]), 'an error page still means the edge answers: going back');
        assert_same(null, $db->scalar('SELECT edge_fallback_at FROM sites WHERE id = ?', [$shop['site']]));
        assert_true((int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.edge_switch'") === 1);
    } finally {
        \ManageHost\Edge\EdgeFailover::$probe = null;
    }
});

test('edge fallback: servers on the WILDYE edge let Cloudflare\'s origin pulls in too, so the fallback needs no change on them', function () {
    $base = ['edgeOnly' => true, 'originPullCa' => '/etc/mh/cf-origin-pull-ca.pem'];
    $render = static function (array $vars): string {
        $src = (string) file_get_contents(MH_ROOT . '/templates/nginx-site.conf.php');
        $start = strpos($src, '    set $mh_edge_ok $mh_edge_key_ok;');
        $end = strpos($src, '<?php endif; ?>', $start) + strlen('<?php endif; ?>');
        extract($vars);
        ob_start();
        eval('?>' . substr($src, $start, $end - $start));
        return (string) ob_get_clean();
    };
    $on = $render($base + ['cloudflareBackup' => true]);
    assert_true(str_contains($on, 'ssl_verify_client optional;') && str_contains($on, 'if ($ssl_client_verify = SUCCESS) { set $mh_edge_ok 1; }'));
    $off = $render($base + ['cloudflareBackup' => false]);
    assert_true(!str_contains($off, 'ssl_verify_client'), 'without origin pulls only the edge key gets in');
});
