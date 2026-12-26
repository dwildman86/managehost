<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Edge\EdgeApi;
use ManageHost\Edge\EdgeConfig;
use ManageHost\Edge\EdgeData;
use ManageHost\Edge\EdgeLearn;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Edge\EdgeReports;
use ManageHost\Edge\EdgeRules;
use ManageHost\Edge\EdgeSecurity;
use ManageHost\Edge\Signature;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Security\SecurityManager;
use ManageHost\Security\TorExits;

/** @param list<array<string, mixed>> $rules @return array<string, array<string, mixed>> by id */
function wfs_by_id(array $rules): array
{
    return array_column($rules, null, 'id');
}

test('edge security: a zone\'s Cloudflare settings become the same rules on the WILDYE firewall', function () {
    $r = wfs_by_id(EdgeSecurity::rules(SecurityManager::defaults('website')));
    foreach (['wfw-probes', 'wfw-dumps', 'wfw-cms', 'wfw-cms-query', 'wfw-payloads', 'wfw-ai', 'wfw-scanners', 'wfw-fake-bots', 'wfw-challenge-networks', 'wfw-challenge-tor', 'wfw-challenge-vpn', 'wfw-empty-ua', 'wfw-fake-browsers', 'wfw-bot-fight', 'wfw-reputation', 'wfw-login-rate'] as $id) {
        assert_true(isset($r[$id]), "{$id} on the website defaults");
    }
    assert_same('block', $r['wfw-ai']['action'], 'AI crawlers are blocked (the labyrinth only when they aren\'t)');
    assert_true(in_array('artex', $r['wfw-scanners']['ua_contains'], true), 'ARTEX names itself and is blocked');
    assert_true($r['wfw-fake-bots']['not_verified_bot'] && !in_array('duckduckbot', $r['wfw-fake-bots']['ua_contains'], true), 'DuckDuckBot can\'t be verified by name, so it isn\'t called fake');
    assert_same([132203], $r['wfw-challenge-networks']['asn']);
    assert_same(['T1'], $r['wfw-challenge-tor']['country']);
    assert_same(['Sec-Fetch-Mode'], $r['wfw-fake-browsers']['header_missing']);
    assert_same(['reputation-medium'], $r['wfw-reputation']['list']);
    assert_same(['requests_per_second' => 1, 'burst' => 10], $r['wfw-login-rate']['rate']);
    foreach ($r as $id => $rule) {
        if ($rule['action'] === 'challenge') {
            assert_true(!empty($rule['not_verified_bot']), "{$id}: search engines that check out aren't challenged");
        }
    }
    assert_true(!isset($r['wfw-only-countries']) && !isset($r['wfw-countries']), 'no country rules by default');
    assert_true(EdgeSecurity::robotsAi(SecurityManager::defaults()));

    // The API profile: blocks only, an API rate limit, nothing to solve.
    $api = wfs_by_id(EdgeSecurity::rules(array_replace(SecurityManager::defaults('api'), ['api_requests' => 500, 'api_path' => '/v1/'])));
    assert_same([], array_values(array_filter($api, static fn ($x) => $x['action'] === 'challenge')), 'API clients can\'t solve challenges');
    assert_same(['/v1/'], $api['wfw-api-rate']['path_prefix']);
    assert_same(['requests_per_second' => 50, 'burst' => 500], $api['wfw-api-rate']['rate']);
    assert_true(!isset($api['wfw-login-rate']));

    // Countries, networks, Tor and VPNs blocked; only some countries allowed; the labyrinth; Under Attack.
    $s = array_replace(SecurityManager::defaults(), [
        'block_countries' => ['KP'], 'allow_countries' => ['GB', 'IE'], 'block_asns' => [64500], 'tor' => 'block', 'vpn_networks' => 'block',
        'block_ai_bots' => false, 'ai_labyrinth' => true, 'security_level' => 'under_attack', 'ai_robots_txt' => false,
    ]);
    $b = wfs_by_id(EdgeSecurity::rules($s));
    assert_same(['KP'], $b['wfw-countries']['country']);
    assert_same(['GB', 'IE'], $b['wfw-only-countries']['not_country']);
    assert_true($b['wfw-only-countries']['not_verified_bot'], 'Googlebot crawls from the US and still gets in');
    assert_same([64500], $b['wfw-networks']['asn']);
    assert_same(['T1'], $b['wfw-tor']['country']);
    assert_same(array_keys(SecurityManager::VPN_ASNS), $b['wfw-vpn']['asn']);
    assert_true(!isset($b['wfw-challenge-tor']) && !isset($b['wfw-challenge-vpn']));
    assert_same('maze', $b['wfw-ai']['action']);
    assert_true(!isset($b['wfw-reputation']), 'Under Attack challenges everyone already');
    assert_true(EdgeSecurity::underAttack($s));
    assert_true(!EdgeSecurity::robotsAi($s));

    // Desk's webhooks are let through before anything else.
    $desk = EdgeSecurity::rules(SecurityManager::forApps(SecurityManager::defaults(), [AppPresets::DESK]));
    assert_same(['allow', 'allow'], [$desk[0]['action'], $desk[1]['action']]);
    assert_same(['/webhook.php'], $desk[0]['path']);
    assert_same('(^|&)a=phone(&|$)', $desk[1]['query_regex']);
    assert_true(!isset(wfs_by_id($desk)['wfw-bot-fight']), 'Bot Fight Mode is off where webhooks must get through');
});

test('edge security: only-allowed countries are checked and reach Cloudflare too', function () {
    $s = SecurityManager::normalize(['profile' => 'website', 'allow_countries' => 'gb, ie', 'security_level' => 'medium']);
    assert_same(['GB', 'IE'], $s['allow_countries']);
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['allow_countries' => 'GB', 'block_countries' => 'GB']), 'allowed only and blocked at once');
    $rules = array_column(SecurityManager::customRules($s), null, 'ref');
    $geo = array_values(array_filter($rules, static fn ($r) => str_contains((string) ($r['expression'] ?? ''), 'not ip.src.country in')));
    assert_true($geo !== [], 'a Cloudflare rule blocks every other country');
    assert_true(str_contains($geo[0]['expression'], '(not ip.src.country in {"GB" "IE" "XX"} and not cf.client.bot)'), $geo[0]['expression']);
    $api = SecurityManager::normalize(['profile' => 'api', 'allow_countries' => 'US']);
    assert_same(['US'], $api['allow_countries']);
});

test('edge learning: user agents and paths worth learning', function () {
    assert_same('evilscan/', EdgeLearn::token('EvilScan/3.2 (+https://evil.example)'));
    assert_same('fuzzbot', EdgeLearn::token('fuzzbot'));
    foreach (['Mozilla/5.0 (Windows NT 10.0) Chrome/120', '', 'curl/8.4', 'python-requests/2.31', 'facebookexternalhit/1.1', 'Dalvik/2.1.0 (Linux)', 'Googlebot/2.1', 'GPTBot/1.0', 'artex/1.0', 'Stripe/1.0', 'abc/1'] as $ua) {
        assert_same(null, EdgeLearn::token($ua), "not learned: {$ua}");
    }
    assert_same('/backup-2024.tar.gz', EdgeLearn::probePath('/backup-2024.tar.gz?x=1'));
    assert_same('/.terraform/terraform.tfstate', EdgeLearn::probePath('/.terraform/terraform.tfstate'));
    assert_same('/admin/config.yml', EdgeLearn::probePath('/admin/config.yml'));
    foreach (['/', '/index.php', '/robots.txt', '/.well-known/acme-challenge/x', '/products/shoes', '/.env', '/wp-login.php', '/assets/app.css', '/.aws/credentials', '/dump-2024.sql'] as $p) {
        assert_same(null, EdgeLearn::probePath($p), "not learned: {$p}");
    }
});

test('edge security: settings, lists, geo data and learned rules reach the edges', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $saved = Config::all();
    $geo = sys_get_temp_dir() . '/mh-edge-geo-' . getmypid();
    @mkdir($geo, 0755, true);
    Config::set(array_replace_recursive($saved, ['app' => ['panel_domain' => 'panel.example'], 'paths' => ['geoip' => $geo]]));
    try {
        $t = time();
        $at = gmdate('Y-m-d H:i:s', $t);
        [$node, $key] = (new EdgeNodes($db))->add('edge-lon-1', '203.0.113.10');
        $db->update('edge_nodes', ['status' => 'active'], 'id = ?', [$node['id']]);
        $node = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]);
        $ids = wfw_site($db);
        $other = wfw_site($db, 'blog.example');
        $third = wfw_site($db, 'api.example');
        (new EdgeRules($db))->add($ids['site'], ['description' => 'office', 'action' => 'allow', 'ips' => '198.51.100.0/24'], null);

        // A Katapult zone: saved only (no Cloudflare), read by the edge.
        $db->update('zones', ['dns_provider' => 'katapult', 'cf_zone_id' => ''], 'id = ?', [$ids['zone']]);
        $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$ids['zone']]);
        $sm = new SecurityManager($db, new \ManageHost\Cloudflare\Client('unused-token', 'unused-account'));
        assert_same([], $sm->sync($zone, SecurityManager::normalize(['profile' => 'website', 'allow_countries' => 'GB', 'security_level' => 'high', 'tor' => 'block', 'vpn_networks' => 'off', 'block_scanners' => '1', 'block_probes' => '1'])));
        assert_true($db->scalar('SELECT security_synced_at FROM zones WHERE id = ?', [$ids['zone']]) !== null);

        // Addresses with a history: banned twice recently (high and medium levels), once (high only), long ago.
        $db->insert('ban_strikes', ['ip' => '45.95.147.20', 'strikes' => 2, 'last_at' => $at]);
        $db->insert('ban_strikes', ['ip' => '45.95.147.21', 'strikes' => 1, 'last_at' => $at]);
        $db->insert('ban_strikes', ['ip' => '45.95.147.22', 'strikes' => 5, 'last_at' => gmdate('Y-m-d H:i:s', $t - 40 * 86400)]);

        // Geo data on the control server.
        file_put_contents("{$geo}/tor.txt", "185.220.101.1\n185.220.101.2\n");
        $cfg = (new EdgeConfig($db))->build($node, $t);
        $site = array_column($cfg['sites'], null, 'id')[$ids['site']];
        assert_same('allow', $site['rules'][0]['action'], 'the site\'s own rules come first');
        $r = wfs_by_id($site['rules']);
        assert_same(['GB'], $r['wfw-only-countries']['not_country']);
        assert_same(['T1'], $r['wfw-tor']['country']);
        assert_true(!isset($r['wfw-vpn']) && !isset($r['wfw-challenge-vpn']));
        assert_same(['reputation-high'], $r['wfw-reputation']['list']);
        $lists = (array) $cfg['lists'];
        assert_same(['45.95.147.20', '45.95.147.21'], array_values(array_intersect(['45.95.147.20', '45.95.147.21', '45.95.147.22'], $lists['reputation-high'])));
        assert_true(isset($lists['reputation-medium']) && $lists['reputation-medium'] === ['45.95.147.20'], 'the other zones are on medium');
        $data = (array) $cfg['data'];
        assert_true(isset($data['country'], $data['tor']), 'country and Tor data are offered');
        assert_same(hash('sha256', "185.220.101.1\n185.220.101.2\n"), $data['tor']);

        // The data endpoint: signed for the edge, the same bytes the checksum names.
        $api = new EdgeApi($db);
        $res = $api->handle('GET', '/edge/v1/data/country', wfw_headers('edge-lon-1', $key, 'GET', '/edge/v1/data/country', $t), '', $t);
        assert_same(200, $res->status);
        assert_same($data['country'], hash('sha256', $res->body));
        assert_true(str_starts_with((string) gzdecode($res->body), 'MHGEO2'));
        assert_true(Signature::verify($key, '200', '/data/country', (int) $res->headers['X-WFW-Time'], $res->body, (string) $res->headers['X-WFW-Signature'], $t));
        assert_same(404, $api->handle('GET', '/edge/v1/data/passwd', wfw_headers('edge-lon-1', $key, 'GET', '/edge/v1/data/passwd', $t), '', $t)->status);
        assert_same(401, $api->handle('GET', '/edge/v1/data/tor', wfw_headers('edge-lon-1', 'wrong', 'GET', '/edge/v1/data/tor', $t), '', $t)->status);

        // Tor exits: too short a list is refused, a real one saved.
        TorExits::$fetch = static fn () => "1.2.3.4\n";
        @unlink("{$geo}/tor.txt");
        @unlink("{$geo}/tor.tried");
        assert_throws(\RuntimeException::class, fn () => TorExits::updateIfDue($t));
        TorExits::$fetch = static fn () => implode("\n", array_map(static fn ($i) => '185.220.' . intdiv($i, 250) . '.' . ($i % 250 + 1), range(0, 299)));
        @unlink("{$geo}/tor.tried");
        assert_same(300, TorExits::updateIfDue($t));
        assert_same(null, TorExits::updateIfDue($t + 60), 'not again for six hours');
        TorExits::$fetch = null;

        // Reports: the maze is a block, and which geo data the edge has.
        (new EdgeReports($db))->receive($node, ['version' => '0.3.0', 'geo' => ['country' => true, 'asn' => false, 'tor' => true], 'events' => [
            ['verdict' => 'maze', 'site_id' => $ids['site'], 'ip' => '203.0.113.99', 'rule' => 'wfw-ai', 'uri' => '/.wfw/maze/a1', 'ua' => 'GPTBot/1.0', 'at' => $at],
        ]], $t);
        assert_same('country,tor', $db->scalar('SELECT geo FROM edge_nodes WHERE id = ?', [$node['id']]));
        assert_same('maze', $db->scalar("SELECT verdict FROM edge_pending WHERE client_ip = '203.0.113.99'"));
        assert_same('block', EdgeReports::asCloudflare($db->first("SELECT * FROM edge_pending WHERE client_ip = '203.0.113.99'"))['action']);

        // Learning: a new tool attacking three zones from six addresses, and a dump probed on three.
        $since = $t - 3600;
        foreach ([$ids['zone'], $other['zone'], $third['zone']] as $n => $z) {
            for ($i = 0; $i < 12; $i++) {
                $ip = '192.0.2.' . (($n * 12 + $i) % 6 + 1);
                $db->insert('edge_events', ['zone_id' => $z, 'occurred_at' => gmdate('Y-m-d H:i:s', $since + $i), 'action' => 'block', 'source' => 'wildye', 'rule' => 'wfw-probes', 'client_ip' => $ip, 'path' => $i >= 6 ? '/old-site.tar.gz' : '/', 'user_agent' => 'NovaRecon/2.0 (+https://nova.example)']);
            }
        }
        $learn = new EdgeLearn($db);
        $log = implode("\n", $learn->run($t));
        assert_true(str_contains($log, 'user agent novarecon/ on trial'), $log);
        assert_true(str_contains($log, 'path /old-site.tar.gz on trial'), $log);
        $ua = $db->first("SELECT * FROM edge_learned WHERE kind = 'ua'");
        $path = $db->first("SELECT * FROM edge_learned WHERE kind = 'path'");
        $edgeRules = wfs_by_id($learn->rules($ids['site']));
        assert_same('log', $edgeRules['l' . $ua['id']]['action'], 'a trial only logs');
        assert_same(['novarecon/'], $edgeRules['l' . $ua['id']]['ua_contains']);
        assert_same(['/old-site.tar.gz'], $edgeRules['l' . $path['id']]['path']);
        assert_same('l' . $ua['id'], wfs_by_id((new EdgeConfig($db))->build($node, $t)['sites'][0]['rules'])['l' . $ua['id']]['id'], 'learned rules are in the config');
        assert_same([], $learn->run($t), 'nothing new the next hour');

        // The trial ends: the user agent matched only attackers (blocks); the path also matched a clean address (waits).
        $db->insert('edge_monitor', ['site_id' => $ids['site'], 'node_id' => $node['id'], 'occurred_at' => $at, 'rule' => 'l' . $ua['id'], 'client_ip' => '192.0.2.1', 'uri' => '/x', 'user_agent' => 'NovaRecon/2.0']);
        $db->insert('edge_monitor', ['site_id' => $ids['site'], 'node_id' => $node['id'], 'occurred_at' => $at, 'rule' => 'l' . $path['id'], 'client_ip' => '198.18.0.7', 'uri' => '/old-site.tar.gz', 'user_agent' => 'Mozilla/5.0']);
        $log = implode("\n", $learn->run($t + 25 * 3600));
        assert_true(str_contains($log, 'now blocking user agent novarecon/'), $log);
        assert_same('active', $db->scalar('SELECT status FROM edge_learned WHERE id = ?', [$ua['id']]));
        assert_same('suggested', $db->scalar('SELECT status FROM edge_learned WHERE id = ?', [$path['id']]));
        assert_same('block', wfs_by_id($learn->rules($ids['site']))['l' . $ua['id']]['action']);
        assert_true(!isset(wfs_by_id($learn->rules($ids['site']))['l' . $path['id']]), 'a suggestion isn\'t on the edges');
        $alerts = array_column((new \ManageHost\Alerts\Alerts($db))->events($t + 25 * 3600), 'subject', 'key');
        assert_true(isset($alerts['edge.learned:' . $ua['id']], $alerts['edge.suggested:' . $path['id']]), json_encode($alerts));

        // Matches keep it going; quiet for 30 days and it lapses.
        $db->insert('edge_counts', ['zone_id' => $ids['zone'], 'bucket' => gmdate('Y-m-d H:i:s', $t + 26 * 3600 + 1800), 'action' => 'block', 'source' => 'wildye', 'rule_id' => 'l' . $ua['id'], 'client_ip' => '192.0.2.9', 'events' => 7]);
        $learn->run($t + 27 * 3600);
        assert_same(7, (int) $db->scalar('SELECT hits FROM edge_learned WHERE id = ?', [$ua['id']]));
        $learn->run($t + 58 * 86400);
        assert_same('expired', $db->scalar('SELECT status FROM edge_learned WHERE id = ?', [$ua['id']]));

        // An administrator applies the path, then removes it.
        $learn->decide((int) $path['id'], 'approve', 'admin@example.test', $t);
        assert_same('block', wfs_by_id($learn->rules($ids['site']))['l' . $path['id']]['action']);
        assert_throws(\RuntimeException::class, fn () => $learn->decide((int) $path['id'], 'dismiss', 'admin@example.test', $t));
        $learn->decide((int) $path['id'], 'remove', 'admin@example.test', $t);
        assert_same([], $learn->rules($ids['site']));

        // A zone whose stopped traffic mostly comes from one country: suggested, and applied to its settings.
        $db->query('DELETE FROM edge_learned');
        $bucket = gmdate('Y-m-d H:i:s', $t - 1800);
        for ($i = 1; $i <= 25; $i++) {
            $db->insert('edge_counts', ['zone_id' => $ids['zone'], 'bucket' => $bucket, 'action' => 'block', 'source' => 'wildye', 'rule_id' => 'wfw-probes', 'client_ip' => "203.0.113.{$i}", 'country' => 'VN', 'asn' => 7552, 'events' => 20]);
        }
        $db->insert('edge_counts', ['zone_id' => $ids['zone'], 'bucket' => $bucket, 'action' => 'block', 'source' => 'wildye', 'rule_id' => 'wfw-probes', 'client_ip' => '198.18.0.1', 'country' => 'US', 'asn' => 15169, 'events' => 30]);
        $log = implode("\n", $learn->run($t));
        assert_true(str_contains($log, 'suggest challenge VN on shop.example'), $log);
        assert_true(str_contains($log, 'AS7552'), $log);
        $vn = $db->first("SELECT * FROM edge_learned WHERE kind = 'country'");
        assert_same(['suggested', 'challenge', (int) $ids['zone']], [$vn['status'], $vn['action'], (int) $vn['zone_id']]);
        $learn->decide((int) $vn['id'], 'approve', 'admin@example.test', $t);
        $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$ids['zone']]);
        assert_same(['VN'], SecurityManager::settingsFor($zone)['challenge_countries']);
        assert_same(['GB'], SecurityManager::settingsFor($zone)['allow_countries'], 'the rest of the settings stay');
        $learn->run($t + 3600);
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM edge_learned WHERE kind = 'country'"), 'not suggested again once applied');
    } finally {
        TorExits::$fetch = null;
        Config::set($saved);
        array_map('unlink', glob("{$geo}/edge/*") ?: []);
        @rmdir("{$geo}/edge");
        array_map('unlink', glob("{$geo}/*") ?: []);
        @rmdir($geo);
    }
});
