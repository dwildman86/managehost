<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Core\View;
use ManageHost\Edge\EdgeCloud;
use ManageHost\Edge\EdgeConfig;
use ManageHost\Edge\EdgeSwitch;
use ManageHost\Edge\OriginCa;
use ManageHost\Edge\OwnDns;
use ManageHost\Provisioning\DeferJob;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;
use ManageHost\Services\SiteService;

/** Two edges in service, one reporting that it understands origin_ca_pem. @return array{0: int, 1: int} */
function owndns_edges(\ManageHost\Core\Database $db): array
{
    $now = gmdate('Y-m-d H:i:s');
    $a = $db->insert('edge_nodes', ['name' => 'edge-a', 'ipv4' => '203.0.113.1', 'ipv6' => '2001:db8::1', 'node_key' => str_repeat('a', 64), 'status' => 'active', 'last_seen_at' => $now,
        'report' => json_encode(['features' => ['cert_pem', 'system', 'origin_ca_pem']]), 'created_at' => $now]);
    $b = $db->insert('edge_nodes', ['name' => 'edge-b', 'ipv4' => '203.0.113.2', 'ipv6' => '2001:db8::2', 'node_key' => str_repeat('b', 64), 'status' => 'active', 'last_seen_at' => $now,
        'report' => json_encode(['features' => ['cert_pem', 'system']]), 'created_at' => $now]);
    return [$a, $b];
}

test('own DNS: a customer keeps their DNS, the site goes straight onto the WILDYE edge, and nothing is written to Cloudflare', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $now = gmdate('Y-m-d H:i:s');
    $userId = $db->insert('users', ['name' => 'Owner', 'email' => 'owndns@example.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => $now]);
    $db->insert('servers', ['name' => 'web-1', 'public_ipv4' => '198.51.100.5', 'status' => 'active', 'created_at' => $now]);
    $owner = $db->first('SELECT * FROM users WHERE id = ?', [$userId]);
    $sites = new SiteService($db, new JobQueue($db));

    assert_throws(ValidationException::class, fn () => $sites->create($owner, 'own.example', '8.3', true, $userId, 'website', [], [], true), 'no edge in service: refused');
    owndns_edges($db);
    $id = $sites->create($owner, 'own.example', '8.3', true, $userId, 'website', [], ['dns_state' => 'pending'], true);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]);
    assert_same(['wildye', 'platform', 'live'], [$site['edge'], $site['cert_issuer'], $site['dns_state']]);
    assert_same(['external', null, 'active'], [$zone['dns_provider'], $zone['cf_zone_id'], $zone['status']]);

    // A zone whose DNS we host can't be used this way.
    $db->insert('zones', ['user_id' => $userId, 'name' => 'hosted.example', 'cf_zone_id' => 'cf-hosted', 'status' => 'active', 'created_at' => $now]);
    $e = assert_throws(ValidationException::class, fn () => $sites->create($owner, 'shop.hosted.example', '8.3', false, $userId, 'website', [], [], true));
    assert_true(str_contains((string) ($e->errors['dns'] ?? ''), 'We already host hosted.example'));

    try {
        \ManageHost\Dns\Dns::at(static fn () => throw new \LogicException('Cloudflare must not be called'), $zone, 'external');
        assert_true(false, 'writing records to the customer\'s DNS must be refused');
    } catch (\ManageHost\Provisioning\ProvisioningException $e) {
        assert_true(str_contains($e->getMessage(), 'own provider'));
    }
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $e = assert_throws(ValidationException::class, fn () => (new EdgeSwitch($db, new JobQueue($db), new System(static fn () => null)))->request($site, 'cloudflare', null));
    assert_true(str_contains((string) $e->errors['edge'], 'own provider'), 'Cloudflare can\'t proxy DNS it doesn\'t answer');

    // The records to set: both names at every edge in service.
    $records = OwnDns::records($db, $site);
    assert_same(8, count($records));
    assert_same(['own.example', 'A', '203.0.113.1'], [$records[0]['name'], $records[0]['type'], $records[0]['content']]);
    $html = View::capture('partials/own-dns', ['site' => $site, 'records' => $records]);
    assert_true(str_contains($html, 'Your DNS records') && str_contains($html, '2001:db8::2') && str_contains($html, '/sites/' . $id . '/dns-check'));
});

test('own DNS: public DNS is checked, and a wrong or old address is reported', function () {
    if (!$db = wfw_db()) {
        return;
    }
    owndns_edges($db);
    $s = wfw_site($db, 'own.example');
    $db->update('zones', ['dns_provider' => 'external', 'cf_zone_id' => null], 'id = ?', [$s['zone']]);
    $db->update('sites', ['include_www' => 0, 'created_at' => gmdate('Y-m-d H:i:s', time() - 2 * 86400)], 'id = ?', [$s['site']]);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$s['site']]);
    $answers = [];
    OwnDns::$resolve = static function (string $name, string $type) use (&$answers): array {
        return $answers[$name][$type] ?? [];
    };
    try {
        $own = new OwnDns();
        $r = $own->check($db, $site);
        assert_true(!$r['ok'] && str_contains($r['message'], "doesn't resolve yet"));

        $answers['own.example'] = ['A' => ['203.0.113.1', '203.0.113.2'], 'AAAA' => ['2001:DB8::1', '2001:db8:0::2']];
        $r = $own->check($db, $site);
        assert_true($r['ok'], 'every edge, IPv6 however it is written');
        assert_same('Points at every WILDYE edge server.', $r['message']);

        $answers['own.example'] = ['A' => ['203.0.113.1'], 'AAAA' => []];
        $r = $own->check($db, $site);
        assert_true($r['ok'] && str_contains($r['message'], 'missing'), 'one edge only still works, with advice');

        $answers['own.example'] = ['A' => ['203.0.113.1', '192.0.2.50'], 'AAAA' => []];
        $r = $own->check($db, $site);
        assert_true(!$r['ok'] && str_contains($r['message'], "192.0.2.50, which isn't a WILDYE edge server"));
        $alerts = (new \ManageHost\Alerts\Alerts($db, static fn () => true))->conditions(time());
        assert_true(in_array("edge.own_dns.{$s['site']}", array_column($alerts, 'key'), true), 'admins are told');

        $db->update('edge_nodes', ['status' => 'paused'], 'name = ?', ['edge-b']);
        $answers['own.example'] = ['A' => ['203.0.113.1', '203.0.113.2'], 'AAAA' => []];
        $r = $own->check($db, $site);
        assert_true(!$r['ok'] && str_contains($r['message'], 'an edge server being replaced'));

        // Checked every 10 minutes by the edge tick.
        $db->update('sites', ['dns_check_at' => gmdate('Y-m-d H:i:s', time() - 3600)], 'id = ?', [$s['site']]);
        $answers['own.example'] = ['A' => ['203.0.113.1'], 'AAAA' => []];
        $own->tick($db);
        assert_same(1, (int) $db->scalar('SELECT dns_check_ok FROM sites WHERE id = ?', [$s['site']]));
    } finally {
        OwnDns::$resolve = null;
    }
});

test('own DNS: edges that understand it get the platform CA for the site\'s servers; older ones leave the site out', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $saved = Config::all();
    $dir = sys_get_temp_dir() . '/mh-oca-' . bin2hex(random_bytes(4));
    Config::set(array_replace_recursive($saved, ['paths' => ['origin_ca' => $dir]]));
    try {
        [$a, $b] = owndns_edges($db);
        $own = wfw_site($db, 'own.example');
        $db->update('zones', ['dns_provider' => 'external', 'cf_zone_id' => null], 'id = ?', [$own['zone']]);
        $db->update('sites', ['cert_issuer' => 'platform'], 'id = ?', [$own['site']]);
        wfw_site($db, 'hosted.example');

        $m = OriginCa::issueMaterial(['own.example', 'www.own.example']);
        $leaf = openssl_x509_read($m['certificate']);
        assert_same(1, openssl_x509_verify($leaf, openssl_pkey_get_public(OriginCa::certificate())), 'signed by the platform CA');
        assert_true(str_contains((string) (openssl_x509_parse($m['certificate'])['extensions']['subjectAltName'] ?? ''), 'DNS:www.own.example'));
        assert_true((fileperms("{$dir}/ca.key") & 0077) === 0, 'the CA key is readable by its owner only');

        $cfg = (new EdgeConfig($db))->build($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$a]));
        $byHost = array_column($cfg['sites'], null, 'origin_server_name');
        assert_true(isset($byHost['own.example'], $byHost['hosted.example']));
        assert_same(OriginCa::certificate(), $byHost['own.example']['origin_ca_pem']);
        assert_true(!isset($byHost['hosted.example']['origin_ca_pem']), 'sites on our DNS keep publicly trusted certificates');

        $old = (new EdgeConfig($db))->build($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$b]));
        assert_same(['hosted.example'], array_column($old['sites'], 'origin_server_name'), 'an edge that would refuse the field doesn\'t get the site');
    } finally {
        Config::set($saved);
        exec('rm -rf ' . escapeshellarg($dir));
    }
});

test('own DNS: an edge customers still point at keeps running, and they are told the new records', function () {
    if (!$db = wfw_db()) {
        return;
    }
    $now = gmdate('Y-m-d H:i:s');
    owndns_edges($db);
    $old = $db->insert('edge_nodes', ['name' => 'edge-old', 'ipv4' => '203.0.113.9', 'ipv6' => null, 'node_key' => str_repeat('c', 64), 'status' => 'paused', 'provider' => 'katapult',
        'provider_state' => 'ready', 'last_seen_at' => $now, 'created_at' => $now]);
    $s = wfw_site($db, 'own.example');
    $db->update('zones', ['dns_provider' => 'external', 'cf_zone_id' => null], 'id = ?', [$s['zone']]);
    $pointsAtOld = true;
    OwnDns::$resolve = static function (string $name, string $type) use (&$pointsAtOld): array {
        return $type === 'A' && $name === 'own.example' ? [$pointsAtOld ? '203.0.113.9' : '203.0.113.1'] : [];
    };
    try {
        $cloud = new EdgeCloud($db, new JobQueue($db), new System(static fn () => null));
        $e = assert_throws(DeferJob::class, fn () => $cloud->destroy($old));
        assert_true($e->seconds >= 600);
        $node = $db->first('SELECT status, held_reason, provider_state FROM edge_nodes WHERE id = ?', [$old]);
        assert_same(['paused', 'ready'], [$node['status'], $node['provider_state']], 'still serving, not deleted');
        assert_true(str_contains((string) $node['held_reason'], 'own.example'));
        $notice = $db->first("SELECT subject, body FROM account_notices WHERE kind = 'own_dns_records'");
        assert_true($notice !== null && str_contains($notice['body'], 'own.example  A  203.0.113.1') && str_contains($notice['body'], '203.0.113.9'));
        $alerts = (new \ManageHost\Alerts\Alerts($db, static fn () => true))->conditions(time());
        assert_true(in_array('edge.held.edge-old', array_column($alerts, 'key'), true));

        assert_throws(DeferJob::class, fn () => $cloud->destroy($old));
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM account_notices WHERE kind = 'own_dns_records'"), 'told once, not every hour');

        $pointsAtOld = false;
        try {
            $cloud->destroy($old);
        } catch (\Throwable) {
            // removing it at Katapult isn't part of this test
        }
        assert_same(null, $db->scalar('SELECT held_reason FROM edge_nodes WHERE id = ?', [$old]), 'released once nobody points at it');
    } finally {
        OwnDns::$resolve = null;
    }
});

test('site page: the SSL and DNS cards say WILDYE Firewall for sites behind it, and Cloudflare otherwise', function () {
    $base = ['id' => 1, 'status' => 'active', 'cf_cert_id' => null, 'cert_expires_at' => '2027-03-27 00:00:00', 'edge_target' => null, 'edge_fallback_at' => null];
    $zone = ['id' => 1, 'name' => 'example.org', 'status' => 'active', 'dns_provider' => 'katapult', 'aop_enabled' => 0];
    $html = View::capture('partials/site-edge-cards', ['site' => ['edge' => 'wildye', 'cert_issuer' => 'letsencrypt'] + $base, 'zone' => $zone, 'ownDns' => false, 'busy' => false]);
    assert_true(str_contains($html, 'WILDYE Firewall') && str_contains($html, 'Let&#039;s Encrypt') && str_contains($html, 'The edges only'));
    assert_true(!str_contains($html, 'Cloudflare Universal SSL') && !str_contains($html, 'Origin pulls'), 'no Cloudflare wording for a WILDYE site');
    $html = View::capture('partials/site-edge-cards', ['site' => ['edge' => 'wildye', 'cert_issuer' => 'letsencrypt', 'edge_fallback_at' => '2026-12-28 08:00:00'] + $base, 'zone' => $zone, 'ownDns' => false, 'busy' => false]);
    assert_true(str_contains($html, 'Cloudflare standing in') && !str_contains($html, 'The edges only'));
    $html = View::capture('partials/site-edge-cards', ['site' => ['edge' => 'cloudflare', 'cert_issuer' => 'cloudflare', 'cf_cert_id' => 'c1'] + $base, 'zone' => ['dns_provider' => 'cloudflare'] + $zone, 'ownDns' => false, 'busy' => false]);
    assert_true(str_contains($html, 'Cloudflare Universal SSL') && str_contains($html, 'Cloudflare Origin CA') && str_contains($html, 'Proxied by Cloudflare'));
});
