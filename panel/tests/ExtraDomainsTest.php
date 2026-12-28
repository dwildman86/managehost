<?php
declare(strict_types=1);

use ManageHost\Core\ValidationException;
use ManageHost\Edge\EdgeConfig;
use ManageHost\Provisioning\Templates;
use ManageHost\Services\ExtraDomains;

/** A WILDYE edge server in service, saying what it understands. */
function xd_edge(\ManageHost\Core\Database $db, string $name, string $v4, ?string $v6, array $features): int
{
    $now = gmdate('Y-m-d H:i:s');
    return $db->insert('edge_nodes', ['name' => $name, 'ipv4' => $v4, 'ipv6' => $v6, 'node_key' => str_repeat('a', 64), 'status' => 'active',
        'last_seen_at' => $now, 'report' => json_encode(['features' => $features]), 'created_at' => $now]);
}

test('extra domains: nginx sends redirect names to the domain, after the edge check, keeping the path', function () {
    $render = static fn (array $names, array $redirect) => Templates::render('nginx-site.conf', [
        'domain' => 'scouts.example', 'serverNames' => $names, 'redirectNames' => $redirect, 'root' => '/r', 'socket' => '/run/php/a.sock',
        'certificate' => '/c', 'privateKey' => '/k', 'logDir' => '/l', 'originPulls' => false, 'edgeOnly' => true, 'originPullCa' => '', 'suspended' => false,
    ]);
    $vhost = $render(['scouts.example', 'www.scouts.example', 'old-scouts.example', 'www.old-scouts.example', 'same.example'], ['old-scouts.example', 'www.old-scouts.example']);
    assert_true(str_contains($vhost, 'server_name scouts.example www.scouts.example old-scouts.example www.old-scouts.example same.example;'), $vhost);
    assert_true(str_contains($vhost, 'if ($host ~* "^(?:old-scouts\.example|www\.old-scouts\.example)$") {' . "\n        return 301 https://scouts.example\$request_uri;"), $vhost);
    assert_true(strpos($vhost, 'return 301 https://scouts.example') > strpos($vhost, '$mh_edge_ok = 0'), 'nobody goes around the edge, even to be redirected');
    assert_true(!str_contains($vhost, 'same\.example'), 'a "same site" name is served, not redirected');
    assert_true(!str_contains($render(['scouts.example'], []), 'return 301 https://scouts.example'), 'none: no redirect');
    assert_true(!str_contains($render(['scouts.example'], ['not-served.example']), 'not-served'), 'only names nginx answers for');
    assert_throws(\Throwable::class, fn () => $render(['scouts.example', 'a"b.example'], ['a"b.example']));
});

test('extra domains: on the WILDYE firewall, our DNS gets the records and it goes live; elsewhere it waits for TXT and A', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $fake = new FakeCloudflare();
    $cf = $fake->client();
    $ids = wfw_site($db, 'scouts.example');
    $fake->zones['cf-' . md5('scouts.example')] = ['id' => 'cf-' . md5('scouts.example'), 'name' => 'scouts.example', 'status' => 'active'];
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$ids['site']]);
    $a = xd_edge($db, 'edge-a', '203.0.113.1', '2001:db8::1', ['host_acme']);
    $b = xd_edge($db, 'edge-b', '203.0.113.2', null, []);
    $dns = [];
    ExtraDomains::$resolve = static function (string $name, string $type) use (&$dns): array {
        return $dns[$type][$name] ?? [];
    };
    try {
        $svc = new ExtraDomains($db, $cf);
        assert_same(['route' => 'edge', 'why' => null], $svc->route($site));
        assert_same('cloudflare', $svc->route(['edge' => 'cloudflare'] + $site)['route']);
        assert_same(null, $svc->route(['edge' => 'direct'] + $site)['route']);
        assert_same(null, $svc->route(['edge_target' => 'cloudflare'] + $site)['route'], 'not while moving');

        // Refused: the site's own names, another site, another account's zone.
        foreach (['scouts.example', 'www.scouts.example', 'shop.scouts.example', 'not a domain', 'localhost'] as $bad) {
            assert_throws(ValidationException::class, fn () => $svc->add($site, $bad), $bad);
        }
        $other = wfw_site($db, 'other.example');
        assert_throws(ValidationException::class, fn () => $svc->add($site, 'other.example'), 'another site');
        $now = gmdate('Y-m-d H:i:s');
        $stranger = $db->insert('users', ['name' => 'S', 'email' => 's@example.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => $now]);
        $db->insert('zones', ['user_id' => $stranger, 'name' => 'theirs.example', 'cf_zone_id' => 'cf-theirs', 'status' => 'active', 'created_at' => $now]);
        assert_throws(ValidationException::class, fn () => $svc->add($site, 'www.theirs.example'), 'a zone of another account');

        // A zone of ours (same account): a CNAME for a subdomain, A/AAAA at the top. Live straight away once DNS answers.
        $old = $fake->addZone('scouts-old.example');
        $db->insert('zones', ['user_id' => $site['user_id'], 'name' => 'scouts-old.example', 'cf_zone_id' => $old, 'status' => 'active', 'created_at' => $now]);
        $dns['A']['scouts-old.example'] = ['203.0.113.1', '203.0.113.2'];
        $dns['AAAA']['scouts-old.example'] = ['2001:db8:0::1'];
        $dns['A']['www.scouts-old.example'] = ['203.0.113.2'];
        $rows = $svc->add($site, 'Scouts-Old.example', 'redirect', true);
        assert_same(['scouts-old.example', 'www.scouts-old.example'], array_column($rows, 'hostname'));
        assert_same(['redirect', 'redirect'], array_column($rows, 'mode'), 'redirect by default');
        assert_true($rows[0]['active_at'] !== null && $rows[1]['active_at'] !== null, (string) $rows[0]['error'] . ' ' . (string) $rows[1]['error']);
        assert_same(null, $rows[0]['verify_token'], 'our own DNS needs no proof');
        $written = array_values($fake->records[$old] ?? []);
        $byName = [];
        foreach ($written as $r) {
            $byName[$r['name']][] = $r['type'] . ' ' . $r['content'] . ($r['proxied'] ? ' proxied' : '');
        }
        ksort($byName);
        sort($byName['scouts-old.example']);
        assert_same(['scouts-old.example' => ['A 203.0.113.1', 'A 203.0.113.2', 'AAAA 2001:db8::1'], 'www.scouts-old.example' => ['CNAME scouts.example']], $byName);
        // Checking again changes nothing.
        $svc->check($db->first("SELECT * FROM site_hostnames WHERE hostname = 'scouts-old.example'"));
        assert_same(4, count($fake->records[$old]));

        // nginx answers for them, and redirects them.
        assert_same(['scouts-old.example', 'www.scouts-old.example'], \ManageHost\Provisioning\NodeProvisioner::liveHostnames($db, $site, 'redirect'));

        // A customer record already at the name stops it: we never overwrite theirs.
        $fake->records[$old]['theirs'] = ['id' => 'theirs', 'type' => 'A', 'name' => 'blog.scouts-old.example', 'content' => '192.0.2.9', 'proxied' => false];
        $blog = $svc->add($site, 'blog.scouts-old.example', 'serve')[0];
        assert_true($blog['active_at'] === null && str_contains((string) $blog['error'], 'already has a A record'), (string) $blog['error']);

        // DNS we don't host: TXT proof and A records to the edges, shown to add; live once both are there.
        $ext = $svc->add($site, 'scouts-elsewhere.example', 'redirect')[0];
        assert_same(32, strlen((string) $ext['verify_token']));
        $records = json_decode((string) $ext['records'], true);
        assert_same(['A', 'A', 'AAAA', 'TXT'], array_column($records, 'type'));
        assert_same(['_wildye-verify.scouts-elsewhere.example', $ext['verify_token']], [$records[3]['name'], $records[3]['value']]);
        assert_same('pending', $svc->check($ext));
        $dns['A']['scouts-elsewhere.example'] = ['203.0.113.1'];
        assert_same('pending', $svc->check($ext), 'pointing at the edge is no proof of owning it');
        $dns['TXT']['_wildye-verify.scouts-elsewhere.example'] = ['"' . $ext['verify_token'] . '"'];
        $dns['A']['scouts-elsewhere.example'] = ['203.0.113.1', '198.51.100.77'];
        assert_same('pending', $svc->check($ext), 'an old record still sends some visitors elsewhere');
        assert_true(str_contains((string) $db->scalar('SELECT error FROM site_hostnames WHERE id = ?', [$ext['id']]), '198.51.100.77'));
        $dns['A']['scouts-elsewhere.example'] = ['203.0.113.1'];
        assert_same('active', $svc->check($db->first('SELECT * FROM site_hostnames WHERE id = ?', [$ext['id']])));
        // Its records changing later: still live, but says so.
        $dns['A']['scouts-elsewhere.example'] = [];
        assert_same('moved', $svc->check($db->first('SELECT * FROM site_hostnames WHERE id = ?', [$ext['id']])));
        assert_true($db->scalar('SELECT active_at FROM site_hostnames WHERE id = ?', [$ext['id']]) !== null);

        // The edges: only builds that know not to use the site's certificate for them get the names, when it has one.
        $node = static fn (int $id) => $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$id]);
        $hosts = static function (array $cfg) use ($ids): array {
            return array_values(array_filter($cfg['sites'], static fn ($s) => $s['id'] === (int) $ids['site']))[0]['hosts'] ?? [];
        };
        $want = ['scouts.example', 'www.scouts.example', 'scouts-elsewhere.example', 'scouts-old.example', 'www.scouts-old.example'];
        assert_same($want, $hosts((new EdgeConfig($db))->build($node($a))));
        assert_same($want, $hosts((new EdgeConfig($db))->build($node($b))), 'no certificate of the panel\'s: the edge gets them all from ACME anyway');

        // Moving to Cloudflare waits until they're removed.
        $why = (string) EdgeConfig::unsupported($site, 'cloudflare', $db);
        assert_true(str_contains($why, '4 extra domains'), $why);

        // Removing one takes our records away.
        $svc->remove($db->first("SELECT * FROM site_hostnames WHERE hostname = 'www.scouts-old.example'"));
        assert_same(['A', 'A', 'AAAA'], array_values(array_map(static fn ($r) => $r['type'], array_filter($fake->records[$old], static fn ($r) => $r['id'] !== 'theirs'))));
        $svc->remove($db->first("SELECT * FROM site_hostnames WHERE hostname = 'scouts-old.example'"));
        assert_same(['theirs'], array_keys($fake->records[$old]), 'the customer\'s own record stays');
        unset($other);
    } finally {
        ExtraDomains::$resolve = null;
    }
});

test('extra domains: on Cloudflare, any site gets Cloudflare for SaaS behind domains.{domain}', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $fake = new FakeCloudflare();
    $zoneId = $fake->addZone('cubs.example');
    $ids = wfw_site($db, 'cubs.example', 'cloudflare');
    $db->update('zones', ['cf_zone_id' => $zoneId], 'id = ?', [$ids['zone']]);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$ids['site']]);
    $svc = new ExtraDomains($db, $fake->client());
    $now = gmdate('Y-m-d H:i:s');

    // A zone of ours on Cloudflare DNS: Cloudflare won't attach it to another zone's site.
    $db->insert('zones', ['user_id' => $site['user_id'], 'name' => 'cubs-cf.example', 'cf_zone_id' => 'cf-cubs-cf', 'status' => 'active', 'created_at' => $now]);
    assert_throws(ValidationException::class, fn () => $svc->add($site, 'cubs-cf.example'));

    $row = $svc->add($site, 'cubs-elsewhere.example')[0];
    assert_same(['redirect', 'cloudflare'], [$row['mode'], $row['route']]);
    assert_same('domains.cubs.example', $fake->fallbackOrigins[$zoneId]);
    $fallback = array_values(array_filter($fake->records[$zoneId], static fn ($r) => $r['name'] === 'domains.cubs.example'));
    assert_same([['CNAME', 'cubs.example', true]], array_map(static fn ($r) => [$r['type'], $r['content'], $r['proxied']], $fallback));
    $records = $svc->forSite((int) $site['id'])[0]['records'];
    assert_same(['cubs-elsewhere.example', 'domains.cubs.example'], [$records[0]['name'], $records[0]['value']]);

    $fake->activateHostname('cubs-elsewhere.example');
    assert_same('active', $svc->check($db->first('SELECT * FROM site_hostnames WHERE id = ?', [$row['id']])));
    assert_same(['cubs-elsewhere.example'], \ManageHost\Provisioning\NodeProvisioner::liveHostnames($db, $site, 'redirect'));
    assert_same([], ExtraDomains::edgeHosts($db, (int) $site['id']), 'not for the WILDYE edges');
    $why = (string) EdgeConfig::unsupported($site, 'wildye', $db);
    assert_true(str_contains($why, '1 extra domain '), $why);

    // The last one gone: so is domains.{domain}.
    $svc->remove($db->first('SELECT * FROM site_hostnames WHERE id = ?', [$row['id']]));
    assert_same([], array_values(array_filter($fake->records[$zoneId], static fn ($r) => $r['name'] === 'domains.cubs.example')));
    assert_same(null, EdgeConfig::unsupported($site, 'wildye', $db));
});
