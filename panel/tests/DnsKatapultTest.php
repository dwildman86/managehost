<?php
declare(strict_types=1);

use ManageHost\Cloud\KatapultClient;
use ManageHost\Cloud\KatapultException;
use ManageHost\Core\Config;
use ManageHost\Dns\CloudflareDns;
use ManageHost\Dns\Dns;
use ManageHost\Dns\DnsMove;
use ManageHost\Dns\DnsQuery;
use ManageHost\Dns\KatapultDns;
use ManageHost\Dns\ZoneCopy;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/**
 * Katapult's DNS API in memory. How it names the apex ('@' or '') and nests
 * record content is set per test, since ManageHost learns both on first write.
 */
final class FakeKatapultDns
{
    /** @var array<string, array{id: string, name: string, verified: bool}> */
    public array $zones = [];
    /** @var array<string, array<string, mixed>> */
    public array $records = [];
    /** @var list<string> */
    public array $calls = [];
    private int $next = 1;

    public function __construct(public string $apex = '@', public bool $nested = true)
    {
    }

    public function client(): KatapultClient
    {
        return new KatapultClient('test-token', 'https://api.katapult.test/core/v1', fn (string $m, string $url, array $h, ?string $body) => $this->handle($m, $url, $body));
    }

    /** @return list<array<string, mixed>> */
    public function in(string $zone): array
    {
        return array_values(array_filter($this->records, static fn ($r) => $r['zone'] === $zone));
    }

    /** @return array{int, string} */
    private function handle(string $method, string $url, ?string $body): array
    {
        $parts = parse_url($url);
        $path = substr((string) $parts['path'], strlen('/core/v1'));
        parse_str((string) ($parts['query'] ?? ''), $q);
        $data = $body !== null ? (array) json_decode($body, true) : [];
        $this->calls[] = "{$method} {$path}";
        $ok = static fn (array $d, int $s = 200) => [$s, json_encode($d)];
        $fail = static fn (int $s, string $code, string $d) => [$s, json_encode(['error' => ['code' => $code, 'description' => $d]])];
        switch ("{$method} {$path}") {
            case 'GET /dns_zones/_':
                $name = (string) ($q['dns_zone']['name'] ?? '');
                return isset($this->zones[$name]) ? $ok(['dns_zone' => $this->zones[$name]]) : $fail(404, 'dns_zone_not_found', 'No DNS zone was found matching any of the criteria provided in the arguments');
            case 'POST /organizations/_/dns_zones':
                $name = (string) $data['properties']['name'];
                $this->zones[$name] = ['id' => 'dnszone_' . $this->next++, 'name' => $name, 'verified' => false, 'default_ttl' => $data['properties']['default_ttl']];
                return $ok(['dns_zone' => $this->zones[$name]], 201);
            case 'POST /dns_zones/_/verify':
                $this->zones[$data['dns_zone']['name']]['verified'] = true;
                return $ok(['dns_zone' => $this->zones[$data['dns_zone']['name']]]);
            case 'GET /organizations/_/dns_zones/nameservers':
                return $ok(['nameservers' => ['ns1.katapult.io', 'ns2.katapult.io.']]);
            case 'GET /dns_zones/_/records':
                $zone = (string) $q['dns_zone']['name'];
                return $ok(['dns_records' => array_map(fn ($r) => $this->out($r), $this->in($zone)), 'pagination' => ['total_pages' => 1]]);
            case 'POST /dns_zones/_/records':
                $zone = (string) $data['dns_zone']['name'];
                if (!isset($this->zones[$zone])) {
                    return $fail(404, 'dns_zone_not_found', 'No DNS zone');
                }
                $r = $this->accept($data['properties'], $zone);
                if (is_string($r)) {
                    return $fail(422, 'validation_error', $r);
                }
                $r['id'] = 'dnsrec_' . $this->next++;
                $this->records[$r['id']] = $r;
                return $ok(['dns_record' => $this->out($r)], 201);
            case 'PATCH /dns_records/_':
                $id = (string) $data['dns_record']['id'];
                if (!isset($this->records[$id])) {
                    return $fail(404, 'dns_record_not_found', 'No record');
                }
                $r = $this->accept($data['properties'], $this->records[$id]['zone']);
                if (is_string($r)) {
                    return $fail(422, 'validation_error', $r);
                }
                $this->records[$id] = ['id' => $id] + $r;
                return $ok(['dns_record' => $this->out($this->records[$id])]);
            case 'DELETE /dns_records/_':
                $id = (string) $data['dns_record']['id'];
                if (!isset($this->records[$id])) {
                    return $fail(404, 'dns_record_not_found', 'No record');
                }
                unset($this->records[$id]);
                return $ok(['dns_record' => ['id' => $id]]);
        }
        return $fail(404, 'route_not_found', "No route {$method} {$path}");
    }

    /** @param array<string, mixed> $p @return array<string, mixed>|string */
    private function accept(array $p, string $zone): array|string
    {
        $type = (string) $p['type'];
        $c = (array) $p['content'];
        if ($this->nested) {
            if (!isset($c[$type])) {
                return "content.{$type} is required";
            }
            $c = (array) $c[$type];
        } elseif (isset($c[$type])) {
            return 'unknown content field ' . $type;
        }
        $name = (string) $p['name'];
        $full = $name === $this->apex ? $zone : "{$name}.{$zone}";
        return ['zone' => $zone, 'name' => $name, 'full_name' => $full, 'type' => $type, 'ttl' => (int) $p['ttl'], 'priority' => $p['priority'] ?? null, 'fields' => $c];
    }

    /** @param array<string, mixed> $r @return array<string, mixed> */
    private function out(array $r): array
    {
        return ['id' => $r['id'], 'name' => $r['name'], 'full_name' => $r['full_name'], 'type' => $r['type'], 'ttl' => $r['ttl'], 'priority' => $r['priority'], 'content_attributes' => [$r['type'] => $r['fields']]];
    }
}

/** Every record as "TYPE name content" lines, sorted. @return list<string> */
function kdns_lines(\ManageHost\Dns\DnsProvider $p): array
{
    $out = array_map(static fn ($r) => "{$r['type']} {$r['name']} " . (($r['priority'] ?? null) !== null && $r['type'] === 'MX' ? "{$r['priority']} " : '') . $r['content'], $p->list());
    sort($out);
    return $out;
}

/** Answers as Katapult's nameservers would, from the fake's records. */
function kdns_answers(FakeKatapultDns $k, string $zone): \Closure
{
    return static function (string $server, string $name, string $type) use ($k, $zone): array {
        $p = new KatapultDns($k->client(), $zone);
        return array_map(static fn ($r) => (string) $r['content'], $p->list(['name' => $name, 'type' => $type]));
    };
}

test('katapult dns: records read and write in Cloudflare\'s shape, apex and content form learned', function () {
    foreach ([['@', true], ['', false]] as [$apex, $nested]) {
        KatapultDns::reset();
        $k = new FakeKatapultDns($apex, $nested);
        $k->zones['shop.example'] = ['id' => 'dnszone_1', 'name' => 'shop.example', 'verified' => true];
        $p = new KatapultDns($k->client(), 'shop.example', 300);
        $a = $p->create(['type' => 'A', 'name' => 'shop.example', 'content' => '203.0.113.10', 'ttl' => 1, 'proxied' => false]);
        assert_same('shop.example', $a['name'], "apex '{$apex}'");
        assert_same(300, $a['ttl'], 'automatic TTL is the zone default');
        $p->create(['type' => 'CNAME', 'name' => 'www.shop.example', 'content' => 'shop.example.', 'ttl' => 120]);
        $p->create(['type' => 'MX', 'name' => 'shop.example', 'content' => 'mx.mail.example', 'priority' => 10, 'ttl' => 1]);
        $p->create(['type' => 'TXT', 'name' => '_dmarc.shop.example', 'content' => '"v=DMARC1; p=reject"', 'ttl' => 1]);
        $p->create(['type' => 'CAA', 'name' => 'shop.example', 'content' => '0 issue "letsencrypt.org"', 'ttl' => 1]);
        $p->create(['type' => 'SRV', 'name' => '_sip._tcp.shop.example', 'content' => '5 5060 sip.shop.example', 'priority' => 10, 'ttl' => 1]);
        assert_same([
            'A shop.example 203.0.113.10', 'CAA shop.example 0 issue "letsencrypt.org"', 'CNAME www.shop.example shop.example',
            'MX shop.example 10 mx.mail.example', 'SRV _sip._tcp.shop.example 5 5060 sip.shop.example', 'TXT _dmarc.shop.example v=DMARC1; p=reject',
        ], kdns_lines($p));
        assert_same(6, count($k->in('shop.example')), 'a record made with the wrong apex form was removed again');
        // Filters, a partial update (just the content), delete.
        $id = (string) $p->list(['name' => 'shop.example', 'type' => 'A'])[0]['id'];
        $p->update($id, ['content' => '203.0.113.11']);
        assert_same('203.0.113.11', $p->list(['type' => 'A'])[0]['content']);
        assert_same(120, $p->list(['type' => 'CNAME'])[0]['ttl']);
        $p->delete($id);
        $p->delete($id); // already gone: fine
        assert_same([], $p->list(['type' => 'A']));
        $e = assert_throws(KatapultException::class, fn () => $p->create(['type' => 'A', 'name' => 'shop.example', 'content' => '203.0.113.10', 'proxied' => true]));
        assert_true(str_contains($e->getMessage(), "can't be proxied"));
        assert_throws(KatapultException::class, fn () => $p->create(['type' => 'A', 'name' => 'other.example', 'content' => '203.0.113.10']));
    }
    KatapultDns::reset();
});

test('katapult dns: Cloudflare gets SRV and CAA records as fields', function () {
    assert_same(['type' => 'SRV', 'name' => '_sip._tcp.a.example', 'data' => ['priority' => 10, 'weight' => 5, 'port' => 5060, 'target' => 'sip.a.example']],
        CloudflareDns::data(['type' => 'SRV', 'name' => '_sip._tcp.a.example', 'content' => '5 5060 sip.a.example.', 'priority' => 10]));
    assert_same(['type' => 'CAA', 'name' => 'a.example', 'data' => ['flags' => 0, 'tag' => 'issue', 'value' => 'letsencrypt.org']],
        CloudflareDns::data(['type' => 'CAA', 'name' => 'a.example', 'content' => '0 issue "letsencrypt.org"']));
    $a = ['type' => 'A', 'name' => 'a.example', 'content' => '203.0.113.1'];
    assert_same($a, CloudflareDns::data($a));
});

test('katapult dns: a zone is copied record for record, again only what changed, never the proxied', function () {
    KatapultDns::reset();
    $cf = new FakeCloudflare();
    $cfZone = $cf->addZone('shop.example');
    $c = new CloudflareDns($cf->client(), $cfZone);
    $c->create(['type' => 'A', 'name' => 'shop.example', 'content' => '203.0.113.10', 'ttl' => 300, 'proxied' => false]);
    $c->create(['type' => 'AAAA', 'name' => 'shop.example', 'content' => '2a03:2880:f10c::10', 'ttl' => 300, 'proxied' => false]);
    $c->create(['type' => 'CNAME', 'name' => 'www.shop.example', 'content' => 'shop.example', 'ttl' => 300, 'proxied' => false]);
    $c->create(['type' => 'MX', 'name' => 'shop.example', 'content' => 'mx.mail.example', 'priority' => 10, 'ttl' => 1]);
    $c->create(['type' => 'TXT', 'name' => 'shop.example', 'content' => 'v=spf1 include:mail.example -all', 'ttl' => 1]);
    $c->create(['type' => 'NS', 'name' => 'shop.example', 'content' => 'ada.ns.cloudflare.com', 'ttl' => 1]);
    $k = new FakeKatapultDns();
    $k->zones['shop.example'] = ['id' => 'dnszone_1', 'name' => 'shop.example', 'verified' => false];
    $kp = new KatapultDns($k->client(), 'shop.example');

    $sum = ZoneCopy::all($c, $kp, 'shop.example');
    assert_same([5, 0, 0, []], [$sum['created'], $sum['deleted'], $sum['updated'], $sum['skipped']], 'apex NS records stay each provider\'s own');
    $want = array_values(array_filter(kdns_lines($c), static fn ($l) => !str_starts_with($l, 'NS ')));
    assert_same($want, kdns_lines($kp));
    $again = ZoneCopy::all($c, $kp, 'shop.example');
    assert_same([0, 0, 0], [$again['created'], $again['deleted'], $again['updated']], 'nothing to do the second time');

    // A changed address, a removed record and a new proxied one.
    $a = $c->list(['type' => 'A'])[0];
    $c->update((string) $a['id'], ['type' => 'A', 'name' => 'shop.example', 'content' => '203.0.113.20', 'ttl' => 300, 'proxied' => false]);
    $c->delete((string) $c->list(['type' => 'TXT'])[0]['id']);
    $c->create(['type' => 'A', 'name' => 'blog.shop.example', 'content' => '203.0.113.30', 'ttl' => 1, 'proxied' => true]);
    $sum = ZoneCopy::all($c, $kp, 'shop.example');
    assert_same(['A blog.shop.example (proxied through Cloudflare)'], $sum['skipped']);
    assert_same([], $kp->list(['type' => 'TXT']));
    assert_same(['203.0.113.20'], array_column($kp->list(['type' => 'A']), 'content'));

    // And back: Katapult to Cloudflare.
    $cf2 = new FakeCloudflare();
    $back = new CloudflareDns($cf2->client(), $cf2->addZone('shop.example'));
    ZoneCopy::all($kp, $back, 'shop.example');
    assert_same(kdns_lines($kp), kdns_lines($back));
    KatapultDns::reset();
});

test('katapult dns: each domain\'s own nameservers are read from the zone, the organisation\'s list only as a last resort', function () {
    $fake = new FakeKatapultDns();
    $api = $fake->client();
    $api->createDnsZone('wildye', 'one.example', 300);
    assert_same(['ns1.katapult.io', 'ns2.katapult.io'], $api->zoneNameservers('wildye', 'one.example'), 'nothing on the zone: the organisation\'s list');
    foreach (['ns-b.katapult.io.', 'NS-A.katapult.io'] as $i => $h) {
        $fake->records["apex{$i}"] = ['id' => "apex{$i}", 'zone' => 'one.example', 'name' => '@', 'full_name' => 'one.example', 'type' => 'NS', 'ttl' => 3600, 'priority' => null, 'fields' => ['hostname' => $h]];
    }
    $fake->records['sub'] = ['id' => 'sub', 'zone' => 'one.example', 'name' => 'dev', 'full_name' => 'dev.one.example', 'type' => 'NS', 'ttl' => 3600, 'priority' => null, 'fields' => ['hostname' => 'ns.elsewhere.test']];
    assert_same(['ns-a.katapult.io', 'ns-b.katapult.io'], $api->zoneNameservers('wildye', 'one.example'), 'the zone\'s apex NS records, not a delegated subdomain\'s');
    assert_same(['ns7.katapult.io', 'ns8.katapult.io'], $api->zoneNameservers('wildye', 'one.example', ['name' => 'one.example', 'nameservers' => ['NS7.katapult.io.', 'ns8.katapult.io']]), 'given on the zone itself');
});

test('katapult dns: answers from a nameserver are read (A, MX, TXT, names compressed)', function () {
    $id = 0x1234;
    $q = pack('nnnnnn', $id, 0x8180, 1, 3, 0, 0) . "\x04shop\x07example\x00" . pack('nn', 15, 1);
    // MX 10 mx.shop.example (pointer to the question's "shop.example" at offset 12)
    $mx = "\xc0\x0c" . pack('nnNn', 15, 1, 300, 7) . pack('n', 10) . "\x02mx\xc0\x0c";
    $a = "\xc0\x0c" . pack('nnNn', 1, 1, 300, 4) . inet_pton('203.0.113.10');
    $txt = "\xc0\x0c" . pack('nnNn', 16, 1, 300, 12) . "\x05hello\x05world";
    assert_same(['mx.shop.example'], DnsQuery::parse($q . $mx . $a . $txt, $id, 15));
    assert_same(['203.0.113.10'], DnsQuery::parse($q . $mx . $a . $txt, $id, 1));
    assert_same(['helloworld'], DnsQuery::parse($q . $mx . $a . $txt, $id, 16));
    assert_throws(\RuntimeException::class, fn () => DnsQuery::parse($q, 0x9999, 1));
    assert_throws(\RuntimeException::class, fn () => DnsQuery::parse(pack('nnnnnn', $id, 0x8185, 1, 0, 0, 0), $id, 1));
});

test('katapult dns: the panel\'s pages use a DNS-only token from config.php when the full one is in secrets.php', function () {
    $saved = Config::all();
    Dns::useKatapult(null);
    try {
        Config::set(array_replace_recursive($saved, ['katapult' => ['api_token' => '', 'dns_token' => 'dns-only', 'organization' => 'wildye']]));
        assert_true(Dns::katapult() instanceof KatapultClient, 'the DNS token is enough');
        Config::set(array_replace_recursive($saved, ['katapult' => ['api_token' => 'full', 'dns_token' => '', 'organization' => 'wildye']]));
        assert_true(Dns::katapult() instanceof KatapultClient, 'the full token still works where it can be read');
    } finally {
        Config::set($saved);
    }
});

test('katapult dns: a zone moves to Katapult and back without a gap, and only when it can', function () {
    $db = wfw_db();
    if ($db === null) {
        return;
    }
    $saved = Config::all();
    Config::set(array_replace_recursive($saved, ['katapult' => ['api_token' => 'test-token', 'organization' => 'wildye']]));
    KatapultDns::reset();
    $k = new FakeKatapultDns();
    Dns::useKatapult($k->client());
    $cf = new FakeCloudflare();
    try {
        $ids = wfw_site($db, 'shop.example', 'wildye');
        $cfZone = $cf->addZone('shop.example');
        $db->update('zones', ['cf_zone_id' => $cfZone, 'name_servers' => json_encode(['ada.ns.cloudflare.com', 'bob.ns.cloudflare.com'])], 'id = ?', [$ids['zone']]);
        $c = new CloudflareDns($cf->client(), $cfZone);
        $c->create(['type' => 'A', 'name' => 'shop.example', 'content' => '192.0.2.50', 'ttl' => 300, 'proxied' => false]);
        $c->create(['type' => 'MX', 'name' => 'shop.example', 'content' => 'mx.mail.example', 'priority' => 10, 'ttl' => 1]);
        $jobs = new JobQueue($db);
        $move = new DnsMove($db, $jobs, $cf->client(), new System());
        $zone = static fn () => $db->first('SELECT * FROM zones WHERE id = ?', [$ids['zone']]);

        // A second site on Cloudflare's proxy keeps the zone at Cloudflare.
        $other = $db->insert('sites', ['user_id' => $db->scalar('SELECT user_id FROM zones WHERE id = ?', [$ids['zone']]), 'domain' => 'blog.shop.example', 'system_user' => 'ublog', 'php_version' => '8.3', 'zone_id' => $ids['zone'], 'status' => 'active', 'edge' => 'cloudflare', 'created_at' => gmdate('Y-m-d H:i:s')]);
        assert_true(str_contains((string) $move->blocked($zone(), 'katapult'), 'blog.shop.example goes through Cloudflare'));
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $move->request($zone(), 'katapult', null));
        $db->update('sites', ['edge' => 'wildye'], 'id = ?', [$other]);
        assert_same(null, $move->blocked($zone(), 'katapult'));

        $job = $move->request($zone(), 'katapult', null);
        assert_same('zone.dns_move', $db->scalar('SELECT type FROM jobs WHERE id = ?', [$job]));
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $move->request($zone(), 'katapult', null), 'one move at a time');

        // Katapult serves nothing until it has verified the domain: the copy says which nameservers to set.
        DnsMove::$publicNs = static fn () => ['ada.ns.cloudflare.com', 'bob.ns.cloudflare.com'];
        DnsQuery::$fake = static fn () => throw new \RuntimeException('the nameserver refused (it doesn\'t serve this zone)');
        $move->copy($ids['zone']);
        assert_same(null, $zone()['dns_target_ns']);
        assert_true(str_contains((string) $zone()['dns_message'], 'katapultdns.com') && str_contains((string) $zone()['dns_message'], 'in place of Cloudflare'), (string) $zone()['dns_message']);
        assert_same('dnszone_1', $k->zones['shop.example']['id'], 'the zone was made at Katapult');
        assert_same(false, $k->zones['shop.example']['verified']);
        // Verified but still not answering: the copy stops before anyone changes the registrar.
        $k->zones['shop.example']['verified'] = true;
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $move->copy($ids['zone']));
        assert_true(str_contains((string) $zone()['dns_message'], 'don\'t change the nameservers yet'));
        $k->zones['shop.example']['verified'] = false;

        // The periodic check tries again (not while the move's job is still queued).
        DnsQuery::$fake = kdns_answers($k, 'shop.example');
        assert_same([], $move->tick(time() + 600));
        $db->update('jobs', ['status' => 'failed'], 'id = ?', [$job]);
        assert_same(['shop.example: records copied to Katapult; waiting for the registrar'], $move->tick(time() + 600));
        $z = $zone();
        assert_same(['ns1.katapult.io', 'ns2.katapult.io'], json_decode((string) $z['dns_target_ns'], true));
        assert_same($z['dns_target_ns'], $z['katapult_ns']);
        assert_true(str_contains((string) $z['dns_message'], 'ns1.katapult.io'));
        assert_same(['A shop.example 192.0.2.50', 'MX shop.example 10 mx.mail.example'], kdns_lines(new KatapultDns($k->client(), 'shop.example')));

        // While the registrar catches up, every write goes to both.
        $both = Dns::forZone($db, $cf->client(), $z);
        $both->create(['type' => 'TXT', 'name' => '_acme-challenge.shop.example', 'content' => 'token-1', 'ttl' => 60]);
        $id = (string) $both->list(['type' => 'A'])[0]['id'];
        $both->update($id, ['content' => '192.0.2.60']);
        $kp = new KatapultDns($k->client(), 'shop.example');
        assert_same(kdns_lines($c), kdns_lines($kp));
        $both->delete((string) $both->list(['type' => 'TXT'])[0]['id']);
        assert_same([], (new KatapultDns($k->client(), 'shop.example'))->list(['type' => 'TXT']));

        // Adding a site to the zone now: it can't go through Cloudflare.
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => (new \ManageHost\Edge\EdgeSwitch($db, $jobs, new System()))->request($db->first('SELECT * FROM sites WHERE id = ?', [$ids['site']]), 'cloudflare', null));
        // Direct (no proxy) is retired, so the servers' addresses are never published.
        try {
            (new \ManageHost\Edge\EdgeSwitch($db, $jobs, new System()))->request($db->first('SELECT * FROM sites WHERE id = ?', [$ids['site']]), 'direct', null);
            throw new TestFailure('direct was accepted');
        } catch (\ManageHost\Core\ValidationException $e) {
            assert_true(str_contains((string) ($e->errors['edge'] ?? ''), 'no longer offered'), 'direct is refused as retired');
        }

        // Public DNS still shows Cloudflare: nothing finishes.
        DnsMove::$publicNs = static fn () => ['ada.ns.cloudflare.com', 'bob.ns.cloudflare.com'];
        assert_same([], $move->tick(time() + 1000));
        assert_same('cloudflare', $zone()['dns_provider']);
        // The registrar lists the domain's own Katapult nameservers beside Cloudflare's: those are kept, Cloudflare's must go.
        DnsMove::$publicNs = static fn () => ['ada.ns.cloudflare.com', 'joyous-captcha.katapultdns.com', 'playful-helicopter.katapultdns.com.'];
        $log = $move->tick(time() + 1400);
        assert_true(str_contains($log[0] ?? '', 'Remove ada.ns.cloudflare.com'), implode(' | ', $log));
        assert_same(['joyous-captcha.katapultdns.com', 'playful-helicopter.katapultdns.com'], json_decode((string) $zone()['katapult_ns'], true));
        assert_same('cloudflare', $zone()['dns_provider']);
        // The registrar changed.
        DnsMove::$publicNs = static fn () => ['joyous-captcha.katapultdns.com', 'playful-helicopter.katapultdns.com'];
        assert_same(['shop.example: DNS now answered by Katapult'], $move->tick(time() + 1800));
        $z = $zone();
        assert_same(['katapult', null, null], [$z['dns_provider'], $z['dns_target'], $z['dns_target_ns']]);
        assert_true($k->zones['shop.example']['verified']);
        assert_same(2, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.dns_sync'"), 'each live site\'s records found again');
        assert_true(Dns::forZone($db, $cf->client(), $z) instanceof KatapultDns, 'written to Katapult alone now');

        // The domain watch expects Katapult's nameservers.
        $p = (new \ManageHost\Security\DomainWatch($db))->problems(time());
        assert_same([], array_filter($p, static fn ($x) => str_starts_with($x['key'], 'domain.ns:')));

        // And back to Cloudflare, so the sites can use its proxy again.
        assert_same(null, $move->blocked($z, 'cloudflare'));
        $move->request($z, 'cloudflare', null);
        $move->copy($ids['zone']);
        assert_same(['ada.ns.cloudflare.com', 'bob.ns.cloudflare.com'], json_decode((string) $zone()['dns_target_ns'], true));
        $move->cancel($zone());
        assert_same(['katapult', null], [$zone()['dns_provider'], $zone()['dns_target']]);
        assert_true(str_contains((string) $zone()['dns_message'], 'Don\'t change the nameservers'));
    } finally {
        Config::set($saved);
        Dns::useKatapult(null);
        DnsQuery::$fake = null;
        DnsMove::$publicNs = null;
        KatapultDns::reset();
    }
});
