<?php
declare(strict_types=1);

use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;

test('cloudflare: findZoneForHost walks up to the parent zone', function () {
    $fake = new FakeCloudflare();
    $id = $fake->addZone('example.com');
    $zone = $fake->client()->findZoneForHost('blog.shop.example.com');
    assert_same($id, $zone['id']);
    assert_same(null, $fake->client()->findZoneForHost('other.org'));
});

test('cloudflare: API errors surface message and code', function () {
    $fake = new FakeCloudflare();
    $e = assert_throws(CloudflareException::class, fn () => $fake->client()->createZone('a.b.example.com'));
    assert_true(str_contains($e->getMessage(), 'registrable domain'));
    assert_true($e->hasCode(1116));
    assert_same(400, $e->httpStatus);
});

test('cloudflare: upsert updates an existing record instead of duplicating it', function () {
    $fake = new FakeCloudflare();
    $zone = $fake->addZone('example.com');
    $cf = $fake->client();
    $a = $cf->upsertDnsRecord($zone, ['type' => 'A', 'name' => 'example.com', 'content' => '192.0.2.1', 'proxied' => true]);
    $b = $cf->upsertDnsRecord($zone, ['type' => 'A', 'name' => 'example.com', 'content' => '192.0.2.2', 'proxied' => true]);
    assert_same($a, $b);
    assert_same(1, count($fake->records[$zone]));
    assert_same('192.0.2.2', $fake->records[$zone][$a]['content']);
});

test('cloudflare: unreadable responses throw', function () {
    $cf = new Client('t', 'a', null, fn () => [502, '<html>bad gateway</html>']);
    $e = assert_throws(CloudflareException::class, fn () => $cf->listZones());
    assert_same(502, $e->httpStatus);
});

test('cloudflare: Origin CA uses the legacy key header only when configured', function () {
    $seen = [];
    $transport = function ($m, $u, array $headers) use (&$seen) {
        $seen = $headers;
        return [200, json_encode(['success' => true, 'result' => ['id' => '1', 'certificate' => 'x', 'expires_on' => '']])];
    };
    (new Client('tok', 'acct', null, $transport))->createOriginCertificate('csr', ['a.com']);
    assert_true(in_array('Authorization: Bearer tok', $seen, true));
    (new Client('tok', 'acct', 'v1.0-key', $transport))->createOriginCertificate('csr', ['a.com']);
    assert_true(in_array('X-Auth-User-Service-Key: v1.0-key', $seen, true));
});

test('cloudflare: Origin Pulls uses Cloudflare\'s certificate (global), turns zone-level off, reads back and retries', function () {
    $fake = new FakeCloudflare();
    $zone = $fake->addZone('wildye.test');
    $cf = $fake->client();
    $waits = [];
    $sleep = function (int $s) use (&$waits) { $waits[] = $s; };

    // Zone-level on (as the old code left it): it overrides global and Cloudflare sends no certificate.
    $fake->zoneLevelPulls[$zone] = true;
    $fake->ignoreOriginPulls = 1;   // the first request is acknowledged but not applied
    $cf->ensureAuthenticatedOriginPulls($zone, 3, $sleep);
    assert_same(true, $fake->originPulls[$zone], 'global AOP on (settings/tls_client_auth)');
    assert_same(false, $fake->zoneLevelPulls[$zone], 'zone-level AOP off');
    assert_same([2], $waits, 'retried once after reading it back off');
    assert_true(in_array("PATCH /zones/{$zone}/settings/tls_client_auth", $fake->calls, true));

    $other = $fake->addZone('stubborn.test');
    $fake->ignoreOriginPulls = 99;
    $e = assert_throws(\ManageHost\Cloudflare\CloudflareException::class, fn () => $cf->ensureAuthenticatedOriginPulls($other, 3, $sleep));
    assert_true(str_contains($e->getMessage(), 'turn on the global setting'), $e->getMessage());
    assert_same(false, $cf->authenticatedOriginPulls($other));
});

test('cloudflare: TLS 1.3 is turned on and read back; origin post-quantum follows the setting; minimum TLS is only reported', function () {
    $fake = new FakeCloudflare();
    $zone = $fake->addZone('pq.test');
    $cf = $fake->client();
    $fake->settings[$zone]['tls_1_3'] = 'off';
    $fake->settings[$zone]['min_tls_version'] = '1.0';
    $warnings = $cf->ensureModernTls($zone, 'preferred');
    assert_same('on', $fake->settings[$zone]['tls_1_3']);
    assert_same('preferred', $fake->settings[$zone]['origin_pqe']);
    assert_same('1.0', $fake->settings[$zone]['min_tls_version'], 'a kept zone\'s minimum is not narrowed');
    assert_true(str_contains(implode(' ', $warnings), 'TLS 1.0'), implode(' ', $warnings));

    // Already on: no write.
    $fake->calls = [];
    $cf->ensureModernTls($zone, 'supported');
    assert_true(!in_array("PATCH /zones/{$zone}/settings/tls_1_3", $fake->calls, true));

    // hardenZone includes it.
    $other = $fake->addZone('new.test');
    $cf->hardenZone($other);
    assert_same('on', $fake->settings[$other]['tls_1_3']);

    assert_same('preferred', Client::originPostQuantumMode('auto', 0x30500000));
    assert_same('supported', Client::originPostQuantumMode('auto', 0x300000d0));
    assert_same('off', Client::originPostQuantumMode('off', 0x30500000));
});
