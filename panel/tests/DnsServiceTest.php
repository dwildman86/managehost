<?php
declare(strict_types=1);

use ManageHost\Core\ValidationException;
use ManageHost\Services\DnsService;

test('dns: builds proxied A and MX records from form input', function () {
    $dns = new DnsService((new FakeCloudflare())->client());
    $a = $dns->buildRecord('example.com', ['type' => 'A', 'name' => '@', 'content' => '192.0.2.10', 'proxied' => '1', 'ttl' => '1']);
    assert_same(['type' => 'A', 'name' => 'example.com', 'ttl' => 1, 'content' => '192.0.2.10', 'proxied' => true], $a);
    $mx = $dns->buildRecord('example.com', ['type' => 'MX', 'name' => '@', 'content' => 'mail.example.com', 'priority' => '5', 'proxied' => '1']);
    assert_same(5, $mx['priority']);
    assert_true(!isset($mx['proxied']), 'MX records are never proxied');
});

test('dns: SRV and CAA content is parsed into structured data', function () {
    $dns = new DnsService((new FakeCloudflare())->client());
    $srv = $dns->buildRecord('example.com', ['type' => 'SRV', 'name' => '_sip._tcp', 'content' => '10 5 5060 sip.example.com']);
    assert_same(['priority' => 10, 'weight' => 5, 'port' => 5060, 'target' => 'sip.example.com'], $srv['data']);
    $caa = $dns->buildRecord('example.com', ['type' => 'CAA', 'name' => '@', 'content' => '0 issue "letsencrypt.org"']);
    assert_same('letsencrypt.org', $caa['data']['value']);
});

test('dns: invalid input is rejected with field errors', function () {
    $dns = new DnsService((new FakeCloudflare())->client());
    $e = assert_throws(ValidationException::class, fn () => $dns->buildRecord('example.com', ['type' => 'A', 'name' => 'www', 'content' => 'not-an-ip']));
    assert_true(isset($e->errors['content']));
    $e = assert_throws(ValidationException::class, fn () => $dns->buildRecord('example.com', ['type' => 'PTR', 'name' => 'x', 'content' => 'y', 'ttl' => '5']));
    assert_true(isset($e->errors['type'], $e->errors['ttl']));
});
