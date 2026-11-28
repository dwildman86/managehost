<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\Validator;

test('domain: normalises case, scheme, path and trailing dot', function () {
    assert_same('example.com', Validator::domain('HTTPS://Example.COM/path'));
    assert_same('blog.example.co.uk', Validator::domain('blog.example.co.uk.'));
});

test('domain: converts IDN to punycode', function () {
    assert_same('xn--mnchen-3ya.de', Validator::domain('münchen.de'));
});

test('domain: rejects unsafe or malformed input', function () {
    foreach (['', 'localhost', 'exa mple.com', 'example.com;rm', '-bad.com', 'bad-.com', '1.2.3.4', 'a..b.com', 'ex$ample.com', "example.com\nserver_name x", str_repeat('a', 64) . '.com'] as $bad) {
        assert_same(null, Validator::domain($bad), "should reject " . json_encode($bad));
    }
});

test('recordName: resolves relative names against the zone', function () {
    assert_same('example.com', Validator::recordName('@', 'example.com'));
    assert_same('www.example.com', Validator::recordName('www', 'example.com'));
    assert_same('_dmarc.example.com', Validator::recordName('_dmarc', 'example.com'));
    assert_same('*.dev.example.com', Validator::recordName('*.dev', 'example.com'));
    assert_same('mail.example.com', Validator::recordName('mail.example.com', 'example.com'));
    assert_same(null, Validator::recordName('bad name', 'example.com'));
    assert_same(null, Validator::recordName('a;b', 'example.com'));
});

test('system users and database identifiers are strictly shaped', function () {
    assert_true(Validator::systemUser('mh_site42'));
    assert_true(!Validator::systemUser('root'));
    assert_true(!Validator::systemUser('mh_site42 ; id'));
    assert_true(Validator::dbIdentifier('u3_shop'));
    assert_true(!Validator::dbIdentifier('u3_shop`; DROP'));
    assert_true(!Validator::dbIdentifier('mysql'));
    assert_same('shop_2', Validator::dbSuffix('Shop_2'));
    assert_same(null, Validator::dbSuffix('2shop'));
    assert_same(null, Validator::dbSuffix('this_name_is_too_long'));
});

test('php versions come from config', function () {
    Config::set(['php' => ['versions' => ['8.5', '8.4', 'bogus', '9.9; rm']]]);
    assert_same(['8.5', '8.4'], Validator::phpVersions());
    assert_same('8.4', Validator::phpVersion('8.4'));
    assert_same(null, Validator::phpVersion('8.3'));
    Config::set([]);
});
