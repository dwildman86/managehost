<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Security\AccountNotices;
use ManageHost\Security\BreachedPasswords;
use ManageHost\Security\SignIns;

test('breached passwords: only 5 characters of the SHA-1 are asked about; a listed suffix refuses, padding and outages do not', function () {
    $asked = [];
    $sha = strtoupper(sha1('password1234'));
    BreachedPasswords::$fake = function (string $prefix) use (&$asked, $sha): ?string {
        $asked[] = $prefix;
        return $prefix === substr($sha, 0, 5)
            ? "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n" . substr($sha, 5) . ":2413\r\n" . strtoupper(substr(sha1('padding'), 5)) . ":0"
            : "0018A45C4D1DEF81644B54AB7F969B88D65:3";
    };
    try {
        assert_same(2413, BreachedPasswords::count('password1234'));
        assert_same([substr($sha, 0, 5)], $asked, 'only the prefix leaves the server');
        assert_true(str_contains((string) BreachedPasswords::refuse('password1234'), '2,413 known data breaches'));
        assert_same(0, BreachedPasswords::count('a long unusual passphrase 81!'));
        assert_same(null, BreachedPasswords::refuse('a long unusual passphrase 81!'));
        BreachedPasswords::$fake = fn (string $p): ?string => null;
        assert_same(null, BreachedPasswords::count('password1234'), 'unreachable: no answer');
        assert_same(null, BreachedPasswords::refuse('password1234'), 'fails open');
        $saved = Config::all();
        Config::set(Config::merge($saved, ['security' => ['breached_passwords' => false]]));
        BreachedPasswords::$fake = fn (string $p): ?string => throw new RuntimeException('should not be asked');
        assert_same(null, BreachedPasswords::refuse('password1234'), 'switched off: never asks');
        Config::set($saved);
    } finally {
        BreachedPasswords::$fake = null;
    }
});

test('sign-ins: browsers and countries are described so people recognise their own', function () {
    assert_same('Safari on iPhone', SignIns::describe('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1'));
    assert_same('Chrome on Windows', SignIns::describe('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'));
    assert_same('Edge on Windows', SignIns::describe('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0'));
    assert_same('Firefox on Mac', SignIns::describe('Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:133.0) Gecko/20100101 Firefox/133.0'));
    assert_same('an unknown browser', SignIns::describe(''));
    assert_same('GB', SignIns::country(['HTTP_CF_IPCOUNTRY' => 'gb']));
    assert_same(null, SignIns::country(['HTTP_CF_IPCOUNTRY' => 'XX']), 'unknown');
    assert_same(null, SignIns::country(['HTTP_CF_IPCOUNTRY' => 'T1']), 'Tor');
    assert_same(null, SignIns::country([]));
    assert_true(str_contains(SignIns::countryName('DE'), 'DE'));
});

test('account notices: several waiting notices go in one email with what to do if it was not you', function () {
    $saved = Config::all();
    Config::set(Config::merge($saved, ['app' => ['name' => 'WILDYE', 'url' => 'https://panel.wildye.test']]));
    try {
        [$subject, $text, $html] = AccountNotices::compose([
            ['subject' => 'New sign-in to your account', 'body' => "Browser: Safari on iPhone\nWhere: 81.2.69.5", 'created_at' => '2026-12-20 10:00:00', 'ip' => '81.2.69.5'],
            ['subject' => 'Your password was changed', 'body' => 'Every other session was signed out.', 'created_at' => '2026-12-20 10:02:00', 'ip' => null],
        ], 'Sam Jones');
        assert_same('2 notices about your WILDYE account', $subject);
        assert_true(str_starts_with($text, "Hi Sam,\n"));
        assert_true(str_contains($text, '== New sign-in to your account ==') && str_contains($text, 'Safari on iPhone'));
        assert_true(str_contains($text, 'https://panel.wildye.test/account'));
        assert_true(str_contains($html, 'Your password was changed') && !str_contains($html, '<script'));
        [$one] = AccountNotices::compose([['subject' => 'A passkey was added to your account', 'body' => 'x', 'created_at' => '2026-12-20 10:00:00', 'ip' => null]], '');
        assert_same('A passkey was added to your account', $one);
    } finally {
        Config::set($saved);
    }
});
