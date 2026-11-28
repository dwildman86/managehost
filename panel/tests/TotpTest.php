<?php
declare(strict_types=1);

use ManageHost\Core\Totp;

test('totp: matches the RFC 6238 SHA-1 test vectors', function () {
    $secret = Totp::base32Encode('12345678901234567890');
    assert_same('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', $secret);
    assert_same('287082', Totp::code($secret, 59));
    assert_same('081804', Totp::code($secret, 1111111109));
    assert_same('005924', Totp::code($secret, 1234567890));
});

test('totp: verify accepts one step of drift and rejects garbage', function () {
    $secret = Totp::generateSecret();
    $now = 1_700_000_000;
    assert_true(Totp::verify($secret, Totp::code($secret, $now - 30), $now));
    assert_true(Totp::verify($secret, Totp::code($secret, $now), $now));
    assert_true(!Totp::verify($secret, Totp::code($secret, $now - 120), $now));
    assert_true(!Totp::verify($secret, 'abcdef', $now));
});
