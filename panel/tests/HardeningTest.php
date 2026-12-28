<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Security\CloudflareAccess;

function hardening_jwt(OpenSSLAsymmetricKey $key, array $claims, string $kid = 'k1', string $alg = 'RS256'): string
{
    $b = static fn (string $s) => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    $h = $b(json_encode(['alg' => $alg, 'kid' => $kid, 'typ' => 'JWT']));
    $p = $b(json_encode($claims));
    openssl_sign("{$h}.{$p}", $sig, $key, OPENSSL_ALGO_SHA256);
    return "{$h}.{$p}." . $b($sig);
}

test('cloudflare access: a token is accepted only when signed by the team, for our application, and in date', function () {
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $certs = ['k1' => openssl_pkey_get_details($key)['key']];
    $now = 1_800_000_000;
    $iss = 'https://acme.cloudflareaccess.com';
    $good = ['aud' => ['app-aud'], 'iss' => $iss, 'exp' => $now + 300, 'nbf' => $now - 10, 'email' => 'ops@example.com'];
    $verify = static fn (string $jwt) => CloudflareAccess::verify($jwt, $certs, ['app-aud'], $iss, $now);
    assert_same('ops@example.com', $verify(hardening_jwt($key, $good))['email'] ?? null);
    assert_same(null, $verify(hardening_jwt($other, $good)), 'someone else\'s key');
    assert_same(null, $verify(hardening_jwt($key, $good, 'k2')), 'an unknown key id');
    assert_same(null, $verify(hardening_jwt($key, ['aud' => ['another-app']] + $good)), 'another application');
    assert_same(null, $verify(hardening_jwt($key, ['iss' => 'https://evil.cloudflareaccess.com'] + $good)), 'another team');
    assert_same(null, $verify(hardening_jwt($key, ['exp' => $now - 3600] + $good)), 'expired');
    assert_same(null, $verify(hardening_jwt($key, $good, 'k1', 'none')), 'no algorithm switching');
    $jwt = hardening_jwt($key, $good);
    [$h, , $s] = explode('.', $jwt);
    $forged = rtrim(strtr(base64_encode(json_encode(['email' => 'boss@example.com'] + $good)), '+/', '-_'), '=');
    assert_same(null, $verify("{$h}.{$forged}.{$s}"), 'changed claims');
    assert_same(null, $verify('not.a.token'));
    assert_same(null, $verify(''));
});

test('cloudflare access: off unless configured; when on, the gate wants a valid token except from the server itself', function () {
    $saved = Config::all();
    try {
        assert_true(!CloudflareAccess::enabled());
        assert_true(\ManageHost\Security\PanelGate::admits('81.2.69.5', []), 'open by default');
        Config::set(Config::merge($saved, ['panel' => ['access' => ['team_domain' => 'evil.example.com', 'aud' => ['x']]]]));
        assert_true(!CloudflareAccess::enabled(), 'only *.cloudflareaccess.com');
        $cache = sys_get_temp_dir() . '/mh-test-access-' . bin2hex(random_bytes(3)) . '.json';
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        file_put_contents($cache, json_encode(['team' => 'acme.cloudflareaccess.com', 'at' => time(), 'certs' => ['k1' => openssl_pkey_get_details($key)['key']]]));
        Config::set(Config::merge($saved, ['panel' => ['access' => ['team_domain' => 'acme.cloudflareaccess.com', 'aud' => ['app-aud'], 'cache' => $cache]]]));
        assert_true(CloudflareAccess::enabled());
        $token = hardening_jwt($key, ['aud' => ['app-aud'], 'iss' => 'https://acme.cloudflareaccess.com', 'exp' => time() + 300, 'email' => 'ops@example.com']);
        assert_true(!\ManageHost\Security\PanelGate::admits('81.2.69.5', []), 'no token');
        assert_true(!\ManageHost\Security\PanelGate::admits('81.2.69.5', [CloudflareAccess::HEADER => 'x.y.z']), 'a bad token');
        assert_true(\ManageHost\Security\PanelGate::admits('81.2.69.5', [CloudflareAccess::HEADER => $token]));
        assert_true(\ManageHost\Security\PanelGate::admits('127.0.0.1', []), 'the server\'s own health checks');
        $r = \ManageHost\Core\App::handle(new \ManageHost\Core\Request('GET', '/login', [], [], ['REMOTE_ADDR' => '81.2.69.5']));
        assert_same(404, $r->status);
        @unlink($cache);
    } finally {
        Config::set($saved);
    }
});

test('sessions: end after app.session_max and only work in the browser that started them; confirmation lasts minutes', function () {
    $savedSession = $_SESSION ?? [];
    $savedUa = $_SERVER['HTTP_USER_AGENT'] ?? null;
    try {
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Macintosh) Firefox/140';
        $_SESSION = ['_signed_in_at' => time() - 3600, '_browser' => \ManageHost\Core\Auth::browser()];
        assert_true(\ManageHost\Core\Auth::sessionHolds());
        assert_true(!\ManageHost\Core\Auth::sessionHolds(time() + 43200), 'twelve hours on');
        $_SERVER['HTTP_USER_AGENT'] = 'curl/8.5';
        assert_true(!\ManageHost\Core\Auth::sessionHolds(), 'the cookie in another browser');
        $_SESSION = ['_browser' => \ManageHost\Core\Auth::browser()];
        assert_true(!\ManageHost\Core\Auth::sessionHolds(), 'a session from before the limit existed');

        $_SESSION = ['_confirmed_at' => time() - 300];
        assert_true(\ManageHost\Core\Auth::confirmedRecently());
        assert_true(!\ManageHost\Core\Auth::confirmedRecently(time() + 600), 'ten minutes');
        $_SESSION = [];
        assert_true(!\ManageHost\Core\Auth::confirmedRecently());
    } finally {
        $_SESSION = $savedSession;
        if ($savedUa === null) {
            unset($_SERVER['HTTP_USER_AGENT']);
        } else {
            $_SERVER['HTTP_USER_AGENT'] = $savedUa;
        }
    }
});

test('confirm: dangerous routes ask again; everyday ones don\'t', function () {
    $confirm = [];
    foreach (\ManageHost\Core\App::routes()->all() as [$m, $p, , , $opts]) {
        if ($opts['confirm'] ?? false) {
            $confirm[] = "{$m} {$p}";
        }
    }
    foreach (['POST /sites/{id}/delete', 'POST /databases/{id}/delete', 'POST /backups/{id}/restore', 'POST /sites/{id}/console', 'POST /users', 'POST /users/{id}',
              'POST /sites/{id}/unfreeze', 'POST /servers/{id}/release', 'POST /account/2fa/disable', 'POST /account/passkeys', 'POST /sites/{id}/deploy/settings', 'POST /firewall/unban', 'POST /sites/{id}/wordpress/salts'] as $route) {
        assert_true(in_array($route, $confirm, true), $route);
    }
    foreach (['GET /sites/{id}', 'POST /sites/{id}/freeze', 'POST /servers/{id}/isolate', 'POST /confirm', 'POST /logout', 'POST /login'] as $route) {
        assert_true(!in_array($route, $confirm, true), "{$route}: containment and signing in never wait");
    }
});

test('back-redirects stay inside the panel, backslash tricks included', function () {
    $back = static fn (string $ref) => \ManageHost\Core\App::back(new \ManageHost\Core\Request('POST', '/x', [], [], ['HTTP_REFERER' => $ref, 'HTTP_HOST' => 'panel.example']));
    assert_same('/sites/3', $back('https://panel.example/sites/3'));
    assert_same('/', $back('https://evil.example/sites/3'));
    assert_same('/', $back('https://panel.example//evil.example'));
    assert_same('/', $back('https://panel.example/\\evil.example'));
});

test('ordering Desk needs the business-use and how-email-works acknowledgement', function () {
    $e = null;
    try {
        (new \ManageHost\Controllers\DeskController())->store(new \ManageHost\Core\Request('POST', '/desk', [], ['slug' => 'acme', 'name' => 'Acme']));
    } catch (\ManageHost\Core\ValidationException $e) {
    }
    assert_true($e instanceof \ManageHost\Core\ValidationException, 'refused without the box ticked');
    assert_true(str_contains((string) ($e->errors['understand'] ?? ''), 'business use'));
});
