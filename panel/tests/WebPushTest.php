<?php
declare(strict_types=1);

use ManageHost\Alerts\WebPush;
use ManageHost\Alerts\WebPushCrypto as C;

/**
 * A device's side of Web Push, for tests: a P-256 key and an auth secret,
 * and decryption of what arrives (RFC 8291).
 */
final class FakePushDevice
{
    public string $key;
    public string $public;
    public string $auth;

    public function __construct()
    {
        $this->key = C::newKey();
        $this->public = C::publicRaw($this->key);
        $this->auth = random_bytes(16);
    }

    /** @return array{endpoint: string, keys: array{p256dh: string, auth: string}} */
    public function subscription(string $endpoint): array
    {
        return ['endpoint' => $endpoint, 'keys' => ['p256dh' => C::b64u($this->public), 'auth' => C::b64u($this->auth)]];
    }

    /** @return array<string, mixed> */
    public function read(string $body): array
    {
        $salt = substr($body, 0, 16);
        $idlen = ord($body[20]);
        $asPublic = substr($body, 21, $idlen);
        $cipher = substr($body, 21 + $idlen);
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode(hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $asPublic), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $shared = openssl_pkey_derive(openssl_pkey_get_public($pem), openssl_pkey_get_private($this->key), 32);
        $ikm = hash_hkdf('sha256', $shared, 32, "WebPush: info\0" . $this->public . $asPublic, $this->auth);
        $cek = hash_hkdf('sha256', $ikm, 16, "Content-Encoding: aes128gcm\0", $salt);
        $nonce = hash_hkdf('sha256', $ikm, 12, "Content-Encoding: nonce\0", $salt);
        $plain = openssl_decrypt(substr($cipher, 0, -16), 'aes-128-gcm', $cek, OPENSSL_RAW_DATA, $nonce, substr($cipher, -16));
        if ($plain === false || !str_ends_with($plain, "\x02")) {
            throw new RuntimeException('could not decrypt');
        }
        return (array) json_decode(substr($plain, 0, -1), true);
    }
}

test('web push: encryption matches RFC 8291\'s worked example byte for byte', function () {
    $asPub = C::unb64u('BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8');
    $as = C::keyFromRaw(C::unb64u('yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw'), $asPub);
    $body = C::encrypt(
        'When I grow up, I want to be a watermelon',
        C::unb64u('BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4'),
        C::unb64u('BTBZMqHH6r4Tts7J_aSIgg'),
        $as,
        C::unb64u('DGv6ra1nlYgDCS1FRnbzlw'),
    );
    assert_same('DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN', C::b64u($body));

    // And a device decrypts a fresh one (new key and salt every time).
    $device = new FakePushDevice();
    $a = C::encrypt('{"title":"hi"}', $device->public, $device->auth);
    $b = C::encrypt('{"title":"hi"}', $device->public, $device->auth);
    assert_true($a !== $b, 'never the same twice');
    assert_same(['title' => 'hi'], $device->read($a));
    assert_throws(InvalidArgumentException::class, fn () => C::encrypt('x', str_repeat("\x04", 65), $device->auth));
});

test('web push: the VAPID token is an ES256 JWT for the push service\'s origin, verifiable with the key it names', function () {
    $key = C::newKey();
    $now = 1_800_000_000;
    $h = C::vapid('https://web.push.apple.com/QGuQyavXutnMH3a5?x=1', $key, 'mailto:alerts@wildye.test', $now);
    assert_true((bool) preg_match('/^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=([A-Za-z0-9_-]+)$/', $h, $m), $h);
    assert_same(['typ' => 'JWT', 'alg' => 'ES256'], json_decode(C::unb64u($m[1]), true));
    assert_same(['aud' => 'https://web.push.apple.com', 'exp' => $now + 43200, 'sub' => 'mailto:alerts@wildye.test'], json_decode(C::unb64u($m[2]), true));
    assert_same(C::b64u(C::publicRaw($key)), $m[4]);
    $raw = C::unb64u($m[3]);
    assert_same(64, strlen($raw));
    $int = static function (string $i): string {
        $i = ltrim($i, "\0");
        $i = (ord($i[0]) & 0x80) ? "\0" . $i : $i;
        return "\x02" . chr(strlen($i)) . $i;
    };
    $der = $int(substr($raw, 0, 32)) . $int(substr($raw, 32));
    $pub = openssl_pkey_get_details(openssl_pkey_get_private($key))['key'];
    assert_same(1, openssl_verify("{$m[1]}.{$m[2]}", "\x30" . chr(strlen($der)) . $der, $pub, OPENSSL_ALGO_SHA256));
});

test('web push: devices only subscribe through the big push services, and get a readable name', function () {
    foreach ([
        'https://fcm.googleapis.com/fcm/send/abc', 'https://web.push.apple.com/QGu', 'https://updates.push.services.mozilla.com/wpush/v2/x',
        'https://wns2-db5p.notify.windows.com/w/?token=x',
    ] as $ok) {
        assert_true(WebPush::allowedEndpoint($ok), $ok);
    }
    foreach ([
        'http://fcm.googleapis.com/fcm/send/abc', 'https://evil.test/push', 'https://googleapis.com.evil.test/x', 'https://127.0.0.1/x',
        'https://fcm.googleapis.com:8443/x', 'https://user@fcm.googleapis.com/x', 'https://notgoogleapis.com/x',
    ] as $bad) {
        assert_true(!WebPush::allowedEndpoint($bad), $bad);
    }
    assert_same('iPhone · Safari', WebPush::label('Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'));
    assert_same('Android · Chrome', WebPush::label('Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36'));
    assert_same('Windows · Edge', WebPush::label('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0'));
});

test('web push: each device gets what its level asks for; many at once become one summary; resolutions replace their alert', function () {
    $push = new WebPush((new ReflectionClass(\ManageHost\Core\Database::class))->newInstanceWithoutConstructor()); // no queries here
    $alert = static fn (string $key, string $sev, int $oneShot = 0) => ['id' => crc32($key), 'alert_key' => $key, 'severity' => $sev, 'subject' => "S {$key}", 'detail' => "D {$key}", 'url' => '/dns/3#security', 'one_shot' => $oneShot, 'resolved_at' => '2026-12-25 10:00:00'];
    $critOnly = ['user_id' => 1, 'min_severity' => 'critical'];
    $warn = ['user_id' => 2, 'min_severity' => 'warning'];
    $all = ['user_id' => 3, 'min_severity' => 'info'];

    $new = [$alert('attack.on:9', 'critical', 1), $alert('disk:1', 'warning'), $alert('signup.open:4', 'info', 1)];
    assert_same(['S attack.on:9'], array_column($push->messagesFor($critOnly, $new, [], []), 'title'));
    assert_same(['S attack.on:9', 'S disk:1'], array_column($push->messagesFor($warn, $new, [], []), 'title'));
    $m = $push->messagesFor($all, $new, [], []);
    assert_same(3, count($m));
    assert_same(['alert-attack.on:9', '/dns/3#security', 'critical', 'D attack.on:9'], [$m[0]['tag'], $m[0]['url'], $m[0]['severity'], $m[0]['body']]);
    assert_true(empty($m[0]['topic']) && !empty($m[1]['topic']), 'conditions collapse in the push service; events don\'t');

    $many = [$alert('a', 'critical'), $alert('b', 'critical'), $alert('c', 'warning'), $alert('d', 'warning'), $alert('e', 'warning')];
    $m = $push->messagesFor($warn, $many, [], []);
    assert_same(1, count($m));
    assert_same(['5 new alerts · 2 critical', 'critical', '/alerts', 'summary'], [$m[0]['title'], $m[0]['severity'], $m[0]['url'], $m[0]['tag']]);
    assert_same("S a\nS b\nS c\nS d\n…and 1 more", $m[0]['body']);

    $r = $push->messagesFor($warn, [], [$alert('disk:1', 'warning')], []);
    assert_same(['Resolved: S disk:1', 'alert-disk:1', true], [$r[0]['title'], $r[0]['tag'], $r[0]['quiet']], 'same tag: it replaces the alert on the lock screen');
    assert_same([], $push->messagesFor($critOnly, [], [$alert('disk:1', 'warning')], []), 'nor resolutions below the level');

    $notice = ['id' => 7, 'user_id' => 2, 'subject' => 'New sign-in to your account', 'body' => 'From Chrome on Windows in Germany.'];
    assert_same(['New sign-in to your account'], array_column($push->messagesFor($warn, [], [], [$notice]), 'title'));
    assert_same([], $push->messagesFor($critOnly, [], [], [$notice]), 'only to the person\'s own devices');
});

test('web push: the service worker shows notifications, opens their page on tap, and stays within the panel', function () {
    $sw = (new \ManageHost\Controllers\PwaController())->serviceWorker(new \ManageHost\Core\Request('GET', '/sw.js'))->body;
    assert_true(str_contains($sw, "addEventListener('push'"));
    assert_true(str_contains($sw, 'showNotification('));
    assert_true(str_contains($sw, "requireInteraction: critical"), 'critical alerts stay until dismissed');
    assert_true(str_contains($sw, "addEventListener('notificationclick'"));
    assert_true(str_contains($sw, "m.url.startsWith('/')"), 'only panel paths are opened');
    assert_same(1, substr_count($sw, 'c.put('), 'still only static files cached');
    assert_true(is_file(dirname(__DIR__) . '/migrations/079_web_push.sql'));
});

test('views: no inline event handlers, which the panel\'s Content-Security-Policy blocks', function () {
    $found = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__) . '/views'));
    foreach ($it as $f) {
        if ($f->isFile() && preg_match('/\s on(?:click|change|submit|input|load)\s*=/i', ' ' . file_get_contents($f->getPathname()))) {
            $found[] = basename(dirname($f->getPathname())) . '/' . $f->getFilename();
        }
    }
    assert_same([], $found);
});

test('web push: the panel\'s PHP may read the files it needs, including the VAPID public key', function () {
    $pool = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/php-fpm-panel.conf');
    assert_true((bool) preg_match('/^php_admin_value\[open_basedir\] = (.+)$/m', $pool, $m));
    $allowed = explode(':', $m[1]);
    $defaults = require dirname(__DIR__) . '/config/defaults.php';
    foreach (['vault_pub', 'vapid_pub'] as $k) {
        assert_true(in_array($defaults['paths'][$k], $allowed, true), "{$defaults['paths'][$k]} is outside open_basedir");
    }
    assert_true(!in_array($defaults['paths']['vapid_key'], $allowed, true), 'never the private key');
});
