<?php
declare(strict_types=1);

use ManageHost\Core\Cbor;
use ManageHost\Core\WebAuthn;
use ManageHost\Core\WebAuthnException;

/** Tiny CBOR encoder for building authenticator responses in tests. */
function cbor_enc(mixed $v): string
{
    $head = static function (int $major, int $len): string {
        return match (true) {
            $len < 24 => chr($major << 5 | $len),
            $len < 256 => chr($major << 5 | 24) . chr($len),
            $len < 65536 => chr($major << 5 | 25) . pack('n', $len),
            default => chr($major << 5 | 26) . pack('N', $len),
        };
    };
    if (is_int($v)) {
        return $v >= 0 ? $head(0, $v) : $head(1, -1 - $v);
    }
    if (is_string($v) && str_starts_with($v, 'txt:')) {
        return $head(3, strlen($v) - 4) . substr($v, 4);
    }
    if (is_string($v)) {
        return $head(2, strlen($v)) . $v;
    }
    if (is_array($v)) {
        $out = $head(5, count($v));
        foreach ($v as $k => $item) {
            $out .= (is_int($k) ? cbor_enc($k) : cbor_enc('txt:' . $k)) . cbor_enc($item);
        }
        return $out;
    }
    throw new InvalidArgumentException('unsupported');
}

/** A software authenticator: makes registration and assertion responses like a browser would. */
final class SoftAuthenticator
{
    public $key;
    public string $credId;
    public int $counter = 0;

    public function __construct(public string $rpId, public string $origin, public string $type = 'ec')
    {
        $this->key = $type === 'ec'
            ? openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'])
            : openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $this->credId = random_bytes(32);
    }

    public function cose(): array
    {
        $d = openssl_pkey_get_details($this->key);
        return $this->type === 'ec'
            ? [1 => 2, 3 => -7, -1 => 1, -2 => str_pad($d['ec']['x'], 32, "\0", STR_PAD_LEFT), -3 => str_pad($d['ec']['y'], 32, "\0", STR_PAD_LEFT)]
            : [1 => 3, 3 => -257, -1 => $d['rsa']['n'], -2 => $d['rsa']['e']];
    }

    public function authData(int $flags, bool $attested): string
    {
        $data = hash('sha256', $this->rpId, true) . chr($flags) . pack('N', $this->counter);
        if ($attested) {
            $data .= str_repeat("\x11", 16) . pack('n', strlen($this->credId)) . $this->credId . cbor_enc($this->cose());
        }
        return $data;
    }

    public function register(string $challenge, int $flags = 0x45, ?string $origin = null, string $type = 'webauthn.create'): array
    {
        $cdj = json_encode(['type' => $type, 'challenge' => WebAuthn::b64u($challenge), 'origin' => $origin ?? $this->origin, 'crossOrigin' => false]);
        $att = cbor_enc(['fmt' => 'txt:none', 'attStmt' => [], 'authData' => $this->authData($flags, true)]);
        return ['id' => WebAuthn::b64u($this->credId), 'rawId' => WebAuthn::b64u($this->credId), 'type' => 'public-key',
            'response' => ['clientDataJSON' => WebAuthn::b64u($cdj), 'attestationObject' => WebAuthn::b64u($att)]];
    }

    public function assert(string $challenge, int $flags = 0x05, bool $bumpCounter = true, ?string $userHandle = null): array
    {
        if ($bumpCounter) {
            $this->counter++;
        }
        $cdj = json_encode(['type' => 'webauthn.get', 'challenge' => WebAuthn::b64u($challenge), 'origin' => $this->origin]);
        $auth = $this->authData($flags, false);
        openssl_sign($auth . hash('sha256', $cdj, true), $sig, $this->key, OPENSSL_ALGO_SHA256);
        return ['id' => WebAuthn::b64u($this->credId), 'type' => 'public-key', 'response' => [
            'clientDataJSON' => WebAuthn::b64u($cdj), 'authenticatorData' => WebAuthn::b64u($auth), 'signature' => WebAuthn::b64u($sig),
            'userHandle' => $userHandle !== null ? WebAuthn::b64u($userHandle) : null]];
    }
}

test('cbor: decodes maps, negative keys, byte/text strings and reports length', function () {
    $bytes = cbor_enc([1 => 2, -2 => "\x01\x02", 'fmt' => 'txt:none', 'n' => 300]) . 'TRAILING';
    [$v, $len] = Cbor::decode($bytes);
    assert_same([1 => 2, -2 => "\x01\x02", 'fmt' => 'none', 'n' => 300], $v);
    assert_same(strlen($bytes) - 8, $len);
    assert_throws(InvalidArgumentException::class, fn () => Cbor::decode("\x5a\xff\xff\xff\xff"));
    assert_throws(InvalidArgumentException::class, fn () => Cbor::decode("\x9f"));
});

foreach (['ec' => 'ES256', 'rsa' => 'RS256'] as $type => $label) {
    test("webauthn: {$label} passkey registers and signs in; counters must increase", function () use ($type) {
        $wa = new WebAuthn('panel.example.com', 'ManageHost', ['https://panel.example.com']);
        $auth = new SoftAuthenticator('panel.example.com', 'https://panel.example.com', $type);
        $challenge = WebAuthn::challenge();
        $cred = $wa->verifyRegistration($auth->register($challenge), $challenge);
        assert_same(WebAuthn::b64u($auth->credId), $cred['credential_id']);
        assert_same($type === 'ec' ? -7 : -257, $cred['algorithm']);
        assert_same('11111111-1111-1111-1111-111111111111', $cred['aaguid']);

        $c2 = WebAuthn::challenge();
        $result = $wa->verifyAssertion($auth->assert($c2, 0x05, true, 'user-handle-1'), $c2, $cred['public_key'], $cred['algorithm'], $cred['sign_count']);
        assert_same(1, $result['sign_count']);
        assert_same('user-handle-1', $result['user_handle']);

        $c3 = WebAuthn::challenge();
        $replayedCounter = $auth->assert($c3, 0x05, false);
        assert_throws(WebAuthnException::class, fn () => $wa->verifyAssertion($replayedCounter, $c3, $cred['public_key'], $cred['algorithm'], 1), 'counter regression');
    });
}

test('webauthn: rejects wrong challenge, origin, type, RP ID, missing UV and bad signatures', function () {
    $wa = new WebAuthn('panel.example.com', 'ManageHost', ['https://panel.example.com']);
    $auth = new SoftAuthenticator('panel.example.com', 'https://panel.example.com');
    $c = WebAuthn::challenge();
    $expect = static function (string $why, callable $fn): void {
        $e = assert_throws(WebAuthnException::class, $fn);
        assert_true(stripos($e->getMessage(), $why) !== false, "expected '{$why}', got: {$e->getMessage()}");
    };
    $expect('challenge', fn () => $wa->verifyRegistration($auth->register(WebAuthn::challenge()), $c));
    $expect('different site', fn () => $wa->verifyRegistration($auth->register($c, 0x45, 'https://evil.example'), $c));
    $expect('type', fn () => $wa->verifyRegistration($auth->register($c, 0x45, null, 'webauthn.get'), $c));
    $expect('verification', fn () => $wa->verifyRegistration($auth->register($c, 0x41), $c));
    $expect('presence', fn () => $wa->verifyRegistration($auth->register($c, 0x44), $c));
    $phish = new SoftAuthenticator('evil.example', 'https://panel.example.com');
    $expect('relying party', fn () => $wa->verifyRegistration($phish->register($c), $c));

    $cred = $wa->verifyRegistration($auth->register($c), $c);
    $c2 = WebAuthn::challenge();
    $assertion = $auth->assert($c2);
    $tampered = $assertion;
    $sig = WebAuthn::unb64u($assertion['response']['signature']);
    $sig[10] = chr(ord($sig[10]) ^ 1);
    $tampered['response']['signature'] = WebAuthn::b64u($sig);
    $expect('signature', fn () => $wa->verifyAssertion($tampered, $c2, $cred['public_key'], $cred['algorithm'], 0));
    $other = new SoftAuthenticator('panel.example.com', 'https://panel.example.com');
    $expect('signature', fn () => $wa->verifyAssertion($other->assert($c2), $c2, $cred['public_key'], $cred['algorithm'], 0));
    $expect('verification', fn () => $wa->verifyAssertion($auth->assert($c2, 0x01), $c2, $cred['public_key'], $cred['algorithm'], 0));
});
