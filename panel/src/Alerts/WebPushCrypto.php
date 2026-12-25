<?php
declare(strict_types=1);

namespace ManageHost\Alerts;

/**
 * The cryptography of Web Push, with nothing but PHP's openssl:
 *
 *  - the message is encrypted to the device (RFC 8291, aes128gcm): only the
 *    browser that subscribed can read it, not Apple, Google or Mozilla's push
 *    service that carries it;
 *  - each request is signed with the control server's VAPID key (RFC 8292),
 *    so a push service only accepts messages for these subscriptions from us.
 */
final class WebPushCrypto
{
    /** The DER prefix of a P-256 public key (SubjectPublicKeyInfo) before the 65 raw bytes. */
    private const SPKI_P256 = '3059301306072a8648ce3d020106082a8648ce3d030107034200';

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function unb64u(string $s): string
    {
        $out = base64_decode(strtr(trim($s), '-_', '+/') . str_repeat('=', (4 - strlen(trim($s)) % 4) % 4), true);
        if ($out === false) {
            throw new \InvalidArgumentException('Not base64url');
        }
        return $out;
    }

    /** A new P-256 key, as PEM. */
    public static function newKey(): string
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false || !openssl_pkey_export($key, $pem)) {
            throw new \RuntimeException('Could not create a P-256 key: ' . (string) openssl_error_string());
        }
        return $pem;
    }

    /** The 65-byte uncompressed public point of a private key. */
    public static function publicRaw(\OpenSSLAsymmetricKey|string $key): string
    {
        $k = is_string($key) ? openssl_pkey_get_private($key) : $key;
        $d = $k !== false ? openssl_pkey_get_details($k) : false;
        if ($d === false || !isset($d['ec']['x'], $d['ec']['y'])) {
            throw new \RuntimeException('Not a P-256 key');
        }
        return "\x04" . str_pad($d['ec']['x'], 32, "\0", STR_PAD_LEFT) . str_pad($d['ec']['y'], 32, "\0", STR_PAD_LEFT);
    }

    /** A private key from its raw 32-byte scalar and public point (for test vectors). */
    public static function keyFromRaw(string $d, string $public): string
    {
        $der = hex2bin('30770201010420') . $d . hex2bin('a00a06082a8648ce3d030107a144034200') . $public;
        return "-----BEGIN EC PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END EC PRIVATE KEY-----\n";
    }

    public static function validPublic(string $raw): bool
    {
        return strlen($raw) === 65 && $raw[0] === "\x04"
            && openssl_pkey_get_public(self::publicPem($raw)) !== false;
    }

    private static function publicPem(string $raw): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode(hex2bin(self::SPKI_P256) . $raw), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    /**
     * Encrypt a message for one subscription (RFC 8291, a single aes128gcm record).
     * $ephemeral and $salt are only passed by tests.
     */
    public static function encrypt(string $plaintext, string $uaPublic, string $authSecret, ?string $ephemeral = null, ?string $salt = null): string
    {
        if (!self::validPublic($uaPublic) || strlen($authSecret) !== 16) {
            throw new \InvalidArgumentException('The subscription keys are not valid');
        }
        $as = openssl_pkey_get_private($ephemeral ?? self::newKey());
        $peer = openssl_pkey_get_public(self::publicPem($uaPublic));
        if ($as === false || $peer === false) {
            throw new \RuntimeException('Could not load the keys');
        }
        $asPublic = self::publicRaw($as);
        $shared = openssl_pkey_derive($peer, $as, 32);
        if ($shared === false) {
            throw new \RuntimeException('ECDH failed: ' . (string) openssl_error_string());
        }
        $ikm = hash_hkdf('sha256', $shared, 32, "WebPush: info\0" . $uaPublic . $asPublic, $authSecret);
        $salt ??= random_bytes(16);
        $cek = hash_hkdf('sha256', $ikm, 16, "Content-Encoding: aes128gcm\0", $salt);
        $nonce = hash_hkdf('sha256', $ikm, 12, "Content-Encoding: nonce\0", $salt);
        $tag = '';
        $cipher = openssl_encrypt($plaintext . "\x02", 'aes-128-gcm', $cek, OPENSSL_RAW_DATA, $nonce, $tag, '', 16);
        if ($cipher === false) {
            throw new \RuntimeException('Encryption failed');
        }
        return $salt . pack('N', 4096) . chr(65) . $asPublic . $cipher . $tag;
    }

    /** The VAPID Authorization header for a push service (RFC 8292). */
    public static function vapid(string $endpoint, string $privatePem, string $subject, int $now): string
    {
        $p = parse_url($endpoint);
        $aud = ($p['scheme'] ?? 'https') . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : '');
        $input = self::b64u('{"typ":"JWT","alg":"ES256"}') . '.' . self::b64u((string) json_encode(['aud' => $aud, 'exp' => $now + 12 * 3600, 'sub' => $subject], JSON_UNESCAPED_SLASHES));
        $key = openssl_pkey_get_private($privatePem);
        if ($key === false || !openssl_sign($input, $der, $key, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('Could not sign the VAPID token');
        }
        return 'vapid t=' . $input . '.' . self::b64u(self::derToRaw($der)) . ', k=' . self::b64u(self::publicRaw($key));
    }

    /** An ECDSA signature from DER (SEQUENCE of two INTEGERs) to the 64-byte r||s JWT wants. */
    public static function derToRaw(string $der): string
    {
        $pos = 2;
        if ((ord($der[1]) & 0x80) !== 0) {
            $pos += ord($der[1]) & 0x7f;
        }
        $out = '';
        for ($i = 0; $i < 2; $i++) {
            if (ord($der[$pos]) !== 0x02) {
                throw new \RuntimeException('Bad signature');
            }
            $len = ord($der[$pos + 1]);
            $int = ltrim(substr($der, $pos + 2, $len), "\0");
            $out .= str_pad($int, 32, "\0", STR_PAD_LEFT);
            $pos += 2 + $len;
        }
        return $out;
    }
}
