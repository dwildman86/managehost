<?php
declare(strict_types=1);

namespace ManageHost\Core;

/**
 * Passkeys (WebAuthn Level 2) relying-party logic in plain PHP.
 *
 * - Registration: verifies clientDataJSON (type, challenge, origin), the RP ID
 *   hash, user presence + user verification, and extracts the COSE public key
 *   (ES256 or RS256) as PEM. Attestation statements are not evaluated
 *   ("attestation: none"); we trust the device the admin is using right now.
 * - Authentication: verifies the assertion signature over
 *   authenticatorData || SHA-256(clientDataJSON), UV, and the signature counter.
 */
final class WebAuthn
{
    public const ALG_ES256 = -7;
    public const ALG_RS256 = -257;

    private const FLAG_UP = 0x01;
    private const FLAG_UV = 0x04;
    private const FLAG_BE = 0x08;
    private const FLAG_BS = 0x10;
    private const FLAG_AT = 0x40;

    /** @param list<string> $origins */
    public function __construct(
        public readonly string $rpId,
        private readonly string $rpName,
        private readonly array $origins,
    ) {
    }

    public static function fromConfig(): self
    {
        $domain = (string) Config::get('app.panel_domain', 'localhost');
        $rpId = (string) (Config::get('security.webauthn_rp_id') ?: $domain);
        $origins = (array) (Config::get('security.webauthn_origins') ?: ["https://{$domain}"]);
        // On the customers' own address, passkeys belong to that address (unless a shared parent domain is set).
        if (\ManageHost\Security\CustomerHost::is($_SERVER)) {
            $customer = \ManageHost\Security\CustomerHost::host();
            if ($rpId !== $customer && !str_ends_with($customer, '.' . $rpId)) {
                $rpId = $customer;
            }
            $origins = ["https://{$customer}"];
        }
        return new self($rpId, (string) Config::get('app.name', 'ManageHost'), array_values(array_map('strval', $origins)));
    }

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function unb64u(string $s): string
    {
        $bin = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        if ($bin === false) {
            throw new WebAuthnException('Invalid base64url data');
        }
        return $bin;
    }

    public static function challenge(): string
    {
        return random_bytes(32);
    }

    /**
     * Options for navigator.credentials.create() (JSON-safe, base64url binaries).
     * @param list<string> $excludeIds base64url credential IDs already registered
     * @return array<string, mixed>
     */
    public function creationOptions(string $challenge, string $userHandle, string $userName, string $displayName, array $excludeIds): array
    {
        return [
            'challenge' => self::b64u($challenge),
            'rp' => ['id' => $this->rpId, 'name' => $this->rpName],
            'user' => ['id' => self::b64u($userHandle), 'name' => $userName, 'displayName' => $displayName],
            'pubKeyCredParams' => [['type' => 'public-key', 'alg' => self::ALG_ES256], ['type' => 'public-key', 'alg' => self::ALG_RS256]],
            'timeout' => 120000,
            'attestation' => 'none',
            'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'],
            'excludeCredentials' => array_map(static fn ($id) => ['type' => 'public-key', 'id' => $id], $excludeIds),
        ];
    }

    /**
     * Options for navigator.credentials.get(). Empty $allowIds = discoverable (passwordless).
     * @param list<string> $allowIds
     * @return array<string, mixed>
     */
    public function requestOptions(string $challenge, array $allowIds = []): array
    {
        return [
            'challenge' => self::b64u($challenge),
            'rpId' => $this->rpId,
            'timeout' => 120000,
            'userVerification' => 'required',
            'allowCredentials' => array_map(static fn ($id) => ['type' => 'public-key', 'id' => $id], $allowIds),
        ];
    }

    /**
     * @param array<string, mixed> $credential PublicKeyCredential as JSON (id, response.clientDataJSON, response.attestationObject)
     * @return array{credential_id: string, public_key: string, algorithm: int, sign_count: int, backup_eligible: bool, aaguid: string}
     */
    public function verifyRegistration(array $credential, string $expectedChallenge): array
    {
        $response = (array) ($credential['response'] ?? []);
        $clientDataJson = self::unb64u((string) ($response['clientDataJSON'] ?? ''));
        $this->verifyClientData($clientDataJson, 'webauthn.create', $expectedChallenge);

        try {
            [$attestation] = Cbor::decode(self::unb64u((string) ($response['attestationObject'] ?? '')));
        } catch (\InvalidArgumentException $e) {
            throw new WebAuthnException('Unreadable attestation object: ' . $e->getMessage());
        }
        if (!is_array($attestation) || !is_string($attestation['authData'] ?? null)) {
            throw new WebAuthnException('Attestation object has no authenticator data');
        }
        $authData = $attestation['authData'];
        $parsed = $this->parseAuthData($authData);
        if (!($parsed['flags'] & self::FLAG_AT)) {
            throw new WebAuthnException('No credential data in the registration response');
        }

        $p = 37;
        $aaguid = substr($authData, $p, 16);
        $p += 16;
        $idLen = unpack('n', substr($authData, $p, 2))[1] ?? 0;
        $p += 2;
        $credentialId = substr($authData, $p, $idLen);
        if (strlen($credentialId) !== $idLen || $idLen < 16 || $idLen > 1023) {
            throw new WebAuthnException('Invalid credential ID length');
        }
        $p += $idLen;
        try {
            [$coseKey] = Cbor::decode($authData, $p);
        } catch (\InvalidArgumentException $e) {
            throw new WebAuthnException('Unreadable credential public key: ' . $e->getMessage());
        }
        if (isset($credential['rawId']) && self::unb64u((string) $credential['rawId']) !== $credentialId) {
            throw new WebAuthnException('Credential ID mismatch');
        }
        [$pem, $alg] = self::coseToPem((array) $coseKey);

        return [
            'credential_id' => self::b64u($credentialId),
            'public_key' => $pem,
            'algorithm' => $alg,
            'sign_count' => $parsed['sign_count'],
            'backup_eligible' => (bool) ($parsed['flags'] & self::FLAG_BE),
            'aaguid' => vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($aaguid), 4)),
        ];
    }

    /**
     * @param array<string, mixed> $credential PublicKeyCredential as JSON (response.clientDataJSON, authenticatorData, signature, userHandle)
     * @return array{sign_count: int, user_handle: ?string, backed_up: bool}
     */
    public function verifyAssertion(array $credential, string $expectedChallenge, string $publicKeyPem, int $algorithm, int $storedSignCount): array
    {
        $response = (array) ($credential['response'] ?? []);
        $clientDataJson = self::unb64u((string) ($response['clientDataJSON'] ?? ''));
        $authData = self::unb64u((string) ($response['authenticatorData'] ?? ''));
        $signature = self::unb64u((string) ($response['signature'] ?? ''));
        $this->verifyClientData($clientDataJson, 'webauthn.get', $expectedChallenge);
        $parsed = $this->parseAuthData($authData);

        $key = openssl_pkey_get_public($publicKeyPem);
        if ($key === false) {
            throw new WebAuthnException('Stored public key is unreadable');
        }
        if (!in_array($algorithm, [self::ALG_ES256, self::ALG_RS256], true)) {
            throw new WebAuthnException('Unsupported algorithm');
        }
        $ok = openssl_verify($authData . hash('sha256', $clientDataJson, true), $signature, $key, OPENSSL_ALGO_SHA256);
        if ($ok !== 1) {
            throw new WebAuthnException('Passkey signature is invalid');
        }
        // A counter that fails to increase signals a cloned authenticator. Synced
        // passkeys always report 0, which is allowed.
        if (($parsed['sign_count'] !== 0 || $storedSignCount !== 0) && $parsed['sign_count'] <= $storedSignCount) {
            throw new WebAuthnException('Signature counter did not increase (possible cloned authenticator)');
        }
        $handle = isset($response['userHandle']) && $response['userHandle'] !== '' && $response['userHandle'] !== null ? self::unb64u((string) $response['userHandle']) : null;
        return ['sign_count' => $parsed['sign_count'], 'user_handle' => $handle, 'backed_up' => (bool) ($parsed['flags'] & self::FLAG_BS)];
    }

    private function verifyClientData(string $json, string $type, string $expectedChallenge): void
    {
        $data = json_decode($json, true);
        if (!is_array($data)) {
            throw new WebAuthnException('Unreadable client data');
        }
        if (($data['type'] ?? '') !== $type) {
            throw new WebAuthnException('Unexpected client data type');
        }
        if (!hash_equals(self::b64u($expectedChallenge), (string) ($data['challenge'] ?? ''))) {
            throw new WebAuthnException('Challenge mismatch (the request expired or was replayed)');
        }
        if (!in_array((string) ($data['origin'] ?? ''), $this->origins, true)) {
            throw new WebAuthnException('Passkey was created for a different site: ' . ($data['origin'] ?? '?'));
        }
        if (($data['crossOrigin'] ?? false) === true) {
            throw new WebAuthnException('Cross-origin requests are not allowed');
        }
    }

    /** @return array{flags: int, sign_count: int} */
    private function parseAuthData(string $authData): array
    {
        if (strlen($authData) < 37) {
            throw new WebAuthnException('Authenticator data is too short');
        }
        if (!hash_equals(hash('sha256', $this->rpId, true), substr($authData, 0, 32))) {
            throw new WebAuthnException('Relying party ID mismatch');
        }
        $flags = ord($authData[32]);
        if (!($flags & self::FLAG_UP)) {
            throw new WebAuthnException('User presence was not confirmed');
        }
        if (!($flags & self::FLAG_UV)) {
            throw new WebAuthnException('User verification (biometric or PIN) is required');
        }
        return ['flags' => $flags, 'sign_count' => unpack('N', substr($authData, 33, 4))[1]];
    }

    /**
     * COSE_Key → PEM public key.
     * @param array<int|string, mixed> $cose
     * @return array{string, int}
     */
    public static function coseToPem(array $cose): array
    {
        $kty = $cose[1] ?? null;
        $alg = $cose[3] ?? null;
        if ($kty === 2 && $alg === self::ALG_ES256) {
            $x = $cose[-2] ?? '';
            $y = $cose[-3] ?? '';
            if (($cose[-1] ?? null) !== 1 || !is_string($x) || !is_string($y) || strlen($x) !== 32 || strlen($y) !== 32) {
                throw new WebAuthnException('Invalid P-256 public key');
            }
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $x . $y;
        } elseif ($kty === 3 && $alg === self::ALG_RS256) {
            $n = $cose[-1] ?? '';
            $e = $cose[-2] ?? '';
            if (!is_string($n) || !is_string($e) || strlen($n) < 256) {
                throw new WebAuthnException('Invalid RSA public key (2048 bits minimum)');
            }
            $rsaKey = self::der(0x30, self::derInt($n) . self::derInt($e));
            $algId = self::der(0x30, self::der(0x06, hex2bin('2a864886f70d010101')) . "\x05\x00");
            $der = self::der(0x30, $algId . self::der(0x03, "\x00" . $rsaKey));
        } else {
            throw new WebAuthnException('Unsupported passkey algorithm (ES256 and RS256 are supported)');
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        if (openssl_pkey_get_public($pem) === false) {
            throw new WebAuthnException('Public key could not be loaded');
        }
        return [$pem, $alg];
    }

    private static function der(int $tag, string $content): string
    {
        $len = strlen($content);
        if ($len < 0x80) {
            $lenBytes = chr($len);
        } else {
            $bytes = ltrim(pack('N', $len), "\x00");
            $lenBytes = chr(0x80 | strlen($bytes)) . $bytes;
        }
        return chr($tag) . $lenBytes . $content;
    }

    private static function derInt(string $unsigned): string
    {
        $unsigned = ltrim($unsigned, "\x00");
        if ($unsigned === '' || (ord($unsigned[0]) & 0x80)) {
            $unsigned = "\x00" . $unsigned;
        }
        return self::der(0x02, $unsigned);
    }
}
