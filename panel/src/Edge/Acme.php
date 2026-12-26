<?php
declare(strict_types=1);

namespace ManageHost\Edge;

/**
 * A small ACME (RFC 8555) client for Let's Encrypt, using DNS-01 only: the
 * control server proves it controls a name by publishing a TXT record in the
 * site's DNS zone, so it works however many servers the site is on, before
 * DNS points anywhere, and for wildcard names. The caller publishes and
 * removes the records (Cloudflare's API).
 */
final class Acme
{
    public const LETS_ENCRYPT = 'https://acme-v02.api.letsencrypt.org/directory';
    public const LETS_ENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';

    /** @var array<string, string>|null */
    private ?array $dir = null;
    private ?string $nonce = null;
    private ?string $kid = null;
    private \OpenSSLAsymmetricKey $key;
    /** @var \Closure(int): void */
    private \Closure $sleep;
    /** @var \Closure(string): void */
    private \Closure $log;

    public function __construct(
        private readonly string $directoryUrl,
        string $accountKeyPem,
        private readonly string $email = '',
        private readonly ?string $caFile = null,
        ?callable $sleep = null,
        ?callable $log = null,
        private readonly int $propagationSeconds = 10,
    ) {
        $key = openssl_pkey_get_private($accountKeyPem);
        if ($key === false) {
            throw new AcmeException('The ACME account key is not a valid private key');
        }
        $this->key = $key;
        $this->sleep = \Closure::fromCallable($sleep ?? static fn (int $s) => sleep($s));
        $this->log = \Closure::fromCallable($log ?? static fn (string $l) => null);
    }

    public static function newAccountKey(): string
    {
        $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($k === false || !openssl_pkey_export($k, $pem)) {
            throw new AcmeException('Could not make an account key: ' . openssl_error_string());
        }
        return $pem;
    }

    /**
     * Get a certificate for $names (the first is the subject; "*.example.com"
     * allowed). $publish(name, value) must create a TXT record, $remove(name,
     * value) delete it; both are called for every name.
     * @param list<string> $names
     * @param callable(string, string): void $publish
     * @param callable(string, string): void $remove
     * @return array{certificate: string, private_key: string, expires_on: string}
     */
    public function issue(array $names, callable $publish, callable $remove): array
    {
        $names = array_values(array_unique(array_map('strtolower', $names)));
        $this->account();
        [$order, $orderUrl] = $this->post($this->directory()['newOrder'], [
            'identifiers' => array_map(static fn (string $n) => ['type' => 'dns', 'value' => $n], $names),
        ]);
        $published = [];
        $pending = [];
        try {
            foreach ((array) $order['authorizations'] as $authzUrl) {
                [$authz] = $this->post((string) $authzUrl, null);
                if (($authz['status'] ?? '') === 'valid') {
                    continue; // proved recently for this account
                }
                $challenge = null;
                foreach ((array) ($authz['challenges'] ?? []) as $c) {
                    if (($c['type'] ?? '') === 'dns-01') {
                        $challenge = $c;
                    }
                }
                if ($challenge === null) {
                    throw new AcmeException('Let\'s Encrypt offered no DNS check for ' . ($authz['identifier']['value'] ?? '?'));
                }
                $record = '_acme-challenge.' . $authz['identifier']['value'];
                $value = self::b64u(hash('sha256', $challenge['token'] . '.' . $this->thumbprint(), true));
                $publish($record, $value);
                $published[] = [$record, $value];
                $pending[] = [(string) $authzUrl, (string) $challenge['url'], (string) $authz['identifier']['value']];
            }
            if ($pending !== []) {
                ($this->log)('published ' . count($pending) . ' DNS check record(s); waiting for them to be served');
                ($this->sleep)($this->propagationSeconds);
            }
            foreach ($pending as [$authzUrl, $challengeUrl]) {
                $this->post($challengeUrl, new \stdClass());
            }
            foreach ($pending as [$authzUrl, , $name]) {
                $this->await($authzUrl, "the DNS check for {$name}");
            }
        } finally {
            foreach ($published as [$record, $value]) {
                try {
                    $remove($record, $value);
                } catch (\Throwable $e) {
                    ($this->log)("could not remove the DNS check record {$record} (continuing): {$e->getMessage()}");
                }
            }
        }

        $certKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($certKey === false || !openssl_pkey_export($certKey, $keyPem)) {
            throw new AcmeException('Could not make the certificate\'s key');
        }
        [$order] = $this->post((string) $order['finalize'], ['csr' => self::b64u(self::csr($names, $certKey))]);
        $order = $this->await($orderUrl, 'the certificate', $order);
        [$chain] = $this->post((string) $order['certificate'], null, raw: true);
        if (!is_string($chain) || !str_contains($chain, 'BEGIN CERTIFICATE')) {
            throw new AcmeException('Let\'s Encrypt sent no certificate');
        }
        $info = openssl_x509_parse($chain);
        return [
            'certificate' => trim($chain) . "\n",
            'private_key' => $keyPem,
            'expires_on' => $info !== false ? gmdate('Y-m-d\TH:i:s\Z', (int) $info['validTo_time_t']) : '',
        ];
    }

    /** Poll an authorization or order until it's valid. @param array<string, mixed>|null $body what we already have @return array<string, mixed> */
    private function await(string $url, string $what, ?array $body = null): array
    {
        for ($i = 0; $i < 40; $i++) {
            if ($body === null) {
                [$body] = $this->post($url, null);
            }
            $status = (string) ($body['status'] ?? '');
            if ($status === 'valid') {
                return $body;
            }
            if ($status === 'invalid') {
                $detail = (string) ($body['error']['detail'] ?? '');
                foreach ((array) ($body['challenges'] ?? []) as $c) {
                    $detail = (string) ($c['error']['detail'] ?? $detail);
                }
                throw new AcmeException("Let's Encrypt refused {$what}" . ($detail !== '' ? ": {$detail}" : ''));
            }
            ($this->sleep)(min(5, 1 + intdiv($i, 3)));
            $body = null;
        }
        throw new AcmeException("Timed out waiting for {$what}");
    }

    private function account(): void
    {
        if ($this->kid !== null) {
            return;
        }
        $payload = ['termsOfServiceAgreed' => true];
        if ($this->email !== '') {
            $payload['contact'] = ['mailto:' . $this->email];
        }
        [, $location] = $this->post($this->directory()['newAccount'], $payload, jwk: true);
        if ($location === '') {
            throw new AcmeException('Let\'s Encrypt gave no account address');
        }
        $this->kid = $location;
    }

    /** @return array<string, string> */
    private function directory(): array
    {
        if ($this->dir === null) {
            [$status, , $body] = $this->http('GET', $this->directoryUrl);
            $dir = json_decode($body, true);
            if ($status !== 200 || !is_array($dir) || !isset($dir['newNonce'], $dir['newAccount'], $dir['newOrder'])) {
                throw new AcmeException("Could not read the ACME directory at {$this->directoryUrl} ({$status})");
            }
            $this->dir = $dir;
        }
        return $this->dir;
    }

    private function nonce(): string
    {
        if ($this->nonce === null) {
            [, $headers] = $this->http('HEAD', $this->directory()['newNonce']);
            $this->nonce = $headers['replay-nonce'] ?? throw new AcmeException('Let\'s Encrypt gave no nonce');
        }
        $n = $this->nonce;
        $this->nonce = null;
        return $n;
    }

    /**
     * A signed POST ($payload null: POST-as-GET). Retries once on a bad nonce.
     * @param array<string, mixed>|\stdClass|null $payload
     * @return array{0: mixed, 1: string} the decoded body (raw text with $raw) and the Location header
     */
    private function post(string $url, array|\stdClass|null $payload, bool $jwk = false, bool $raw = false): array
    {
        for ($attempt = 0; ; $attempt++) {
            $protected = ['alg' => 'ES256', 'nonce' => $this->nonce(), 'url' => $url];
            if ($jwk || $this->kid === null) {
                $protected['jwk'] = $this->jwk();
            } else {
                $protected['kid'] = $this->kid;
            }
            $p64 = self::b64u(json_encode($protected, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
            $b64 = $payload === null ? '' : self::b64u(json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
            if (!openssl_sign("{$p64}.{$b64}", $der, $this->key, OPENSSL_ALGO_SHA256)) {
                throw new AcmeException('Could not sign the ACME request');
            }
            $jws = json_encode(['protected' => $p64, 'payload' => $b64, 'signature' => self::b64u(self::derToRaw($der))], JSON_THROW_ON_ERROR);
            [$status, $headers, $body] = $this->http('POST', $url, $jws);
            if (isset($headers['replay-nonce'])) {
                $this->nonce = $headers['replay-nonce'];
            }
            $decoded = json_decode($body, true);
            if ($status >= 400) {
                if (($decoded['type'] ?? '') === 'urn:ietf:params:acme:error:badNonce' && $attempt < 3) {
                    continue;
                }
                throw new AcmeException('Let\'s Encrypt: ' . (string) ($decoded['detail'] ?? "error {$status}"));
            }
            return [$raw ? $body : $decoded, (string) ($headers['location'] ?? '')];
        }
    }

    /** @return array{0: int, 1: array<string, string>, 2: string} */
    private function http(string $method, string $url, ?string $body = null): array
    {
        if (!str_starts_with($url, 'https://')) {
            throw new AcmeException('ACME addresses must be https');
        }
        $headers = [];
        $ch = curl_init($url);
        $opts = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_NOBODY => $method === 'HEAD',
            CURLOPT_USERAGENT => 'ManageHost-ACME/1',
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$headers): int {
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $headers[strtolower(trim($k))] = trim($v);
                }
                return strlen($line);
            },
        ];
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $body;
            $opts[CURLOPT_HTTPHEADER] = ['Content-Type: application/jose+json'];
        }
        if ($this->caFile !== null) {
            $opts[CURLOPT_CAINFO] = $this->caFile;
        }
        curl_setopt_array($ch, $opts);
        $out = curl_exec($ch);
        if ($out === false) {
            $err = curl_error($ch);
            throw new AcmeException("Could not reach Let's Encrypt: {$err}");
        }
        return [(int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), $headers, (string) $out];
    }

    /** @return array{crv: string, kty: string, x: string, y: string} */
    private function jwk(): array
    {
        $ec = openssl_pkey_get_details($this->key)['ec'];
        return [
            'crv' => 'P-256',
            'kty' => 'EC',
            'x' => self::b64u(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)),
            'y' => self::b64u(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT)),
        ];
    }

    public function thumbprint(): string
    {
        // RFC 7638: the required members, in lexicographic order, no spaces.
        return self::b64u(hash('sha256', json_encode($this->jwk(), JSON_UNESCAPED_SLASHES), true));
    }

    /** A certificate request for $names, DER. @param list<string> $names */
    public static function csr(array $names, \OpenSSLAsymmetricKey $key): string
    {
        $cnf = tempnam(sys_get_temp_dir(), 'mh-csr');
        file_put_contents($cnf, "[req]\ndistinguished_name = dn\nreq_extensions = v3_req\nprompt = no\n[dn]\nCN = {$names[0]}\n[v3_req]\nsubjectAltName = "
            . implode(',', array_map(static fn ($n) => "DNS:{$n}", $names)) . "\n");
        try {
            $csr = openssl_csr_new(['commonName' => $names[0]], $key, ['config' => $cnf, 'req_extensions' => 'v3_req', 'digest_alg' => 'sha256']);
            if ($csr === false || !openssl_csr_export($csr, $pem)) {
                throw new AcmeException('Could not make the certificate request: ' . openssl_error_string());
            }
        } finally {
            @unlink($cnf);
        }
        return (string) base64_decode(preg_replace('/-----[^-]+-----|\s+/', '', $pem));
    }

    /** ECDSA signature from DER (SEQUENCE of two INTEGERs) to the raw r||s JWS wants. */
    public static function derToRaw(string $der): string
    {
        $pos = 2;
        if (ord($der[1]) & 0x80) {
            $pos += ord($der[1]) & 0x7f;
        }
        $out = '';
        for ($i = 0; $i < 2; $i++) {
            $len = ord($der[$pos + 1]);
            $int = substr($der, $pos + 2, $len);
            $out .= str_pad(ltrim($int, "\0"), 32, "\0", STR_PAD_LEFT);
            $pos += 2 + $len;
        }
        return $out;
    }

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }
}
