<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;

/**
 * Cloudflare Origin CA certificates. The private key is generated on the
 * control plane and only the CSR goes to Cloudflare. For sites on other nodes,
 * the key and certificate travel sealed to each node's public key.
 */
final class OriginCertificates
{
    public function __construct(private readonly ?Client $cf, private readonly System $system)
    {
    }

    /**
     * Generate a key, have Cloudflare sign it, and return everything (nothing written).
     * @param list<string> $hostnames
     * @return array{id: string, expires_on: string, certificate: string, private_key: string}
     */
    public function issueMaterial(array $hostnames): array
    {
        if ($this->cf === null) {
            throw new ProvisioningException('Issuing certificates needs the Cloudflare API (control plane only)');
        }
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false) {
            throw new ProvisioningException('Could not generate a private key: ' . openssl_error_string());
        }
        $csr = openssl_csr_new(['commonName' => $hostnames[0]], $key, ['digest_alg' => 'sha256']);
        if ($csr === false || !openssl_csr_export($csr, $csrPem) || !openssl_pkey_export($key, $keyPem)) {
            throw new ProvisioningException('Could not create a certificate signing request: ' . openssl_error_string());
        }
        $this->system->log('requesting Origin CA certificate for ' . implode(', ', $hostnames));
        $cert = $this->cf->createOriginCertificate($csrPem, $hostnames);
        return ['id' => $cert['id'], 'expires_on' => $cert['expires_on'], 'certificate' => $cert['certificate'], 'private_key' => $keyPem];
    }

    /**
     * Issue and write locally (used for the panel's own certificate).
     * @param list<string> $hostnames
     * @return array{id: string, expires_on: string}
     */
    public function issue(string $domain, array $hostnames): array
    {
        $m = $this->issueMaterial($hostnames);
        self::write($this->system, $domain, $m['certificate'], $m['private_key']);
        return ['id' => $m['id'], 'expires_on' => $m['expires_on']];
    }

    public static function write(System $system, string $domain, string $certificatePem, string $keyPem): void
    {
        if (!str_contains($certificatePem, 'BEGIN CERTIFICATE') || !str_contains($keyPem, 'PRIVATE KEY')) {
            throw new ProvisioningException('Refusing to install malformed certificate material');
        }
        $system->ensureDir(Paths::sslDir(), 0700, 'root', 'root');
        $system->writeFile(Paths::privateKey($domain), $keyPem, 0600, 'root', 'root');
        $system->writeFile(Paths::certificate($domain), $certificatePem, 0644, 'root', 'root');
    }

    public function exists(string $domain): bool
    {
        return is_file(Paths::certificate($domain)) && is_file(Paths::privateKey($domain));
    }

    /** Revoke at Cloudflare (control plane). Failures are logged, not fatal. */
    public function revokeId(?string $certificateId): void
    {
        if (!$certificateId || $this->cf === null) {
            return;
        }
        try {
            $this->cf->revokeOriginCertificate($certificateId);
            $this->system->log("revoked Origin CA certificate {$certificateId}");
        } catch (\Throwable $e) {
            $this->system->log('could not revoke certificate (continuing): ' . $e->getMessage());
        }
    }

    public static function removeFiles(System $system, string $domain): void
    {
        $system->removeFile(Paths::certificate($domain));
        $system->removeFile(Paths::privateKey($domain));
    }
}
