<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;

/**
 * Issues Cloudflare Origin CA certificates. The private key is generated on
 * this server and never leaves it; only the CSR is sent to Cloudflare.
 */
final class OriginCertificates
{
    public function __construct(private readonly Client $cf, private readonly System $system)
    {
    }

    /**
     * @param list<string> $hostnames
     * @return array{id: string, expires_on: string}
     */
    public function issue(string $domain, array $hostnames): array
    {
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

        $this->system->writeFile(Paths::privateKey($domain), $keyPem, 0600, 'root', 'root');
        $this->system->writeFile(Paths::certificate($domain), $cert['certificate'], 0644, 'root', 'root');
        return ['id' => $cert['id'], 'expires_on' => $cert['expires_on']];
    }

    public function exists(string $domain): bool
    {
        return is_file(Paths::certificate($domain)) && is_file(Paths::privateKey($domain));
    }

    public function revoke(?string $certificateId, string $domain): void
    {
        if ($certificateId) {
            try {
                $this->cf->revokeOriginCertificate($certificateId);
                $this->system->log("revoked Origin CA certificate {$certificateId}");
            } catch (\Throwable $e) {
                $this->system->log('could not revoke certificate (continuing): ' . $e->getMessage());
            }
        }
        $this->system->removeFile(Paths::certificate($domain));
        $this->system->removeFile(Paths::privateKey($domain));
    }
}
