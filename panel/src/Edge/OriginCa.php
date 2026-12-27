<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;

/**
 * The platform's own certificate authority for the link between the WILDYE
 * edge and a site's servers, used when the customer keeps their own DNS.
 *
 * Visitors never see these certificates: the edge gets its own from Let's
 * Encrypt (HTTP check, which works through the customer's records). Only the
 * edges trust this CA, and only for sites the panel tells them to, so nothing
 * has to be written to the customer's DNS for the site's servers to be
 * verified.
 */
final class OriginCa
{
    private const DAYS = 365;

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.origin_ca', '/etc/managehost/origin-ca'), '/');
    }

    /** The CA certificate (PEM), made the first time it's needed. */
    public static function certificate(): string
    {
        self::ensure();
        return (string) file_get_contents(self::dir() . '/ca.pem');
    }

    /** Whether the CA exists yet (the panel's pages can't make it). */
    public static function exists(): bool
    {
        return is_file(self::dir() . '/ca.pem');
    }

    /** The CA certificate if it exists, without making it. */
    public static function certificateIfExists(): ?string
    {
        return self::exists() ? (string) file_get_contents(self::dir() . '/ca.pem') : null;
    }

    /**
     * A certificate for the site's servers.
     * @param list<string> $hostnames
     * @return array{id: string, expires_on: string, certificate: string, private_key: string}
     */
    public static function issueMaterial(array $hostnames): array
    {
        self::ensure();
        $caCert = (string) file_get_contents(self::dir() . '/ca.pem');
        $caKey = openssl_pkey_get_private((string) file_get_contents(self::dir() . '/ca.key'));
        if ($caKey === false) {
            throw new \RuntimeException('The origin CA key can\'t be read');
        }
        $key = self::newKey();
        $san = implode(',', array_map(static fn (string $h) => 'DNS:' . $h, $hostnames));
        $conf = self::conf("[leaf]\nsubjectAltName = {$san}\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\n");
        try {
            $csr = openssl_csr_new(['commonName' => $hostnames[0]], $key, ['config' => $conf, 'digest_alg' => 'sha256']);
            $cert = $csr !== false && $csr !== true ? openssl_csr_sign($csr, $caCert, $caKey, self::DAYS, ['config' => $conf, 'x509_extensions' => 'leaf', 'digest_alg' => 'sha256'], random_int(1, PHP_INT_MAX)) : false;
        } finally {
            @unlink($conf);
        }
        if ($cert === false || !openssl_x509_export($cert, $pem) || !openssl_pkey_export($key, $keyPem)) {
            throw new \RuntimeException('Could not issue the origin certificate: ' . (string) openssl_error_string());
        }
        $info = openssl_x509_parse($pem);
        return ['id' => '', 'expires_on' => gmdate('Y-m-d\TH:i:s\Z', (int) ($info['validTo_time_t'] ?? time() + self::DAYS * 86400)), 'certificate' => $pem, 'private_key' => $keyPem];
    }

    private static function ensure(): void
    {
        $dir = self::dir();
        if (is_file("{$dir}/ca.pem") && is_file("{$dir}/ca.key")) {
            return;
        }
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new \RuntimeException("Can't create {$dir} for the origin CA");
        }
        $key = self::newKey();
        $conf = self::conf("[ca]\nbasicConstraints = critical,CA:TRUE,pathlen:0\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n");
        try {
            $csr = openssl_csr_new(['commonName' => 'ManageHost origin CA', 'organizationName' => 'ManageHost'], $key, ['config' => $conf, 'digest_alg' => 'sha256']);
            $cert = $csr !== false && $csr !== true ? openssl_csr_sign($csr, null, $key, 3650, ['config' => $conf, 'x509_extensions' => 'ca', 'digest_alg' => 'sha256'], random_int(1, PHP_INT_MAX)) : false;
        } finally {
            @unlink($conf);
        }
        if ($cert === false || !openssl_x509_export($cert, $pem) || !openssl_pkey_export($key, $keyPem)) {
            throw new \RuntimeException('Could not create the origin CA: ' . (string) openssl_error_string());
        }
        $old = umask(0077);
        try {
            file_put_contents("{$dir}/ca.key", $keyPem, LOCK_EX);
            file_put_contents("{$dir}/ca.pem", $pem, LOCK_EX);
            @chmod("{$dir}/ca.pem", 0644);
            @chmod($dir, 0755);
        } finally {
            umask($old);
        }
    }

    private static function newKey(): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false) {
            throw new \RuntimeException('Could not make a key: ' . (string) openssl_error_string());
        }
        return $key;
    }

    /** A throwaway OpenSSL config with the extension section given. */
    private static function conf(string $section): string
    {
        $file = tempnam(sys_get_temp_dir(), 'mh-oca');
        file_put_contents($file, "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\n{$section}");
        return $file;
    }
}
