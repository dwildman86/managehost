<?php
declare(strict_types=1);

namespace ManageHost\Nodes;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use PDO;

/**
 * The control database's TLS certificate, from a platform CA of our own, so
 * nodes verify who they are talking to (PCI requirement 4: certificate and
 * name, not just encryption).
 *
 * MySQL's self-made certificate names no host, so nodes could only encrypt.
 * Here the control server keeps a CA (/etc/managehost/db-tls, root only) and
 * issues MySQL a certificate naming every address nodes may use
 * (cluster.db_host, the server's IPs). MySQL loads it without a restart
 * (SET PERSIST, ALTER INSTANCE RELOAD TLS). Nodes are sent the CA and turn
 * verification on once a verified connection works (node.db_tls).
 *
 * The server certificate lasts five years and is renewed by `mh db-tls setup`
 * (run by every update) with 90 days to go, or when the addresses change. The
 * CA lasts twenty, so renewals need nothing on the nodes.
 */
final class DbTls
{
    private const CA_DAYS = 7300;
    private const CERT_DAYS = 1825;
    private const RENEW_DAYS = 90;

    public function __construct(private readonly System $system, private readonly ?PDO $admin = null)
    {
    }

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.db_tls', '/etc/managehost/db-tls'), '/');
    }

    /** Where MySQL reads the CA, certificate and key (mysql-readable copies). */
    public static function mysqlDir(): string
    {
        return rtrim((string) Config::get('paths.db_tls_mysql', '/etc/mysql/managehost-tls'), '/');
    }

    /** The platform CA, once created. */
    public static function caPem(): ?string
    {
        $pem = @file_get_contents(self::dir() . '/ca.pem');
        return is_string($pem) && str_contains($pem, 'BEGIN CERTIFICATE') ? $pem : null;
    }

    /** Is MySQL serving our certificate (so nodes can verify)? */
    public function serving(): bool
    {
        return $this->admin !== null && self::servingOn($this->admin);
    }

    public static function servingOn(PDO $admin): bool
    {
        return self::caPem() !== null && (string) $admin->query('SELECT @@ssl_ca')->fetchColumn() === self::mysqlDir() . '/ca.pem';
    }

    /** @return list<string> the names in the certificate: every address nodes may connect to */
    public static function sans(?Database $db = null): array
    {
        $names = ['127.0.0.1', 'localhost', (string) Config::get('cluster.db_host', ''), (string) Config::get('server.ipv4', ''), (string) Config::get('server.ipv6', '')];
        if ($db !== null) {
            $row = $db->first('SELECT public_ipv4, public_ipv6, private_ip FROM servers WHERE id = ?', [(int) Config::get('node.server_id', 1)]);
            if ($row) {
                array_push($names, (string) $row['public_ipv4'], (string) $row['public_ipv6'], (string) $row['private_ip']);
            }
        }
        foreach ((array) Config::get('cluster.db_tls_names', []) as $extra) {
            $names[] = (string) $extra;
        }
        $out = [];
        foreach ($names as $n) {
            $n = self::normal($n);
            if ($n !== '' && (Validator::ipv4($n) || Validator::ipv6($n) || $n === 'localhost' || Validator::domain($n) !== null)) {
                $out[$n] = true;
            }
        }
        return array_keys($out);
    }

    /** One spelling per address, so names compare (OpenSSL writes IPv6 in full). */
    private static function normal(string $name): string
    {
        $name = strtolower(trim($name));
        $bin = str_contains($name, ':') ? @inet_pton($name) : false;
        return $bin !== false ? (string) inet_ntop($bin) : $name;
    }

    /** The subjectAltName line for a set of names. @param list<string> $names */
    public static function sanLine(array $names): string
    {
        return implode(',', array_map(static fn ($n) => (Validator::ipv4($n) || Validator::ipv6($n) ? 'IP:' : 'DNS:') . $n, $names));
    }

    /**
     * Create the CA if needed, (re)issue MySQL's certificate when it is missing,
     * expiring, or doesn't name every address, and have MySQL serve it.
     * @param list<string> $names
     * @return array{ca_created: bool, issued: bool, names: list<string>, expires: string}
     */
    public function ensure(array $names, bool $force = false): array
    {
        $admin = $this->admin ?? throw new ProvisioningException('The database certificate is set up on the control server (needs the MySQL administrator connection).');
        $dir = self::dir();
        $this->system->ensureDir($dir, 0700, 'root', 'root');
        $caCreated = false;
        if (self::caPem() === null || !is_file("{$dir}/ca.key")) {
            $this->openssl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', "{$dir}/ca.key", '-out', "{$dir}/ca.pem",
                '-days', (string) self::CA_DAYS, '-subj', '/O=ManageHost/CN=ManageHost database CA ' . gmdate('Y-m-d'),
                '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
            chmod("{$dir}/ca.key", 0600);
            $caCreated = true;
        }

        $current = $this->certificate("{$dir}/server-cert.pem");
        $issue = $force || $caCreated || $current === null
            || $current['expires'] < time() + self::RENEW_DAYS * 86400
            || array_diff($names, $current['names']) !== []
            || !$this->signedByCa("{$dir}/server-cert.pem");
        if ($issue) {
            $ext = "{$dir}/server.ext";
            file_put_contents($ext, "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=" . self::sanLine($names) . "\n");
            $this->openssl(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', "{$dir}/server-key.pem", '-out', "{$dir}/server.csr", '-subj', '/O=ManageHost/CN=' . ($names[2] ?? $names[0])]);
            $this->openssl(['x509', '-req', '-in', "{$dir}/server.csr", '-CA', "{$dir}/ca.pem", '-CAkey', "{$dir}/ca.key", '-CAcreateserial',
                '-out', "{$dir}/server-cert.pem", '-days', (string) self::CERT_DAYS, '-extfile', $ext]);
            chmod("{$dir}/server-key.pem", 0600);
            @unlink("{$dir}/server.csr");
            $current = $this->certificate("{$dir}/server-cert.pem") ?? throw new ProvisioningException('Could not read the new database certificate');
        }

        // MySQL's copies, then load them without a restart (and keep them across restarts).
        $mysql = self::mysqlDir();
        $changed = $issue || !$this->serving();
        if ($changed) {
            $this->system->ensureDir($mysql, 0750, 'root', 'mysql');
            foreach (['ca.pem' => 0644, 'server-cert.pem' => 0644, 'server-key.pem' => 0640] as $file => $mode) {
                $this->system->writeFile("{$mysql}/{$file}", (string) file_get_contents("{$dir}/{$file}"), $mode, 'root', 'mysql');
            }
            // Load first and persist only once MySQL accepted the files, so a
            // bad file can never stop MySQL from starting after a reboot.
            $vars = ['ssl_ca' => 'ca.pem', 'ssl_cert' => 'server-cert.pem', 'ssl_key' => 'server-key.pem'];
            $previous = $admin->query('SELECT @@ssl_ca, @@ssl_cert, @@ssl_key')->fetch(PDO::FETCH_NUM);
            foreach ($vars as $var => $file) {
                $admin->exec("SET GLOBAL {$var} = " . $admin->quote("{$mysql}/{$file}"));
            }
            try {
                $admin->exec('ALTER INSTANCE RELOAD TLS');
            } catch (\PDOException $e) {
                foreach (array_keys($vars) as $i => $var) {
                    $admin->exec("SET GLOBAL {$var} = " . $admin->quote((string) $previous[$i]));
                }
                throw new ProvisioningException('MySQL would not load the new certificate (it keeps the old one): ' . $e->getMessage());
            }
            foreach ($vars as $var => $file) {
                $admin->exec("SET PERSIST {$var} = " . $admin->quote("{$mysql}/{$file}"));
            }
            $this->system->log('the database now serves a certificate from the platform CA for ' . implode(', ', $names));
        }
        return ['ca_created' => $caCreated, 'issued' => $issue, 'names' => $current['names'], 'expires' => gmdate('Y-m-d', $current['expires'])];
    }

    /** @return array{names: list<string>, expires: int}|null */
    public function certificate(string $path): ?array
    {
        $pem = @file_get_contents($path);
        $cert = is_string($pem) ? @openssl_x509_parse($pem) : false;
        if (!is_array($cert)) {
            return null;
        }
        $names = [];
        foreach (explode(',', (string) ($cert['extensions']['subjectAltName'] ?? '')) as $part) {
            $part = trim($part);
            if (preg_match('/^(DNS|IP Address):(.+)$/i', $part, $m)) {
                $names[] = self::normal($m[2]);
            }
        }
        return ['names' => $names, 'expires' => (int) $cert['validTo_time_t']];
    }

    private function signedByCa(string $cert): bool
    {
        [$code] = $this->system->run(['openssl', 'verify', '-CAfile', self::dir() . '/ca.pem', $cert], false);
        return $code === 0;
    }

    /** @param list<string> $args */
    private function openssl(array $args): void
    {
        $old = umask(0077);
        try {
            $this->system->run(['openssl', ...$args]);
        } finally {
            umask($old);
        }
    }

    /**
     * Node: trust the platform CA and verify the control database from now
     * on, but only if a verified connection works first. Rewrites this
     * server's config (a copy of the old one is kept).
     */
    public static function enableOnNode(System $system, string $caPem, string $configPath): string
    {
        if (!str_contains($caPem, 'BEGIN CERTIFICATE') || @openssl_x509_parse($caPem) === false) {
            throw new ProvisioningException('That is not a CA certificate');
        }
        $config = require $configPath;
        if (!is_array($config) || !isset($config['db']['host'])) {
            throw new ProvisioningException("{$configPath} is not a node configuration");
        }
        $db = $config['db'];
        $caPath = (string) ($db['ssl_ca'] ?? '') ?: dirname($configPath) . '/control-ca.pem';
        $staged = "{$caPath}.new";
        $system->writeFile($staged, $caPem, 0644, 'root', 'root');
        try {
            // The test: a fresh connection that checks the certificate and the name.
            $probe = Database::connect((string) $db['host'], (int) ($db['port'] ?? 3306), (string) $db['name'], (string) $db['user'], (string) $db['password'], null, ['ssl_ca' => $staged, 'ssl_verify' => true]);
            $probe->scalar('SELECT 1');
        } catch (\Throwable $e) {
            @unlink($staged);
            throw new ProvisioningException("A verified connection to {$db['host']} failed, so nothing was changed: " . $e->getMessage());
        }
        rename($staged, $caPath);
        if (!empty($db['ssl_verify']) && ($db['ssl_ca'] ?? '') === $caPath) {
            return 'already verifying; CA refreshed';
        }
        copy($configPath, $configPath . '.before-db-tls');
        chmod($configPath . '.before-db-tls', 0600);
        $config['db']['ssl_ca'] = $caPath;
        $config['db']['ssl_verify'] = true;
        $php = "<?php\n// ManageHost node agent. Written by `mh node join`; holds no Cloudflare credentials.\n// Database certificate verification turned on " . gmdate('Y-m-d') . " (node.db_tls).\nreturn " . var_export($config, true) . ";\n";
        $tmp = "{$configPath}.tmp";
        file_put_contents($tmp, $php);
        chmod($tmp, fileperms($configPath) & 0777);
        @chown($tmp, (int) fileowner($configPath));
        @chgrp($tmp, (int) filegroup($configPath));
        rename($tmp, $configPath);
        Config::set(Config::merge(Config::all(), ['db' => ['ssl_ca' => $caPath, 'ssl_verify' => true]]));
        return 'now verifying the control database certificate';
    }
}
