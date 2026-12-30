<?php
declare(strict_types=1);

namespace ManageHost\Nodes;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use PDO;

/**
 * Adding servers to the platform.
 *
 *   control:  mh node add --name=web2 --ipv4=… [--private-ip=…] [--customer=…]
 *             → creates the server, its database views/user, prints a join bundle
 *   node:     sudo installer/install.sh --join=<bundle>   (or: mh node join <bundle>)
 *             → writes the node config, generates the node key, prints its public key
 *   control:  mh node approve <id> --key=<public key>
 *             → the control plane starts sealing secrets to that key
 *
 * The public key is carried across by the administrator rather than written by
 * the node itself, so a compromised node can never swap the key that secrets
 * (certificates, .env files, deploy keys) are sealed to.
 */
final class NodeManager
{
    public function __construct(private readonly Database $db, private readonly ?PDO $admin = null)
    {
    }

    /**
     * Create the control plane's keys: the vault (secrets the panel seals for
     * the control worker) and this server's node key.
     * @return array{vault: string, node: string}
     */
    public function ensureLocalKeys(): array
    {
        $node = Sealer::ensureKeyFile(Sealer::nodeKeyPath());
        if (Config::get('node.role', 'control') !== 'control') {
            return ['vault' => '', 'node' => $node]; // nodes never hold the vault
        }
        $vault = Sealer::ensureKeyFile(Sealer::vaultKeyPath(), Sealer::vaultPublicPath());
        try {
            \ManageHost\Alerts\WebPush::ensureKeys(); // signs notifications to administrators' devices
        } catch (\Throwable $e) {
            fwrite(STDERR, "VAPID key: {$e->getMessage()}\n");
        }
        if (Config::get('node.role', 'control') === 'control') {
            $this->db->update('servers', ['public_key' => $node], 'id = ?', [(int) Config::get('node.server_id', 1)]);
        }
        return ['vault' => $vault, 'node' => $node];
    }

    /**
     * @param array{name: string, ipv4: string, ipv6?: ?string, private_ip?: ?string, user_id?: ?int, db_host?: ?string, hostname?: ?string} $spec
     * @return array{server_id: int, bundle: string}
     */
    public function add(array $spec): array
    {
        $admin = $this->admin ?? throw new \RuntimeException('Adding a node needs the MySQL administrator connection (run as root)');
        $name = strtolower(trim($spec['name']));
        if (!preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/', $name)) {
            throw new \InvalidArgumentException('Name: lowercase letters, digits and hyphens.');
        }
        if (!Validator::ipv4($spec['ipv4'])) {
            throw new \InvalidArgumentException('A public IPv4 address is required.');
        }
        $ipv6 = $spec['ipv6'] ?? null;
        if ($ipv6 !== null && $ipv6 !== '' && !Validator::ipv6($ipv6)) {
            throw new \InvalidArgumentException('Invalid IPv6 address.');
        }
        $private = $spec['private_ip'] ?? null;
        if ($private !== null && $private !== '' && !Validator::ipv4($private)) {
            throw new \InvalidArgumentException('Invalid private IPv4 address.');
        }
        $dbHost = (string) ($spec['db_host'] ?? Config::get('cluster.db_host', ''));
        if ($dbHost === '') {
            throw new \InvalidArgumentException('Set --db-host (the control server address nodes reach the database on, ideally a private IP) or cluster.db_host.');
        }

        $kind = self::kind((string) ($spec['kind'] ?? 'web'));
        $id = $this->db->insert('servers', [
            'name' => $name,
            'role' => 'node',
            'kind' => $kind,
            'user_id' => $spec['user_id'] ?? null,
            'hostname' => $spec['hostname'] ?? null,
            'public_ipv4' => $spec['ipv4'],
            'public_ipv6' => $ipv6 ?: null,
            'private_ip' => $private ?: null,
            'status' => 'pending',
            'created_at' => gmdate('Y-m-d H:i:s'),
        ] + ($kind !== 'web' ? [
            // Mail and the edges must not go down by surprise: security updates in the window, but no automatic reboots.
            'auto_reboot' => 0,
        ] : []));
        if ($kind === 'edge') {
            // The edge it is: same address, not already linked.
            $this->db->query('UPDATE edge_nodes SET server_id = ? WHERE ipv4 = ? AND server_id IS NULL AND status <> ? LIMIT 1', [$id, $spec['ipv4'], 'retired']);
        }

        $schema = (string) Config::get('db.name', 'managehost');
        $password = (new NodeAccess($admin, $schema))->apply($id, $private ?: $spec['ipv4'], null, (bool) Config::get('cluster.db_require_tls', true));
        return ['server_id' => $id, 'bundle' => $this->bundle($admin, $id, $name, $spec['ipv4'], $ipv6 ?: '', $dbHost, $password, $kind)];
    }

    /**
     * A server created at a cloud provider: give it database access now that
     * its addresses are known. The password is derived from the server's
     * single-use enrolment token, so the join bundle (served to the new
     * server by the panel) holds no secret: only the holder of the token can
     * compute it. @return string the join bundle
     */
    public function prepareEnrolment(int $serverId, string $ipv4, ?string $ipv6, ?string $private, string $token): string
    {
        $admin = $this->admin ?? throw new \RuntimeException('Enrolling a node needs the MySQL administrator connection');
        $server = $this->db->first("SELECT * FROM servers WHERE id = ? AND role = 'node'", [$serverId]) ?? throw new \InvalidArgumentException("No node #{$serverId}");
        if (!empty($server['isolated_at'])) {
            throw new \InvalidArgumentException("{$server['name']} is isolated: release it before enrolling it again");
        }
        if (!Validator::ipv4($ipv4) || ($ipv6 !== null && $ipv6 !== '' && !Validator::ipv6($ipv6)) || ($private !== null && $private !== '' && !Validator::ipv4($private))) {
            throw new \InvalidArgumentException('Invalid server addresses');
        }
        $dbHost = (string) Config::get('cluster.db_host', '');
        if ($dbHost === '') {
            throw new \InvalidArgumentException('Set cluster.db_host (the address nodes reach the control database on).');
        }
        $this->db->update('servers', ['public_ipv4' => $ipv4, 'public_ipv6' => $ipv6 ?: null, 'private_ip' => $private ?: null], 'id = ?', [$serverId]);
        $schema = (string) Config::get('db.name', 'managehost');
        $access = new NodeAccess($admin, $schema);
        $host = $private ?: $ipv4;
        $access->revoke($serverId); // a retry starts clean
        $access->apply($serverId, $host, self::enrolPassword($token), (bool) Config::get('cluster.db_require_tls', true));
        if (!$private) {
            // A server with more than one public address may reach the database from any of them.
            foreach (self::extraIps($server) as $ip) {
                $access->apply($serverId, $ip, self::enrolPassword($token), (bool) Config::get('cluster.db_require_tls', true));
            }
        }
        return $this->bundle($admin, $serverId, (string) $server['name'], $ipv4, $ipv6 ?: '', $dbHost, null, self::kind((string) ($server['kind'] ?? 'web')));
    }

    /** The node's database password, derived from its enrolment token (both sides compute it). */
    public static function enrolPassword(string $token): string
    {
        return substr(hash_hmac('sha256', 'managehost node database password', $token), 0, 32);
    }

    private function bundle(PDO $admin, int $id, string $name, string $ipv4, string $ipv6, string $dbHost, ?string $password, string $kind = 'web'): string
    {
        $schema = (string) Config::get('db.name', 'managehost');
        $bundle = [
            'v' => 1,
            'server_id' => $id,
            'name' => $name,
            'kind' => $kind,
            'panel_domain' => (string) Config::get('app.panel_domain', ''),
            'ipv4' => $ipv4,
            'ipv6' => $ipv6,
            'db' => [
                'host' => $dbHost,
                'port' => (int) Config::get('cluster.db_port', 3306),
                'name' => NodeAccess::schemaFor($schema, $id),
                'user' => NodeAccess::userFor($id),
                'password' => $password,
                'password_from_token' => $password === null,
                'ca' => $this->mysqlCa($admin),
                // Our own CA is serving, so the node can check the certificate and the name.
                'verify' => DbTls::servingOn($admin),
            ],
            // Site backups run on the server holding the site, so nodes need the backup settings (never Cloudflare).
            // Never the storage credentials: a node uploads and reads through the control server's broker
            // (BackupBroker), so nothing on it can delete a backup. Never the platform key either: a node
            // encrypts with the keys of the accounts it hosts (BackupKeys), which the control worker sends it sealed.
            'backups' => $password !== null && $kind === 'web' && (bool) Config::get('backups.enabled', false) ? array_diff_key((array) Config::get('backups'), ['encryption_key' => true, 's3' => true]) : null,
        ];
        return base64_encode(json_encode($bundle, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }

    /** web (sites), email (an API email server) or edge (a WILDYE edge server): agent only for the last two. */
    public static function kind(string $kind): string
    {
        return in_array($kind, ['email', 'edge'], true) ? $kind : 'web';
    }

    /** Record the public key a node printed when it joined, and bring it into service. */
    public function approve(int $serverId, string $publicKey): void
    {
        $raw = base64_decode($publicKey, true);
        if ($raw === false || strlen($raw) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
            throw new \InvalidArgumentException('That is not a node public key.');
        }
        $server = $this->db->first("SELECT * FROM servers WHERE id = ? AND role = 'node'", [$serverId]) ?? throw new \InvalidArgumentException("No node #{$serverId}");
        $this->db->update('servers', ['public_key' => $publicKey, 'status' => $server['status'] === 'retired' ? 'retired' : 'active'], 'id = ?', [$serverId]);
    }

    /** Regenerate every node's views after a migration (column lists are frozen at CREATE VIEW). */
    /** A server's further public addresses (servers.extra_ips), each one checked. @return list<string> */
    public static function extraIps(array $server): array
    {
        $ips = array_map('trim', explode(',', (string) ($server['extra_ips'] ?? '')));
        return array_values(array_filter($ips, static fn (string $ip) => Validator::ipv4($ip) || Validator::ipv6($ip)));
    }

    public function refreshAccess(): int
    {
        if ($this->admin === null) {
            return 0;
        }
        $access = new NodeAccess($this->admin, (string) Config::get('db.name', 'managehost'));
        $count = 0;
        foreach ($this->db->all("SELECT id, public_ipv4, private_ip, extra_ips FROM servers WHERE role = 'node' AND status <> 'retired'") as $server) {
            foreach ($server['private_ip'] ? [$server['private_ip']] : [$server['public_ipv4'], ...self::extraIps($server)] as $host) {
                $access->apply((int) $server['id'], (string) $host, null, (bool) Config::get('cluster.db_require_tls', true));
            }
            $count++;
        }
        return $count;
    }

    public function retire(int $serverId): void
    {
        if ((int) $this->db->scalar("SELECT COUNT(*) FROM site_placements WHERE server_id = ? AND status <> 'removing'", [$serverId]) > 0) {
            throw new \RuntimeException('Move or remove the sites on this server first.');
        }
        if ($this->admin !== null) {
            (new NodeAccess($this->admin, (string) Config::get('db.name', 'managehost')))->revoke($serverId);
        }
        $this->db->update('servers', ['status' => 'retired', 'public_key' => null], "id = ? AND role = 'node'", [$serverId]);
    }

    /**
     * Node side: turn a join bundle into this server's configuration.
     * @return array{config: string, server_id: int}
     */
    /** @param list<string> $phpVersions */
    public static function configFromBundle(string $bundleB64, string $caPath, string $nodeKeyPath, array $phpVersions = [], ?string $enrolToken = null): array
    {
        $bundle = json_decode((string) base64_decode(trim($bundleB64), true), true);
        if (!is_array($bundle) || ($bundle['v'] ?? null) !== 1 || !isset($bundle['server_id'], $bundle['db']['host'])) {
            throw new \InvalidArgumentException('That join bundle is not valid.');
        }
        if (!empty($bundle['db']['password_from_token'])) {
            if ($enrolToken === null || $enrolToken === '') {
                throw new \InvalidArgumentException('This join bundle needs the server\'s enrolment token (MH_ENROL_TOKEN).');
            }
            $bundle['db']['password'] = self::enrolPassword($enrolToken);
        }
        $config = [
            'app' => ['name' => 'ManageHost', 'panel_domain' => (string) $bundle['panel_domain'], 'timezone' => 'UTC', 'debug' => false],
            'node' => ['server_id' => (int) $bundle['server_id'], 'role' => 'node', 'name' => (string) $bundle['name'], 'kind' => self::kind((string) ($bundle['kind'] ?? 'web'))],
            'db' => [
                'host' => (string) $bundle['db']['host'],
                'port' => (int) $bundle['db']['port'],
                'socket' => null,
                'name' => (string) $bundle['db']['name'],
                'user' => (string) $bundle['db']['user'],
                'password' => (string) $bundle['db']['password'],
                'ssl_ca' => $bundle['db']['ca'] ? $caPath : null,
                'ssl_verify' => !empty($bundle['db']['verify']) && !empty($bundle['db']['ca']),
            ],
            'provisioner' => ['mysql_socket' => '/var/run/mysqld/mysqld.sock', 'mysql_user' => 'root', 'mysql_password' => ''],
            'server' => ['ipv4' => (string) $bundle['ipv4'], 'ipv6' => (string) $bundle['ipv6']],
            'paths' => ['node_key' => $nodeKeyPath],
        ];
        if ($phpVersions !== []) {
            $config['php'] = ['versions' => array_values($phpVersions), 'max_children' => 10];
        }
        if (is_array($bundle['backups'] ?? null)) {
            $config['backups'] = $bundle['backups'];
        }
        $php = "<?php\n// ManageHost node agent. Written by `mh node join`; holds no Cloudflare credentials.\nreturn " . var_export($config, true) . ";\n";
        return ['config' => $php, 'server_id' => (int) $bundle['server_id'], 'ca' => (string) ($bundle['db']['ca'] ?? '')];
    }

    private function mysqlCa(PDO $admin): string
    {
        $ca = (string) $admin->query('SELECT @@ssl_ca')->fetchColumn();
        if ($ca !== '' && $ca[0] !== '/') {
            $ca = rtrim((string) $admin->query('SELECT @@datadir')->fetchColumn(), '/') . '/' . $ca;
        }
        return $ca !== '' && is_readable($ca) ? (string) file_get_contents($ca) : '';
    }
}
