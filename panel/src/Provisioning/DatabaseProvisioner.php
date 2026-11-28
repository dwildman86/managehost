<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use PDO;

/**
 * Creates customer databases and users on Percona Server. Connects as the
 * MySQL root account over the local socket (auth_socket), which works only
 * because the worker itself runs as the Linux root user.
 */
final class DatabaseProvisioner
{
    /** Hosts each customer user is created for: socket and TCP loopback clients. */
    private const HOSTS = ['localhost', '127.0.0.1'];

    public function __construct(
        private readonly Database $panel,
        private readonly PDO $mysql,
        private readonly System $system,
    ) {
    }

    public function create(int $databaseId, string $password): void
    {
        $row = $this->load($databaseId);
        $this->assertPassword($password);
        try {
            $db = $row['name'];
            $this->mysql->exec("CREATE DATABASE IF NOT EXISTS `{$db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci");
            foreach (self::HOSTS as $host) {
                $account = $this->account($row['db_user'], $host);
                $quoted = $this->mysql->quote($password);
                $this->mysql->exec("CREATE USER IF NOT EXISTS {$account} IDENTIFIED BY {$quoted}");
                $this->mysql->exec("ALTER USER {$account} IDENTIFIED BY {$quoted}");
                $this->mysql->exec("GRANT ALL PRIVILEGES ON `{$db}`.* TO {$account}");
            }
            $this->panel->update('databases', ['status' => 'active'], 'id = ?', [$databaseId]);
            $this->system->log("database {$db} and user {$row['db_user']} are ready");
        } catch (\Throwable $e) {
            $this->panel->update('databases', ['status' => 'error'], 'id = ?', [$databaseId]);
            throw $e;
        }
    }

    public function changePassword(int $databaseId, string $password): void
    {
        $row = $this->load($databaseId);
        $this->assertPassword($password);
        foreach ($this->hostsOf($row['db_user']) as $host) {
            $this->mysql->exec('ALTER USER ' . $this->account($row['db_user'], $host) . ' IDENTIFIED BY ' . $this->mysql->quote($password));
        }
        $this->system->log("password changed for {$row['db_user']}");
    }

    public function delete(int $databaseId): void
    {
        $row = $this->load($databaseId);
        $this->mysql->exec("DROP DATABASE IF EXISTS `{$row['name']}`");
        foreach (array_unique([...self::HOSTS, ...$this->hostsOf($row['db_user'])]) as $host) {
            $this->mysql->exec('DROP USER IF EXISTS ' . $this->account($row['db_user'], $host));
        }
        $this->panel->query('DELETE FROM `databases` WHERE id = ?', [$databaseId]);
        $this->system->log("database {$row['name']} dropped");
    }

    /**
     * Multi-server sites: let the app servers reach this database over the
     * private network. Accounts for the given addresses are created with the
     * existing password hash (the password itself is never needed), accounts
     * for addresses no longer serving the site are dropped, and the firewall
     * opens MySQL to exactly those addresses.
     * @param list<string> $hosts
     */
    public function allowHosts(int $databaseId, array $hosts): void
    {
        $row = $this->load($databaseId);
        $hosts = array_values(array_unique(array_filter($hosts, static fn ($h) => filter_var($h, FILTER_VALIDATE_IP) !== false)));
        $user = $row['db_user'];
        $auth = $this->mysql->prepare("SELECT plugin, authentication_string FROM mysql.user WHERE user = ? AND host = 'localhost'");
        $auth->execute([$user]);
        $source = $auth->fetch(PDO::FETCH_ASSOC);
        if (!$source) {
            throw new ProvisioningException("Database user {$user} does not exist yet");
        }
        foreach ($this->hostsOf($user) as $host) {
            if (!in_array($host, self::HOSTS, true) && !in_array($host, $hosts, true)) {
                $this->mysql->exec('DROP USER IF EXISTS ' . $this->account($user, $host));
                $this->system->log("removed access for {$user} from {$host}");
            }
        }
        foreach ($hosts as $host) {
            $account = $this->account($user, $host);
            if (!in_array($host, $this->hostsOf($user), true)) {
                $this->mysql->exec("CREATE USER {$account} IDENTIFIED WITH " . $this->mysql->quote((string) $source['plugin']) . ' AS ' . $this->mysql->quote((string) $source['authentication_string']));
            }
            $this->mysql->exec("GRANT ALL PRIVILEGES ON `{$row['name']}`.* TO {$account}");
            if (is_executable('/usr/sbin/ufw')) {
                $this->system->run(['/usr/sbin/ufw', 'allow', 'proto', 'tcp', 'from', $host, 'to', 'any', 'port', '3306', 'comment', 'managehost app server'], false);
            }
        }
        $this->system->log("{$user} reachable from " . ($hosts ? implode(', ', $hosts) : 'this server only'));
    }

    /** @return list<string> */
    private function hostsOf(string $user): array
    {
        $stmt = $this->mysql->prepare('SELECT host FROM mysql.user WHERE user = ?');
        $stmt->execute([$user]);
        return array_map('strval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    }

    /** @return array<string, mixed> */
    private function load(int $databaseId): array
    {
        $row = $this->panel->first('SELECT * FROM `databases` WHERE id = ?', [$databaseId]);
        if ($row === null) {
            throw new ProvisioningException("Database {$databaseId} no longer exists");
        }
        if (!Validator::dbIdentifier($row['name']) || !Validator::dbIdentifier($row['db_user'])) {
            throw new ProvisioningException("Database {$databaseId} has an invalid stored name; refusing to provision");
        }
        return $row;
    }

    private function account(string $user, string $host): string
    {
        return "'{$user}'@'{$host}'";
    }

    private function assertPassword(string $password): void
    {
        if (!preg_match('/^[A-Za-z0-9._-]{16,64}$/', $password)) {
            throw new ProvisioningException('Refusing to set a password with unexpected characters');
        }
    }
}
