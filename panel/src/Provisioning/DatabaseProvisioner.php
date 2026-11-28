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
        foreach (self::HOSTS as $host) {
            $this->mysql->exec('ALTER USER ' . $this->account($row['db_user'], $host) . ' IDENTIFIED BY ' . $this->mysql->quote($password));
        }
        $this->system->log("password changed for {$row['db_user']}");
    }

    public function delete(int $databaseId): void
    {
        $row = $this->load($databaseId);
        $this->mysql->exec("DROP DATABASE IF EXISTS `{$row['name']}`");
        foreach (self::HOSTS as $host) {
            $this->mysql->exec('DROP USER IF EXISTS ' . $this->account($row['db_user'], $host));
        }
        $this->panel->query('DELETE FROM `databases` WHERE id = ?', [$databaseId]);
        $this->system->log("database {$row['name']} dropped");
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
