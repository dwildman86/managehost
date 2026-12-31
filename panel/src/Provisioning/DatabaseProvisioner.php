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

    /**
     * What an app's user may do outside a schema window: work with rows, never
     * create, alter, drop or truncate tables (schema_changes 'deploys').
     */
    public const RUNTIME_PRIVILEGES = 'SELECT, INSERT, UPDATE, DELETE, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, SHOW VIEW';

    /** Taken away outside a window. */
    /** The databases desk-cloud makes for organisations (desk_o1, desk_o2 …): its admin account's only reach. */
    public const DESK_ORG_PATTERN = 'desk\\_o%';

    public const SCHEMA_PRIVILEGES = 'CREATE, DROP, ALTER, INDEX, REFERENCES, CREATE VIEW, CREATE ROUTINE, ALTER ROUTINE, EVENT, TRIGGER';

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
            }
            $this->applyGrants($row);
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
     * A move (SiteMove): drop the copy of a database left on this server after it moved to
     * another one, or the half-made copy of a move that stopped. The panel's row stays: it
     * describes the live copy. Refuses when the live copy is here.
     */
    public function dropCopy(int $databaseId, int $localServerId): void
    {
        $row = $this->load($databaseId);
        if ((int) $row['server_id'] === $localServerId) {
            throw new ProvisioningException("{$row['name']} is live on this server: not dropped");
        }
        $this->mysql->exec("DROP DATABASE IF EXISTS `{$row['name']}`");
        foreach (array_unique([...self::HOSTS, ...$this->hostsOf($row['db_user'])]) as $host) {
            $this->mysql->exec('DROP USER IF EXISTS ' . $this->account($row['db_user'], $host));
        }
        $this->system->log("the copy of {$row['name']} left here was dropped (it lives on server #{$row['server_id']})");
    }

    /**
     * GhostParse Desk cloud: the two accounts its registry needs besides the app's own user, created (again) on the
     * hosts that user connects from. "{prefix}_ro" only reads the registry (Desk resolves organisations with it);
     * "{prefix}_admin" creates each organisation's database and user, which desk-cloud names desk_o<id>, and can
     * touch no other database. Run again, both get the new passwords.
     */
    public function deskCloudAccounts(int $databaseId, string $prefix, string $readerPassword, string $adminPassword): void
    {
        $row = $this->load($databaseId);
        $this->assertPassword($readerPassword);
        $this->assertPassword($adminPassword);
        $reader = $prefix . '_ro';
        $admin = $prefix . '_admin';
        if (!preg_match('/^dc\d{1,9}$/', $prefix)) {
            throw new ProvisioningException('Invalid Desk cloud account prefix');
        }
        $hosts = $this->hostsOf($row['db_user']) ?: self::HOSTS;
        foreach ($hosts as $host) {
            if ($host !== 'localhost' && $host !== '%' && filter_var($host, FILTER_VALIDATE_IP) === false) {
                continue;
            }
            foreach ([$reader => $readerPassword, $admin => $adminPassword] as $user => $password) {
                $account = $this->account($user, $host);
                $quoted = $this->mysql->quote($password);
                $this->mysql->exec("CREATE USER IF NOT EXISTS {$account} IDENTIFIED BY {$quoted}");
                $this->mysql->exec("ALTER USER {$account} IDENTIFIED BY {$quoted}");
            }
            $this->mysql->exec("GRANT SELECT ON `{$row['name']}`.* TO " . $this->account($reader, $host));
            $this->mysql->exec('GRANT CREATE USER ON *.* TO ' . $this->account($admin, $host));
            $this->mysql->exec('GRANT ALL PRIVILEGES ON `' . self::DESK_ORG_PATTERN . '`.* TO ' . $this->account($admin, $host) . ' WITH GRANT OPTION');
        }
        $this->system->log("{$reader} reads {$row['name']}; {$admin} manages desk_o* databases (" . implode(', ', $hosts) . ')');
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
            $this->grant($row, $account);
            if (is_executable('/usr/sbin/ufw')) {
                $this->system->run(['/usr/sbin/ufw', 'allow', 'proto', 'tcp', 'from', $host, 'to', 'any', 'port', '3306', 'comment', 'managehost app server'], false);
            }
        }
        $this->system->log("{$user} reachable from " . ($hosts ? implode(', ', $hosts) : 'this server only'));
    }

    /**
     * Open a schema window: full rights until $minutes from now (a deploy's release
     * commands or a console command run in it). Every server closes windows whose
     * time is up (closeExpired), so one is never left open.
     */
    public function openSchema(int $databaseId, int $minutes): void
    {
        $row = $this->load($databaseId);
        $until = gmdate('Y-m-d H:i:s', time() + max(1, min(240, $minutes)) * 60);
        if ($row['schema_open_until'] === null || $row['schema_open_until'] < $until) {
            $this->panel->update('databases', ['schema_open_until' => $until], 'id = ?', [$databaseId]);
            $row['schema_open_until'] = $until;
        }
        $this->applyGrants($row);
        $this->system->log("{$row['db_user']} may change {$row['name']}'s tables until {$row['schema_open_until']} UTC");
    }

    public function closeSchema(int $databaseId): void
    {
        $row = $this->load($databaseId);
        $this->panel->update('databases', ['schema_open_until' => null], 'id = ?', [$databaseId]);
        $row['schema_open_until'] = null;
        $this->applyGrants($row);
        if ($row['schema_changes'] !== 'always') {
            $this->system->log("{$row['db_user']} works with rows only again");
        }
    }

    /** Close the windows on this server whose time is up (the worker, every minute). Returns how many. */
    public function closeExpired(int $serverId, ?int $now = null): int
    {
        $rows = $this->panel->all("SELECT id FROM `databases` WHERE server_id = ? AND schema_open_until IS NOT NULL AND schema_open_until <= ? AND status = 'active'", [$serverId, gmdate('Y-m-d H:i:s', $now ?? time())]);
        foreach ($rows as $r) {
            $this->closeSchema((int) $r['id']);
        }
        return count($rows);
    }

    /**
     * Re-apply every active database's grants on this server (after an update). One database
     * that fails doesn't stop the rest: each failure is returned as "name: error".
     *
     * @return array{applied: int, failed: list<string>}
     */
    public function applyAll(int $serverId): array
    {
        $n = 0;
        $failed = [];
        foreach ($this->panel->all("SELECT * FROM `databases` WHERE server_id = ? AND status = 'active'", [$serverId]) as $row) {
            if (Validator::dbIdentifier($row['name']) && Validator::dbIdentifier($row['db_user']) && $this->hostsOf($row['db_user']) !== []) {
                try {
                    $this->applyGrants($row);
                    $n++;
                } catch (\PDOException $e) {
                    $failed[] = $row['name'] . ': ' . $e->getMessage();
                }
            }
        }
        return ['applied' => $n, 'failed' => $failed];
    }

    /** The rights the database's user should have now, on every host it may connect from. @param array<string, mixed> $row */
    public function applyGrants(array $row): void
    {
        $limit = $this->connectionLimit($row);
        foreach ($this->hostsOf($row['db_user']) as $host) {
            $this->grant($row, $this->account($row['db_user'], $host));
            $this->mysql->exec('ALTER USER ' . $this->account($row['db_user'], $host) . ' WITH MAX_USER_CONNECTIONS ' . $limit);
        }
    }

    /**
     * How many connections the database's user may hold at once (0: no limit): its site's SiteLimits
     * db_connections, so one site can't take every connection its neighbours need.
     * @param array<string, mixed> $row
     */
    public function connectionLimit(array $row): int
    {
        if (!empty($row['site_id'])) {
            $site = $this->panel->first('SELECT * FROM sites WHERE id = ?', [$row['site_id']]);
            if ($site !== null) {
                return max(0, SiteLimits::for($this->panel, $site)['db_connections']);
            }
        }
        $own = $this->panel->scalar('SELECT site_db_connections FROM users WHERE id = ?', [$row['user_id']]);
        if ($own !== null && $own !== false) {
            return max(0, (int) $own);
        }
        $shared = (bool) $this->panel->scalar('SELECT shared_host = 1 AND user_id IS NULL FROM servers WHERE id = ?', [$row['server_id'] ?? 0]);
        return $shared ? (int) \ManageHost\Core\Config::get('hosting.site_limits.db_connections', SiteLimits::SHARED['db_connections']) : 0;
    }

    /** Hourly: each database user's connection limit, as its customer's limits stand now. @return int users set */
    public function applyLimits(int $serverId): int
    {
        $n = 0;
        foreach ($this->panel->all("SELECT * FROM `databases` WHERE server_id = ? AND status = 'active'", [$serverId]) as $row) {
            if (!Validator::dbIdentifier((string) $row['db_user'])) {
                continue;
            }
            $limit = $this->connectionLimit($row);
            foreach ($this->hostsOf($row['db_user']) as $host) {
                $this->mysql->exec('ALTER USER ' . $this->account($row['db_user'], $host) . ' WITH MAX_USER_CONNECTIONS ' . $limit);
                $n++;
            }
        }
        return $n;
    }

    /** @param array<string, mixed> $row */
    public static function open(array $row, ?int $now = null): bool
    {
        return ($row['schema_changes'] ?? 'always') === 'always'
            || ($row['schema_open_until'] !== null && strtotime($row['schema_open_until'] . ' UTC') > ($now ?? time()));
    }

    /** @param array<string, mixed> $row */
    private function grant(array $row, string $account): void
    {
        $db = $row['name'];
        if (!empty($row['frozen'])) {
            // A frozen site (Containment): its app may read, nothing more, from its next statement on.
            try {
                $this->mysql->exec("REVOKE ALL PRIVILEGES ON `{$db}`.* FROM {$account}");
            } catch (\PDOException) {
                // It had no rights on the database yet.
            }
            $this->mysql->exec("GRANT SELECT, SHOW VIEW ON `{$db}`.* TO {$account}");
            $this->killSessions((string) $row['db_user']);
            return;
        }
        if (self::open($row)) {
            $this->mysql->exec("GRANT ALL PRIVILEGES ON `{$db}`.* TO {$account}");
            return;
        }
        // Grant first, then take away: the app never loses its row rights in between.
        $this->mysql->exec('GRANT ' . self::RUNTIME_PRIVILEGES . " ON `{$db}`.* TO {$account}");
        // IF EXISTS: rights it never had are not an error (MySQL 8.4 refuses them otherwise).
        $this->mysql->exec('REVOKE IF EXISTS ' . self::SCHEMA_PRIVILEGES . " ON `{$db}`.* FROM {$account}");
    }

    /** End a user's connections: rights on a database are checked again only when a session starts using it. */
    private function killSessions(string $user): void
    {
        $stmt = $this->mysql->prepare('SELECT id FROM information_schema.processlist WHERE user = ?');
        $stmt->execute([$user]);
        foreach ($stmt->fetchAll(\PDO::FETCH_COLUMN) as $id) {
            try {
                $this->mysql->exec('KILL ' . (int) $id);
            } catch (\PDOException) {
                // Already gone.
            }
        }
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
