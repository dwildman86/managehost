<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use PDO;

/**
 * Replication operations on this server's own MySQL (Percona) instance, as
 * MySQL root over the local socket.
 *
 *  - GTIDs are switched on online (no restart);
 *  - a standby is seeded with the clone plugin from its primary, then follows
 *    it with GTID auto-positioning over TLS;
 *  - promotion waits for everything received to be applied;
 *  - fencing makes an instance refuse every write (super_read_only).
 *
 * Replication accounts are created with the binary log off, so they stay
 * local to each instance.
 */
final class MysqlAdmin
{
    public const REPL_USER = 'mh_repl';
    private const SYSTEM_SCHEMAS = ['mysql', 'sys', 'information_schema', 'performance_schema'];

    private ?PDO $pdo = null;

    /** @param \Closure(): PDO $connect */
    public function __construct(private readonly \Closure $connect, private readonly System $system)
    {
    }

    public function pdo(): PDO
    {
        if ($this->pdo === null) {
            $this->pdo = ($this->connect)();
            $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        }
        return $this->pdo;
    }

    public function reconnect(int $timeoutSeconds = 180): void
    {
        $this->pdo = null;
        $deadline = time() + $timeoutSeconds;
        while (true) {
            try {
                $this->pdo()->query('SELECT 1');
                return;
            } catch (\Throwable $e) {
                $this->pdo = null;
                if (time() > $deadline) {
                    throw new ProvisioningException('MySQL did not come back: ' . $e->getMessage());
                }
                usleep(500_000);
            }
        }
    }

    private function exec(string $sql): void
    {
        $this->pdo()->exec($sql);
    }

    private function value(string $sql): mixed
    {
        return $this->pdo()->query($sql)->fetchColumn();
    }

    /** Switch GTIDs on without a restart (each step is a no-op when already done). */
    public function ensureGtid(int $serverId): void
    {
        $this->exec('SET PERSIST server_id = ' . (1000 + $serverId));
        if ($this->value('SELECT @@gtid_mode') === 'ON') {
            return;
        }
        $this->exec('SET PERSIST enforce_gtid_consistency = ON');
        if ($this->value('SELECT @@gtid_mode') === 'OFF') {
            $this->exec('SET PERSIST gtid_mode = OFF_PERMISSIVE');
        }
        if ($this->value('SELECT @@gtid_mode') === 'OFF_PERMISSIVE') {
            $this->exec('SET PERSIST gtid_mode = ON_PERMISSIVE');
        }
        $deadline = time() + 60;
        while ((int) $this->value("SELECT VARIABLE_VALUE FROM performance_schema.global_status WHERE VARIABLE_NAME = 'ONGOING_ANONYMOUS_TRANSACTION_COUNT'") > 0) {
            if (time() > $deadline) {
                throw new ProvisioningException('Transactions without GTIDs are still running; try again shortly');
            }
            sleep(1);
        }
        $this->exec('SET PERSIST gtid_mode = ON');
        $this->system->log('GTID replication enabled');
    }

    public function ensureClonePlugin(): void
    {
        if (!$this->value("SELECT COUNT(*) FROM information_schema.plugins WHERE plugin_name = 'clone' AND plugin_status = 'ACTIVE'")) {
            $this->exec("INSTALL PLUGIN clone SONAME 'mysql_clone.so'");
        }
    }

    /** @return list<string> databases holding data (system schemas excluded) */
    public function userDatabases(): array
    {
        $in = implode(',', array_map(fn ($s) => $this->pdo()->quote($s), self::SYSTEM_SCHEMAS));
        return $this->pdo()->query("SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ({$in})")->fetchAll(PDO::FETCH_COLUMN);
    }

    /**
     * Replication account for the given peer addresses only (local to this instance).
     * @param list<string> $peers
     */
    public function replicationUser(array $peers, string $password): void
    {
        self::assertPassword($password);
        $this->writable(function () use ($peers, $password): void {
            $this->exec('SET SESSION sql_log_bin = 0');
            try {
                $existing = $this->pdo()->query("SELECT host FROM mysql.user WHERE user = '" . self::REPL_USER . "'")->fetchAll(PDO::FETCH_COLUMN);
                foreach ($existing as $host) {
                    if (!in_array($host, $peers, true)) {
                        $this->exec('DROP USER IF EXISTS ' . $this->account((string) $host));
                    }
                }
                foreach ($peers as $ip) {
                    $account = $this->account($ip);
                    $quoted = $this->pdo()->quote($password);
                    $this->exec("CREATE USER IF NOT EXISTS {$account} IDENTIFIED BY {$quoted} REQUIRE SSL");
                    $this->exec("ALTER USER {$account} IDENTIFIED BY {$quoted} REQUIRE SSL");
                    $this->exec("GRANT REPLICATION SLAVE, REPLICATION CLIENT, BACKUP_ADMIN ON *.* TO {$account}");
                }
            } finally {
                $this->exec('SET SESSION sql_log_bin = 1');
            }
        });
    }

    /**
     * Replace this instance's data with a copy of the source, then follow it.
     * Everything on this instance is lost: callers check it holds no data of its own.
     */
    public function cloneFrom(string $sourceIp, int $sourcePort, string $password, int $serverId): void
    {
        self::assertPassword($password);
        $this->assertAddress($sourceIp);
        $this->ensureClonePlugin();
        $this->exec('SET GLOBAL clone_valid_donor_list = ' . $this->pdo()->quote("{$sourceIp}:{$sourcePort}"));
        // A fenced (read-only) instance refuses CLONE. Nothing points at it and its data is about to be replaced.
        $this->exec('STOP REPLICA');
        $this->exec('SET GLOBAL super_read_only = OFF');
        $this->exec('SET GLOBAL read_only = OFF');
        $this->system->log("cloning the database instance from {$sourceIp}:{$sourcePort}");
        try {
            $this->exec('CLONE INSTANCE FROM ' . $this->account($sourceIp, false) . ':' . $sourcePort . ' IDENTIFIED BY ' . $this->pdo()->quote($password) . ' REQUIRE SSL');
        } catch (\PDOException $e) {
            // The server restarts itself once the clone is in place, dropping this connection.
            if (!preg_match('/(2006|2013|gone away|Lost connection|restart)/i', $e->getMessage())) {
                throw new ProvisioningException('Clone failed: ' . $e->getMessage());
            }
        }
        $this->reconnect();
        $this->ensureGtid($serverId); // persisted settings are not cloned
        $this->follow($sourceIp, $sourcePort, $password);
        $this->system->log('clone complete; replicating');
    }

    /** Become a read-only replica of the source (GTID auto-positioning, TLS). */
    public function follow(string $sourceIp, int $sourcePort, string $password): void
    {
        self::assertPassword($password);
        $this->assertAddress($sourceIp);
        $this->exec('SET PERSIST read_only = ON');
        $this->exec('SET PERSIST super_read_only = ON');
        $this->exec('STOP REPLICA');
        $this->exec('CHANGE REPLICATION SOURCE TO SOURCE_HOST = ' . $this->pdo()->quote($sourceIp) . ', SOURCE_PORT = ' . $sourcePort
            . ', SOURCE_USER = ' . $this->pdo()->quote(self::REPL_USER) . ', SOURCE_PASSWORD = ' . $this->pdo()->quote($password)
            . ', SOURCE_AUTO_POSITION = 1, SOURCE_SSL = 1, GET_SOURCE_PUBLIC_KEY = 1, SOURCE_CONNECT_RETRY = 10, SOURCE_RETRY_COUNT = 86400');
        $this->exec('START REPLICA');
        $this->system->log("following {$sourceIp}:{$sourcePort}");
    }

    /** Refuse every write from now on; returns the executed GTID set. */
    public function fence(): string
    {
        $this->exec('SET PERSIST read_only = ON');
        $this->exec('SET PERSIST super_read_only = ON');
        $this->system->log('database fenced: writes refused');
        return (string) $this->value('SELECT @@GLOBAL.gtid_executed');
    }

    public function unfence(): void
    {
        $this->exec('SET PERSIST super_read_only = OFF');
        $this->exec('SET PERSIST read_only = OFF');
    }

    /**
     * Stop replicating and accept writes. With $waitFor (planned switchover) wait
     * until exactly that GTID set is applied; otherwise apply whatever was received.
     */
    public function promote(?string $waitFor, int $timeout = 120): string
    {
        if ($waitFor !== null && $waitFor !== '') {
            if (!preg_match('/^[0-9a-f:,\-\s]+$/i', $waitFor)) {
                throw new ProvisioningException('Invalid GTID set');
            }
            $ok = $this->value('SELECT WAIT_FOR_EXECUTED_GTID_SET(' . $this->pdo()->quote($waitFor) . ', ' . $timeout . ')');
            if ((string) $ok !== '0') {
                throw new ProvisioningException('The standby did not catch up with the primary in time; nothing was switched');
            }
        } elseif ($this->replicaStatus() !== null) {
            $this->exec('STOP REPLICA IO_THREAD');
            $deadline = time() + $timeout;
            while (true) {
                $st = $this->replicaStatus();
                $retrieved = (string) ($st['Retrieved_Gtid_Set'] ?? '');
                if ($retrieved === '' || (int) $this->value('SELECT GTID_SUBSET(' . $this->pdo()->quote($retrieved) . ', @@GLOBAL.gtid_executed)') === 1) {
                    break;
                }
                if (($st['Replica_SQL_Running'] ?? '') !== 'Yes' || time() > $deadline) {
                    $this->system->log('warning: not every received transaction could be applied before promotion');
                    break;
                }
                usleep(250_000);
            }
        }
        $this->exec('STOP REPLICA');
        $this->exec('RESET REPLICA ALL');
        $this->unfence();
        $this->system->log('promoted to primary: accepting writes');
        return (string) $this->value('SELECT @@GLOBAL.gtid_executed');
    }

    /** Stop being part of a cluster: no replication, writable. */
    public function leave(): void
    {
        $this->exec('STOP REPLICA');
        $this->exec('RESET REPLICA ALL');
        $this->unfence();
    }

    /** @return ?array<string, mixed> */
    public function replicaStatus(): ?array
    {
        $row = $this->pdo()->query('SHOW REPLICA STATUS')->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    /** Health for the heartbeat (one retry on a fresh connection, e.g. after a restart). @return array<string, mixed> */
    public function status(): array
    {
        $first = $this->statusOnce();
        return (int) $first['db_healthy'] === 1 ? $first : $this->statusOnce();
    }

    /**
     * Connections in use against the limit, for the resource checks. null when MySQL doesn't answer.
     * @return array<string, int>|null
     */
    public function connections(): ?array
    {
        try {
            $out = ['max_connections' => (int) $this->value('SELECT @@GLOBAL.max_connections')];
            foreach ($this->pdo()->query("SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected', 'Max_used_connections', 'Connection_errors_max_connections')")->fetchAll(PDO::FETCH_NUM) as [$k, $v]) {
                $out[(string) $k] = (int) $v;
            }
            return $out;
        } catch (\Throwable) {
            $this->pdo = null;
            return null;
        }
    }

    /** @return array<string, mixed> */
    private function statusOnce(): array
    {
        $out = ['db_healthy' => 0, 'db_read_only' => null, 'db_replica_io' => null, 'db_replica_sql' => null, 'db_lag_seconds' => null, 'db_last_error' => null, 'db_gtid_executed' => null];
        try {
            $this->pdo()->query('SELECT 1');
            $out['db_healthy'] = 1;
            $out['db_read_only'] = (int) $this->value('SELECT @@GLOBAL.super_read_only') === 1 || (int) $this->value('SELECT @@GLOBAL.read_only') === 1 ? 1 : 0;
            $out['db_gtid_executed'] = mb_substr((string) $this->value('SELECT @@GLOBAL.gtid_executed'), 0, 60000);
            if ($st = $this->replicaStatus()) {
                $out['db_replica_io'] = (string) $st['Replica_IO_Running'];
                $out['db_replica_sql'] = (string) $st['Replica_SQL_Running'];
                $out['db_lag_seconds'] = $st['Seconds_Behind_Source'] === null ? null : (int) $st['Seconds_Behind_Source'];
                $error = trim((string) ($st['Last_SQL_Error'] ?: $st['Last_IO_Error']));
                $out['db_last_error'] = $error !== '' ? mb_substr($error, 0, 500) : null;
            }
        } catch (\Throwable $e) {
            $this->pdo = null;
            $out['db_last_error'] = mb_substr($e->getMessage(), 0, 500);
        }
        return $out;
    }

    /** Run with super_read_only lifted (root-only maintenance on a replica). */
    private function writable(callable $fn): void
    {
        $was = (int) $this->value('SELECT @@GLOBAL.super_read_only') === 1;
        if ($was) {
            $this->exec('SET GLOBAL super_read_only = OFF');
        }
        try {
            $fn();
        } finally {
            if ($was) {
                $this->exec('SET GLOBAL super_read_only = ON');
            }
        }
    }

    private function account(string $host, bool $validate = true): string
    {
        if ($validate) {
            $this->assertAddress($host);
        }
        return "'" . self::REPL_USER . "'@'" . $host . "'";
    }

    private function assertAddress(string $ip): void
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            throw new ProvisioningException("Invalid address {$ip}");
        }
    }

    private static function assertPassword(string $password): void
    {
        if (!preg_match('/^[A-Za-z0-9]{32,64}$/', $password)) {
            throw new ProvisioningException('Invalid replication password');
        }
    }
}
