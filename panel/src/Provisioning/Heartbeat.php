<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;

/**
 * A server's heartbeat: health, database replication state and its
 * database role, every few seconds, from its own process (`mh heartbeat`) so
 * a long job never makes a healthy server look dead.
 *
 * Lease fencing: a database primary in a cluster with automatic failover
 * stops accepting writes as soon as it has been unable to report in for half
 * the failover delay. The control plane only promotes the standby after the
 * full delay, so the old primary is already read-only by then and the two can
 * never both accept writes. When the primary reports in again and is still
 * the primary, the fence is lifted.
 */
final class Heartbeat
{
    private int $lastOk;
    private int $lastAlertCheck = 0;
    private int $lastDeadman = 0;
    private int $lastResources = 0;
    /** @var array<string, mixed>|null */
    private ?array $resources = null;
    private bool $leaseFenced = false;
    /** @var array{role: string, auto: bool, after: int, is_primary: bool}|null */
    private ?array $role = null;

    public function __construct(
        private readonly Database $db,
        private readonly ?MysqlAdmin $mysql,
        private readonly int $serverId,
        private readonly bool $control,
        private readonly ?System $system = null,
    ) {
        $this->lastOk = time();
    }

    public function beat(?int $now = null): void
    {
        $now ??= time();
        $db = $this->mysql?->status() ?? [];
        try {
            $stats = Health::snapshot();
            $current = $this->db->first('SELECT db_role, db_cluster_id, db_unhealthy_since, shared_storage_path FROM servers WHERE id = ?', [$this->serverId]);
            if (!empty($current['shared_storage_path'])) {
                $db['shared_storage_ok'] = self::storageOk((string) $current['shared_storage_path']) ? 1 : 0;
            }
            if (isset($db['db_healthy']) && $db['db_replica_io'] !== null && $db['db_lag_seconds'] === null) {
                unset($db['db_lag_seconds']); // replication stalled: keep the last measured lag for failover decisions
            }
            if (isset($db['db_healthy'])) {
                $db['db_unhealthy_since'] = (int) $db['db_healthy'] === 1 ? null : ($current['db_unhealthy_since'] ?? gmdate('Y-m-d H:i:s', $now));
                $db['db_checked_at'] = gmdate('Y-m-d H:i:s', $now);
                $db['db_fenced'] = $this->leaseFenced ? 1 : 0;
            }
            if ($now - $this->lastResources >= 60) {
                // Failed services, OOM kills, inodes, file handles, MySQL connections: once a minute.
                $this->lastResources = $now;
                try {
                    // Separate, so a server updated before the control database has the column still beats.
                    $this->resources ??= is_array($prev = json_decode((string) $this->db->scalar('SELECT resources FROM servers WHERE id = ?', [$this->serverId]), true)) ? $prev : null;
                    $this->resources = Resources::collect($this->system, $this->mysql, $this->resources, $now);
                    $this->db->update('servers', ['resources' => json_encode($this->resources, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)], 'id = ?', [$this->serverId]);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "resources: {$e->getMessage()}\n");
                }
            }
            $this->db->update('servers', $stats + $db + [
                'waf_available' => Waf::available() ? 1 : 0,
                'status' => 'active',
                'agent_version' => MH_VERSION,
                'last_seen_at' => gmdate('Y-m-d H:i:s', $now),
            ], 'id = ? AND status <> ?', [$this->serverId, 'retired']);
            $this->db->query(
                'INSERT INTO server_metrics (server_id, minute, load1, cpu_pct, mem_used_mb, disk_used_gb) VALUES (?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE load1 = VALUES(load1), cpu_pct = COALESCE(VALUES(cpu_pct), cpu_pct), mem_used_mb = VALUES(mem_used_mb), disk_used_gb = VALUES(disk_used_gb)',
                [$this->serverId, gmdate('Y-m-d H:i:00', $now), $stats['load1'], Health::cpuPercent(), $stats['mem_used_mb'], $stats['disk_used_gb']],
            );
            Health::recordNetwork($this->db, $this->serverId, $now);
            $this->learnRole($current);
            $this->lastOk = $now;
            $this->enforceRole();
            if ($this->control) {
                $this->db->query("UPDATE servers SET status = 'offline' WHERE status = 'active' AND last_seen_at < UTC_TIMESTAMP() - INTERVAL 5 MINUTE");
                $this->watchWorker($now);
                $this->deadman($now, null);
            }
        } catch (\Throwable $e) {
            fwrite(STDERR, "heartbeat: {$e->getMessage()}\n");
            $this->leaseCheck($now);
            if ($this->control) {
                $this->deadman($now, $e->getMessage());
            }
        }
    }

    /** Control server: tell the outside check, once a minute, whether alerts can reach anyone. */
    private function deadman(int $now, ?string $dbError): void
    {
        if ($now - $this->lastDeadman < 60) {
            return;
        }
        $this->lastDeadman = $now;
        try {
            \ManageHost\Alerts\Deadman::tick($this->db, $now, $dbError);
        } catch (\Throwable $e) {
            fwrite(STDERR, "dead-man's switch: {$e->getMessage()}\n");
        }
    }

    /** @param ?array<string, mixed> $current */
    private function learnRole(?array $current): void
    {
        if ($current === null || $current['db_cluster_id'] === null) {
            $this->role = null;
            return;
        }
        $cluster = $this->db->first('SELECT primary_server_id, auto_failover, failover_after_seconds FROM db_clusters WHERE id = ?', [$current['db_cluster_id']]);
        $this->role = [
            'role' => (string) $current['db_role'],
            'auto' => $cluster !== null && (int) $cluster['auto_failover'] === 1,
            'after' => (int) ($cluster['failover_after_seconds'] ?? 90),
            'is_primary' => $cluster !== null && (int) $cluster['primary_server_id'] === $this->serverId && $current['db_role'] === 'primary',
        ];
    }

    /** Make the local database match the role the control plane has recorded. */
    private function enforceRole(): void
    {
        if ($this->mysql === null || $this->role === null) {
            return;
        }
        if ($this->leaseFenced && $this->role['is_primary']) {
            $this->mysql->unfence();
            $this->leaseFenced = false;
            $this->db->update('servers', ['db_fenced' => 0], 'id = ?', [$this->serverId]);
            $this->system?->log('lease renewed: database accepts writes again');
        }
        if (in_array($this->role['role'], ['failed', 'replica', 'joining'], true)) {
            $st = $this->mysql->status();
            if ((int) $st['db_healthy'] === 1 && (int) $st['db_read_only'] === 0) {
                // A primary that was failed over while unreachable must never take writes again.
                $this->mysql->fence();
                $this->db->update('servers', ['db_fenced' => 1, 'db_read_only' => 1], 'id = ?', [$this->serverId]);
            }
        }
    }

    /**
     * Control server: if the worker has stopped (it touches a file every
     * minute), run the alerts from here so someone hears about it.
     */
    private function watchWorker(int $now): void
    {
        if ($now - $this->lastAlertCheck < 60) {
            return;
        }
        $this->lastAlertCheck = $now;
        $file = \ManageHost\Alerts\Alerts::aliveFile();
        clearstatcache(true, $file);
        if (!is_file($file) || filemtime($file) >= $now - 300) {
            return;
        }
        try {
            (new \ManageHost\Alerts\Alerts($this->db))->run($now);
        } catch (\Throwable $e) {
            fwrite(STDERR, "heartbeat alerts: {$e->getMessage()}\n");
        }
    }

    /** Network storage is mounted and answering (a hung NFS mount must not hang the heartbeat). */
    public static function storageOk(string $path): bool
    {
        if (!preg_match('#^/[A-Za-z0-9._/-]+$#', $path)) {
            return false;
        }
        exec('timeout 5 stat -f -c %T ' . escapeshellarg($path) . ' 2>/dev/null', $out, $code);
        if ($code !== 0) {
            return false;
        }
        return !\ManageHost\Core\Config::get('storage.require_mount', true) || Releases::isMountPoint($path);
    }

    public function leaseCheck(?int $now = null): bool
    {
        $now ??= time();
        if ($this->mysql === null || $this->role === null || !$this->role['is_primary'] || !$this->role['auto'] || $this->leaseFenced) {
            return false;
        }
        if ($now - $this->lastOk < max(10, intdiv($this->role['after'], 2))) {
            return false;
        }
        try {
            $this->mysql->fence();
            $this->leaseFenced = true;
            fwrite(STDERR, "heartbeat: lost contact with the control plane; database fenced until it returns\n");
        } catch (\Throwable $e) {
            fwrite(STDERR, "heartbeat: could not fence: {$e->getMessage()}\n");
        }
        return $this->leaseFenced;
    }

    public function isLeaseFenced(): bool
    {
        return $this->leaseFenced;
    }

    /** For tests: pretend the last successful report was at $at. */
    public function setLastOk(int $at): void
    {
        $this->lastOk = $at;
    }
}
