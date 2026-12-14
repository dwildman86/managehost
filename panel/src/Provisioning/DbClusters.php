<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Database high availability (control plane).
 *
 * A cluster is a primary node and a standby node. The standby is seeded with
 * the clone plugin and follows the primary with GTID replication over TLS.
 * Every server that runs a site using the cluster gets a local endpoint
 * (DbProxy) that always forwards to the current primary, so applications keep
 * DB_HOST=127.0.0.1 and DB_PORT=<cluster port> through any change.
 *
 *  - switchover (planned, no data loss): fence the primary, let the standby
 *    apply exactly what the primary had, promote it, repoint every endpoint,
 *    and make the old primary follow the new one;
 *  - failover (primary unreachable): promote the standby with everything it
 *    received, repoint endpoints, and mark the old primary failed. It fences
 *    itself if it reappears, and rejoins as a standby with a fresh clone;
 *  - automatic failover waits for the configured delay; the primary's own
 *    lease fencing (Heartbeat) makes it read-only after half that delay, so
 *    two primaries never accept writes at the same time.
 *
 * Every step that touches a server is a job; the next step only starts when it
 * has succeeded (barriers), and a failed step stops the sequence.
 */
final class DbClusters
{
    public const STEP_JOB = 'db.cluster_step';
    private const PRIORITY = 10;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    // ---------------------------------------------------------------- actions

    /** Checks a new cluster without touching anything (the panel calls this before queueing). */
    public function validate(string $name, int $primaryId, int $replicaId): void
    {
        $name = strtolower(trim($name));
        if (!preg_match('/^[a-z0-9][a-z0-9-]{0,40}$/', $name)) {
            throw new ProvisioningException('Name the cluster with letters, digits and hyphens');
        }
        if ($primaryId === $replicaId) {
            throw new ProvisioningException('Choose two different servers');
        }
        $primary = $this->server($primaryId);
        $replica = $this->server($replicaId);
        foreach ([$primary, $replica] as $s) {
            if ($s['role'] !== 'node') {
                throw new ProvisioningException('Database clusters are built from nodes: the control server holds the panel’s own data and is never cloned');
            }
            if ($s['status'] !== 'active' || !$s['public_key']) {
                throw new ProvisioningException("{$s['name']} must be approved and online");
            }
            if ($s['db_cluster_id'] !== null) {
                throw new ProvisioningException("{$s['name']} is already in a database cluster");
            }
        }
        if ((string) $primary['user_id'] !== (string) $replica['user_id']) {
            throw new ProvisioningException('Both servers must belong to the same customer (or both be shared): the standby holds a full copy of the primary’s data');
        }
        if ((int) $this->db->scalar('SELECT COUNT(*) FROM `databases` WHERE server_id = ?', [$replicaId]) > 0) {
            throw new ProvisioningException("{$replica['name']} already hosts databases; a standby is replaced by a copy of the primary");
        }
    }

    public function create(string $name, int $primaryId, int $replicaId, ?int $actor): int
    {
        $this->validate($name, $primaryId, $replicaId);
        $name = strtolower(trim($name));
        $primary = $this->server($primaryId);
        $replica = $this->server($replicaId);
        $password = bin2hex(random_bytes(16)); // MySQL caps replication passwords at 32 characters
        $id = $this->db->insert('db_clusters', [
            'name' => $name, 'primary_server_id' => $primaryId, 'status' => 'provisioning',
            'repl_password_sealed' => Sealer::toVault($password), 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->db->update('servers', ['db_cluster_id' => $id, 'db_role' => 'primary', 'db_fenced' => 0], 'id = ?', [$primaryId]);
        $this->db->update('servers', ['db_cluster_id' => $id, 'db_role' => 'joining', 'db_fenced' => 0], 'id = ?', [$replicaId]);
        $this->event($id, 'created', "{$name}: {$primary['name']} (primary) → {$replica['name']} (standby)", $actor);
        $this->step($id, 'prepare', [], $actor);
        return $id;
    }

    /** Planned, lossless role swap (maintenance, patching). */
    public function switchover(int $clusterId, ?int $actor): void
    {
        $c = $this->cluster($clusterId);
        $replica = $this->healthyReplica($c, true) ?? throw new ProvisioningException('No standby is caught up and healthy; a switchover needs one');
        if (!in_array($c['status'], ['healthy', 'degraded'], true)) {
            throw new ProvisioningException("The cluster is {$c['status']}; wait for it to settle");
        }
        $this->db->update('db_clusters', ['status' => 'switching', 'status_message' => null], 'id = ?', [$clusterId]);
        $this->step($clusterId, 'fence', ['old' => (int) $c['primary_server_id'], 'new' => (int) $replica['id'], 'planned' => true], $actor);
    }

    /** Promote the standby now (the primary is unreachable, or an administrator says so). */
    public function failover(int $clusterId, string $reason, ?int $actor): void
    {
        $c = $this->cluster($clusterId);
        $replica = $this->healthyReplica($c, false) ?? throw new ProvisioningException('No standby is reachable to promote');
        $old = (int) $c['primary_server_id'];
        $this->db->update('db_clusters', ['status' => 'failing_over', 'status_message' => mb_substr($reason, 0, 500), 'last_failover_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$clusterId]);
        // From now on the old primary is failed: if it reappears it fences itself (Heartbeat).
        $this->db->update('servers', ['db_role' => 'failed'], 'id = ?', [$old]);
        $this->drainServer($old);
        $this->event($clusterId, 'failover', "Failing over to {$replica['name']}: {$reason}", $actor);
        $this->step($clusterId, 'promote', ['old' => $old, 'new' => (int) $replica['id'], 'planned' => false], $actor);
    }

    /** Bring a failed former primary back as a standby (fresh clone of the current primary). */
    public function rejoin(int $clusterId, int $serverId, ?int $actor): void
    {
        $s = $this->server($serverId);
        if ((int) $s['db_cluster_id'] !== $clusterId || $s['db_role'] !== 'failed') {
            throw new ProvisioningException("{$s['name']} is not a failed member of this cluster");
        }
        $this->db->update('servers', ['db_role' => 'joining'], 'id = ?', [$serverId]);
        $this->event($clusterId, 'rejoin', "{$s['name']} is rejoining as a standby (fresh copy of the primary)", $actor);
        $this->step($clusterId, 'clone', ['server_id' => $serverId, 'force' => true], $actor);
    }

    /** Dissolve the cluster: the standby stops replicating; sites connect to the primary directly. */
    public function remove(int $clusterId, ?int $actor): void
    {
        $c = $this->cluster($clusterId);
        $children = [];
        foreach ($this->members($clusterId) as $m) {
            if ((int) $m['id'] !== (int) $c['primary_server_id'] && $m['status'] === 'active') {
                $children[] = $this->nodeJob((int) $m['id'], 'mysql.leave', []);
            }
        }
        $this->jobs->fanOut($children, [$this->stepSpec($clusterId, 'removed', [])], $actor, [$this->stepSpec($clusterId, 'error', ['what' => 'removing the cluster'])]);
    }

    // ------------------------------------------------------------------ steps

    /** @param array<string, mixed> $p */
    public function step(int $clusterId, string $step, array $p, ?int $actor): void
    {
        $c = $this->cluster($clusterId);
        $password = Sealer::fromVault((string) $c['repl_password_sealed']);
        switch ($step) {
            case 'prepare':
                $primary = $this->server((int) $c['primary_server_id']);
                $peers = array_map(fn ($m) => $this->address($m), array_filter($this->members($clusterId), fn ($m) => (int) $m['id'] !== (int) $primary['id']));
                $this->run($clusterId, (int) $primary['id'], 'mysql.prepare_primary', ['peers' => array_values($peers), 'password' => $this->sealFor($primary, $password)], 'clone', [], $actor);
                break;

            case 'clone':
                $primary = $this->server((int) $c['primary_server_id']);
                $targets = isset($p['server_id']) ? [$this->server((int) $p['server_id'])] : array_values(array_filter($this->members($clusterId), fn ($m) => $m['db_role'] === 'joining'));
                foreach ($targets as $t) {
                    $this->run($clusterId, (int) $t['id'], 'mysql.clone_from', [
                        'source_ip' => $this->address($primary), 'source_port' => (int) $primary['mysql_port'],
                        'password' => $this->sealFor($t, $password), 'force' => (bool) ($p['force'] ?? false),
                    ], 'joined', ['server_id' => (int) $t['id']], $actor);
                }
                break;

            case 'joined':
                $s = $this->server((int) $p['server_id']);
                $this->db->update('servers', ['db_role' => 'replica', 'db_fenced' => 0], 'id = ?', [$s['id']]);
                $this->db->update('db_clusters', ['status' => 'healthy', 'status_message' => null], 'id = ?', [$clusterId]);
                $this->undrainServer((int) $s['id']);
                $this->event($clusterId, 'ready', "{$s['name']} is a standby and replicating", $actor);
                $this->syncAccess($actor);
                break;

            case 'fence':
                $this->run($clusterId, (int) $p['old'], 'mysql.fence', [], 'promote', $p, $actor);
                break;

            case 'promote':
                $old = $this->server((int) $p['old']);
                $new = $this->server((int) $p['new']);
                $this->run($clusterId, (int) $new['id'], 'mysql.promote', [
                    'wait_gtid' => !empty($p['planned']) ? (string) $old['db_gtid_executed'] : null,
                    'peers' => [$this->address($old)],
                    'password' => $this->sealFor($new, $password),
                ], 'flip', $p, $actor);
                break;

            case 'flip':
                $old = $this->server((int) $p['old']);
                $new = $this->server((int) $p['new']);
                $this->db->update('db_clusters', ['primary_server_id' => $new['id']], 'id = ?', [$clusterId]);
                $this->db->update('servers', ['db_role' => 'primary', 'db_fenced' => 0], 'id = ?', [$new['id']]);
                $this->db->query("UPDATE `databases` SET server_id = ? WHERE server_id = ?", [$new['id'], $old['id']]);
                $this->syncAccess($actor);
                if (!empty($p['planned'])) {
                    $this->db->update('servers', ['db_role' => 'joining'], 'id = ?', [$old['id']]);
                    $this->run($clusterId, (int) $old['id'], 'mysql.follow', [
                        'source_ip' => $this->address($new), 'source_port' => (int) $new['mysql_port'], 'password' => $this->sealFor($old, $password),
                    ], 'switched', $p, $actor);
                } else {
                    $this->db->update('db_clusters', ['status' => 'degraded', 'status_message' => "{$old['name']} failed; running without a standby until it rejoins"], 'id = ?', [$clusterId]);
                    $this->event($clusterId, 'failover', "{$new['name']} is the primary; {$old['name']} will rejoin as a standby when it is back", $actor);
                }
                break;

            case 'switched':
                $old = $this->server((int) $p['old']);
                $new = $this->server((int) $p['new']);
                $this->db->update('servers', ['db_role' => 'replica'], 'id = ?', [$old['id']]);
                $this->db->update('db_clusters', ['status' => 'healthy', 'status_message' => null], 'id = ?', [$clusterId]);
                $this->event($clusterId, 'switchover', "{$new['name']} is the primary; {$old['name']} follows it", $actor);
                break;

            case 'removed':
                $primary = $this->server((int) $c['primary_server_id']);
                $sites = $this->sitesUsing($clusterId);
                $this->db->update('servers', ['db_cluster_id' => null, 'db_role' => 'standalone', 'db_fenced' => 0], 'db_cluster_id = ?', [$clusterId]);
                $this->db->query('DELETE FROM db_clusters WHERE id = ?', [$clusterId]);
                foreach ($sites as $siteId) {
                    // Sites now talk to the (former) primary directly.
                    $this->setDbEnv($siteId, $this->address($primary), (int) $primary['mysql_port']);
                }
                $this->syncAccess($actor);
                $this->system->log("cluster {$c['name']} removed");
                break;

            case 'error':
                $failed = JobQueue::withLog($this->db, $this->db->first("SELECT id, type, status, log FROM jobs WHERE status = 'failed' AND type LIKE 'mysql.%' ORDER BY id DESC LIMIT 1"));
                $lines = $failed ? array_values(array_filter(explode("\n", trim((string) $failed['log'])))) : [];
                $message = ($p['what'] ?? 'A step failed') . ($lines ? ': ' . end($lines) : '');
                $this->db->update('db_clusters', ['status' => 'error', 'status_message' => mb_substr($message, 0, 500)], 'id = ?', [$clusterId]);
                $this->event($clusterId, 'error', $message, $actor);
                break;

            default:
                throw new ProvisioningException("Unknown cluster step {$step}");
        }
        sodium_memzero($password);
    }

    /**
     * Point every server's local endpoints at current primaries, open MySQL to
     * exactly the servers that use each cluster, give each site's database users
     * those addresses and publish DB_HOST/DB_PORT. Also the endpoints for sites on
     * several servers whose databases aren't clustered (standaloneEndpoints()).
     * $republishClusterSites = false (a site gained or lost a server): endpoints and
     * firewalls only, without republishing every clustered site's settings.
     */
    public function syncAccess(?int $actor, bool $republishClusterSites = true): void
    {
        $frontends = [];   // server id => list of frontends
        $allow = [];       // member server id => list of ips
        $clusters = $this->db->all("SELECT * FROM db_clusters WHERE status <> 'provisioning'");
        foreach ($clusters as $c) {
            $primary = $this->server((int) $c['primary_server_id']);
            $members = $this->members((int) $c['id']);
            $users = array_column($members, null, 'id');
            foreach ($this->sitesUsing((int) $c['id']) as $siteId) {
                foreach ((new Placements($this->db))->forSite($siteId) as $pl) {
                    $users[(int) $pl['server_id']] = $this->server((int) $pl['server_id']);
                }
                if ($republishClusterSites) {
                    $this->setDbEnv($siteId, '127.0.0.1', DbProxy::port((int) $c['id']));
                    (new Clusters($this->db, $this->jobs, $this->system))->syncDatabaseHosts($siteId, $actor);
                    $this->jobs->dispatch('site.env_sync', ['site_id' => $siteId], $actor, $siteId, null, null, null, 0, self::PRIORITY);
                }
            }
            foreach ($users as $sid => $s) {
                $frontends[$sid][] = ['cluster_id' => (int) $c['id'], 'name' => (string) $c['name'], 'host' => $this->address($primary), 'port' => (int) $primary['mysql_port']];
            }
            $ips = array_values(array_unique(array_filter(array_map(fn ($s) => $this->address($s), $users))));
            foreach ($members as $m) {
                $allow[(int) $m['id']] = array_values(array_unique([...($allow[(int) $m['id']] ?? []), ...$ips]));
            }
        }
        foreach ($this->standaloneEndpoints($actor) as $sid => $list) {
            $frontends[$sid] = [...($frontends[$sid] ?? []), ...$list];
        }
        foreach ($this->db->all("SELECT id, db_endpoints FROM servers WHERE status IN ('active','offline') AND public_key IS NOT NULL") as $s) {
            $sid = (int) $s['id'];
            $want = $frontends[$sid] ?? [];
            $had = json_decode((string) $s['db_endpoints'], true) ?: [];
            if ($want !== $had) {
                $this->jobs->dispatch('server.dbproxy', ['frontends' => $want], $actor, null, null, $sid, null, 0, self::PRIORITY);
                $this->db->update('servers', ['db_endpoints' => $want ? json_encode($want) : null], 'id = ?', [$sid]);
            }
            if (isset($allow[$sid])) {
                $this->jobs->dispatch('mysql.firewall', ['allow' => $allow[$sid]], $actor, null, null, $sid, null, 0, self::PRIORITY);
            }
        }
    }

    // ---------------------------------------------------------------- monitor

    /** Control plane, every few seconds: cluster health, automatic failover, automatic rejoin. */
    public function monitor(?int $now = null): void
    {
        $now ??= time();
        foreach ($this->db->all('SELECT * FROM db_clusters') as $c) {
            $members = $this->members((int) $c['id']);
            $decision = self::decide($c, $members, $now);
            try {
                switch ($decision['action']) {
                    case 'failover':
                        if (!$this->db->scalar("SELECT 1 FROM jobs WHERE type = ? AND status IN ('queued','running') AND JSON_EXTRACT(payload, '$.cluster_id') = CAST(? AS UNSIGNED) LIMIT 1", [self::STEP_JOB, (int) $c['id']])) {
                            $this->failover((int) $c['id'], $decision['reason'], null);
                        }
                        break;
                    case 'rejoin':
                        $this->rejoin((int) $c['id'], (int) $decision['server_id'], null);
                        break;
                    case 'status':
                        if ($decision['status'] !== $c['status']) {
                            $this->db->update('db_clusters', ['status' => $decision['status'], 'status_message' => $decision['reason']], 'id = ?', [$c['id']]);
                            $this->event((int) $c['id'], $decision['status'] === 'healthy' ? 'recovered' : 'degraded', $decision['reason'] ?: 'Standby caught up', null);
                        } elseif ($decision['reason'] !== $c['status_message']) {
                            $this->db->update('db_clusters', ['status_message' => $decision['reason']], 'id = ?', [$c['id']]);
                        }
                        break;
                }
            } catch (\Throwable $e) {
                fwrite(STDERR, "db cluster {$c['name']}: {$e->getMessage()}\n");
            }
        }
    }

    /**
     * Pure decision, unit-tested.
     * @param array<string, mixed> $c
     * @param list<array<string, mixed>> $members
     * @return array{action: string, status?: string, reason?: ?string, server_id?: int}
     */
    public static function decide(array $c, array $members, int $now): array
    {
        if (!in_array($c['status'], ['healthy', 'degraded'], true)) {
            return ['action' => 'none'];
        }
        $byId = array_column($members, null, 'id');
        $primary = $byId[(int) $c['primary_server_id']] ?? null;
        $after = max(30, (int) $c['failover_after_seconds']);
        $ago = static fn (?string $t): int => $t === null ? PHP_INT_MAX : $now - (int) strtotime($t . ' UTC');
        $fresh = static fn (array $s): bool => $ago($s['last_seen_at'] ?? null) <= 30 && (int) ($s['db_healthy'] ?? 0) === 1;

        $primaryDown = $primary === null
            || $ago($primary['last_seen_at'] ?? null) > $after
            || ($primary['db_unhealthy_since'] !== null && $ago($primary['db_unhealthy_since']) > $after);
        if ($primaryDown && (int) $c['auto_failover'] === 1) {
            if ($c['last_failover_at'] !== null && $ago($c['last_failover_at']) < 600) {
                return ['action' => 'status', 'status' => 'degraded', 'reason' => 'The primary is unreachable, but a failover happened less than 10 minutes ago; not failing over again automatically'];
            }
            foreach ($members as $m) {
                if ($m['db_role'] === 'replica' && $fresh($m) && ($m['db_replica_sql'] ?? '') === 'Yes'
                    && $m['db_lag_seconds'] !== null && (int) $m['db_lag_seconds'] <= (int) $c['max_lag_seconds']) {
                    $name = $primary['name'] ?? 'the primary';
                    return ['action' => 'failover', 'reason' => "{$name} has been unreachable for over {$after}s"];
                }
            }
            return ['action' => 'status', 'status' => 'degraded', 'reason' => 'The primary is unreachable and no standby is caught up enough to promote safely'];
        }
        if ($primaryDown) {
            return ['action' => 'status', 'status' => 'degraded', 'reason' => 'The primary is unreachable; automatic failover is off'];
        }
        foreach ($members as $m) {
            if ($m['db_role'] === 'failed' && $fresh($m)) {
                return ['action' => 'rejoin', 'server_id' => (int) $m['id']];
            }
        }
        $problems = [];
        foreach ($members as $m) {
            if ((int) $m['id'] === (int) $c['primary_server_id'] || $m['db_role'] === 'joining') {
                continue;
            }
            if ($m['db_role'] === 'failed') {
                $problems[] = "{$m['name']} is down";
            } elseif (!$fresh($m)) {
                $problems[] = "{$m['name']} is not reporting";
            } elseif (($m['db_replica_io'] ?? '') !== 'Yes' || ($m['db_replica_sql'] ?? '') !== 'Yes') {
                $problems[] = "{$m['name']} is not replicating" . ($m['db_last_error'] ? ": {$m['db_last_error']}" : '');
            } elseif ((int) $m['db_lag_seconds'] > (int) $c['max_lag_seconds']) {
                $problems[] = "{$m['name']} is {$m['db_lag_seconds']}s behind";
            }
        }
        $hasStandby = (bool) array_filter($members, static fn ($m) => (int) $m['id'] !== (int) $c['primary_server_id'] && in_array($m['db_role'], ['replica', 'failed', 'joining'], true));
        if (!$hasStandby) {
            $problems[] = 'no standby';
        }
        return ['action' => 'status', 'status' => $problems ? 'degraded' : 'healthy', 'reason' => $problems ? implode('; ', $problems) : null];
    }

    // ---------------------------------------------------------------- helpers

    /** Server that holds a site's databases: its first server, or that server's cluster primary. */
    public static function databaseServerFor(Database $db, int $siteId, int $default): int
    {
        $first = (new Placements($db))->serverIds($siteId)[0] ?? $default;
        $primary = $db->scalar('SELECT c.primary_server_id FROM servers s JOIN db_clusters c ON c.id = s.db_cluster_id WHERE s.id = ?', [$first]);
        return $primary !== null ? (int) $primary : $first;
    }

    public static function isClustered(Database $db, int $serverId): bool
    {
        return $db->scalar('SELECT db_cluster_id FROM servers WHERE id = ?', [$serverId]) !== null;
    }

    /** @return list<int> */
    private function sitesUsing(int $clusterId): array
    {
        return array_map('intval', array_column($this->db->all(
            'SELECT DISTINCT d.site_id FROM `databases` d JOIN servers s ON s.id = d.server_id WHERE s.db_cluster_id = ? AND d.site_id IS NOT NULL',
            [$clusterId],
        ), 'site_id'));
    }

    /**
     * Sites whose databases are on a server outside any cluster, served from several servers: every
     * copy of the site reaches that one database through the same local endpoint
     * (DB_HOST=127.0.0.1, DB_PORT=23300 + server), on the database server too. Once a site has it, it
     * keeps it when it's back on one server, so scaling in and out never changes its settings (an
     * app that caches its configuration would need a deploy each time).
     * @return array<int, list<array{server_id: int, name: string, host: string, port: int}>> server id => frontends
     */
    private function standaloneEndpoints(?int $actor): array
    {
        $frontends = [];
        $rows = $this->db->all(
            "SELECT d.site_id, MIN(d.server_id) AS server_id FROM `databases` d JOIN servers s ON s.id = d.server_id
              WHERE s.db_cluster_id IS NULL AND d.site_id IS NOT NULL AND d.status <> 'deleting' GROUP BY d.site_id",
        );
        foreach ($rows as $r) {
            $siteId = (int) $r['site_id'];
            $dbServer = $this->db->first('SELECT * FROM servers WHERE id = ?', [(int) $r['server_id']]);
            if ($dbServer === null) {
                continue;
            }
            $placements = (new Placements($this->db))->forSite($siteId);
            $port = DbProxy::serverPort((int) $dbServer['id']);
            $current = (string) $this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_PORT' AND managed = 1", [$siteId]);
            // Kept once set (scaling in and out changes nothing), also after the databases moved
            // to another server (Recovery): the endpoint then follows them.
            if (count($placements) < 2 && $current !== (string) $port && !DbProxy::isServerPort((int) $current)) {
                continue;
            }
            foreach ($placements as $p) {
                $local = (int) $p['server_id'] === (int) $dbServer['id'];
                $frontends[(int) $p['server_id']][] = [
                    'server_id' => (int) $dbServer['id'], 'name' => (string) $dbServer['name'],
                    'host' => $local ? '127.0.0.1' : $this->address($dbServer), 'port' => (int) $dbServer['mysql_port'],
                ];
            }
            if ($current !== (string) $port || $this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_HOST' AND managed = 1", [$siteId]) !== '127.0.0.1') {
                $this->setDbEnv($siteId, '127.0.0.1', $port);
                $this->jobs->dispatch('site.env_sync', ['site_id' => $siteId], $actor, $siteId, null, null, null, 0, self::PRIORITY);
            }
        }
        foreach ($frontends as $sid => $list) {
            $frontends[$sid] = array_values(array_unique($list, SORT_REGULAR));
        }
        return $frontends;
    }

    private function setDbEnv(int $siteId, string $host, int $port): void
    {
        foreach (['DB_HOST' => $host, 'DB_PORT' => (string) $port] as $name => $value) {
            $this->db->query(
                'INSERT INTO site_env (site_id, name, value, sealed, is_secret, managed, updated_at) VALUES (?, ?, ?, NULL, 0, 1, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE value = VALUES(value), sealed = NULL, is_secret = 0, managed = 1, updated_at = VALUES(updated_at)',
                [$siteId, $name, $value],
            );
        }
    }

    /** @param array<string, mixed> $c */
    private function healthyReplica(array $c, bool $caughtUp): ?array
    {
        $now = time();
        foreach ($this->members((int) $c['id']) as $m) {
            if ($m['db_role'] !== 'replica' || (int) $m['db_healthy'] !== 1 || $m['last_seen_at'] === null || $now - strtotime($m['last_seen_at'] . ' UTC') > 60) {
                continue;
            }
            if ($caughtUp && (($m['db_replica_io'] ?? '') !== 'Yes' || ($m['db_replica_sql'] ?? '') !== 'Yes' || (int) $m['db_lag_seconds'] > (int) $c['max_lag_seconds'])) {
                continue;
            }
            return $m;
        }
        return null;
    }

    private function drainServer(int $serverId): void
    {
        foreach ($this->db->all("SELECT site_id FROM site_placements WHERE server_id = ? AND in_rotation = 1", [$serverId]) as $row) {
            $others = (int) $this->db->scalar("SELECT COUNT(*) FROM site_placements WHERE site_id = ? AND server_id <> ? AND in_rotation = 1 AND status = 'active'", [$row['site_id'], $serverId]);
            if ($others > 0) {
                $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'unhealthy'], 'site_id = ? AND server_id = ?', [$row['site_id'], $serverId]);
                $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $row['site_id']], null, (int) $row['site_id'], null, null, null, 0, self::PRIORITY);
            }
        }
    }

    private function undrainServer(int $serverId): void
    {
        foreach ($this->db->all("SELECT site_id FROM site_placements WHERE server_id = ? AND rotation_hold = 'unhealthy'", [$serverId]) as $row) {
            $this->db->update('site_placements', ['in_rotation' => 1, 'rotation_hold' => null], 'site_id = ? AND server_id = ?', [$row['site_id'], $serverId]);
            $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $row['site_id']], null, (int) $row['site_id']);
        }
    }

    /** @param array<string, mixed> $payload @param array<string, mixed> $next */
    private function run(int $clusterId, int $serverId, string $type, array $payload, string $nextStep, array $next, ?int $actor): void
    {
        $this->jobs->fanOut(
            [$this->nodeJob($serverId, $type, ['cluster_id' => $clusterId] + $payload)],
            [$this->stepSpec($clusterId, $nextStep, $next)],
            $actor,
            [$this->stepSpec($clusterId, 'error', ['what' => self::describe($type)])],
        );
    }

    /** @param array<string, mixed> $payload @return array<string, mixed> */
    private function nodeJob(int $serverId, string $type, array $payload): array
    {
        return ['type' => $type, 'server_id' => $serverId, 'payload' => $payload, 'priority' => self::PRIORITY];
    }

    /** @param array<string, mixed> $p @return array<string, mixed> */
    private function stepSpec(int $clusterId, string $step, array $p): array
    {
        return ['type' => self::STEP_JOB, 'payload' => ['cluster_id' => $clusterId, 'step' => $step] + $p, 'priority' => self::PRIORITY];
    }

    private static function describe(string $type): string
    {
        return match ($type) {
            'mysql.prepare_primary' => 'Preparing the primary',
            'mysql.clone_from' => 'Copying the primary to the standby',
            'mysql.fence' => 'Fencing the primary',
            'mysql.promote' => 'Promoting the standby',
            'mysql.follow' => 'Making the old primary follow the new one',
            default => $type,
        };
    }

    /** @param array<string, mixed> $server */
    private function sealFor(array $server, string $secret): string
    {
        if (!$server['public_key']) {
            throw new ProvisioningException("{$server['name']} has no key");
        }
        return Sealer::seal($secret, (string) $server['public_key']);
    }

    /** @param array<string, mixed> $s */
    private function address(array $s): string
    {
        return (string) ($s['private_ip'] ?: Placements::addresses($s + ['server_role' => $s['role'] ?? ''])['ipv4']);
    }

    /** @return array<string, mixed> */
    private function cluster(int $id): array
    {
        return $this->db->first('SELECT * FROM db_clusters WHERE id = ?', [$id]) ?? throw new ProvisioningException("Database cluster {$id} not found");
    }

    /** @return array<string, mixed> */
    private function server(int $id): array
    {
        return $this->db->first('SELECT * FROM servers WHERE id = ?', [$id]) ?? throw new ProvisioningException("Server {$id} not found");
    }

    /** @return list<array<string, mixed>> */
    private function members(int $clusterId): array
    {
        return $this->db->all('SELECT * FROM servers WHERE db_cluster_id = ? ORDER BY id', [$clusterId]);
    }

    private function event(int $clusterId, string $kind, string $message, ?int $actor): void
    {
        $this->db->insert('db_cluster_events', ['cluster_id' => $clusterId, 'kind' => $kind, 'message' => mb_substr($message, 0, 1000), 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s')]);
        $this->system->log($message);
    }
}
