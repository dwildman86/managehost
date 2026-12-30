<?php
declare(strict_types=1);

namespace ManageHost\Nodes;

use PDO;

/**
 * Least-privilege database access for node agents.
 *
 * A node never connects to the control plane's schema directly. It gets its
 * own schema (`<panel db>_node_<id>`) holding views named exactly like the
 * real tables, each filtered to that node's rows (WITH CHECK OPTION), and a
 * MySQL user that can only reach those views, only from the node's address,
 * only over TLS. Consequences:
 *
 *  - no access to people: of `users` it sees only the id and per-site limits
 *    (site_*) of the customers whose sites or databases it holds; never names,
 *    emails, passwords, 2FA secrets, passkeys, sessions,
 *    audit, zones' owners, other customers' sites or environment variables;
 *  - it sees and updates only its own jobs, placements, databases, backups,
 *    metrics and patch runs; it cannot insert jobs, so it can never ask the
 *    control plane to do anything;
 *  - it cannot change its own identity (name, role, public key, addresses),
 *    so it cannot redirect sealed secrets or DNS.
 *
 * Views are regenerated after every migration (`mh migrate`) because MySQL
 * freezes a view's column list when it is created.
 */
final class NodeAccess
{
    /** Columns of sites a node must never read. */
    private const SITE_HIDDEN = ['webhook_secret', 'deploy_key_sealed', 'desk_cloud_key_sealed', 'desk_cloud_admin_sealed', 'desk_cloud_platform_key_sealed', 'desk_cloud_config'];

    public function __construct(private readonly PDO $admin, private readonly string $mainSchema)
    {
    }

    public static function schemaFor(string $mainSchema, int $serverId): string
    {
        return $mainSchema . '_node_' . $serverId;
    }

    public static function userFor(int $serverId): string
    {
        return 'mh_node_' . $serverId;
    }

    /**
     * View definitions for a node: name => [select SQL, grants].
     * @return array<string, array{0: string, 1: string}>
     */
    public function definitions(int $serverId): array
    {
        $m = $this->q($this->mainSchema);
        $n = $serverId;
        $placed = "SELECT site_id FROM {$m}.`site_placements` WHERE server_id = {$n}";
        $siteCols = implode(', ', array_map(fn ($c) => $this->q($c), array_diff($this->columns('sites'), self::SITE_HIDDEN)));
        $heartbeat = 'status, agent_version, os_release, kernel, load1, cpu_count, mem_used_mb, mem_total_mb, disk_used_gb, disk_total_gb, '
            . 'pending_updates, security_updates, reboot_required, updates_checked_at, last_patched_at, last_seen_at, booted_at, '
            . 'db_healthy, db_unhealthy_since, db_read_only, db_replica_io, db_replica_sql, db_lag_seconds, db_last_error, db_gtid_executed, db_fenced, db_checked_at, shared_storage_ok, waf_available, host_checks, host_checked_at, binlog_round_at, binlog_errors, resources, email_status, email_status_at';

        return [
            'jobs' => ["SELECT * FROM {$m}.`jobs` WHERE server_id = {$n}", 'SELECT, UPDATE (status, attempts, started_at, finished_at, log, payload, run_after)'],
            // Its jobs' output, a line at a time (JobQueue::log), folded into jobs.log when a job stops.
            'job_log_lines' => ["SELECT * FROM {$m}.`job_log_lines` WHERE job_id IN (SELECT id FROM {$m}.`jobs` WHERE server_id = {$n})", 'SELECT, INSERT (job_id, line), DELETE'],
            'migrations' => ["SELECT * FROM {$m}.`migrations`", 'SELECT'],
            'servers' => ["SELECT * FROM {$m}.`servers` WHERE id = {$n}", "SELECT, UPDATE ({$heartbeat})"],
            'sites' => ["SELECT {$siteCols} FROM {$m}.`sites` WHERE id IN ({$placed})", 'SELECT, UPDATE (status, status_message, php_version, current_release)'],
            // Each site's share on a shared host (SiteLimits, DatabaseProvisioner::connectionLimit): only the limit columns,
            // only for the customers whose sites or databases it holds.
            'users' => ["SELECT id, site_php_workers, site_memory_mb, site_disk_gb, site_db_connections FROM {$m}.`users` WHERE id IN (SELECT user_id FROM {$m}.`sites` WHERE id IN ({$placed})) OR id IN (SELECT user_id FROM {$m}.`databases` WHERE server_id = {$n})", 'SELECT'],
            'site_placements' => ["SELECT * FROM {$m}.`site_placements` WHERE server_id = {$n}", 'SELECT, UPDATE (status, status_message, release_id), DELETE'],
            'zones' => ["SELECT id, name, cf_zone_id, aop_enabled FROM {$m}.`zones` WHERE id IN (SELECT zone_id FROM {$m}.`sites` WHERE id IN ({$placed}))", 'SELECT'],
            // Extra domains on its sites (and Desk cloud organisations' own): nginx answers for the live ones.
            'site_hostnames' => ["SELECT id, site_id, hostname, mode, route, status, ssl_status, active_at FROM {$m}.`site_hostnames` WHERE site_id IN ({$placed})", 'SELECT'],
            'ssh_keys' => ["SELECT * FROM {$m}.`ssh_keys` WHERE site_id IN ({$placed})", 'SELECT'],
            'databases' => ["SELECT * FROM {$m}.`databases` WHERE server_id = {$n}", 'SELECT, UPDATE (status, schema_open_until, size_mb, size_at), DELETE'],
            // Its own backups. Never storage_key or verified_at (the control server names and checks each
            // object), and no DELETE: retention runs on the control server only (BackupBroker).
            'backups' => ["SELECT * FROM {$m}.`backups` WHERE server_id = {$n}", 'SELECT, INSERT (site_id, scope, server_id, kind, label, status, trigger_type, encrypted, key_id, started_at, binlog_from_file, binlog_from_pos, binlog_to_file, binlog_to_pos), UPDATE (status, size_bytes, error, finished_at)'],
            // Requests for presigned backup links, which the control server answers.
            'backup_grants' => ["SELECT * FROM {$m}.`backup_grants` WHERE server_id = {$n}", 'SELECT, INSERT (server_id, op, backup_id, size_bytes), UPDATE (status, error)'],
            // The backup keys of the accounts it hosts, sealed to its own key (BackupKeys).
            'node_backup_keys' => ["SELECT * FROM {$m}.`node_backup_keys` WHERE server_id = {$n}", 'SELECT'],
            'deployments' => ["SELECT * FROM {$m}.`deployments` WHERE site_id IN ({$placed})", 'SELECT'],
            // Source code validation: the first server writes each deploy's checks; every server its drift.
            'code_checks' => ["SELECT * FROM {$m}.`code_checks` WHERE site_id IN ({$placed})", 'SELECT, INSERT (site_id, deployment_id, commit_sha, status, blocked, files, summary, findings, created_at)'],
            'code_drift' => ["SELECT * FROM {$m}.`code_drift` WHERE server_id = {$n}", 'SELECT, INSERT (site_id, server_id, release_id, status, added, changed, removed, php_changes, findings, checked_at), UPDATE (release_id, status, added, changed, removed, php_changes, findings, checked_at)'],
            'deployment_nodes' => ["SELECT * FROM {$m}.`deployment_nodes` WHERE server_id = {$n}", 'SELECT, UPDATE (status, log, started_at, finished_at)'],
            'site_workers' => ["SELECT * FROM {$m}.`site_workers` WHERE site_id IN ({$placed})", 'SELECT'],
            'site_metrics' => ["SELECT * FROM {$m}.`site_metrics` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE'],
            // Requests by route an hour at a time (Metrics, Apm\Routes).
            'route_stats' => ["SELECT * FROM {$m}.`route_stats` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE'],
            // Staging refreshes its database server copies (StagingData).
            'staging_refreshes' => ["SELECT * FROM {$m}.`staging_refreshes` WHERE server_id = {$n}", 'SELECT, UPDATE (status, summary, error, finished_at)'],
            // The packages its sites' lockfiles list (Packages).
            'site_packages' => ["SELECT * FROM {$m}.`site_packages` WHERE site_id IN ({$placed})", 'SELECT, INSERT, UPDATE, DELETE'],
            // Its sites' scheduler, workers and queues (AppHealth).
            'app_health' => ["SELECT * FROM {$m}.`app_health` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE'],
            // Slow queries of the databases it hosts, by shape (Apm\SlowQueries).
            // Decoy customers (Decoys): it plants and removes those in databases it holds, and looks for its sites' ones in requests.
            'decoys' => ["SELECT id, site_id, database_id, first_name, last_name, email, token, status, table_name, key_column, key_value, email_column, error, planted_at, removed_at FROM {$m}.`decoys` WHERE database_id IN (SELECT id FROM {$m}.`databases` WHERE server_id = {$n}) OR site_id IN ({$placed})", 'SELECT, UPDATE (status, table_name, key_column, key_value, email_column, error, planted_at, removed_at)'],
            // Rows read and bytes downloaded per site an hour (DataWatch): its own numbers only.
            'data_reads' => ["SELECT * FROM {$m}.`data_reads` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE'],
            'slow_queries' => ["SELECT * FROM {$m}.`slow_queries` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE'],
            // New lines of its sites' error logs (AppLogs), folded into issues by the control server: add only.
            'error_events' => ["SELECT * FROM {$m}.`error_events` WHERE server_id = {$n} AND site_id IN ({$placed})", 'INSERT'],
            // Traces its sites' apps sent to its receiver and it chose to keep (Apm\Tracing): add only.
            'traces' => ["SELECT * FROM {$m}.`traces` WHERE server_id = {$n} AND site_id IN ({$placed})", 'INSERT'],
            'server_metrics' => ["SELECT * FROM {$m}.`server_metrics` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE'],
            // Its own database cluster's settings (lease fencing), never the replication password.
            'db_clusters' => ["SELECT id, name, primary_server_id, status, auto_failover, failover_after_seconds, max_lag_seconds FROM {$m}.`db_clusters` WHERE id = (SELECT db_cluster_id FROM {$m}.`servers` WHERE id = {$n})", 'SELECT'],
            'waf_exclusions' => ["SELECT * FROM {$m}.`waf_exclusions` WHERE site_id IN ({$placed})", 'SELECT'],
            // Content-Security-Policy reports for checkout pages (CspReports).
            'csp_reports' => ["SELECT * FROM {$m}.`csp_reports` WHERE server_id = {$n}", 'SELECT, INSERT'],
            'waf_events' => ["SELECT * FROM {$m}.`waf_events` WHERE server_id = {$n}", 'SELECT, INSERT'],
            // Incident evidence it collects (Evidence): its own part, and the archive's pieces, add only.
            'incident_parts' => ["SELECT * FROM {$m}.`incident_parts` WHERE server_id = {$n}", 'SELECT, UPDATE (status, summary, error, size, sha256, finished_at)'],
            'incident_chunks' => ["SELECT * FROM {$m}.`incident_chunks` WHERE server_id = {$n}", 'INSERT'],
            // Live firewall tests sent through its nginx (WafLiveTest): the request in, the verdict out.
            'waf_live_tests' => ["SELECT * FROM {$m}.`waf_live_tests` WHERE server_id = {$n} AND site_id IN ({$placed})", 'SELECT, UPDATE (status, verdict, mode, score, threshold, rules, http_status, error, finished_at)'],
            'egress_events' => ["SELECT * FROM {$m}.`egress_events` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE (hits, last_seen, host, mode)'],
            // The platform's own servers, which every site may reach even with an outbound allowlist.
            'egress_peers' => ["SELECT id, public_ipv4, public_ipv6, private_ip FROM {$m}.`servers`", 'SELECT'],
            // Its own security events (SecuritySentinel); the control server alerts and bans.
            'security_events' => ["SELECT * FROM {$m}.`security_events` WHERE server_id = {$n}", 'SELECT, INSERT (server_id, site_id, kind, severity, summary, detail, client_ip, person, event_key, occurred_at)'],
            // Addresses refused a few times on a site (mh-probe notices), added up across the platform by the control server.
            'probe_touches' => ["SELECT * FROM {$m}.`probe_touches` WHERE server_id = {$n}", 'INSERT (server_id, site_id, client_ip, score, occurred_at)'],
            // The decoy credentials it plants beside its sites' files (Canaries).
            // Its logs, as they are written (LogShipper): it can add, never read back, change or remove.
            'log_chunks' => ["SELECT id, server_id, source, line_count, bytes, gz, sha256, first_at FROM {$m}.`log_chunks` WHERE server_id = {$n}", 'INSERT (server_id, source, line_count, bytes, gz, sha256, first_at)'],
            'canaries' => ["SELECT id, site_id, kind, value FROM {$m}.`canaries` WHERE site_id IN ({$placed})", 'SELECT'],
            'probe_alerts' => ["SELECT * FROM {$m}.`probe_alerts` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE (action)'],
            // The panel's Data tab (Data\Agent): requests for this server's databases, answered here.
            'db_requests' => ["SELECT * FROM {$m}.`db_requests` WHERE server_id = {$n}", 'SELECT, UPDATE (status, result, rows_returned, affected, duration_ms, error, started_at, finished_at)'],
            'db_exports' => ["SELECT * FROM {$m}.`db_exports` WHERE server_id = {$n}", 'SELECT, UPDATE (status, size_bytes, rows_written, error, finished_at)'],
            'db_imports' => ["SELECT * FROM {$m}.`db_imports` WHERE server_id = {$n}", 'SELECT, UPDATE (status, processed_bytes, statements, error, started_at, finished_at, updated_at)'],
            // API email servers (EmailAgent): their own release installs, and only the packages those name.
            'email_update_runs' => ["SELECT * FROM {$m}.`email_update_runs` WHERE server_id = {$n}", 'SELECT, UPDATE (status, from_version, to_version, output, started_at, finished_at)'],
            'email_releases' => ["SELECT * FROM {$m}.`email_releases` WHERE id IN (SELECT release_id FROM {$m}.`email_update_runs` WHERE server_id = {$n})", 'SELECT'],
            'email_release_chunks' => ["SELECT * FROM {$m}.`email_release_chunks` WHERE release_id IN (SELECT release_id FROM {$m}.`email_update_runs` WHERE server_id = {$n} AND status IN ('queued','running'))", 'SELECT'],
            'patch_runs' => ["SELECT * FROM {$m}.`patch_runs` WHERE server_id = {$n}", 'SELECT, INSERT, UPDATE'],
            // Vulnerability scans: its own results, for its own sites only.
            'vuln_scan_hosts' => ["SELECT * FROM {$m}.`vuln_scan_hosts` WHERE server_id = {$n}", 'SELECT, UPDATE (status, advisories, detail, finished_at)'],
            'vuln_findings' => ["SELECT * FROM {$m}.`vuln_findings` WHERE server_id = {$n} AND (site_id IS NULL OR site_id IN ({$placed}))", 'SELECT, INSERT, DELETE'],
            // CIS benchmark scans: its own score and failures.
            'cis_scan_hosts' => ["SELECT * FROM {$m}.`cis_scan_hosts` WHERE server_id = {$n}", 'SELECT, UPDATE (status, os, passed, failed, other, score, detail, finished_at)'],
            'cis_failures' => ["SELECT * FROM {$m}.`cis_failures` WHERE server_id = {$n}", 'SELECT, INSERT, DELETE'],
        ];
    }

    /** Create or refresh the node's schema, views, user and grants. Returns the generated password when the user was created. */
    public function apply(int $serverId, string $host, ?string $password = null, bool $requireTls = true): ?string
    {
        $schema = $this->q(self::schemaFor($this->mainSchema, $serverId));
        $account = $this->account($serverId, $host);
        $this->admin->exec("CREATE DATABASE IF NOT EXISTS {$schema} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci");

        $created = null;
        $exists = (bool) $this->admin->query('SELECT COUNT(*) FROM mysql.user WHERE user = ' . $this->admin->quote(self::userFor($serverId)) . ' AND host = ' . $this->admin->quote($host))->fetchColumn();
        if (!$exists) {
            $created = $password ?? bin2hex(random_bytes(24));
            $this->admin->exec("CREATE USER {$account} IDENTIFIED BY " . $this->admin->quote($created) . ($requireTls ? ' REQUIRE SSL' : ''));
        } elseif ($password !== null) {
            $this->admin->exec("ALTER USER {$account} IDENTIFIED BY " . $this->admin->quote($password));
            $created = $password;
        }

        // Start from nothing on every apply so removed privileges really go.
        $this->admin->exec("REVOKE ALL PRIVILEGES, GRANT OPTION FROM {$account}");
        $this->admin->exec("GRANT USAGE ON *.* TO {$account}");

        $existing = array_column($this->admin->query("SELECT table_name AS t FROM information_schema.views WHERE table_schema = " . $this->admin->quote(self::schemaFor($this->mainSchema, $serverId)))->fetchAll(PDO::FETCH_ASSOC), 't');
        $definitions = $this->definitions($serverId);
        foreach ($definitions as $view => [$select, $grants]) {
            $check = str_contains($grants, 'INSERT') || str_contains($grants, 'UPDATE') || str_contains($grants, 'DELETE') ? ' WITH CASCADED CHECK OPTION' : '';
            $this->admin->exec("CREATE OR REPLACE SQL SECURITY DEFINER VIEW {$schema}.{$this->q($view)} AS {$select}{$check}");
            $this->admin->exec("GRANT {$grants} ON {$schema}.{$this->q($view)} TO {$account}");
        }
        foreach (array_diff($existing, array_keys($definitions)) as $stale) {
            $this->admin->exec("DROP VIEW IF EXISTS {$schema}.{$this->q((string) $stale)}");
        }
        return $created;
    }

    /** Remove a node's user and schema (retiring a server). */
    public function revoke(int $serverId): void
    {
        foreach ($this->admin->query('SELECT host FROM mysql.user WHERE user = ' . $this->admin->quote(self::userFor($serverId)))->fetchAll(PDO::FETCH_COLUMN) as $host) {
            $this->admin->exec('DROP USER IF EXISTS ' . $this->account($serverId, (string) $host));
        }
        $this->admin->exec('DROP DATABASE IF EXISTS ' . $this->q(self::schemaFor($this->mainSchema, $serverId)));
    }

    /**
     * Lock or unlock a node's account (isolating a server): a locked account
     * can't sign in, and its open sessions are killed so they can't carry on.
     */
    public function setLocked(int $serverId, bool $locked): void
    {
        $user = self::userFor($serverId);
        foreach ($this->admin->query('SELECT host FROM mysql.user WHERE user = ' . $this->admin->quote($user))->fetchAll(PDO::FETCH_COLUMN) as $host) {
            $this->admin->exec('ALTER USER ' . $this->account($serverId, (string) $host) . ($locked ? ' ACCOUNT LOCK' : ' ACCOUNT UNLOCK'));
        }
        if ($locked) {
            foreach ($this->admin->query('SELECT id FROM information_schema.processlist WHERE user = ' . $this->admin->quote($user))->fetchAll(PDO::FETCH_COLUMN) as $id) {
                try {
                    $this->admin->exec('KILL ' . (int) $id);
                } catch (\PDOException) {
                    // Gone already.
                }
            }
        }
    }

    /** Whether every one of a node's accounts is locked (false when it has none). */
    public function locked(int $serverId): bool
    {
        $rows = $this->admin->query("SELECT account_locked FROM mysql.user WHERE user = " . $this->admin->quote(self::userFor($serverId)))->fetchAll(PDO::FETCH_COLUMN);
        return $rows !== [] && !in_array('N', $rows, true);
    }

    /** @return list<string> */
    private function columns(string $table): array
    {
        $stmt = $this->admin->prepare('SELECT column_name FROM information_schema.columns WHERE table_schema = ? AND table_name = ? ORDER BY ordinal_position');
        $stmt->execute([$this->mainSchema, $table]);
        return $stmt->fetchAll(PDO::FETCH_COLUMN);
    }

    private function account(int $serverId, string $host): string
    {
        if (!preg_match('/^[0-9a-fA-F.:%]+$|^localhost$/', $host)) {
            throw new \InvalidArgumentException("Invalid host for node database user: {$host}");
        }
        return $this->admin->quote(self::userFor($serverId)) . '@' . $this->admin->quote($host);
    }

    private function q(string $identifier): string
    {
        if (!preg_match('/^[A-Za-z0-9_]+$/', $identifier)) {
            throw new \InvalidArgumentException("Invalid identifier {$identifier}");
        }
        return '`' . $identifier . '`';
    }
}
