<?php
declare(strict_types=1);

namespace ManageHost\Alerts;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Mail\GhostParse;
use ManageHost\Mail\MailException;

/**
 * Email alerts for the platform's administrators.
 *
 * Every minute the control worker looks for problems and records each as an
 * alert with a stable key (`server.offline:3`). Two kinds:
 *
 *  - conditions (a server offline, a disk nearly full, replication broken):
 *    open while true, emailed when they start, again every repeat_hours
 *    while they last, and once more when they clear;
 *  - events (a failed job, a database failover): emailed once.
 *
 * Whatever is waiting goes out as ONE digest email per run, to every active
 * administrator who hasn't opted out (plus alerts.recipients), through
 * GhostParse. At most alerts.max_per_hour emails an hour; anything held back
 * goes in the next one. A failed send is retried after five minutes.
 *
 * If the worker itself stops, the control server's heartbeat notices (the
 * worker touches a file every minute) and runs this instead.
 */
final class Alerts
{
    /** Job types that fail routinely or are retried by design: not worth an email. */
    private const QUIET_JOBS = ['site.log_tail', 'autoscale.evaluate', 'site.command'];

    /** @var callable|null */
    private $transport;

    public function __construct(private readonly Database $db, ?callable $transport = null)
    {
        $this->transport = $transport;
    }

    public static function aliveFile(): string
    {
        return rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/worker-alive';
    }

    /** The control worker calls this every minute. */
    public static function workerAlive(): void
    {
        $file = self::aliveFile();
        if (!is_dir(dirname($file))) {
            @mkdir(dirname($file), 0700, true);
        }
        @touch($file);
        clearstatcache(true, $file);
    }

    /** Evaluate, record and send. Returns the number of alerts emailed. */
    public function run(?int $now = null): int
    {
        $now ??= time();
        $this->evaluate($now);
        try {
            (new Push($this->db))->send($now);
        } catch (\Throwable $e) {
            fwrite(STDERR, "push alerts: {$e->getMessage()}\n");
        }
        try {
            (new WebPush($this->db))->send($now);
        } catch (\Throwable $e) {
            fwrite(STDERR, "device notifications: {$e->getMessage()}\n");
        }
        return $this->notify($now);
    }

    // ------------------------------------------------------------ evaluate

    /** Record what's wrong now; resolve conditions that have cleared. */
    public function evaluate(int $now): void
    {
        $found = [...$this->conditions($now), ...$this->events($now)];
        $at = gmdate('Y-m-d H:i:s', $now);
        $seen = [];
        foreach ($found as $a) {
            $seen[$a['key']] = true;
            $row = $this->db->first('SELECT id, status, one_shot FROM alerts WHERE alert_key = ?', [$a['key']]);
            if ($row === null) {
                $this->db->insert('alerts', [
                    'alert_key' => $a['key'], 'kind' => $a['kind'], 'severity' => $a['severity'],
                    'subject' => mb_substr($a['subject'], 0, 255), 'detail' => $a['detail'], 'url' => $a['url'],
                    'one_shot' => $a['one_shot'] ? 1 : 0, 'status' => 'open', 'opened_at' => $at,
                ]);
            } elseif ($row['status'] === 'resolved' && !(int) $row['one_shot']) {
                // The same condition again: a fresh alert.
                $this->db->update('alerts', [
                    'status' => 'open', 'opened_at' => $at, 'resolved_at' => null, 'last_notified_at' => null,
                    'notify_count' => 0, 'resolve_notified' => 0, 'pushed_at' => null, 'push_resolved' => 0, 'severity' => $a['severity'],
                    'acked_by' => null, 'acked_at' => null, 'ack_note' => null,
                    'subject' => mb_substr($a['subject'], 0, 255), 'detail' => $a['detail'], 'url' => $a['url'],
                ], 'id = ?', [$row['id']]);
            } elseif ($row['status'] === 'open') {
                $this->db->update('alerts', ['severity' => $a['severity'], 'subject' => mb_substr($a['subject'], 0, 255), 'detail' => $a['detail']], 'id = ?', [$row['id']]);
            }
        }
        foreach ($this->db->all("SELECT id, alert_key FROM alerts WHERE status = 'open' AND one_shot = 0") as $open) {
            if (!isset($seen[$open['alert_key']])) {
                $this->db->update('alerts', ['status' => 'resolved', 'resolved_at' => $at], 'id = ?', [$open['id']]);
            }
        }
    }

    /**
     * Lasting conditions, checked fresh every run.
     * @return list<array{key: string, kind: string, severity: string, subject: string, detail: ?string, url: ?string, one_shot: bool}>
     */
    public function conditions(int $now): array
    {
        $out = [];
        $add = static function (string $key, string $kind, string $severity, string $subject, ?string $detail, ?string $url) use (&$out): void {
            $out[] = ['key' => $key, 'kind' => $kind, 'severity' => $severity, 'subject' => $subject, 'detail' => $detail, 'url' => $url, 'one_shot' => false];
        };

        $file = self::aliveFile();
        clearstatcache(true, $file); // a long-running worker would otherwise read its own stale mtime
        if (is_file($file) && filemtime($file) < $now - 300) {
            $add('worker.down', 'worker', 'critical', 'The control worker has stopped', 'No job has been processed for ' . self::ago($now - (int) filemtime($file)) . '. Nothing is provisioned, deployed or failed over until it runs: check `systemctl status managehost-worker` on the control server.', '/jobs');
        }

        // Alerts that can't get out: each channel is told about the other.
        try {
            foreach (['email' => 'Alert emails are failing', 'push' => 'Push alerts are failing'] as $channel => $subject) {
                if (($since = Deadman::failingSince($this->db, $channel)) !== null && strtotime("{$since[0]} UTC") <= $now - 900) {
                    $add("alerts.{$channel}_failing", 'alerts', 'critical', $subject, "Every attempt since {$since[0]} UTC has failed. Last error: {$since[1]}", '/alerts');
                }
            }
        } catch (\PDOException) {
            // before the migration
        }

        // The WILDYE firewall: edge servers in service that have gone quiet, and
        // Let's Encrypt certificates on sites' servers that failed to renew.
        try {
            foreach ($this->db->all("SELECT name, last_seen_at FROM edge_nodes WHERE status = 'active'") as $n) {
                if (!\ManageHost\Edge\EdgeNodes::online($n, $now)) {
                    $add("edge.offline.{$n['name']}", 'edge', 'critical', "Edge server {$n['name']} isn't checking in",
                        ($n['last_seen_at'] ? 'Last heard from ' . self::ago($now - (int) strtotime($n['last_seen_at'] . ' UTC')) . ' ago.' : 'It has never connected.')
                        . ' Sites on the WILDYE firewall still point at it, so some visitors may not get through: check it, or take it out of service under Edge servers.', '/edge');
                }
            }
            // Edges that don't answer visitors (fetched every minute), and sites the fallback put on Cloudflare.
            foreach ($this->db->all("SELECT name, down_since, probe_error FROM edge_nodes WHERE status = 'active' AND down_since IS NOT NULL") as $n) {
                $add("edge.down.{$n['name']}", 'edge', 'critical', "Edge server {$n['name']} isn't answering visitors",
                    'Since ' . $n['down_since'] . ' UTC: ' . ($n['probe_error'] ?? 'no answer') . '. Its addresses were taken out of DNS for sites whose DNS we host; sites on customers\' own DNS still point at it.', '/edge');
            }
            $fallen = $this->db->all("SELECT domain FROM sites WHERE edge_fallback_at IS NOT NULL ORDER BY domain LIMIT 20");
            if ($fallen !== []) {
                $add('edge.fallback', 'edge', 'critical', count($fallen) . ' site(s) moved to Cloudflare: the WILDYE edge is down',
                    implode(', ', array_column($fallen, 'domain')) . '. They go back on their own once every edge server has answered for ' . \ManageHost\Edge\EdgeFailover::settings()['failback_minutes'] . ' minutes.', '/edge');
            }
            foreach ($this->db->all("SELECT name, held_reason FROM edge_nodes WHERE held_reason IS NOT NULL AND status <> 'retired'") as $n) {
                $add("edge.held.{$n['name']}", 'edge', 'warning', "Edge server {$n['name']} is kept running for customers' own DNS", (string) $n['held_reason'], '/edge');
            }
            foreach ($this->db->all("SELECT id, name, update_message FROM edge_nodes WHERE update_state = 'failed' AND status <> 'retired'") as $n) {
                $add("edge.update_failed.{$n['name']}", 'edge', 'warning', "Edge server {$n['name']} couldn't be updated in place", (string) $n['update_message'], "/edge/servers/{$n['id']}");
            }
            foreach ($this->db->all("SELECT id, domain, dns_check_message FROM sites WHERE dns_check_ok = 0 AND status = 'active' AND edge = 'wildye' AND created_at < ?", [gmdate('Y-m-d H:i:s', $now - 86400)]) as $s) {
                $add("edge.own_dns.{$s['id']}", 'edge', 'warning', "{$s['domain']}: its DNS doesn't point at the WILDYE edge", (string) $s['dns_check_message'], "/sites/{$s['id']}/edge");
            }
            foreach ($this->db->all("SELECT id, name, provider_message FROM edge_nodes WHERE provider = 'katapult' AND provider_state = 'failed' AND created_at >= ?", [gmdate('Y-m-d H:i:s', $now - 3 * 86400)]) as $n) {
                $add("edge.create_failed.{$n['id']}", 'edge', 'warning', "Edge server {$n['name']} couldn't be created", (string) $n['provider_message'], '/edge');
            }
            // The roll-out put a site back on Cloudflare, or couldn't move it (shown for three days).
            foreach ($this->db->all("SELECT r.id, r.status, r.message, s.domain FROM edge_rollouts r JOIN sites s ON s.id = r.site_id WHERE r.status IN ('rolled_back','failed') AND r.finished_at >= ?", [gmdate('Y-m-d H:i:s', $now - 3 * 86400)]) as $r) {
                $add("edge.rollout.{$r['id']}", 'edge', 'warning', $r['status'] === 'rolled_back' ? "{$r['domain']} was put back on Cloudflare" : "{$r['domain']} wasn't moved to the WILDYE firewall",
                    (string) $r['message'], '/edge/rollout');
            }
            foreach ($this->db->all("SELECT id, domain, cert_expires_at, cert_renew_error FROM sites WHERE cert_issuer IN ('letsencrypt','platform') AND status <> 'deleting' AND cert_expires_at IS NOT NULL AND cert_expires_at < ?", [gmdate('Y-m-d H:i:s', $now + 14 * 86400)]) as $s) {
                $add("cert.letsencrypt.{$s['id']}", 'certificate', strtotime($s['cert_expires_at'] . ' UTC') < $now + 3 * 86400 ? 'critical' : 'warning',
                    "{$s['domain']}: certificate expires " . substr((string) $s['cert_expires_at'], 0, 10),
                    'The Let\'s Encrypt certificate on its servers hasn\'t renewed' . ($s['cert_renew_error'] ? ': ' . $s['cert_renew_error'] : '.'), "/sites/{$s['id']}/edge");
            }
        } catch (\PDOException) {
            // before the migration
        }

        // Shared hosting short of room, with no new host on its way (Katapult off, or its limit reached).
        $hosting = new \ManageHost\Services\SharedHosting($this->db);
        $room = $hosting->room();
        $spare = max(1, (int) Config::get('hosting.spare_sites', 10));
        if ($room < $spare && !$this->db->scalar("SELECT 1 FROM servers WHERE shared_host = 1 AND provider = 'katapult' AND provider_state IN ('creating','building','enrolling','starting','refreshing') LIMIT 1")) {
            $max = (int) Config::get('katapult.max_nodes', 4);
            $keep = (int) Config::get('hosting.keep_for_bursts', 2);
            $why = !\ManageHost\Cloud\CloudNodes::enabled() || !Config::get('hosting.auto_grow', true)
                ? 'Shared hosts are only added by hand: add a server and tick "New sites can go here" on its page, or set up Katapult so they are built automatically.'
                : "No new host can be built: the Katapult limit (katapult.max_nodes = {$max}, keeping {$keep} for busy sites) is reached. Raise the limit with Katapult and in config.php, or make room.";
            $add('hosting.full', 'capacity', $room === 0 ? 'critical' : 'warning', $room === 0 ? 'Shared hosting is full' : "Shared hosting has room for {$room} more sites",
                $why . ($room === 0 ? ' New sites still go to the least busy host.' : ''), '/servers');
        }

        // Backups that should be in the locked copy at the second provider by now.
        if (\ManageHost\Backup\Offsite::enabled()) {
            $late = \ManageHost\Backup\Offsite::late($this->db, $now);
            if ($late !== []) {
                $why = array_values(array_filter(array_column($late, 'error')));
                $add('backup.offsite_late', 'backup', 'critical', count($late) . ' backup(s) not yet in the locked copy',
                    'Backups finished more than ' . \ManageHost\Backup\Offsite::LATE_HOURS . ' hours ago are missing from the second provider, so they could still be deleted along with the main bucket. '
                    . ($why !== [] ? 'Last error: ' . $why[0] : 'Check `mh backup offsite status` on the control server.'), '/backups');
            }
        }

        // Backups and binary log shipping that should have run by now (a failed one has its own alert).
        try {
            $fresh = new \ManageHost\Backup\Freshness($this->db);
            foreach ($fresh->late($now) as $serverId => $late) {
                $what = $late['sites'] !== [] ? count($late['sites']) . ' site(s) on ' . $late['server'] . ' are behind on backups' : "{$late['server']} hasn't backed itself up";
                $lines = $late['sites'];
                if ($late['own'] !== null && $late['sites'] !== []) {
                    $lines[] = "{$late['server']}: {$late['own']}";
                } elseif ($late['own'] !== null) {
                    $lines[] = ucfirst($late['own']) . '.';
                }
                $add("backup.late:{$serverId}", 'backup', 'critical', $what,
                    implode("\n", array_slice($lines, 0, 15)) . (count($lines) > 15 ? "\n…and " . (count($lines) - 15) . ' more' : '')
                    . "\nScheduled backups run hourly from managehost-backup.timer on each server: check `systemctl status managehost-backup.timer` and `journalctl -u managehost-backup` on {$late['server']}.", '/backups');
            }
            foreach ($fresh->binlogs($now) as $b) {
                if ($b['stopped'] !== null) {
                    $add("backup.binlog:{$b['id']}", 'backup', 'critical', "Point-in-time recovery has stopped on {$b['name']}",
                        "No binary log round since {$b['stopped']}" . ($b['stopped'] !== 'never' ? ' UTC' : '') . ", so its databases can't be put back to a moment after that. Check `systemctl status managehost-binlog.timer` and `journalctl -u managehost-binlog` on it.", '/backups');
                } else {
                    $add("backup.binlog:{$b['id']}", 'backup', 'warning', "Point-in-time recovery has problems on {$b['name']}", (string) $b['errors'], '/backups');
                }
            }
        } catch (\PDOException) {
            // before the migration
        }

        // Zones whose Cloudflare settings or DNS no longer match what the panel set (CloudflareWatch, hourly).
        if (\ManageHost\Security\CloudflareWatch::enabled()) {
            foreach ((array) ((WatchState::get($this->db, 'cloudflare') ?? [])['drift'] ?? []) as $d) {
                if (is_array($d) && isset($d['key'], $d['subject'])) {
                    $add((string) $d['key'], 'cloudflare', $d['severity'] === 'critical' ? 'critical' : 'warning', (string) $d['subject'], (string) ($d['detail'] ?? ''), (string) ($d['url'] ?? '/dns'));
                }
            }
        }

        // Domains: registrations running out, being deleted, or not pointing at Cloudflare (DomainWatch, daily).
        if (\ManageHost\Security\DomainWatch::enabled()) {
            try {
                foreach ((new \ManageHost\Security\DomainWatch($this->db))->problems($now) as $p) {
                    $add($p['key'], 'domain', $p['severity'], $p['subject'], $p['detail'], '/dns');
                }
            } catch (\PDOException) {
                // before the migration
            }
        }

        $percent = (int) Config::get('alerts.disk_percent', 90);
        $lag = (int) Config::get('alerts.replication_lag_seconds', 300);
        $servers = $this->db->all(
            "SELECT s.*, (SELECT COUNT(*) FROM patch_runs r WHERE r.server_id = s.id AND r.status IN ('draining','running','waiting')) AS patching,
                    (SELECT COUNT(*) FROM site_placements p JOIN sites x ON x.id = p.site_id WHERE p.server_id = s.id AND x.waf_mode <> 'off') AS waf_sites
               FROM servers s WHERE s.status <> 'retired' AND (s.provider_state IS NULL OR s.provider_state NOT IN ('destroying','destroyed','stopping','stopped','starting','refreshing'))",
        );
        foreach ($servers as $s) {
            $id = (int) $s['id'];
            $name = (string) $s['name'];
            $url = "/servers/{$id}";
            if ($s['status'] === 'offline' && !(int) $s['patching']) {
                $recovery = ($s['kind'] ?? 'web') === 'edge' ? ' This is a WILDYE edge server: its agent has stopped reporting. If the edge itself stops answering visitors, ManageHost takes it out of DNS by itself (see Edge); otherwise check `systemctl status managehost-edge-agent` on it.' : (($s['kind'] ?? 'web') === 'email' ? ' This is an API email server: inbound mail and the API are probably down (senders retry for days), and its logs have stopped.' : (\ManageHost\Provisioning\Recovery::enabled() && $s['role'] === 'node'
                    ? ' Its sites are recovered on other servers once it has been silent for ' . \ManageHost\Provisioning\Recovery::afterMinutes() . ' minutes and stops answering on the network.'
                    : ($s['role'] === 'control' ? ' The control server runs recovery itself, so its sites wait for it.' : ' Automatic recovery is off (recovery.enabled).')));
                $add("server.offline:{$id}", 'server', 'critical', "{$name} is offline", 'Last heartbeat ' . ($s['last_seen_at'] ? $s['last_seen_at'] . ' UTC' : 'never') . '.' . $recovery, $url);
                continue; // its other figures are stale
            }
            if ($s['status'] !== 'active') {
                continue;
            }
            $host = json_decode((string) ($s['host_checks'] ?? ''), true);
            if (is_array($host)) {
                if (($host['malware'] ?? '') === 'found') {
                    $add("server.malware:{$id}", 'security', 'critical', "Malware found on {$name}", ($host['malware_detail'] ?? '') . '. Nothing was deleted: look at each file, clean or restore the site, and rotate its secrets (or, for a false positive, run `mh malware ignore <path>` on that server).', '/security');
                }
                if (($host['integrity'] ?? '') === 'changed') {
                    $add("server.integrity:{$id}", 'security', 'warning', "Files changed on {$name}", ($host['integrity_detail'] ?? '') . '. If you made the change, run `mh integrity accept --reason="…"` on that server; if not, treat it as an incident.', '/security');
                }
            }
            if (\ManageHost\Security\LogShipper::enabled() && ($sent = \ManageHost\Security\LogArchive::lastSeen($this->db, $id)) !== null && strtotime("{$sent} UTC") < $now - 900) {
                // Heartbeats come every five minutes: the sentinel is stopped, or someone stopped it.
                $add("server.logs:{$id}", 'security', 'critical', "{$name} has stopped sending its logs", "Nothing since {$sent} UTC. " . (in_array($s['kind'] ?? 'web', ['email', 'edge'], true) ? "Its logs are sent by managehost-{$s['kind']}-agent: check `systemctl status managehost-{$s['kind']}-agent` on it." : 'Its logs and its watch for shells, destructive commands and decoy credentials both run in managehost-sentinel: check `systemctl status managehost-sentinel` on it.') . " If nobody stopped it, treat it as an incident.", '/security');
            }
            if (($s['kind'] ?? 'web') === 'email' && is_array($mail = json_decode((string) ($s['email_status'] ?? ''), true))) {
                foreach (\ManageHost\Email\EmailAgent::problems($mail, $name, $now) as [$what, $severity, $subject, $detail]) {
                    $add("{$what}:{$id}", 'server', $severity, $subject, $detail, $url);
                }
            }
            if (($s['kind'] ?? 'web') === 'edge' && is_array($edge = json_decode((string) ($s['edge_status'] ?? ''), true))) {
                foreach (\ManageHost\Edge\EdgeAgent::problems($edge, $name, $now) as $p) {
                    $add("{$p['key']}:{$id}", 'server', $p['severity'], $p['subject'], $p['detail'], $url);
                }
            }
            $res = json_decode((string) ($s['resources'] ?? ''), true);
            if (is_array($res) && isset($res['at']) && strtotime($res['at'] . ' UTC') >= $now - 600) {
                foreach (\ManageHost\Provisioning\Resources::problems($res, $name, $now) as [$what, $severity, $subject, $detail]) {
                    $add("server.{$what}:{$id}", 'server', $severity, $subject, $detail, $url);
                }
            }
            if ((float) $s['disk_total_gb'] > 0 && (float) $s['disk_used_gb'] / (float) $s['disk_total_gb'] * 100 >= $percent) {
                $used = (int) round((float) $s['disk_used_gb'] / (float) $s['disk_total_gb'] * 100);
                $add("server.disk:{$id}", 'server', $used >= 97 ? 'critical' : 'warning', "{$name} disk is {$used}% full", "{$s['disk_used_gb']} GB of {$s['disk_total_gb']} GB used.", $url);
            }
            if ($s['shared_storage_path'] && $s['shared_storage_ok'] !== null && (int) $s['shared_storage_ok'] === 0) {
                $add("server.storage:{$id}", 'storage', 'critical', "Network storage is not available on {$name}", "{$s['shared_storage_path']} is not mounted or not answering. Uploads on sites using network storage fail on this server.", $url);
            }
            if ($s['waf_available'] !== null && (int) $s['waf_available'] === 0 && (int) $s['waf_sites'] > 0) {
                $add("server.waf:{$id}", 'waf', 'warning', "The WAF isn't running on {$name}", "{$s['waf_sites']} site(s) with the firewall on are served uninspected here. Run the updater on this server and read its WAF lines.", $url);
            }
            if ($s['db_cluster_id'] !== null) {
                $cluster = '/db-clusters/' . (int) $s['db_cluster_id'];
                if ($s['db_healthy'] !== null && (int) $s['db_healthy'] === 0) {
                    $add("db.unhealthy:{$id}", 'database', 'critical', "MySQL on {$name} is not healthy", $s['db_last_error'] ? (string) $s['db_last_error'] : null, $cluster);
                } elseif ($s['db_role'] === 'replica' && ($s['db_replica_io'] !== null || $s['db_replica_sql'] !== null)
                    && ($s['db_replica_io'] !== 'Yes' || $s['db_replica_sql'] !== 'Yes')) {
                    $add("db.replication:{$id}", 'database', 'critical', "Database replication has stopped on {$name}", "IO: {$s['db_replica_io']}, SQL: {$s['db_replica_sql']}." . ($s['db_last_error'] ? " {$s['db_last_error']}" : '') . ' The standby is falling behind; a failover now would lose data.', $cluster);
                } elseif ($s['db_role'] === 'replica' && $s['db_lag_seconds'] !== null && (int) $s['db_lag_seconds'] >= $lag) {
                    $add("db.lag:{$id}", 'database', 'warning', "{$name} is " . self::ago((int) $s['db_lag_seconds']) . ' behind its database primary', null, $cluster);
                }
            }
        }

        // Sites being moved off a failed server.
        try {
            foreach ($this->db->all(
                "SELECT r.id, r.site_id, r.state, r.message, s.domain, f.name AS from_name FROM site_recoveries r JOIN sites s ON s.id = r.site_id JOIN servers f ON f.id = r.from_server_id
                  WHERE r.state IN ('planned','held','waiting_server','installing','databases','files','deploying') ORDER BY r.id",
            ) as $r) {
                $add("recovery.{$r['state']}:{$r['site_id']}", 'recovery', 'critical', $r['state'] === 'held' ? "{$r['domain']} isn't recovered: {$r['from_name']} still answers" : "Recovering {$r['domain']} from {$r['from_name']}", (string) $r['message'], "/sites/{$r['site_id']}");
            }
        } catch (\PDOException) {
            // before the migration
        }

        $overdue = (int) Config::get('billing.alert_after_days', 7);
        foreach ($this->db->all("SELECT id, name, company, billing_past_due_since, billing_paused_at FROM users WHERE billing_past_due_since IS NOT NULL AND billing_past_due_since <= ?", [gmdate('Y-m-d H:i:s', $now - $overdue * 86400)]) as $u) {
            $who = (string) ($u['company'] ?: $u['name']);
            $days = (int) floor(($now - strtotime($u['billing_past_due_since'] . ' UTC')) / 86400);
            $add("billing.overdue:{$u['id']}", 'billing', 'warning', "{$who} has an unpaid invoice ({$days} days)", 'Payment has failed since ' . $u['billing_past_due_since'] . ' UTC.' . ($u['billing_paused_at'] ? ' Their optional add-ons are paused.' : ' Optional add-ons are paused at 14 days.') . ' Reminder at 7 days, sites suspended at 14, deleted at 30 after a final backup (docs/BILLING.md); tick Hold on their page to stop the clock.', "/customers/{$u['id']}#billing");
        }

        foreach ($this->db->all("SELECT w.site_id, w.integrity_detail, w.checked_at, s.domain FROM wordpress_sites w JOIN sites s ON s.id = w.site_id WHERE w.integrity = 'changed' AND s.status IN ('active','suspended')") as $w) {
            $lines = array_slice(array_filter(explode("\n", (string) $w['integrity_detail'])), 0, 5);
            $add("wordpress.integrity:{$w['site_id']}", 'wordpress', 'critical', "WordPress files don't match on {$w['domain']}",
                'Checked ' . $w['checked_at'] . ' UTC: ' . implode('; ', $lines) . '. Files that differ from wordpress.org can be a break-in: look before reinstalling the plugin or core.', "/sites/{$w['site_id']}/wordpress");
        }

        // Checkout monitoring (PCI DSS 11.6.1): a checkout page that differs from its approved baseline.
        foreach ($this->db->all("SELECT p.id, p.site_id, p.path, p.status, p.status_detail, p.last_checked_at, s.domain FROM checkout_pages p JOIN sites s ON s.id = p.site_id
                                  WHERE p.status IN ('changed','target','error','review') AND s.status = 'active'") as $p) {
            $where = "{$p['domain']}{$p['path']}";
            $url = "/sites/{$p['site_id']}/checkout#page-{$p['id']}";
            match ($p['status']) {
                'target' => $add("checkout.target:{$p['id']}", 'checkout', 'critical', "Payment on {$where} doesn't go to the processor",
                    "{$p['status_detail']}. This is how card skimming looks: check the page now.", $url),
                'changed' => $add("checkout.changed:{$p['id']}", 'checkout', 'critical', "The checkout page {$where} has changed",
                    "{$p['status_detail']}. If the change was yours (an update or a new plugin), approve the check as the new baseline; if not, treat it as a break-in.", $url),
                'error' => $add("checkout.error:{$p['id']}", 'checkout', 'warning', "The checkout page {$where} couldn't be checked", (string) $p['status_detail'], $url),
                default => $add("checkout.review:{$p['id']}", 'checkout', 'warning', "Approve a baseline for {$where}",
                    'Checkout monitoring has recorded the page, but nothing is compared until an administrator approves a check as the baseline.', $url),
            };
        }

        // Cloudflare's edge blocking and challenging far more of a zone's traffic than usual.
        foreach ((new \ManageHost\Security\EdgeAnalytics($this->db))->spikes($now) as $z) {
            $add("edge.spike:{$z['zone_id']}", 'edge', 'warning', "Cloudflare is stopping an attack on {$z['name']}",
                number_format($z['events']) . " requests blocked or challenged at the edge in the 15 minutes from {$z['bucket']} UTC, against a normal " . number_format($z['baseline'], 1)
                . '. The edge is holding it off; see the addresses and rules on the zone page. Automatic "I\'m Under Attack" mode takes this into account.', "/dns/{$z['zone_id']}/edge");
        }

        // An application error happening far more than usual.
        if (Config::get('apm.alerts', true)) {
            try {
                foreach ((new \ManageHost\Apm\Errors($this->db))->spikes($now) as $e) {
                    $add("error.spike:{$e['id']}", 'errors', 'warning', "Error spike on {$e['domain']}",
                        number_format((int) $e['recent']) . ' times in the last hour (' . number_format((float) $e['before_total'] / 24, 1) . " an hour the day before): {$e['message']}",
                        "/sites/{$e['site_id']}/errors/{$e['id']}");
                }
            } catch (\PDOException) {
                // not migrated yet
            }
        }

        // A server's disk, memory or CPU heading for its limit, on the last 30 days' trend.
        try {
            foreach ((new \ManageHost\Reports\Capacity($this->db))->warnings($now) as $w) {
                $perWeek = $w['trend']['slope'] * 7;
                $growth = match ($w['what']) {
                    'disk' => number_format($perWeek, 1) . ' GB a week',
                    'mem' => number_format($perWeek) . ' MB a week',
                    default => number_format($perWeek, 1) . ' points a week',
                };
                $add("capacity.{$w['what']}:{$w['server_id']}", 'capacity', $w['days'] <= 7 ? 'critical' : 'warning',
                    ucfirst($w['label']) . " on {$w['name']} reaches {$w['level']}% in about {$w['days']} days",
                    "Growing about {$growth} over the last month" . ($w['full'] !== null ? "; full in about {$w['full']} days" : '') . '. Clean up, move sites, or resize the server before then.',
                    '/capacity');
            }
        } catch (\PDOException) {
            // not migrated yet
        }

        // Sites' scheduler, queue workers and Laravel queue (checked by each server).
        if (Config::get('app_health.alerts', true)) {
            try {
                $subjects = ['scheduler' => 'The scheduler has stopped on %s', 'workers' => 'Queue workers are down on %s', 'queue' => 'Jobs are piling up on %s', 'failed' => 'Jobs are failing on %s'];
                foreach (\ManageHost\Provisioning\AppHealth::all($this->db, $now) as $p) {
                    $add("app.{$p['key']}:{$p['site_id']}:{$p['server_id']}", 'app', $p['key'] === 'failed' ? 'warning' : 'critical',
                        sprintf($subjects[$p['key']], $p['domain']), "{$p['server_name']}: {$p['detail']}", "/sites/{$p['site_id']}/app#health");
                }
            } catch (\PDOException) {
                // not migrated yet
            }
        }

        // Sites near or past their disk limit (SiteUsage, SiteLimits): past it, their writes fail where quotas are on.
        try {
            foreach ($this->db->all("SELECT * FROM sites WHERE disk_bytes IS NOT NULL AND usage_checked_at > ?", [gmdate('Y-m-d H:i:s', $now - 3 * 3600)]) as $site) {
                $gb = \ManageHost\Provisioning\SiteLimits::for($this->db, $site)['disk_gb'];
                $used = (int) $site['disk_bytes'] / 1073741824;
                if ($gb > 0 && $used >= 0.9 * $gb) {
                    $add("site.disk:{$site['id']}", 'capacity', $used >= $gb ? 'critical' : 'warning',
                        sprintf('%s uses %.1f GB of its %d GB disk', $site['domain'], $used, $gb),
                        $used >= $gb ? 'Past its limit: where disk quotas are on, its writes (uploads, logs, caches) now fail. Clean up, or raise the customer\'s disk on their page.' : 'Nearly at its limit. Clean up, or raise the customer\'s disk on their page.',
                        "/sites/{$site['id']}");
                }
            }
        } catch (\PDOException) {
            // not migrated yet
        }

        $stuck = $this->db->first(
            "SELECT COUNT(*) AS n, MIN(type) AS type, MIN(COALESCE(run_after, created_at)) AS since FROM jobs
              WHERE status = 'queued' AND COALESCE(run_after, created_at) < ?
                AND (server_id IS NULL OR server_id NOT IN (SELECT id FROM servers WHERE provider_state IN ('stopping','stopped','starting','refreshing')))",
            [gmdate('Y-m-d H:i:s', $now - 900)],
        );
        if ($stuck !== null && (int) $stuck['n'] > 0) {
            $add('queue.stuck', 'jobs', 'warning', "{$stuck['n']} job(s) waiting for over 15 minutes", "Oldest since {$stuck['since']} UTC ({$stuck['type']}). The server they're for may be offline, or its worker stopped.", '/jobs');
        }
        $this->codeDrift($add);
        return $out;
    }

    /** Live code that isn't what was deployed (CodeDrift). A PHP file added or changed is how a web shell looks. */
    public function codeDrift(\Closure $add): void
    {
        try {
            foreach ($this->db->all("SELECT d.*, st.domain, sv.name AS server_name FROM code_drift d JOIN sites st ON st.id = d.site_id JOIN servers sv ON sv.id = d.server_id WHERE d.status = 'changed'") as $d) {
                $files = array_slice(array_column((array) json_decode((string) $d['findings'], true), 'file'), 0, 5);
                $php = (int) $d['php_changes'] > 0;
                $add("code.drift:{$d['site_id']}:{$d['server_id']}", 'security', $php ? 'critical' : 'warning',
                    $php ? "PHP code changed outside a deploy on {$d['domain']}" : "Files changed outside a deploy on {$d['domain']}",
                    "On {$d['server_name']}: {$d['added']} added, {$d['changed']} changed, {$d['removed']} removed since release {$d['release_id']} (" . implode(', ', $files) . ').'
                    . ($php ? ' A PHP file nobody deployed is how a web shell looks: freeze the site and look at it before anything else. If the change was yours, accept it on the site page.' : ' Accept it on the site page if it was meant.'),
                    "/sites/{$d['site_id']}/deploy#code");
            }
        } catch (\Throwable) {
            // before migration 077
        }
    }

    /**
     * One-off events from the last half hour (each is emailed once).
     * @return list<array{key: string, kind: string, severity: string, subject: string, detail: ?string, url: ?string, one_shot: bool}>
     */
    public function events(int $now): array
    {
        $since = gmdate('Y-m-d H:i:s', $now - 1800);
        $out = [];
        $add = static function (string $key, string $kind, string $severity, string $subject, ?string $detail, ?string $url) use (&$out): void {
            $out[] = ['key' => $key, 'kind' => $kind, 'severity' => $severity, 'subject' => $subject, 'detail' => $detail, 'url' => $url, 'one_shot' => true];
        };
        $quiet = implode(',', array_map(static fn ($t) => "'{$t}'", self::QUIET_JOBS));
        foreach ($this->db->all(
            "SELECT j.id, j.type, j.status, j.log, j.site_id, s.domain, v.name AS server_name FROM jobs j
               LEFT JOIN sites s ON s.id = j.site_id LEFT JOIN servers v ON v.id = j.server_id
              WHERE j.status = 'failed' AND j.finished_at >= ? AND j.type NOT IN ({$quiet}) ORDER BY j.id LIMIT 200",
            [$since],
        ) as $j) {
            $j = (array) \ManageHost\Services\JobQueue::withLog($this->db, $j);
            $where = $j['domain'] ?? $j['server_name'] ?? 'the platform';
            $label = function_exists('job_label') ? job_label((string) $j['type']) : (string) $j['type'];
            $add("job.failed:{$j['id']}", 'job', 'warning', "Failed: {$label} ({$where})", self::lastLines((string) $j['log']), "/jobs/{$j['id']}");
        }
        foreach ($this->db->all(
            "SELECT b.id, b.kind, b.error, s.domain FROM backups b LEFT JOIN sites s ON s.id = b.site_id
              WHERE b.status = 'failed' AND b.finished_at >= ? ORDER BY b.id LIMIT 100",
            [$since],
        ) as $b) {
            $add("backup.failed:{$b['id']}", 'backup', 'critical', 'Backup failed: ' . ($b['kind'] === 'site' ? (string) ($b['domain'] ?? 'a site') : 'server'), $b['error'] ? (string) $b['error'] : null, '/backups');
        }
        foreach ($this->db->all(
            "SELECT e.id, e.kind, e.message, e.cluster_id, c.name FROM db_cluster_events e JOIN db_clusters c ON c.id = e.cluster_id
              WHERE e.kind IN ('failover','fenced','degraded','error') AND e.created_at >= ? ORDER BY e.id",
            [$since],
        ) as $e) {
            $what = ['failover' => 'failed over', 'fenced' => 'fenced a primary', 'degraded' => 'is degraded', 'error' => 'reported an error'][$e['kind']];
            $add("db.event:{$e['id']}", 'database', $e['kind'] === 'fenced' ? 'warning' : 'critical', "Database cluster {$e['name']} {$what}", (string) $e['message'], "/db-clusters/{$e['cluster_id']}");
        }
        try {
            foreach ($this->db->all(
                "SELECT r.id, r.site_id, r.state, r.message, s.domain FROM site_recoveries r JOIN sites s ON s.id = r.site_id
                  WHERE r.state IN ('done','failed') AND r.finished_at >= ? ORDER BY r.id",
                [$since],
            ) as $r) {
                $add("recovery.{$r['state']}:{$r['id']}", 'recovery', $r['state'] === 'done' ? 'warning' : 'critical',
                    $r['state'] === 'done' ? "{$r['domain']} recovered from a failed server" : "Recovering {$r['domain']} failed", (string) $r['message'], "/sites/{$r['site_id']}");
            }
        } catch (\PDOException) {
            // before the migration
        }
        try {
            // A planned move that stopped (SiteMove): undone before the switch, finish by hand after it.
            foreach ($this->db->all(
                "SELECT m.id, m.site_id, m.message, s.domain FROM site_moves m JOIN sites s ON s.id = m.site_id
                  WHERE m.state = 'failed' AND m.finished_at >= ? ORDER BY m.id",
                [$since],
            ) as $m) {
                $add("move.failed:{$m['id']}", 'recovery', 'warning', "Moving {$m['domain']} stopped", (string) $m['message'], "/sites/{$m['site_id']}#move");
            }
        } catch (\PDOException) {
            // before the migration
        }
        foreach ($this->db->all(
            "SELECT t.id, t.site_id, t.verdict_note, s.domain FROM restore_tests t JOIN sites s ON s.id = t.site_id
              WHERE t.verdict = 'problem' AND t.verdict_at >= ? ORDER BY t.id",
            [$since],
        ) as $t) {
            $add("restore_test.problem:{$t['id']}", 'backup', 'critical', "A restore test of {$t['domain']} doesn't work", (string) $t['verdict_note'], "/sites/{$t['site_id']}#restore-test");
        }
        foreach ($this->db->all(
            "SELECT f.id, f.user_id, f.kind, f.severity, f.message, f.card, u.name, u.company FROM billing_fraud_events f
               LEFT JOIN users u ON u.id = f.user_id WHERE f.created_at >= ? ORDER BY f.id",
            [$since],
        ) as $f) {
            $who = $f['user_id'] ? (string) ($f['company'] ?: $f['name'] ?: "customer #{$f['user_id']}") : 'a former customer';
            $what = ['fraud_warning' => 'Card fraud', 'dispute' => 'Chargeback', 'review' => 'Payment held for review', 'blocked_card' => 'Blocked card used'][$f['kind']] ?? 'Card fraud';
            $add("billing.fraud:{$f['id']}", 'billing', (string) $f['severity'], "{$what}: {$who}", $f['message'] . ($f['card'] ? " Card: {$f['card']}." : ''), $f['user_id'] ? "/customers/{$f['user_id']}#billing" : null);
        }
        foreach ($this->db->all("SELECT id, name FROM servers WHERE shared_host = 1 AND provider = 'katapult' AND provider_created_at >= ? ORDER BY id", [$since]) as $h) {
            $add("hosting.grow:{$h['id']}", 'capacity', 'info', "Shared hosting is growing: {$h['name']} is being built",
                'Room for new sites was running low, so another host is being built at Katapult. New sites go to it once it is ready, in about ten minutes.', "/servers/{$h['id']}");
        }
        foreach ($this->db->all('SELECT id, name, company, plan FROM signups WHERE confirmed_at >= ? AND decision IS NULL ORDER BY id', [$since]) as $s) {
            $planName = \ManageHost\Billing\Catalogue::PLANS[$s['plan']]['name'] ?? $s['plan'];
            $add("signup.review:{$s['id']}", 'billing', 'info', 'Sign-up to review: ' . ($s['company'] ?: $s['name']) . " ({$planName})",
                'They confirmed their email address. Create their account, or decline it, on Customers → Sign-ups.',
                '/customers/signups');
        }
        foreach ($this->db->all("SELECT id, name, company, billing_plan FROM users WHERE signup_status = 'open' AND opened_at >= ? ORDER BY id", [$since]) as $u) {
            $plan = (string) ($u['billing_plan'] ?? '');
            $planName = \ManageHost\Billing\Catalogue::PLANS[$plan]['name'] ?? $plan;
            $add("signup.open:{$u['id']}", 'billing', 'info', 'New customer: ' . ($u['company'] ?: $u['name']) . " ({$planName})",
                'Signed up online and their first payment has cleared. Say hello.',
                "/customers/{$u['id']}");
        }
        foreach ($this->db->all("SELECT id, critical, high FROM vuln_scans WHERE status = 'done' AND finished_at >= ? AND critical + high > 0", [$since]) as $v) {
            $add("vulnscan:{$v['id']}", 'security', (int) $v['critical'] > 0 ? 'critical' : 'warning', "Vulnerability scan: {$v['critical']} critical, {$v['high']} high", 'PCI DSS asks for these to be fixed and the scan run again until it is clean. Most are fixed by installing security updates.', "/security/scans/{$v['id']}");
        }
        try {
            foreach ($this->db->all(
                "SELECT h.scan_id, h.server_id, h.new_failures, s.name FROM cis_scan_hosts h JOIN servers s ON s.id = h.server_id
                  WHERE h.status = 'done' AND h.finished_at >= ? AND h.new_failures > 0",
                [$since],
            ) as $c) {
                $add("cisscan:{$c['scan_id']}:{$c['server_id']}", 'security', 'warning', "CIS benchmark: {$c['new_failures']} rule(s) started failing on {$c['name']}",
                    'They passed in the scan before. Something changed the setting: an update, a package or a person. Check the rules and put them back.', "/security/cis/{$c['scan_id']}");
            }
        } catch (\PDOException) {
            // not migrated yet
        }
        foreach ($this->db->all("SELECT id, domain, redis_failover_at FROM sites WHERE redis_failover_at >= ?", [$since]) as $r) {
            $add("redis.failover:{$r['id']}:" . strtotime((string) $r['redis_failover_at'] . ' UTC'), 'redis', 'warning', "Redis for {$r['domain']} failed over", "A replica was promoted at {$r['redis_failover_at']} UTC.", "/sites/{$r['id']}/app");
        }
        foreach ($this->db->all(
            "SELECT e.id, e.zone_id, e.action, e.message, z.name FROM attack_mode_events e JOIN zones z ON z.id = e.zone_id
              WHERE e.created_at >= ? ORDER BY e.id",
            [$since],
        ) as $e) {
            [$severity, $subject] = match ($e['action']) {
                'on' => ['critical', "Under Attack mode switched ON for {$e['name']}"],
                'off' => ['warning', "Under Attack mode switched off for {$e['name']}"],
                'detected' => ['critical', "{$e['name']} looks under attack"],
                default => ['critical', "Could not switch on Under Attack mode for {$e['name']}"],
            };
            $detail = (string) $e['message'];
            if ($e['action'] === 'on') {
                $detail .= ' Every visitor now passes Cloudflare\'s browser check first. Webhook senders (payments, email) are challenged too and retry later.';
            }
            $add("attack.{$e['action']}:{$e['id']}", 'attack', $severity, $subject, $detail, "/dns/{$e['zone_id']}#security");
        }
        foreach ($this->db->all(
            "SELECT e.id, e.kind, e.severity, e.summary, e.detail, e.site_id, v.name AS server_name FROM security_events e LEFT JOIN servers v ON v.id = e.server_id
              WHERE e.occurred_at >= ? ORDER BY e.id LIMIT 100",
            [$since],
        ) as $e) {
            $add("security:{$e['id']}", 'security', (string) $e['severity'], (string) $e['summary'] . ($e['server_name'] ? " ({$e['server_name']})" : ''), (string) $e['detail'], $e['site_id'] ? "/sites/{$e['site_id']}" : '/security');
        }
        if (Config::get('audit.alerts', true)) {
            try {
                $this->packageEvents($add, $since);
            } catch (\PDOException) {
                // not migrated yet
            }
        }
        try {
            $this->guardEvents($add, $since);
        } catch (\PDOException) {
            // not migrated yet
        }
        if (Config::get('apm.alerts', true)) {
            try {
                $this->errorEvents($add, $since);
            } catch (\PDOException) {
                // not migrated yet
            }
        }
        try {
            // Edge rules learned from the logs: started by themselves, or waiting for an administrator.
            foreach ($this->db->all(
                "SELECT l.*, z.name AS zone FROM edge_learned l LEFT JOIN zones z ON z.id = l.zone_id
                  WHERE (l.status = 'active' AND l.decided_by = 'automatically' AND l.decided_at >= ?) OR (l.status = 'suggested' AND COALESCE(l.trial_until, l.created_at) >= ?) ORDER BY l.id LIMIT 50",
                [$since, $since],
            ) as $l) {
                $what = match ($l['kind']) { 'ua' => "user agent “{$l['value']}”", 'path' => "path {$l['value']}", 'country' => "country {$l['value']}", default => "network AS{$l['value']}" };
                if ($l['status'] === 'active') {
                    $add("edge.learned:{$l['id']}", 'edge', 'info', "WILDYE firewall now blocks {$what} on every site", (string) $l['reason'] . '. It matched only addresses with a history of attacks during its trial. It lapses after 30 days without a match, and can be removed on the Learned rules page.', '/edge/learned');
                } else {
                    $add("edge.suggested:{$l['id']}", 'edge', 'info', ($l['zone'] ? "{$l['zone']}: " : '') . "suggested edge rule: {$l['action']} {$what}", (string) $l['reason'] . '.', '/edge/learned');
                }
            }
        } catch (\PDOException) {
            // not migrated yet
        }
        foreach ($this->db->all("SELECT id, name, provider_message FROM servers WHERE provider = 'katapult' AND provider_state = 'failed' AND provider_created_at >= ?", [gmdate('Y-m-d H:i:s', $now - 86400)]) as $c) {
            $add("cloud.failed:{$c['id']}", 'cloud', 'warning', "Cloud server {$c['name']} failed to set up", (string) $c['provider_message'], '/servers');
        }
        return $out;
    }

    /**
     * New errors and errors back after being resolved. Warnings and notices are
     * listed on the Errors tab but never emailed; nor is anything in the first
     * day of tracking, when every error already happening is "new".
     */
    /** Releases the deploy guard rolled back or flagged. */
    /** New critical and high vulnerabilities in packages a site runs, one email per site and audit. */
    private function packageEvents(\Closure $add, string $since): void
    {
        $tracking = $this->db->scalar("SELECT applied_at FROM migrations WHERE name = '052_insights.sql'");
        if ($tracking === null) {
            return;
        }
        $settled = gmdate('Y-m-d H:i:s', strtotime($tracking . ' UTC') + 86400); // not the whole backlog on the first day
        $groups = [];
        foreach ($this->db->all(
            "SELECT f.site_id, f.first_seen, f.name, f.version, f.severity, f.vuln_id, v.summary, v.fixed, s.domain FROM site_vulns f
               JOIN package_vulns v ON v.ecosystem = f.ecosystem AND v.name = f.name AND v.version = f.version AND v.vuln_id = f.vuln_id
               JOIN sites s ON s.id = f.site_id
              WHERE f.first_seen >= ? AND f.first_seen >= ? AND f.dev = 0 AND f.severity IN ('critical','high') AND s.status = 'active'
              ORDER BY f.site_id, FIELD(f.severity, 'critical','high'), f.name LIMIT 500",
            [$since, $settled],
        ) as $f) {
            $groups["{$f['site_id']}:" . strtotime($f['first_seen'] . ' UTC')][] = $f;
        }
        foreach ($groups as $key => $rows) {
            $critical = count(array_filter($rows, static fn ($r) => $r['severity'] === 'critical'));
            $lines = array_map(static fn ($r) => "{$r['name']} {$r['version']}: {$r['summary']} ({$r['severity']}" . ($r['fixed'] ? ", fixed in {$r['fixed']}" : '') . ')', array_slice($rows, 0, 8));
            $n = count($rows);
            $add("packages.vuln:{$key}", 'security', $critical > 0 ? 'critical' : 'warning',
                ($n === 1 ? 'A known vulnerability' : "{$n} known vulnerabilities") . " in packages {$rows[0]['domain']} runs",
                implode("\n", $lines) . ($n > 8 ? "\n…and " . ($n - 8) . ' more.' : '') . "\nUpdate the packages and deploy; the list on the site's Packages tab clears on the next check.",
                "/sites/{$rows[0]['site_id']}/packages");
        }
    }

    private function guardEvents(\Closure $add, string $since): void
    {
        foreach ($this->db->all(
            "SELECT d.id, d.site_id, d.release_id, d.commit_sha, d.guard_status, d.guard_note, s.domain FROM deployments d JOIN sites s ON s.id = d.site_id
              WHERE d.guard_status IN ('rolled_back', 'regressed') AND d.guard_at >= ? ORDER BY d.id LIMIT 20",
            [$since],
        ) as $d) {
            $what = $d['commit_sha'] ? substr((string) $d['commit_sha'], 0, 7) : $d['release_id'];
            $add("deploy.guard:{$d['id']}", 'deploy', 'critical',
                $d['guard_status'] === 'rolled_back' ? "Release {$what} of {$d['domain']} was rolled back" : "Release {$what} of {$d['domain']} made things worse",
                (string) $d['guard_note'], "/deployments/{$d['id']}");
        }
    }

    private function errorEvents(\Closure $add, string $since): void
    {

        $tracking = (new \ManageHost\Apm\Errors($this->db))->trackingSince();
        if ($tracking === null) {
            return;
        }
        $settled = gmdate('Y-m-d H:i:s', strtotime($tracking . ' UTC') + 86400);
        foreach ($this->db->all(
            "SELECT e.id, e.site_id, e.message, e.file, e.line, e.last_url, e.new_in_release, s.domain, d.commit_sha, d.finished_at AS deployed_at
               FROM site_errors e JOIN sites s ON s.id = e.site_id LEFT JOIN deployments d ON d.id = e.first_deployment_id
              WHERE e.first_seen >= ? AND e.first_seen >= ? AND e.status = 'open' AND e.level IN ('fatal', 'error')
              ORDER BY e.id LIMIT 20",
            [$since, $settled],
        ) as $e) {
            $where = $e['file'] !== null ? " ({$e['file']}" . ($e['line'] !== null ? ":{$e['line']}" : '') . ')' : '';
            $detail = "{$e['message']}{$where}" . ($e['last_url'] ? "\nPage: {$e['last_url']}" : '');
            if ((int) $e['new_in_release'] && $e['commit_sha']) {
                $detail .= "\nFirst seen after the deploy of " . substr((string) $e['commit_sha'], 0, 7) . " at {$e['deployed_at']} UTC.";
            }
            $add("error.new:{$e['id']}", 'errors', 'warning', "New error on {$e['domain']}", $detail, "/sites/{$e['site_id']}/errors/{$e['id']}");
        }
        foreach ($this->db->all(
            "SELECT e.id, e.site_id, e.message, e.resolved_at, e.regressed_at, s.domain,
                    (SELECT d.commit_sha FROM deployments d WHERE d.site_id = e.site_id AND d.status = 'active' ORDER BY d.finished_at DESC LIMIT 1) AS live_commit
               FROM site_errors e JOIN sites s ON s.id = e.site_id
              WHERE e.regressed_at >= ? AND e.status = 'open' AND e.level IN ('fatal', 'error')
              ORDER BY e.id LIMIT 20",
            [$since],
        ) as $e) {
            $detail = (string) $e['message'] . ($e['live_commit'] ? "\nLive release: " . substr((string) $e['live_commit'], 0, 7) . '.' : '');
            $add("error.regressed:{$e['id']}:" . strtotime((string) $e['regressed_at'] . ' UTC'), 'errors', 'warning', "An error came back on {$e['domain']}", "It was marked resolved, and has happened again.\n{$detail}", "/sites/{$e['site_id']}/errors/{$e['id']}");
        }
    }

    // ------------------------------------------------------------ notify

    /** @return list<string> */
    public function recipients(): array
    {
        $list = array_column($this->db->all("SELECT email FROM users WHERE role = 'admin' AND is_active = 1 AND alert_emails = 1 ORDER BY id"), 'email');
        foreach ((array) Config::get('alerts.recipients', []) as $extra) {
            $list[] = (string) $extra;
        }
        return array_values(array_unique(array_filter(array_map('trim', $list), static fn ($a) => filter_var($a, FILTER_VALIDATE_EMAIL) !== false)));
    }

    /** Email what's waiting as one digest. Returns the number of alerts in it. */
    public function notify(int $now): int
    {
        if (!Config::get('alerts.enabled', true) || !GhostParse::configured()) {
            return 0;
        }
        $at = gmdate('Y-m-d H:i:s', $now);
        // Resolved before anyone was told: nothing to say.
        $this->db->query("UPDATE alerts SET resolve_notified = 1 WHERE status = 'resolved' AND resolve_notified = 0 AND last_notified_at IS NULL");
        $repeat = gmdate('Y-m-d H:i:s', $now - 3600 * max(1, (int) Config::get('alerts.repeat_hours', 6)));
        $new = $this->db->all("SELECT * FROM alerts WHERE status = 'open' AND last_notified_at IS NULL ORDER BY FIELD(severity, 'critical', 'warning', 'info'), id");
        $still = $this->db->all("SELECT * FROM alerts WHERE status = 'open' AND one_shot = 0 AND acked_at IS NULL AND last_notified_at IS NOT NULL AND last_notified_at < ? ORDER BY FIELD(severity, 'critical', 'warning', 'info'), id", [$repeat]);
        $resolved = $this->db->all("SELECT * FROM alerts WHERE status = 'resolved' AND resolve_notified = 0 ORDER BY id");
        if (!$new && !$still && !$resolved) {
            return 0;
        }
        $hour = gmdate('Y-m-d H:i:s', $now - 3600);
        if ((int) $this->db->scalar("SELECT COUNT(*) FROM alert_deliveries WHERE channel = 'email' AND status = 'sent' AND sent_at > ?", [$hour]) >= max(1, (int) Config::get('alerts.max_per_hour', 12))) {
            return 0; // held back: the next allowed email carries it
        }
        $lastFail = $this->db->scalar("SELECT sent_at FROM alert_deliveries WHERE channel = 'email' AND status = 'failed' ORDER BY id DESC LIMIT 1");
        $lastSent = $this->db->scalar("SELECT sent_at FROM alert_deliveries WHERE channel = 'email' AND status = 'sent' ORDER BY id DESC LIMIT 1");
        if ($lastFail !== null && ($lastSent === null || $lastFail > $lastSent) && strtotime($lastFail . ' UTC') > $now - 300) {
            return 0; // GhostParse refused or was unreachable a moment ago: try again shortly
        }
        $to = $this->recipients();
        if ($to === []) {
            return 0;
        }
        [$subject, $text, $html] = self::digest($new, $still, $resolved);
        $count = count($new) + count($still) + count($resolved);
        try {
            $id = $this->mailer()->send((string) Config::get('alerts.from'), (string) Config::get('alerts.from_name', 'ManageHost alerts'), array_slice($to, 0, 50), $subject, $text, $html, 'alerts-' . sha1($subject . implode(',', array_column([...$new, ...$still, ...$resolved], 'id')) . gmdate('YmdHi', $now)));
        } catch (MailException $e) {
            $this->db->insert('alert_deliveries', ['sent_at' => $at, 'recipients' => mb_substr(implode(', ', $to), 0, 1000), 'subject' => mb_substr($subject, 0, 255), 'alerts' => $count, 'status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000)]);
            fwrite(STDERR, "alerts: {$e->getMessage()}\n");
            return 0;
        }
        foreach ([...$new, ...$still] as $a) {
            $row = ['last_notified_at' => $at, 'notify_count' => (int) $a['notify_count'] + 1];
            if ((int) $a['one_shot']) {
                $row += ['status' => 'resolved', 'resolved_at' => $at, 'resolve_notified' => 1];
            }
            $this->db->update('alerts', $row, 'id = ?', [$a['id']]);
        }
        foreach ($resolved as $a) {
            $this->db->update('alerts', ['resolve_notified' => 1], 'id = ?', [$a['id']]);
        }
        $this->db->insert('alert_deliveries', ['sent_at' => $at, 'recipients' => mb_substr(implode(', ', $to), 0, 1000), 'subject' => mb_substr($subject, 0, 255), 'alerts' => $count, 'status' => 'sent', 'provider_id' => mb_substr($id, 0, 100)]);
        return $count;
    }

    /** A test email to every recipient (ignores the hourly limit). */
    public function sendTest(?int $now = null): string
    {
        $now ??= time();
        $to = $this->recipients();
        if ($to === []) {
            throw new MailException('Nobody to send to: no active administrator has alert emails switched on, and alerts.recipients is empty');
        }
        $panel = self::panelUrl();
        $subject = '[ManageHost] Test alert';
        $text = "This is a test alert from ManageHost ({$panel}).\n\nIf you can read this, alert emails reach you. Recipients: " . implode(', ', $to) . "\n";
        $html = '<p>This is a test alert from ManageHost (<a href="' . htmlspecialchars($panel) . '">' . htmlspecialchars($panel) . '</a>).</p><p>If you can read this, alert emails reach you.</p><p style="color:#666">Recipients: ' . htmlspecialchars(implode(', ', $to)) . '</p>';
        $at = gmdate('Y-m-d H:i:s', $now);
        try {
            $id = $this->mailer()->send((string) Config::get('alerts.from'), (string) Config::get('alerts.from_name', 'ManageHost alerts'), array_slice($to, 0, 50), $subject, $text, $html, 'alerts-test-' . $now);
        } catch (MailException $e) {
            $this->db->insert('alert_deliveries', ['sent_at' => $at, 'recipients' => mb_substr(implode(', ', $to), 0, 1000), 'subject' => $subject, 'alerts' => 0, 'status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000)]);
            throw $e;
        }
        $this->db->insert('alert_deliveries', ['sent_at' => $at, 'recipients' => mb_substr(implode(', ', $to), 0, 1000), 'subject' => $subject, 'alerts' => 0, 'status' => 'sent', 'provider_id' => mb_substr($id, 0, 100)]);
        return implode(', ', $to);
    }

    /**
     * The digest: subject, plain text and HTML.
     * @param list<array<string, mixed>> $new
     * @param list<array<string, mixed>> $still
     * @param list<array<string, mixed>> $resolved
     * @return array{0: string, 1: string, 2: string}
     */
    public static function digest(array $new, array $still, array $resolved): array
    {
        $open = [...$new, ...$still];
        $critical = count(array_filter($open, static fn ($a) => $a['severity'] === 'critical'));
        if ($open === []) {
            $subject = count($resolved) === 1 ? "Resolved: {$resolved[0]['subject']}" : count($resolved) . ' alerts resolved';
        } else {
            $first = (string) $open[0]['subject'];
            $subject = ($critical > 0 ? 'CRITICAL: ' : '') . (count($open) === 1 ? $first : count($open) . " alerts: {$first}, +" . (count($open) - 1) . ' more');
        }
        $subject = '[ManageHost] ' . $subject;
        $panel = self::panelUrl();
        $sections = [['New', $new], ['Still open', $still], ['Resolved', $resolved]];
        $text = '';
        $html = '<div style="font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;font-size:14px;line-height:1.5;color:#1f2328">';
        foreach ($sections as [$title, $items]) {
            if ($items === []) {
                continue;
            }
            $text .= strtoupper($title) . "\n";
            $html .= '<h3 style="font-size:15px;margin:18px 0 6px">' . htmlspecialchars($title) . '</h3><ul style="padding-left:18px;margin:0">';
            foreach (array_slice($items, 0, 30) as $a) {
                $sev = $title === 'Resolved' ? 'resolved' : (string) $a['severity'];
                $link = $a['url'] ? $panel . $a['url'] : null;
                $since = $title === 'Resolved' ? ' (resolved ' . substr((string) $a['resolved_at'], 0, 16) . ' UTC)' : ($title === 'Still open' ? ' (since ' . substr((string) $a['opened_at'], 0, 16) . ' UTC)' : '');
                $text .= '- [' . strtoupper($sev) . '] ' . $a['subject'] . $since . "\n" . ($a['detail'] && $title !== 'Resolved' ? '  ' . str_replace("\n", "\n  ", trim((string) $a['detail'])) . "\n" : '') . ($link ? "  {$link}\n" : '');
                $colour = ['critical' => '#cf222e', 'warning' => '#9a6700', 'info' => '#0969da', 'resolved' => '#1a7f37'][$sev] ?? '#57606a';
                $html .= '<li style="margin:0 0 10px"><strong style="color:' . $colour . '">' . htmlspecialchars(strtoupper($sev)) . '</strong> '
                    . ($link ? '<a href="' . htmlspecialchars($link) . '" style="color:#1f2328">' . htmlspecialchars((string) $a['subject']) . '</a>' : htmlspecialchars((string) $a['subject']))
                    . htmlspecialchars($since)
                    . ($a['detail'] && $title !== 'Resolved' ? '<br><span style="color:#57606a;white-space:pre-wrap">' . htmlspecialchars(trim((string) $a['detail'])) . '</span>' : '') . '</li>';
            }
            if (count($items) > 30) {
                $more = count($items) - 30;
                $text .= "- …and {$more} more: {$panel}/alerts\n";
                $html .= '<li>…and ' . $more . ' more on the <a href="' . htmlspecialchars($panel . '/alerts') . '">Alerts page</a></li>';
            }
            $text .= "\n";
            $html .= '</ul>';
        }
        $text .= "All alerts: {$panel}/alerts\nTo stop these emails, switch off alert emails on your Account page.\n";
        $html .= '<p style="color:#57606a;font-size:12px;margin-top:24px">All alerts: <a href="' . htmlspecialchars($panel . '/alerts') . '">' . htmlspecialchars($panel . '/alerts') . '</a> · To stop these emails, switch off alert emails on your Account page.</p></div>';
        return [$subject, $text, $html];
    }

    /** Control maintenance: keep three months. */
    public static function prune(Database $db): void
    {
        $db->query("DELETE FROM alerts WHERE status = 'resolved' AND resolve_notified = 1 AND resolved_at < UTC_TIMESTAMP() - INTERVAL 90 DAY LIMIT 5000");
        $db->query('DELETE FROM alert_deliveries WHERE sent_at < UTC_TIMESTAMP() - INTERVAL 90 DAY LIMIT 5000');
    }

    private function mailer(): GhostParse
    {
        return GhostParse::fromConfig($this->transport);
    }

    private static function panelUrl(): string
    {
        $domain = (string) Config::get('app.panel_domain', '');
        return $domain !== '' ? "https://{$domain}" : '';
    }

    private static function lastLines(string $log): ?string
    {
        $lines = array_values(array_filter(array_map('rtrim', explode("\n", trim($log))), static fn ($l) => $l !== ''));
        if ($lines === []) {
            return null;
        }
        return mb_substr(implode("\n", array_slice($lines, -4)), -600);
    }

    private static function ago(int $seconds): string
    {
        return match (true) {
            $seconds < 120 => "{$seconds} seconds",
            $seconds < 7200 => intdiv($seconds, 60) . ' minutes',
            $seconds < 172800 => intdiv($seconds, 3600) . ' hours',
            default => intdiv($seconds, 86400) . ' days',
        };
    }
}
