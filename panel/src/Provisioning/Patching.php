<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Operating-system patching for every server.
 *
 *  - check: each server refreshes its package lists and reports pending and
 *    security updates and whether a reboot is required (every 6 hours);
 *  - apply: security updates only, or everything; services are restarted by
 *    needrestart; optional reboot when the kernel or libc needs one;
 *  - rolling (control plane): before patching a server, its sites that are
 *    also served elsewhere are taken out of rotation, and put back once the
 *    server is patched and (after a reboot) heartbeating again. One server
 *    at a time, so a highly available site always has a server serving it;
 *  - schedule: each server has a weekly window (day/hour UTC) and a policy
 *    (off / security / all, reboot or not).
 */
final class Patching
{
    public const CHECK_EVERY_HOURS = 6;
    private const APT_ENV = ['DEBIAN_FRONTEND' => 'noninteractive', 'NEEDRESTART_MODE' => 'a', 'NEEDRESTART_SUSPEND' => ''];

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    // ------------------------------------------------------------------ node

    /** Refresh package lists and report what is pending. */
    public function check(): void
    {
        $this->system->run(['apt-get', 'update', '-qq'], false, null, self::APT_ENV);
        $pending = $this->upgradable();
        $security = array_filter($pending, static fn ($p) => $p['security']);
        $reboot = is_file('/var/run/reboot-required');
        $this->db->update('servers', [
            'pending_updates' => count($pending),
            'security_updates' => count($security),
            'reboot_required' => $reboot ? 1 : 0,
            'updates_checked_at' => gmdate('Y-m-d H:i:s'),
        ], 'id = ?', [Placements::localServerId()]);
        $this->system->log(sprintf('%d update(s) pending, %d security%s', count($pending), count($security), $reboot ? ', reboot required' : ''));
        try {
            $checks = (new \ManageHost\Security\HostChecks($this->system))->collect();
            $this->db->update('servers', ['host_checks' => json_encode($checks), 'host_checked_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [Placements::localServerId()]);
        } catch (\Throwable $e) {
            $this->system->log("host checks: {$e->getMessage()}");
        }
    }

    public function apply(int $runId, string $mode, bool $reboot): void
    {
        $run = $this->db->first('SELECT * FROM patch_runs WHERE id = ?', [$runId]) ?? throw new ProvisioningException("Patch run {$runId} not found");
        $this->db->update('patch_runs', ['status' => 'running'], 'id = ?', [$runId]);
        try {
            $this->system->run(['apt-get', 'update', '-qq'], false, null, self::APT_ENV);
            $pending = $this->upgradable();
            $chosen = $mode === 'all' ? $pending : array_values(array_filter($pending, static fn ($p) => $p['security']));
            $names = array_column($chosen, 'name');
            if ($names === []) {
                $this->system->log('nothing to install');
            } elseif ($mode === 'all') {
                $this->system->run(['apt-get', '-y', '-q', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'dist-upgrade'], true, null, self::APT_ENV);
            } else {
                $this->system->run(['apt-get', '-y', '-q', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'install', '--only-upgrade', ...$names], true, null, self::APT_ENV);
            }
            $this->system->run(['apt-get', '-y', '-qq', 'autoremove'], false, null, self::APT_ENV);
            $needsReboot = is_file('/var/run/reboot-required');
            $rebooting = $needsReboot && $reboot;
            $this->db->update('patch_runs', [
                'status' => $rebooting ? 'waiting' : 'done',
                'packages' => mb_substr(implode(' ', $names), 0, 60000),
                'package_count' => count($names),
                'rebooted' => $rebooting ? 1 : 0,
                'finished_at' => $rebooting ? null : gmdate('Y-m-d H:i:s'),
            ], 'id = ?', [$runId]);
            $this->db->update('servers', ['last_patched_at' => gmdate('Y-m-d H:i:s'), 'reboot_required' => $needsReboot ? 1 : 0], 'id = ?', [Placements::localServerId()]);
            $this->system->log(count($names) . ' package(s) updated' . ($needsReboot ? ($rebooting ? '; rebooting in one minute' : '; a reboot is required (automatic reboots are off)') : ''));
            if ($rebooting) {
                // Give the worker time to report back before the machine goes down.
                $this->system->run(['shutdown', '-r', '+1', 'ManageHost: rebooting to finish updates'], false);
            }
            $this->check();
        } catch (\Throwable $e) {
            $this->db->update('patch_runs', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$runId]);
            throw $e;
        }
    }

    /** @return list<array{name: string, security: bool}> */
    private function upgradable(): array
    {
        [, $out] = $this->system->run(['apt', 'list', '--upgradable'], false, null, self::APT_ENV + ['LANG' => 'C']);
        return self::parseUpgradable($out);
    }

    /** @return list<array{name: string, security: bool}> */
    public static function parseUpgradable(string $out): array
    {
        $list = [];
        foreach (explode("\n", $out) as $line) {
            // e.g. "openssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]"
            if (preg_match('#^([a-z0-9][a-z0-9+.:-]*)/(\S+)\s+\S+\s+\S+\s+\[upgradable#', trim($line), $m)) {
                $list[] = ['name' => $m[1], 'security' => str_contains($m[2], '-security')];
            }
        }
        return $list;
    }

    // ------------------------------------------------------------- control

    /** Start a (rolling) patch of one server; $queue holds servers to do afterwards. @param list<int> $queue */
    public function planRolling(int $serverId, string $mode, string $trigger, ?int $actor, bool $reboot = true, array $queue = []): int
    {
        $mode = $mode === 'all' ? 'all' : 'security';
        $server = $this->db->first("SELECT * FROM servers WHERE id = ? AND status IN ('active','offline')", [$serverId]) ?? throw new ProvisioningException("Server {$serverId} is not available");
        if ($this->db->scalar("SELECT 1 FROM patch_runs WHERE status IN ('queued','draining','running','waiting') LIMIT 1")) {
            throw new DeferJob(300, 'another server is being patched; servers are patched one at a time');
        }
        // A database primary hands its role to its standby first, so patching (and rebooting) costs no database downtime.
        $cluster = $this->db->first('SELECT * FROM db_clusters WHERE primary_server_id = ?', [$serverId]);
        if ($cluster !== null) {
            if (in_array($cluster['status'], ['provisioning', 'switching', 'failing_over'], true)) {
                throw new DeferJob(20, "waiting for database cluster {$cluster['name']} to settle");
            }
            $switched = false;
            try {
                (new DbClusters($this->db, $this->jobs, $this->system))->switchover((int) $cluster['id'], $actor);
                $switched = true;
            } catch (ProvisioningException $e) {
                $this->system->log("database cluster {$cluster['name']}: {$e->getMessage()} – patching the primary in place");
            }
            if ($switched) {
                throw new DeferJob(20, "moving the primary database of {$cluster['name']} to its standby first");
            }
        }
        $runId = $this->db->insert('patch_runs', [
            'server_id' => $serverId, 'mode' => $mode, 'trigger_type' => $trigger === 'schedule' ? 'schedule' : 'manual',
            'status' => 'draining', 'reboot' => $reboot ? 1 : 0, 'created_by' => $actor, 'started_at' => gmdate('Y-m-d H:i:s'),
        ]);
        // Redis primaries on this server move to a replica on another server first (live, no data lost).
        $apps = new Applications($this->db, $this->jobs, $this->system);
        foreach ($this->db->all("SELECT s.* FROM sites s WHERE s.redis_enabled = 1 AND (SELECT COUNT(*) FROM site_placements p WHERE p.site_id = s.id AND p.status = 'active') > 1") as $site) {
            if ($apps->redisPrimary($site) !== $serverId) {
                continue;
            }
            $other = $this->db->scalar("SELECT p.server_id FROM site_placements p JOIN servers v ON v.id = p.server_id WHERE p.site_id = ? AND p.server_id <> ? AND p.status = 'active' AND v.status = 'active' ORDER BY p.id LIMIT 1", [$site['id'], $serverId]);
            if ($other !== null) {
                $apps->moveRedis((int) $site['id'], (int) $other, $actor);
            }
        }
        $drained = $this->drain($serverId);
        $this->system->log(sprintf('patching %s (%s updates%s): %d highly available site(s) taken out of rotation', $server['name'], $mode, $reboot ? ', reboot if needed' : '', count($drained)));
        $this->jobs->fanOut(
            [['type' => 'server.patch', 'server_id' => $serverId, 'payload' => ['patch_run_id' => $runId, 'mode' => $mode, 'reboot' => $reboot], 'delay' => $drained ? 30 : 0]],
            [['type' => 'server.patch_finish', 'payload' => ['patch_run_id' => $runId, 'queue' => $queue, 'mode' => $mode, 'trigger' => $trigger, 'reboot' => $reboot]]],
            $actor,
            [['type' => 'server.patch_finish', 'payload' => ['patch_run_id' => $runId, 'queue' => [], 'failed' => true]]],
        );
        return $runId;
    }

    /** After the patch job: wait for a rebooting server to come back, then return it to rotation. @param array<string, mixed> $payload */
    public function finish(array $payload, ?int $actor): void
    {
        $run = $this->db->first('SELECT * FROM patch_runs WHERE id = ?', [(int) $payload['patch_run_id']]) ?? throw new ProvisioningException('Patch run not found');
        $server = $this->db->first('SELECT * FROM servers WHERE id = ?', [$run['server_id']]);
        if ($run['status'] === 'waiting') {
            $since = strtotime((string) ($run['started_at'])) ?: time();
            $patchedAt = (string) $this->db->scalar(
                "SELECT MAX(finished_at) FROM jobs WHERE type = 'server.patch' AND server_id = ? AND status = 'done' AND JSON_EXTRACT(payload, '$.patch_run_id') = CAST(? AS UNSIGNED)",
                [$run['server_id'], (int) $run['id']],
            );
            // Back = booted after the patch job finished, and heartbeating.
            $back = $server['booted_at'] !== null && $patchedAt !== '' && strtotime((string) $server['booted_at']) > strtotime($patchedAt)
                && strtotime((string) $server['last_seen_at']) > time() - 120;
            if (!$back) {
                if (time() - $since > 3600) {
                    $this->db->update('patch_runs', ['status' => 'failed', 'error' => 'The server did not come back within an hour of rebooting', 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$run['id']]);
                    $this->system->log("{$server['name']} has not come back; its sites stay out of rotation – check the console");
                    return;
                }
                throw new DeferJob(30, "waiting for {$server['name']} to come back from its reboot");
            }
            $this->db->update('patch_runs', ['status' => 'done', 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$run['id']]);
        }
        if (!empty($payload['failed'])) {
            $this->db->query("UPDATE patch_runs SET status = 'failed', finished_at = COALESCE(finished_at, UTC_TIMESTAMP()), error = COALESCE(error, 'patch job failed') WHERE id = ? AND status <> 'failed'", [$run['id']]);
            // A failed apt run usually leaves the server serving fine: put it back rather than lose capacity.
        }
        $restored = $this->undrain((int) $run['server_id']);
        $this->system->log("{$server['name']} patched; {$restored} site(s) back in rotation");
        $queue = array_values(array_map('intval', (array) ($payload['queue'] ?? [])));
        if ($queue !== [] && empty($payload['failed'])) {
            $next = array_shift($queue);
            $this->jobs->dispatch('server.patch_rolling', ['server_id' => $next, 'mode' => $payload['mode'] ?? 'security', 'trigger' => $payload['trigger'] ?? 'manual', 'reboot' => (bool) ($payload['reboot'] ?? true), 'queue' => $queue], $actor);
        }
    }

    /** Run from the control worker every minute: update checks and maintenance windows. */
    public function schedule(?int $now = null): void
    {
        $now ??= time();
        foreach ($this->db->all("SELECT * FROM servers WHERE status = 'active'") as $s) {
            $checked = $s['updates_checked_at'] ? strtotime((string) $s['updates_checked_at']) : 0;
            if ($now - $checked > self::CHECK_EVERY_HOURS * 3600
                && !$this->db->scalar("SELECT 1 FROM jobs WHERE type = 'server.patch_check' AND server_id = ? AND status IN ('queued','running') LIMIT 1", [$s['id']])) {
                $this->jobs->dispatch('server.patch_check', [], null, null, null, (int) $s['id']);
            }
            if ($s['auto_patch'] === 'off' || (int) gmdate('w', $now) !== (int) $s['patch_day'] || (int) gmdate('G', $now) !== (int) $s['patch_hour']) {
                continue;
            }
            $last = $this->db->scalar("SELECT MAX(started_at) FROM patch_runs WHERE server_id = ? AND trigger_type = 'schedule'", [$s['id']]);
            if ($last !== null && $now - strtotime((string) $last) < 20 * 3600) {
                continue;
            }
            if ($this->db->scalar("SELECT 1 FROM jobs WHERE type = 'server.patch_rolling' AND status IN ('queued','running') AND JSON_EXTRACT(payload, '$.server_id') = CAST(? AS UNSIGNED) LIMIT 1", [(int) $s['id']])) {
                continue;
            }
            $this->jobs->dispatch('server.patch_rolling', ['server_id' => (int) $s['id'], 'mode' => $s['auto_patch'], 'trigger' => 'schedule', 'reboot' => (bool) $s['auto_reboot'], 'queue' => []], null);
        }
    }

    /**
     * Take the server out of rotation for every site that another server
     * (in rotation) also serves. Single-server sites stay up while patching.
     * @return list<int> site ids drained
     */
    private function drain(int $serverId): array
    {
        $drained = [];
        foreach ($this->db->all("SELECT site_id FROM site_placements WHERE server_id = ? AND in_rotation = 1 AND status = 'active'", [$serverId]) as $row) {
            $others = (int) $this->db->scalar("SELECT COUNT(*) FROM site_placements WHERE site_id = ? AND server_id <> ? AND in_rotation = 1 AND status = 'active'", [$row['site_id'], $serverId]);
            if ($others === 0) {
                continue;
            }
            $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'patching'], 'site_id = ? AND server_id = ?', [$row['site_id'], $serverId]);
            $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $row['site_id']], null, (int) $row['site_id']);
            $drained[] = (int) $row['site_id'];
        }
        return $drained;
    }

    private function undrain(int $serverId): int
    {
        $rows = $this->db->all("SELECT site_id FROM site_placements WHERE server_id = ? AND rotation_hold = 'patching'", [$serverId]);
        foreach ($rows as $row) {
            $this->db->update('site_placements', ['in_rotation' => 1, 'rotation_hold' => null], 'site_id = ? AND server_id = ?', [$row['site_id'], $serverId]);
            $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $row['site_id']], null, (int) $row['site_id']);
        }
        return count($rows);
    }
}
