<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\NodeAccess;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Stopping a break-in from spreading (control server).
 *
 * Freeze a site: its vhost serves a holding page, its processes are killed,
 * nobody can sign in as it, its workers and scheduler stop and its database
 * users may only read. Deploys and console commands are refused.
 *
 * Isolate a server: it can open no outbound connection except to the
 * control server (Isolation, on the server); sites that have other servers
 * stop being sent there; deploys and console commands for its sites are
 * refused; and two minutes later its account on the control database is
 * locked, so even root there can't read or change anything else. That last
 * part doesn't depend on the server doing as it's told.
 *
 * Either can happen by itself (security.auto_freeze, security.auto_isolate):
 * see auto(), called with each new security event.
 */
final class Containment
{
    /** Seconds the server gets to apply its own isolation before its account is locked. */
    public const LOCK_AFTER = 120;

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs, private readonly ?NodeAccess $access = null)
    {
    }

    /** Why a site can't deploy or run console commands now, or null. */
    public static function deployBlocked(Database $db, int $siteId): ?string
    {
        if ($db->scalar('SELECT frozen_at FROM sites WHERE id = ?', [$siteId]) !== null) {
            return 'The site is frozen after a security event: unfreeze it first (on its page).';
        }
        $server = $db->scalar('SELECT v.name FROM site_placements p JOIN servers v ON v.id = p.server_id WHERE p.site_id = ? AND v.isolated_at IS NOT NULL LIMIT 1', [$siteId]);
        return $server !== null ? "{$server} is isolated after a security event: release it, or remove the site from it, first." : null;
    }

    // ------------------------------------------------------------ sites

    /** @return bool whether it was frozen now (false: it already was) */
    public function freezeSite(int $siteId, string $reason, ?int $actor, bool $auto = false): bool
    {
        $site = $this->db->first('SELECT id, domain, frozen_at FROM sites WHERE id = ?', [$siteId]) ?? throw new ValidationException(['site' => 'No such site.']);
        if ($site['frozen_at'] !== null) {
            return false;
        }
        $now = gmdate('Y-m-d H:i:s');
        $reason = mb_substr($reason, 0, 255);
        $this->db->update('sites', ['frozen_at' => $now, 'frozen_reason' => $reason], 'id = ?', [$siteId]);
        $this->db->query('UPDATE sites SET compromised_at = COALESCE(compromised_at, ?), compromised_reason = COALESCE(compromised_reason, ?) WHERE id = ?', [$now, $reason, $siteId]);
        $this->db->query("UPDATE `databases` SET frozen = 1 WHERE site_id = ? AND status = 'active'", [$siteId]);
        $this->apply($siteId, $actor);
        $this->audit($actor, 'site.freeze', "{$site['domain']}" . ($auto ? ' (automatic)' : '') . ": {$reason}");
        return true;
    }

    public function unfreezeSite(int $siteId, ?int $actor): void
    {
        $site = $this->db->first('SELECT id, domain, frozen_at FROM sites WHERE id = ?', [$siteId]) ?? throw new ValidationException(['site' => 'No such site.']);
        if ($site['frozen_at'] === null) {
            return;
        }
        $this->db->update('sites', ['frozen_at' => null, 'frozen_reason' => null], 'id = ?', [$siteId]);
        $this->db->query('UPDATE `databases` SET frozen = 0 WHERE site_id = ?', [$siteId]);
        $this->apply($siteId, $actor);
        // Workers, Redis and the scheduler, as the site's settings say.
        $this->jobs->dispatch('site.app_sync', ['site_id' => $siteId], $actor, $siteId);
        $this->audit($actor, 'site.unfreeze', (string) $site['domain']);
    }

    private function apply(int $siteId, ?int $actor): void
    {
        (new Placements($this->db))->fanOut($this->jobs, $siteId, 'site.freeze', [], $actor);
        foreach ($this->db->all("SELECT id, server_id FROM `databases` WHERE site_id = ? AND status = 'active' AND server_id IS NOT NULL", [$siteId]) as $d) {
            $this->jobs->dispatch('database.grants', ['database_id' => (int) $d['id']], $actor, $siteId, (int) $d['id'], (int) $d['server_id']);
        }
    }

    // ------------------------------------------------------------ servers

    /** @return bool whether it was isolated now (false: it already was) */
    public function isolateServer(int $serverId, string $reason, ?int $actor, bool $auto = false): bool
    {
        $server = $this->db->first('SELECT id, name, isolated_at FROM servers WHERE id = ?', [$serverId]) ?? throw new ValidationException(['server' => 'No such server.']);
        if ($serverId === 1) {
            throw new ValidationException(['server' => 'The control server can\'t isolate itself. Freeze its sites, or take it offline at the provider.']);
        }
        if ($server['isolated_at'] !== null) {
            return false;
        }
        $this->db->update('servers', ['isolated_at' => gmdate('Y-m-d H:i:s'), 'isolated_reason' => mb_substr($reason, 0, 255), 'isolated_locked_at' => null], 'id = ?', [$serverId]);
        $this->jobs->dispatch('server.isolate', ['server_id' => $serverId], $actor, null, null, $serverId, null, 0, 100);
        // Sites that have another server stop being sent here.
        foreach ($this->db->all('SELECT site_id FROM site_placements WHERE server_id = ? AND in_rotation = 1', [$serverId]) as $p) {
            $others = (int) $this->db->scalar("SELECT COUNT(*) FROM site_placements WHERE site_id = ? AND server_id <> ? AND in_rotation = 1 AND status = 'active'", [$p['site_id'], $serverId]);
            if ($others > 0) {
                $this->db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'isolated'], 'site_id = ? AND server_id = ?', [$p['site_id'], $serverId]);
                $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $p['site_id']], $actor, (int) $p['site_id']);
            }
        }
        $this->audit($actor, 'server.isolate', "{$server['name']}" . ($auto ? ' (automatic)' : '') . ": {$reason}");
        return true;
    }

    /**
     * Every minute: lock the database accounts of isolated servers, once
     * they've applied their isolation (or had LOCK_AFTER seconds to).
     * @return int accounts locked
     */
    public function lockIsolated(?int $now = null): int
    {
        if ($this->access === null) {
            return 0;
        }
        $now ??= time();
        $n = 0;
        foreach ($this->db->all('SELECT id, name, isolated_at FROM servers WHERE isolated_at IS NOT NULL AND isolated_locked_at IS NULL') as $s) {
            $pending = (int) $this->db->scalar("SELECT COUNT(*) FROM jobs WHERE server_id = ? AND type = 'server.isolate' AND status IN ('queued','running')", [$s['id']]);
            if ($pending > 0 && strtotime($s['isolated_at'] . ' UTC') > $now - self::LOCK_AFTER) {
                continue;
            }
            $this->access->setLocked((int) $s['id'], true);
            $this->db->update('servers', ['isolated_locked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$s['id']]);
            $this->audit(null, 'server.isolate_locked', "{$s['name']}: its control database account is locked");
            $n++;
        }
        return $n;
    }

    public function releaseServer(int $serverId, ?int $actor): void
    {
        $server = $this->db->first('SELECT id, name, isolated_at FROM servers WHERE id = ?', [$serverId]) ?? throw new ValidationException(['server' => 'No such server.']);
        if ($server['isolated_at'] === null) {
            return;
        }
        $this->db->update('servers', ['isolated_at' => null, 'isolated_reason' => null, 'isolated_locked_at' => null], 'id = ?', [$serverId]);
        // Anything still waiting for it from before is stale: the release goes first.
        $this->db->query("UPDATE jobs SET status = 'failed', log = CONCAT(COALESCE(log, ''), '\nCancelled: the server was released first') WHERE server_id = ? AND type = 'server.isolate' AND status = 'queued'", [$serverId]);
        // Its database account first (on the control server), so it can pick up the release.
        $this->jobs->dispatch('server.unlock', ['server_id' => $serverId], $actor, null, null, null, null, 0, 100);
        $this->jobs->dispatch('server.release', ['server_id' => $serverId], $actor, null, null, $serverId, null, 0, 100);
        foreach ($this->db->all("SELECT site_id FROM site_placements WHERE server_id = ? AND rotation_hold = 'isolated'", [$serverId]) as $p) {
            $this->db->update('site_placements', ['in_rotation' => 1, 'rotation_hold' => null], 'site_id = ? AND server_id = ?', [$p['site_id'], $serverId]);
            $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $p['site_id']], $actor, (int) $p['site_id']);
        }
        $this->audit($actor, 'server.release', (string) $server['name']);
    }

    // ------------------------------------------------------------ automatic

    /**
     * Act on a new security event: freeze the site behind a shell from its
     * PHP or a decoy database sign-in; isolate a server where three
     * destructive commands ran within ten minutes with nobody signed in.
     * @param array<string, mixed> $event a security_events row
     * @return string|null what was done
     */
    public function auto(array $event, ?int $now = null): ?string
    {
        $now ??= time();
        $kinds = array_map('strval', (array) Config::get('security.auto_freeze_on', ['site_shell', 'canary_db']));
        if (Config::get('security.auto_freeze', true) && $event['site_id'] !== null && in_array($event['kind'], $kinds, true)) {
            if ($this->freezeSite((int) $event['site_id'], (string) $event['summary'], null, true)) {
                return 'froze site #' . $event['site_id'];
            }
        }
        if (Config::get('security.auto_isolate', true) && $event['kind'] === 'destructive' && $event['person'] === null && (int) $event['server_id'] !== 1) {
            $n = (int) $this->db->scalar(
                "SELECT COUNT(*) FROM security_events WHERE server_id = ? AND kind = 'destructive' AND severity = 'critical' AND person IS NULL AND occurred_at >= ?",
                [$event['server_id'], gmdate('Y-m-d H:i:s', $now - 600)],
            );
            if ($n >= max(1, (int) Config::get('security.auto_isolate_after', 3))
                && $this->isolateServer((int) $event['server_id'], "{$n} destructive commands in 10 minutes with nobody signed in", null, true)) {
                return 'isolated server #' . $event['server_id'];
            }
        }
        return null;
    }

    private function audit(?int $actor, string $action, string $details): void
    {
        $this->db->insert('audit_log', ['user_id' => $actor, 'action' => $action, 'details' => mb_substr($details, 0, 500), 'ip' => $actor === null ? 'automatic' : ($_SERVER['REMOTE_ADDR'] ?? 'cli'), 'created_at' => gmdate('Y-m-d H:i:s')]);
    }
}
