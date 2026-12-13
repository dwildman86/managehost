<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Shared hosting that grows by itself. Customers without a server of their
 * own share a set of "host" servers (servers.shared_host): the control server
 * at first, then servers built at Katapult as room runs out. A new site goes
 * to the host with the most room. When fewer than hosting.spare_sites new
 * sites would fit, one more host is built, within the Katapult limit and
 * keeping hosting.keep_for_bursts servers free for autoscaling.
 *
 * Room on a host: fewer than hosting.sites_per_server sites, disk below
 * hosting.disk_percent and memory below hosting.memory_percent. Sites never
 * move by themselves; a full host just stops taking new ones.
 */
final class SharedHosting
{
    public function __construct(private readonly Database $db)
    {
    }

    /**
     * The shared hosts, fullest last, each with how many more sites it takes.
     * @return list<array{id: int, name: string, sites: int, room: int, why: ?string}>
     */
    public function hosts(): array
    {
        $per = max(1, (int) Config::get('hosting.sites_per_server', 40));
        $disk = (float) Config::get('hosting.disk_percent', 75);
        $mem = (float) Config::get('hosting.memory_percent', 85);
        $out = [];
        foreach ($this->db->all(
            "SELECT s.id, s.name, s.disk_used_gb, s.disk_total_gb, s.mem_used_mb, s.mem_total_mb,
                    (SELECT COUNT(DISTINCT p.site_id) FROM site_placements p JOIN sites x ON x.id = p.site_id
                      WHERE p.server_id = s.id AND p.status <> 'removing' AND x.environment <> 'restore_test') AS sites
               FROM servers s WHERE s.shared_host = 1 AND s.user_id IS NULL AND s.status = 'active' ORDER BY s.id",
        ) as $s) {
            $sites = (int) $s['sites'];
            $why = null;
            if ($sites >= $per) {
                $why = "{$sites} sites";
            } elseif ((float) $s['disk_total_gb'] > 0 && 100 * (float) $s['disk_used_gb'] / (float) $s['disk_total_gb'] >= $disk) {
                $why = 'disk ' . (int) round(100 * (float) $s['disk_used_gb'] / (float) $s['disk_total_gb']) . '% full';
            } elseif ((float) $s['mem_total_mb'] > 0 && 100 * (float) $s['mem_used_mb'] / (float) $s['mem_total_mb'] >= $mem) {
                $why = 'memory ' . (int) round(100 * (float) $s['mem_used_mb'] / (float) $s['mem_total_mb']) . '% used';
            }
            $out[] = ['id' => (int) $s['id'], 'name' => (string) $s['name'], 'sites' => $sites, 'room' => $why === null ? $per - $sites : 0, 'why' => $why];
        }
        usort($out, static fn ($a, $b) => [$b['room'], $a['sites'], $a['id']] <=> [$a['room'], $b['sites'], $b['id']]);
        return $out;
    }

    /** Where a new shared site goes: the host with the most room. Never refuses: when all are full, the least busy. */
    public function pick(): ?int
    {
        $hosts = $this->hosts();
        return $hosts === [] ? null : $hosts[0]['id'];
    }

    /** How many more sites fit across the shared hosts. */
    public function room(): int
    {
        return array_sum(array_column($this->hosts(), 'room'));
    }

    /**
     * Every few minutes on the control server: build one more host when room
     * is short. $request builds a server (CloudNodes::request) and returns its
     * id, or null with the reason. Returns what happened, for the log.
     * @param callable(string $reason, ?string &$why): ?int $request
     * @return array{action: string, server?: int, why?: string}
     */
    public function grow(callable $request): array
    {
        if (!Config::get('hosting.auto_grow', true)) {
            return ['action' => 'off'];
        }
        $room = $this->room();
        $spare = max(1, (int) Config::get('hosting.spare_sites', 10));
        if ($room >= $spare) {
            return ['action' => 'enough', 'why' => "room for {$room} more sites"];
        }
        if ($this->db->scalar("SELECT 1 FROM servers WHERE shared_host = 1 AND provider = 'katapult' AND provider_state IN ('creating','building','enrolling','starting','refreshing') LIMIT 1")) {
            return ['action' => 'waiting', 'why' => 'a new host is already being built'];
        }
        $why = null;
        $id = $request("Shared hosting has room for {$room} more sites: adding a host", $why);
        return $id === null ? ['action' => 'blocked', 'why' => (string) $why] : ['action' => 'building', 'server' => $id];
    }
}
