<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\Placements;

/**
 * Backups that should have happened by now and haven't. A failed backup raises
 * its own alert; this catches the ones that never ran at all (a stopped timer,
 * a server that skipped its hour, a schedule nobody noticed was broken).
 *
 *  - a full backup within a day (27 hours), or 8 hours with frequent backups;
 *  - with frequent backups, the databases within 3 hours;
 *  - each server's own backup within 27 hours;
 *  - a round of binary log shipping (point-in-time recovery) within 20 minutes.
 */
final class Freshness
{
    public const DAILY_HOURS = 27;
    public const FREQUENT_FULL_HOURS = 8;
    public const FREQUENT_DB_HOURS = 3;
    public const BINLOG_MINUTES = 20;

    public function __construct(private readonly Database $db)
    {
    }

    /**
     * Late backups, by the server that should have made them.
     * @return array<int, array{server: string, sites: list<string>, own: ?string}> server id => what's late
     */
    public function late(int $now): array
    {
        if (!Config::get('backups.enabled', false)) {
            return [];
        }
        $out = [];
        $names = [];
        foreach ($this->db->all("SELECT id, name FROM servers WHERE status <> 'retired'") as $s) {
            $names[(int) $s['id']] = (string) $s['name'];
        }
        $placements = new Placements($this->db);
        $sites = $this->db->all(
            "SELECT s.id, s.domain, s.backup_frequency, s.created_at,
                    (SELECT MAX(b.finished_at) FROM backups b WHERE b.kind = 'site' AND b.site_id = s.id AND b.status = 'done' AND b.scope = 'full') AS last_full,
                    (SELECT MAX(b.finished_at) FROM backups b WHERE b.kind = 'site' AND b.site_id = s.id AND b.status = 'done') AS last_any,
                    EXISTS (SELECT 1 FROM `databases` d WHERE d.site_id = s.id AND d.status = 'active') AS has_db
               FROM sites s WHERE s.status IN ('active','suspended') AND s.environment <> 'restore_test' ORDER BY s.id",
        );
        foreach ($sites as $site) {
            $frequent = $site['backup_frequency'] === 'frequent';
            $why = null;
            $fullHours = $frequent ? self::FREQUENT_FULL_HOURS : self::DAILY_HOURS;
            if (self::older($site['last_full'] ?? $site['created_at'], $fullHours, $now)) {
                $why = 'no full backup since ' . ($site['last_full'] ? substr((string) $site['last_full'], 0, 16) . ' UTC' : 'it was added');
            } elseif ($frequent && (int) $site['has_db'] && self::older($site['last_any'] ?? $site['created_at'], self::FREQUENT_DB_HOURS, $now)) {
                $why = 'no database backup since ' . ($site['last_any'] ? substr((string) $site['last_any'], 0, 16) . ' UTC' : 'it was added');
            }
            if ($why === null) {
                continue;
            }
            $server = $placements->primaryServerId((int) $site['id']);
            $out[$server] ??= ['server' => $names[$server] ?? "server #{$server}", 'sites' => [], 'own' => null];
            $out[$server]['sites'][] = "{$site['domain']}: {$why}";
        }
        foreach ($this->db->all(
            "SELECT s.id, s.name, s.created_at, (SELECT MAX(b.finished_at) FROM backups b WHERE b.kind = 'server' AND b.server_id = s.id AND b.status = 'done') AS last
               FROM servers s WHERE s.status = 'active' AND s.kind NOT IN ('edge','email') ORDER BY s.id", // their agents take no backup jobs
        ) as $s) {
            if (self::older($s['last'] ?? $s['created_at'], self::DAILY_HOURS, $now)) {
                $id = (int) $s['id'];
                $out[$id] ??= ['server' => (string) $s['name'], 'sites' => [], 'own' => null];
                $out[$id]['own'] = $s['last'] ? 'its own backup last ran ' . substr((string) $s['last'], 0, 16) . ' UTC' : 'it has never backed itself up';
            }
        }
        ksort($out);
        return $out;
    }

    /**
     * Servers whose binary log shipping has stopped or is failing.
     * @return list<array{id: int, name: string, stopped: ?string, errors: ?string}>
     */
    public function binlogs(int $now): array
    {
        if (!PointInTime::enabled()) {
            return [];
        }
        $out = [];
        foreach ($this->db->all(
            "SELECT s.id, s.name, s.binlog_round_at, s.binlog_errors FROM servers s
              WHERE s.status = 'active' AND EXISTS (SELECT 1 FROM `databases` d WHERE d.server_id = s.id AND d.status = 'active') ORDER BY s.id",
        ) as $s) {
            $stopped = $s['binlog_round_at'] === null || strtotime($s['binlog_round_at'] . ' UTC') < $now - self::BINLOG_MINUTES * 60
                ? ($s['binlog_round_at'] ? (string) $s['binlog_round_at'] : 'never') : null;
            if ($stopped !== null || $s['binlog_errors'] !== null) {
                $out[] = ['id' => (int) $s['id'], 'name' => (string) $s['name'], 'stopped' => $stopped, 'errors' => $s['binlog_errors'] !== null ? (string) $s['binlog_errors'] : null];
            }
        }
        return $out;
    }

    private static function older(?string $at, int $hours, int $now): bool
    {
        return $at !== null && strtotime("{$at} UTC") < $now - $hours * 3600;
    }
}
