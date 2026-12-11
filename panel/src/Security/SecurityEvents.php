<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Database;

/**
 * Security events any server reports: programs started by a site's PHP,
 * destructive commands, tables dropped, decoy credentials used, attack tools
 * found. Servers record them; the control server emails them (Alerts), bans
 * the addresses behind canary use, and marks the site compromised.
 */
final class SecurityEvents
{
    /** Kinds whose address is banned platform-wide (someone used credentials only an intruder could have). */
    public const BAN_KINDS = ['canary_http', 'canary_panel'];
    /** Kinds that mean the site's files were read by someone who shouldn't have. */
    public const COMPROMISE_KINDS = ['canary_http', 'canary_panel', 'canary_db', 'site_shell'];
    public const BAN_SECONDS = 30 * 86400;

    public function __construct(private readonly Database $db)
    {
    }

    /** @return bool false when this event was already recorded (same server and key) */
    public function record(int $serverId, ?int $siteId, string $kind, string $severity, string $summary, ?string $detail, string $key, ?string $ip = null, ?int $now = null, ?string $person = null): bool
    {
        $stmt = $this->db->query(
            'INSERT IGNORE INTO security_events (server_id, site_id, kind, severity, summary, detail, client_ip, person, event_key, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$serverId, $siteId, $kind, $severity === 'critical' ? 'critical' : 'warning', mb_substr($summary, 0, 255), $detail !== null ? mb_substr($detail, 0, 4000) : null, $ip, $person !== null ? mb_substr($person, 0, 64) : null, mb_substr($key, 0, 160), gmdate('Y-m-d H:i:s', $now ?? time())],
        );
        return $stmt->rowCount() > 0;
    }

    /**
     * Control server: ban the addresses behind canary use, mark sites
     * compromised, and freeze sites or isolate servers (Containment::auto).
     * @return int events acted on
     */
    public function enforce(?Firewall $firewall, ?int $now = null, ?Containment $containment = null): int
    {
        $now ??= time();
        $done = 0;
        foreach ($this->db->all("SELECT * FROM security_events WHERE action = 'none' AND occurred_at >= ? ORDER BY id LIMIT 200", [gmdate('Y-m-d H:i:s', $now - 86400)]) as $e) {
            $action = 'protected';
            if (in_array($e['kind'], self::COMPROMISE_KINDS, true) && $e['site_id'] !== null) {
                $this->db->query('UPDATE sites SET compromised_at = COALESCE(compromised_at, ?), compromised_reason = COALESCE(compromised_reason, ?) WHERE id = ?', [$e['occurred_at'], mb_substr((string) $e['summary'], 0, 255), $e['site_id']]);
            }
            if (in_array($e['kind'], self::BAN_KINDS, true) && $e['client_ip'] && $firewall !== null) {
                try {
                    $firewall->ban((string) $e['client_ip'], mb_substr((string) $e['summary'], 0, 200), 'canary', self::BAN_SECONDS);
                    $action = 'banned';
                } catch (\ManageHost\Core\ValidationException) {
                    $action = 'protected'; // our own address, Cloudflare's, or on the allowlist
                } catch (\Throwable $ex) {
                    fwrite(STDERR, "security events: could not ban {$e['client_ip']}: {$ex->getMessage()}\n");
                    continue; // try again next round
                }
            }
            if ($containment !== null) {
                try {
                    if (($did = $containment->auto($e, $now)) !== null) {
                        fwrite(STDOUT, "security events: {$did}\n");
                    }
                } catch (\Throwable $ex) {
                    fwrite(STDERR, "security events: containment for #{$e['id']}: {$ex->getMessage()}\n");
                }
            }
            $this->db->update('security_events', ['action' => $action], 'id = ?', [$e['id']]);
            $done++;
        }
        return $done;
    }

    /** @return list<array<string, mixed>> */
    public function recent(int $days = 7, ?string $severity = null): array
    {
        $sql = 'SELECT e.*, s.domain, v.name AS server_name FROM security_events e LEFT JOIN sites s ON s.id = e.site_id LEFT JOIN servers v ON v.id = e.server_id WHERE e.occurred_at >= ?';
        $params = [gmdate('Y-m-d H:i:s', time() - $days * 86400)];
        if ($severity !== null) {
            $sql .= ' AND e.severity = ?';
            $params[] = $severity;
        }
        return $this->db->all($sql . ' ORDER BY e.occurred_at DESC, e.id DESC LIMIT 200', $params);
    }

    public static function prune(Database $db, int $days = 365): void
    {
        $db->query('DELETE FROM security_events WHERE occurred_at < ? LIMIT 50000', [gmdate('Y-m-d H:i:s', time() - $days * 86400)]);
    }
}
