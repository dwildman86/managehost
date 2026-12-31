<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;

/**
 * Where sites run. A site has one placement per node serving it; two or more
 * active placements make it highly available (served through a load balancer).
 */
final class Placements
{
    public function __construct(private readonly Database $db)
    {
    }

    /** The server this process runs on (node agent identity). */
    public static function localServerId(): int
    {
        return (int) Config::get('node.server_id', 1);
    }

    public static function isControl(): bool
    {
        return Config::get('node.role', 'control') === 'control';
    }

    /** @return list<array<string, mixed>> placements joined with their server */
    public function forSite(int $siteId, bool $includeRemoving = false): array
    {
        return $this->db->all(
            'SELECT p.*, s.name AS server_name, s.public_ipv4, s.public_ipv6, s.private_ip, s.public_key, s.status AS server_status, s.role AS server_role, s.last_seen_at
               FROM site_placements p JOIN servers s ON s.id = p.server_id
              WHERE p.site_id = ?' . ($includeRemoving ? '' : " AND p.status <> 'removing'") . ' ORDER BY p.is_first DESC, p.id',
            [$siteId],
        );
    }

    /** @return list<int> */
    public function serverIds(int $siteId): array
    {
        return array_map('intval', array_column($this->forSite($siteId), 'server_id'));
    }

    /** The primary placement (first) – where single-node work like backups runs. */
    public function primaryServerId(int $siteId): int
    {
        return $this->serverIds($siteId)[0] ?? self::localServerId();
    }

    /** A customer's own server if they have one, otherwise the shared host with the most room (SharedHosting). */
    public function defaultServerFor(int $userId): int
    {
        $own = $this->db->scalar("SELECT id FROM servers WHERE user_id = ? AND role = 'node' AND status = 'active' ORDER BY id LIMIT 1", [$userId]);
        if ($own !== null) {
            return (int) $own;
        }
        return (new SharedHosting($this->db))->pick()
            ?? (int) ($this->db->scalar("SELECT id FROM servers WHERE role = 'control' ORDER BY id LIMIT 1") ?? 1);
    }

    public function add(int $siteId, int $serverId): void
    {
        $this->db->query(
            "INSERT INTO site_placements (site_id, server_id, status, created_at) VALUES (?, ?, 'pending', UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE status = IF(status = 'removing', 'pending', status)",
            [$siteId, $serverId],
        );
    }

    /**
     * Public addresses DNS should point at for a server. The control server
     * falls back to the configured addresses before it has reported its own.
     * @param array<string, mixed> $placement
     * @return array{ipv4: ?string, ipv6: ?string}
     */
    public static function addresses(array $placement): array
    {
        $v4 = (string) ($placement['public_ipv4'] ?? '');
        $v6 = (string) ($placement['public_ipv6'] ?? '');
        if (($placement['server_role'] ?? '') === 'control') {
            $v4 = $v4 ?: (string) Config::get('server.ipv4', '');
            $v6 = $v6 ?: (string) Config::get('server.ipv6', '');
        }
        return ['ipv4' => Validator::ipv4($v4) ? $v4 : null, 'ipv6' => $v6 !== '' && Validator::ipv6($v6) ? $v6 : null];
    }

    /**
     * Queue a node job on every placement of a site.
     * @param array<string, mixed> $payload
     * @param list<array<string, mixed>> $then
     */
    public function fanOut(JobQueue $jobs, int $siteId, string $type, array $payload, ?int $actor, array $then = []): ?int
    {
        $children = [];
        foreach ($this->serverIds($siteId) as $serverId) {
            $children[] = ['type' => $type, 'payload' => ['site_id' => $siteId] + $payload, 'server_id' => $serverId, 'site_id' => $siteId];
        }
        return $jobs->fanOut($children, $then, $actor);
    }
}
