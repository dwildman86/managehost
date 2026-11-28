<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Control plane: decides where a site's workers, scheduler and Redis run.
 *
 *  - queue workers: on every server (they all pull from the same queue);
 *  - scheduler: on the first server only, so a scheduled task never runs twice;
 *  - Redis: one instance on the first server. With several servers it also
 *    listens on that server's private address, password-protected, with the
 *    firewall open only to the other servers serving the site.
 *
 * Connection details are published as managed environment variables
 * (REDIS_HOST, REDIS_PORT, REDIS_PASSWORD).
 */
final class Applications
{
    public const REDIS_PORT_BASE = 20000;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    public function sync(int $siteId, ?int $actor): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        $placements = (new Placements($this->db))->forSite($siteId);
        if ($placements === []) {
            throw new ProvisioningException('The site is not placed on any server');
        }
        $plans = self::plan($site, $placements, (int) $site['redis_enabled'] === 1 ? $this->redisPassword($siteId) : null);

        $children = [];
        foreach ($placements as $i => $p) {
            $plan = $plans[$i];
            if ($plan['redis'] !== null) {
                $plan['redis']['password'] = Sealer::seal($plan['redis']['password'], (string) $p['public_key']);
            }
            $children[] = ['type' => 'site.app_services', 'server_id' => (int) $p['server_id'], 'site_id' => $siteId, 'payload' => ['site_id' => $siteId] + $plan];
        }
        $this->publishRedisEnv($siteId, $plans[0]['redis'] ?? null, $plans[0]['redis_host'] ?? null);
        $this->jobs->fanOut($children, [['type' => 'site.env_sync', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId]]], $actor);
        $this->system->log('application services planned for ' . count($children) . ' server(s)');
    }

    /**
     * Pure planning, unit-testable.
     * @param array<string, mixed> $site
     * @param list<array<string, mixed>> $placements
     * @return list<array{scheduler: bool, redis: ?array<string, mixed>, redis_host?: string}>
     */
    public static function plan(array $site, array $placements, ?string $redisPassword): array
    {
        $plans = [];
        $multi = count($placements) > 1;
        $primary = $placements[0];
        $primaryAddr = (string) ($primary['private_ip'] ?: Placements::addresses($primary)['ipv4']);
        foreach ($placements as $i => $p) {
            $plan = ['scheduler' => $i === 0 && trim((string) $site['scheduler_command']) !== '', 'redis' => null];
            if ($redisPassword !== null && $i === 0) {
                $allow = [];
                if ($multi) {
                    foreach (array_slice($placements, 1) as $other) {
                        $allow[] = (string) ($other['private_ip'] ?: Placements::addresses($other)['ipv4']);
                    }
                }
                $plan['redis'] = [
                    'port' => self::REDIS_PORT_BASE + (int) $site['id'],
                    'bind' => $multi && $primaryAddr !== '' ? ['127.0.0.1', $primaryAddr] : ['127.0.0.1'],
                    'password' => $redisPassword,
                    'maxmemory_mb' => (int) $site['redis_maxmemory_mb'],
                    'allow_from' => array_values(array_filter($allow)),
                ];
                $plan['redis_host'] = $multi && $primaryAddr !== '' ? $primaryAddr : '127.0.0.1';
            }
            $plans[] = $plan;
        }
        return $plans;
    }

    private function redisPassword(int $siteId): string
    {
        $row = $this->db->first("SELECT sealed FROM site_env WHERE site_id = ? AND name = 'REDIS_PASSWORD' AND managed = 1", [$siteId]);
        if ($row !== null && $row['sealed']) {
            return Sealer::fromVault((string) $row['sealed']);
        }
        return bin2hex(random_bytes(24));
    }

    /** @param ?array<string, mixed> $redis */
    private function publishRedisEnv(int $siteId, ?array $redis, ?string $host): void
    {
        if ($redis === null) {
            $this->db->query("DELETE FROM site_env WHERE site_id = ? AND managed = 1 AND name LIKE 'REDIS\\_%'", [$siteId]);
            return;
        }
        $vars = [
            'REDIS_HOST' => [(string) $host, false],
            'REDIS_PORT' => [(string) $redis['port'], false],
            'REDIS_PASSWORD' => [(string) $redis['password'], true],
        ];
        foreach ($vars as $name => [$value, $secret]) {
            $this->db->query(
                'INSERT INTO site_env (site_id, name, value, sealed, is_secret, managed, updated_at) VALUES (?, ?, ?, ?, ?, 1, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE value = VALUES(value), sealed = VALUES(sealed), is_secret = VALUES(is_secret), managed = 1, updated_at = VALUES(updated_at)',
                [$siteId, $name, $secret ? null : $value, $secret ? Sealer::toVault($value) : null, $secret ? 1 : 0],
            );
        }
    }
}
