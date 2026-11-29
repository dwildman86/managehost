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
 *  - Redis: one instance per server serving the site. One is the primary,
 *    the others replicate from it (password-authenticated, over the private
 *    network, firewalled to the site's servers). Applications reach it through
 *    the local endpoint on 127.0.0.1, which follows whichever instance is the
 *    primary, so a promotion needs no configuration change;
 *  - scheduler: on the server holding the Redis primary (the first server
 *    unless it has failed over), so it moves with it and never runs twice.
 *
 * When the server holding the primary stops reporting, a replica on a healthy
 * server is promoted (monitor()); patching moves the primary away first.
 */
final class Applications
{
    public const REDIS_PORT_BASE = 20000;
    public const FAILOVER_AFTER = 45;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    public function sync(int $siteId, ?int $actor, int $priority = 0): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        $placements = (new Placements($this->db))->forSite($siteId);
        if ($placements === []) {
            throw new ProvisioningException('The site is not placed on any server');
        }
        $offsets = array_column($this->db->all('SELECT id, port_offset FROM servers'), 'port_offset', 'id');
        foreach ($placements as &$p) {
            $p['port_offset'] = (int) ($offsets[$p['server_id']] ?? 0);
        }
        unset($p);
        $plans = self::plan($site, $placements, (int) $site['redis_enabled'] === 1 ? $this->redisPassword($siteId) : null, $site['redis_primary_server_id'] !== null ? (int) $site['redis_primary_server_id'] : null);

        $children = [];
        foreach ($placements as $i => $p) {
            $plan = $plans[$i];
            unset($plan['env']);
            if ($plan['redis'] !== null) {
                $plan['redis']['password'] = Sealer::seal($plan['redis']['password'], (string) $p['public_key']);
            }
            $children[] = ['type' => 'site.app_services', 'server_id' => (int) $p['server_id'], 'site_id' => $siteId, 'payload' => ['site_id' => $siteId] + $plan, 'priority' => $priority];
        }
        $this->publishRedisEnv($siteId, $plans[0]['env'] ?? null);
        $this->jobs->fanOut($children, [['type' => 'site.env_sync', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId], 'priority' => $priority]], $actor);
        $this->system->log('application services planned for ' . count($children) . ' server(s)');
    }

    /**
     * Pure planning, unit-testable.
     * @param array<string, mixed> $site
     * @param list<array<string, mixed>> $placements
     * @return list<array{scheduler: bool, redis: ?array<string, mixed>, redis_proxy: ?array<string, mixed>, env?: ?array<string, mixed>}>
     */
    public static function plan(array $site, array $placements, ?string $redisPassword, ?int $redisPrimaryServerId = null): array
    {
        $multi = count($placements) > 1;
        $primaryIdx = 0;
        foreach ($placements as $i => $p) {
            if ($redisPrimaryServerId !== null && (int) $p['server_id'] === $redisPrimaryServerId) {
                $primaryIdx = $i;
            }
        }
        $addr = static fn (array $p): string => (string) ($p['private_ip'] ?: Placements::addresses($p)['ipv4']);
        $port = static fn (array $p): int => self::REDIS_PORT_BASE + (int) ($p['port_offset'] ?? 0) + (int) $site['id'];
        $primary = $placements[$primaryIdx];

        // The endpoint tries the intended primary first, then the others (only a master passes its check).
        $order = [$primary, ...array_values(array_filter($placements, static fn ($p) => (int) $p['server_id'] !== (int) $primary['server_id']))];
        $servers = array_map(static fn ($p) => ['host' => $multi ? $addr($p) : '127.0.0.1', 'port' => $port($p)], $order);

        $plans = [];
        foreach ($placements as $i => $p) {
            $plan = ['scheduler' => $i === $primaryIdx && trim((string) $site['scheduler_command']) !== '', 'redis' => null, 'redis_proxy' => null];
            if ($redisPassword !== null) {
                $others = array_values(array_filter($placements, static fn ($o) => (int) $o['server_id'] !== (int) $p['server_id']));
                $plan['redis'] = [
                    'role' => $i === $primaryIdx ? 'primary' : 'replica',
                    'replica_of' => $i === $primaryIdx ? null : ['host' => $addr($primary), 'port' => $port($primary)],
                    'port' => $port($p),
                    'bind' => $multi && $addr($p) !== '' && $addr($p) !== '127.0.0.1' ? ['127.0.0.1', $addr($p)] : ['127.0.0.1'],
                    'password' => $redisPassword,
                    'maxmemory_mb' => (int) $site['redis_maxmemory_mb'],
                    'allow_from' => $multi ? array_values(array_filter(array_map($addr, $others))) : [],
                ];
                if ($multi) {
                    $plan['redis_proxy'] = ['servers' => $servers];
                }
            }
            $plans[] = $plan;
        }
        if ($redisPassword !== null) {
            $plans[0]['env'] = $multi
                ? ['host' => '127.0.0.1', 'port' => DbProxy::redisPort((int) $site['id']), 'password' => $redisPassword]
                : ['host' => '127.0.0.1', 'port' => $port($primary), 'password' => $redisPassword];
        }
        return $plans;
    }

    /** The server holding a site's Redis primary (and its scheduler). */
    public function redisPrimary(array $site): ?int
    {
        $ids = (new Placements($this->db))->serverIds((int) $site['id']);
        if ($ids === []) {
            return null;
        }
        $chosen = $site['redis_primary_server_id'] !== null ? (int) $site['redis_primary_server_id'] : null;
        return $chosen !== null && in_array($chosen, $ids, true) ? $chosen : $ids[0];
    }

    /**
     * Move a site's Redis primary (and scheduler) to another of its servers.
     * The new primary is promoted live (it has the data); the others follow it.
     */
    public function moveRedis(int $siteId, int $toServerId, ?int $actor, bool $failover = false): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        if (!in_array($toServerId, (new Placements($this->db))->serverIds($siteId), true)) {
            throw new ProvisioningException('That server does not serve the site');
        }
        $data = ['redis_primary_server_id' => $toServerId];
        if ($failover) {
            $data['redis_failover_at'] = gmdate('Y-m-d H:i:s');
        }
        $this->db->update('sites', $data, 'id = ?', [$siteId]);
        $name = (string) $this->db->scalar('SELECT name FROM servers WHERE id = ?', [$toServerId]);
        $this->system->log(($failover ? 'Redis failover' : 'Redis primary moved') . " for {$site['domain']}: {$name} is the primary");
        $this->sync($siteId, $actor, 10);
    }

    /**
     * Control plane, every few seconds: promote a replica when the server
     * holding a site's Redis primary stops reporting.
     */
    public function monitor(?int $now = null): void
    {
        $now ??= time();
        $after = max(20, (int) \ManageHost\Core\Config::get('redis.failover_after', self::FAILOVER_AFTER));
        $servers = array_column($this->db->all('SELECT id, status, last_seen_at FROM servers'), null, 'id');
        $fresh = static fn (?array $s, int $within): bool => $s !== null && $s['status'] !== 'retired' && $s['last_seen_at'] !== null && $now - (int) strtotime($s['last_seen_at'] . ' UTC') <= $within;
        $sites = $this->db->all(
            "SELECT s.* FROM sites s WHERE s.redis_enabled = 1 AND s.status = 'active'
               AND (SELECT COUNT(*) FROM site_placements p WHERE p.site_id = s.id AND p.status = 'active') > 1",
        );
        foreach ($sites as $site) {
            $primary = $this->redisPrimary($site);
            if ($primary === null || $fresh($servers[$primary] ?? null, $after)) {
                continue;
            }
            if ($site['redis_failover_at'] !== null && $now - (int) strtotime($site['redis_failover_at'] . ' UTC') < 300) {
                continue; // no flapping
            }
            foreach ((new Placements($this->db))->forSite((int) $site['id']) as $p) {
                if ((int) $p['server_id'] !== $primary && $p['status'] === 'active' && $fresh($servers[(int) $p['server_id']] ?? null, 30)) {
                    try {
                        $this->moveRedis((int) $site['id'], (int) $p['server_id'], null, true);
                    } catch (\Throwable $e) {
                        fwrite(STDERR, "redis failover {$site['domain']}: {$e->getMessage()}\n");
                    }
                    break;
                }
            }
        }
    }

    private function redisPassword(int $siteId): string
    {
        $row = $this->db->first("SELECT sealed FROM site_env WHERE site_id = ? AND name = 'REDIS_PASSWORD' AND managed = 1", [$siteId]);
        if ($row !== null && $row['sealed']) {
            return Sealer::fromVault((string) $row['sealed']);
        }
        return bin2hex(random_bytes(24));
    }

    /** @param ?array{host: string, port: int, password: string} $env */
    private function publishRedisEnv(int $siteId, ?array $env): void
    {
        if ($env === null) {
            $this->db->query("DELETE FROM site_env WHERE site_id = ? AND managed = 1 AND name LIKE 'REDIS\\_%'", [$siteId]);
            return;
        }
        $vars = [
            'REDIS_HOST' => [(string) $env['host'], false],
            'REDIS_PORT' => [(string) $env['port'], false],
            'REDIS_PASSWORD' => [(string) $env['password'], true],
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
