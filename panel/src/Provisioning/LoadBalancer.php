<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\Placements;

/**
 * High availability across nodes with Cloudflare Load Balancing: a health
 * monitor, a pool containing every node serving the site, and a proxied load
 * balancer on the site's hostname. Unhealthy or drained nodes stop receiving
 * traffic within one health-check interval.
 *
 * Load Balancing is a paid Cloudflare add-on. When it isn't enabled
 * (cloudflare.load_balancing = false) or the API refuses, the platform falls
 * back to one proxied A/AAAA record per node.
 */
final class LoadBalancer
{
    public function __construct(
        private readonly Database $db,
        private readonly Client $cf,
        private readonly System $system,
    ) {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('cloudflare.load_balancing', false);
    }

    /**
     * Create or update the monitor, pool and load balancer. Returns false when
     * load balancing isn't available, so the caller falls back to DNS records.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $zone
     * @param list<array<string, mixed>> $placements nodes in rotation
     */
    public function sync(array $site, array $zone, array $placements): bool
    {
        if (!self::enabled()) {
            return false;
        }
        $account = $this->cf->accountId();
        try {
            $monitor = [
                'type' => 'https',
                'method' => 'GET',
                'path' => (string) Config::get('cloudflare.lb_monitor_path', '/'),
                'expected_codes' => (string) Config::get('cloudflare.lb_monitor_codes', '2xx'),
                'header' => ['Host' => [$site['domain']]],
                'interval' => (int) Config::get('cloudflare.lb_monitor_interval', 60),
                'retries' => 2,
                'timeout' => 5,
                'allow_insecure' => true, // origins use Cloudflare Origin CA certificates
                'follow_redirects' => false,
                'description' => "managehost {$site['domain']}",
            ];
            $monitorId = $site['lb_monitor_id']
                ? $this->cf->request('PUT', "/accounts/{$account}/load_balancers/monitors/{$site['lb_monitor_id']}", $monitor)['id']
                : $this->cf->request('POST', "/accounts/{$account}/load_balancers/monitors", $monitor)['id'];

            $origins = [];
            foreach ($placements as $p) {
                $addr = Placements::addresses($p);
                if ($addr['ipv4']) {
                    $origins[] = ['name' => 'node-' . $p['server_id'], 'address' => $addr['ipv4'], 'enabled' => (int) $p['in_rotation'] === 1, 'weight' => 1];
                }
            }
            if ($origins === []) {
                throw new ProvisioningException('No node has a public IPv4 address for the load balancer');
            }
            $pool = [
                'name' => 'mh-' . str_replace('.', '-', $site['domain']),
                'origins' => $origins,
                'monitor' => $monitorId,
                'minimum_origins' => 1,
                'description' => "managehost {$site['domain']}",
            ];
            $poolId = $site['lb_pool_id']
                ? $this->cf->request('PUT', "/accounts/{$account}/load_balancers/pools/{$site['lb_pool_id']}", $pool)['id']
                : $this->cf->request('POST', "/accounts/{$account}/load_balancers/pools", $pool)['id'];

            $lb = [
                'name' => $site['domain'],
                'default_pools' => [$poolId],
                'fallback_pool' => $poolId,
                'proxied' => true,
                'steering_policy' => 'off',
                'session_affinity' => 'none',
                'description' => 'Managed by ManageHost',
            ];
            $lbId = $site['lb_id']
                ? $this->cf->request('PUT', "/zones/{$zone['cf_zone_id']}/load_balancers/{$site['lb_id']}", $lb)['id']
                : $this->cf->request('POST', "/zones/{$zone['cf_zone_id']}/load_balancers", $lb)['id'];

            $this->db->update('sites', ['lb_monitor_id' => $monitorId, 'lb_pool_id' => $poolId, 'lb_id' => $lbId], 'id = ?', [$site['id']]);
            $enabled = count(array_filter($origins, static fn ($o) => $o['enabled']));
            $this->system->log("load balancer: {$enabled}/" . count($origins) . ' node(s) in rotation, health-checked every ' . $monitor['interval'] . 's');
            return true;
        } catch (\Throwable $e) {
            $this->system->log('load balancing unavailable, falling back to DNS records per node: ' . $e->getMessage());
            return false;
        }
    }

    /** Tear down the load balancer, pool and monitor for a site (best effort). */
    public function remove(array $site): void
    {
        if (!$site['lb_id'] && !$site['lb_pool_id'] && !$site['lb_monitor_id']) {
            return;
        }
        $account = $this->cf->accountId();
        $zone = $site['zone_id'] ? $this->db->first('SELECT cf_zone_id FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        foreach ([
            $site['lb_id'] && $zone ? "/zones/{$zone['cf_zone_id']}/load_balancers/{$site['lb_id']}" : null,
            $site['lb_pool_id'] ? "/accounts/{$account}/load_balancers/pools/{$site['lb_pool_id']}" : null,
            $site['lb_monitor_id'] ? "/accounts/{$account}/load_balancers/monitors/{$site['lb_monitor_id']}" : null,
        ] as $path) {
            if ($path === null) {
                continue;
            }
            try {
                $this->cf->request('DELETE', $path);
            } catch (\Throwable $e) {
                $this->system->log("could not delete {$path} (continuing): {$e->getMessage()}");
            }
        }
        $this->db->update('sites', ['lb_monitor_id' => null, 'lb_pool_id' => null, 'lb_id' => null], 'id = ?', [$site['id']]);
        $this->system->log('load balancer removed');
    }
}
