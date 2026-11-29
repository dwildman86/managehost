<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/** Autoscaling settings for a site (panel side). The control plane does the scaling. */
final class AutoscaleService
{
    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @param array<string, mixed> $site
     * @param array<string, mixed> $in
     */
    public function configure(array $site, array $in): void
    {
        $enabled = !empty($in['autoscale_enabled']);
        $v = [
            'autoscale_min' => (int) ($in['autoscale_min'] ?? 1),
            'autoscale_max' => (int) ($in['autoscale_max'] ?? 3),
            'autoscale_rpm' => (int) ($in['autoscale_rpm'] ?? 600),
            'autoscale_cpu' => (int) ($in['autoscale_cpu'] ?? 150),
            'autoscale_p95_ms' => (int) ($in['autoscale_p95_ms'] ?? 0),
            'autoscale_cooldown' => (int) ($in['autoscale_cooldown'] ?? 300),
            'autoscale_warm' => !empty($in['autoscale_warm']) ? 1 : 0,
        ];
        $errors = [];
        if ($v['autoscale_min'] < 1 || $v['autoscale_min'] > 10) {
            $errors['autoscale_min'] = 'Between 1 and 10.';
        }
        if ($v['autoscale_max'] < $v['autoscale_min'] || $v['autoscale_max'] > 20) {
            $errors['autoscale_max'] = 'At least the minimum, at most 20.';
        }
        if ($v['autoscale_rpm'] < 10 || $v['autoscale_rpm'] > 1_000_000) {
            $errors['autoscale_rpm'] = 'Between 10 and 1,000,000 requests a minute.';
        }
        if ($v['autoscale_cpu'] < 10 || $v['autoscale_cpu'] > 3200) {
            $errors['autoscale_cpu'] = 'Between 10% and 3,200% (32 cores).';
        }
        if ($v['autoscale_p95_ms'] < 0 || $v['autoscale_p95_ms'] > 60000) {
            $errors['autoscale_p95_ms'] = 'Between 0 (off) and 60,000 ms.';
        }
        if ($v['autoscale_cooldown'] < 60 || $v['autoscale_cooldown'] > 3600) {
            $errors['autoscale_cooldown'] = 'Between 60 and 3,600 seconds.';
        }
        if ($enabled && !$site['current_release']) {
            $errors['autoscale_enabled'] = 'Autoscaling needs git deployments: every new server gets an identical release. Deploy the site once first.';
        }
        if ($enabled && !$this->db->scalar("SELECT 1 FROM servers WHERE autoscale_pool = 1 AND status = 'active' AND (user_id IS NULL OR user_id = ?) LIMIT 1", [$site['user_id']])) {
            $errors['autoscale_enabled'] = 'There are no servers in the autoscaling pool yet: add one on its server page.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $this->db->update('sites', $v + ['autoscale_enabled' => $enabled ? 1 : 0, 'autoscale_status' => $enabled ? 'Waiting for the first check' : null], 'id = ?', [$site['id']]);
    }

    /**
     * Shared paths that hold files written at runtime: on several servers each
     * keeps its own copy, so uploads made on one aren't seen by the others.
     * @param array<string, mixed> $site
     * @return list<string>
     */
    public static function storageWarnings(array $site): array
    {
        if (($site['shared_storage'] ?? 'local') === 'network') {
            return []; // every server sees the same files
        }
        $paths = array_filter(array_map('trim', preg_split('/[\s,]+/', (string) $site['shared_paths']) ?: []));
        return array_values(array_filter($paths, static fn ($p) => $p !== '.env' && !preg_match('#^(storage/framework|storage/logs|var/cache|var/log|bootstrap/cache)(/|$)#', $p)));
    }
}
