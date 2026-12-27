<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Core\Validator;

final class SiteService
{
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * Plan limits only restrict customers acting on their own account (self-service).
     * Admins provisioning on a customer's behalf are never blocked by them.
     * @param array<string, mixed> $owner
     */
    /** @param list<int> $serverIds nodes to place the site on (default: the owner's dedicated node, else the control server) */
    /** @param array<string, mixed> $extra further columns set atomically with the insert (staging copies) */
    public function create(array $owner, string $domainInput, string $phpVersion, bool $includeWww, int $actorId, string $appType = 'website', array $serverIds = [], array $extra = [], bool $ownDns = false): int
    {
        $errors = [];
        $domain = Validator::domain($domainInput);
        if ($domain === null) {
            $errors['domain'] = 'Enter a valid domain name, such as example.com.';
        } elseif (str_starts_with($domain, 'www.')) {
            $errors['domain'] = 'Enter the domain without "www." — tick "Also serve www" instead.';
        } elseif ($this->db->scalar('SELECT 1 FROM sites WHERE domain = ? OR (include_www = 1 AND CONCAT(\'www.\', domain) = ?)', [$domain, $domain])) {
            $errors['domain'] = 'This domain is already hosted on this server.';
        } elseif ($domain === strtolower((string) config('app.panel_domain', ''))) {
            $errors['domain'] = 'That is the control panel\'s own domain.';
        }
        if (!in_array($appType, ['website', 'api'], true)) {
            $errors['app_type'] = 'Choose website or API.';
        }
        if (Validator::phpVersion($phpVersion) === null) {
            $errors['php_version'] = 'Choose one of the installed PHP versions.';
        }
        // Restore tests are temporary copies: they neither count nor need room under the limit.
        $count = (int) $this->db->scalar("SELECT COUNT(*) FROM sites WHERE user_id = ? AND status <> 'deleting' AND environment <> 'restore_test'", [$owner['id']]);
        if (!$this->actorIsAdmin($actorId) && ($extra['environment'] ?? '') !== 'restore_test' && $count >= (int) $owner['max_sites']) {
            $errors['domain'] = "This account has reached its limit of {$owner['max_sites']} sites.";
        }
        if ($ownDns && !isset($errors['domain']) && ($why = \ManageHost\Edge\OwnDns::cannot($this->db, (string) $domain, (int) $owner['id']))) {
            $errors['dns'] = $why;
        }
        if ($errors) {
            throw new ValidationException($errors);
        }

        $placements = new Placements($this->db);
        $serverIds = array_values(array_unique(array_map('intval', $serverIds))) ?: [$placements->defaultServerFor((int) $owner['id'])];
        foreach ($serverIds as $sid) {
            if (!$this->db->scalar("SELECT 1 FROM servers WHERE id = ? AND status IN ('active','offline') AND kind <> 'email' AND (user_id IS NULL OR user_id = ?)", [$sid, $owner['id']])) {
                throw new ValidationException(['server_ids' => 'Choose servers that are available to this customer.']);
            }
        }

        return $this->db->transaction(function (Database $db) use ($owner, $domain, $phpVersion, $includeWww, $actorId, $appType, $serverIds, $placements, $extra, $ownDns): int {
            if ($ownDns) {
                // The customer's own DNS points at the WILDYE edge: no Cloudflare zone, no records written.
                $extra = ['zone_id' => \ManageHost\Edge\OwnDns::zone($db, (string) $domain, (int) $owner['id']), 'edge' => 'wildye', 'cert_issuer' => 'platform'] + $extra;
            }
            $extra = array_diff_key($extra, array_flip(['id', 'user_id', 'domain', 'include_www', 'app_type', 'php_version', 'status', 'system_user', 'created_at']));
            if ($ownDns) {
                unset($extra['dns_state'], $extra['dns_message']); // nothing of ours to hold back
            }
            $siteId = $db->insert('sites', $extra + [
                'user_id' => $owner['id'],
                'domain' => $domain,
                'include_www' => $includeWww ? 1 : 0,
                'app_type' => $appType,
                'php_version' => $phpVersion,
                'status' => 'pending',
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $db->update('sites', ['system_user' => 'mh_site' . $siteId], 'id = ?', [$siteId]);
            foreach ($serverIds as $sid) {
                $placements->add($siteId, $sid);
            }
            $this->jobs->dispatch('site.create', ['site_id' => $siteId], $actorId, $siteId);
            return $siteId;
        });
    }

    /** @param array<string, mixed> $site */
    public function changePhpVersion(array $site, string $version, int $actorId): void
    {
        if (Validator::phpVersion($version) === null) {
            throw new ValidationException(['php_version' => 'Choose one of the installed PHP versions.']);
        }
        if ($version === $site['php_version']) {
            return;
        }
        $this->assertIdle($site);
        // Workers and the scheduler are re-planned afterwards so they use the new PHP binary.
        (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.php_version', ['from' => $site['php_version'], 'to' => $version], $actorId, $this->appSyncThen($site));
    }

    /** @param array<string, mixed> $site */
    public function delete(array $site, int $actorId): void
    {
        $this->db->update('sites', ['status' => 'deleting'], 'id = ?', [$site['id']]);
        $this->jobs->dispatch('site.delete', ['site_id' => (int) $site['id']], $actorId, (int) $site['id']);
    }

    /**
     * Move a site without git deployments onto network storage: its whole
     * public/ folder, on every server that serves it.
     * @param array<string, mixed> $site
     */
    public function publicToNetwork(array $site, int $actorId): void
    {
        $this->assertIdle($site);
        if (!empty($site['deploy_repo'])) {
            throw new ValidationException(['site' => 'This site deploys from git: put its shared paths on network storage in Deployments → settings instead.']);
        }
        if (($site['shared_storage'] ?? 'local') === 'network') {
            throw new ValidationException(['site' => 'This site\'s files are already on network storage.']);
        }
        if ($site['status'] !== 'active') {
            throw new ValidationException(['site' => 'The site must be active first.']);
        }
        $missing = $this->db->all(
            "SELECT s.name FROM site_placements p JOIN servers s ON s.id = p.server_id
              WHERE p.site_id = ? AND p.status <> 'removing' AND (s.shared_storage_path IS NULL OR COALESCE(s.shared_storage_ok, 0) = 0)",
            [$site['id']],
        );
        if ($missing) {
            throw new ValidationException(['site' => 'Network storage is not mounted on ' . implode(', ', array_column($missing, 'name')) . '. Mount it and set its path on the server page first.']);
        }
        (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.public_to_network', [], $actorId, [
            ['type' => 'site.public_network_done', 'site_id' => (int) $site['id'], 'payload' => ['site_id' => (int) $site['id']]],
        ]);
    }

    /**
     * Copy a production site's files into its staging copy again (sites
     * without git: staging has no branch to deploy).
     * @param array<string, mixed> $staging
     */
    public function copyFromParent(array $staging, int $actorId): void
    {
        $this->assertIdle($staging);
        if (($staging['environment'] ?? 'production') !== 'staging' || empty($staging['parent_site_id'])) {
            throw new ValidationException(['site' => 'Only a staging copy takes files from its production site.']);
        }
        if (!empty($staging['deploy_repo'])) {
            throw new ValidationException(['site' => 'This staging site deploys from git: deploy its branch instead.']);
        }
        $parent = $this->db->first('SELECT * FROM sites WHERE id = ?', [$staging['parent_site_id']]);
        if ($parent === null || $parent['status'] !== 'active') {
            throw new ValidationException(['site' => 'The production site isn\'t active.']);
        }
        (new Placements($this->db))->fanOut($this->jobs, (int) $staging['id'], 'site.copy_from_parent', [], $actorId);
    }

    /**
     * Point a ready site's DNS at its servers ("Go live"), with the admin's
     * choices for records in the way and for the zone's settings.
     * @param array<string, mixed> $site
     */
    public function goLive(array $site, int $actorId, bool $replaceDns, string $zoneSettings): void
    {
        $this->assertIdle($site);
        if ($site['status'] !== 'active') {
            throw new ValidationException(['site' => 'Finish provisioning the site first.']);
        }
        if (($site['dns_state'] ?? 'live') === 'live') {
            throw new ValidationException(['site' => 'The site is already live.']);
        }
        $this->db->update('sites', [
            'dns_replace' => $replaceDns ? 1 : 0,
            'zone_settings' => in_array($zoneSettings, ['apply', 'keep'], true) ? $zoneSettings : ($site['zone_settings'] ?? 'ask'),
        ], 'id = ?', [$site['id']]);
        $this->jobs->dispatch('site.go_live', ['site_id' => (int) $site['id']], $actorId, (int) $site['id']);
    }

    /** @param array<string, mixed> $site */
    public function queue(array $site, string $type, int $actorId): void
    {
        $this->assertIdle($site);
        if (in_array($type, ['site.reissue_certificate', 'site.create'], true)) {
            $this->jobs->dispatch($type, ['site_id' => (int) $site['id']], $actorId, (int) $site['id']); // control plane
        } elseif (in_array($type, ['site.suspend', 'site.unsuspend'], true)) {
            (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], $type, [], $actorId, $this->appSyncThen($site));
        } else {
            throw new \InvalidArgumentException("Unknown site action {$type}");
        }
    }

    private function actorIsAdmin(int $actorId): bool
    {
        return $this->db->scalar('SELECT role FROM users WHERE id = ?', [$actorId]) === 'admin';
    }

    /** @param array<string, mixed> $site */
    private function assertIdle(array $site): void
    {
        $busy = $this->db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND status IN ('queued','running') AND type <> 'site.log_tail' LIMIT 1", [$site['id']]);
        if ($busy) {
            throw new ValidationException(['site' => 'Another change to this site is still in progress. Try again when it finishes.']);
        }
    }

    /**
     * Follow-up job re-applying workers/scheduler/Redis, when the site has any.
     * @param array<string, mixed> $site
     * @return list<array<string, mixed>>
     */
    public function appSyncThen(array $site): array
    {
        $has = (int) ($site['redis_enabled'] ?? 0) === 1 || trim((string) ($site['scheduler_command'] ?? '')) !== ''
            || $this->db->scalar('SELECT 1 FROM site_workers WHERE site_id = ? LIMIT 1', [$site['id']]);
        return $has ? [['type' => 'site.app_sync', 'site_id' => (int) $site['id'], 'payload' => ['site_id' => (int) $site['id']]]] : [];
    }
}
