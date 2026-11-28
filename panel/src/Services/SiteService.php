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
    public function create(array $owner, string $domainInput, string $phpVersion, bool $includeWww, int $actorId, string $appType = 'website'): int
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
        $count = (int) $this->db->scalar("SELECT COUNT(*) FROM sites WHERE user_id = ? AND status <> 'deleting'", [$owner['id']]);
        if (!$this->actorIsAdmin($actorId) && $count >= (int) $owner['max_sites']) {
            $errors['domain'] = "This account has reached its limit of {$owner['max_sites']} sites.";
        }
        if ($errors) {
            throw new ValidationException($errors);
        }

        return $this->db->transaction(function (Database $db) use ($owner, $domain, $phpVersion, $includeWww, $actorId, $appType): int {
            $siteId = $db->insert('sites', [
                'user_id' => $owner['id'],
                'domain' => $domain,
                'include_www' => $includeWww ? 1 : 0,
                'app_type' => $appType,
                'php_version' => $phpVersion,
                'status' => 'pending',
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $db->update('sites', ['system_user' => 'mh_site' . $siteId], 'id = ?', [$siteId]);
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
        $this->jobs->dispatch('site.php_version', ['site_id' => (int) $site['id'], 'from' => $site['php_version'], 'to' => $version], $actorId, (int) $site['id']);
    }

    /** @param array<string, mixed> $site */
    public function delete(array $site, int $actorId): void
    {
        $this->db->update('sites', ['status' => 'deleting'], 'id = ?', [$site['id']]);
        $this->jobs->dispatch('site.delete', ['site_id' => (int) $site['id']], $actorId, (int) $site['id']);
    }

    /** @param array<string, mixed> $site */
    public function queue(array $site, string $type, int $actorId): void
    {
        $allowed = ['site.reissue_certificate', 'site.suspend', 'site.unsuspend', 'site.create'];
        if (!in_array($type, $allowed, true)) {
            throw new \InvalidArgumentException("Unknown site action {$type}");
        }
        $this->assertIdle($site);
        $this->jobs->dispatch($type, ['site_id' => (int) $site['id']], $actorId, (int) $site['id']);
    }

    private function actorIsAdmin(int $actorId): bool
    {
        return $this->db->scalar('SELECT role FROM users WHERE id = ?', [$actorId]) === 'admin';
    }

    /** @param array<string, mixed> $site */
    private function assertIdle(array $site): void
    {
        $busy = $this->db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND status IN ('queued','running') LIMIT 1", [$site['id']]);
        if ($busy) {
            throw new ValidationException(['site' => 'Another change to this site is still in progress. Try again when it finishes.']);
        }
    }
}
