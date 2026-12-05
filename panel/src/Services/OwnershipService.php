<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * Moves a site to another owner (a customer, or internal): the site, its
 * staging copies, their databases and, when nothing else uses it, their DNS
 * zone. Administrators keep full access whoever owns it; only what the
 * customers see changes.
 */
final class OwnershipService
{
    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @param array<string, mixed> $site
     * @param array<string, mixed> $owner the new owner (a customer, or an admin for internal)
     * @return array{sites: list<string>, databases: int, zones: list<string>, kept_zones: list<string>, from: int, notes: list<string>}
     */
    public function transfer(array $site, array $owner): array
    {
        if (!empty($site['parent_site_id'])) {
            throw new ValidationException(['user_id' => 'This is a staging copy: change the customer of the site it belongs to.']);
        }
        if ((int) $owner['is_active'] !== 1) {
            throw new ValidationException(['user_id' => 'That account is inactive.']);
        }
        $from = (int) $site['user_id'];
        if ($from === (int) $owner['id']) {
            throw new ValidationException(['user_id' => 'The site already belongs to that account.']);
        }

        $sites = $this->db->all('SELECT id, domain, zone_id FROM sites WHERE id = ? OR parent_site_id = ? ORDER BY id', [$site['id'], $site['id']]);
        $siteIds = array_map(fn ($s) => (int) $s['id'], $sites);
        $in = implode(',', array_fill(0, count($siteIds), '?'));
        $zoneIds = array_values(array_unique(array_filter(array_map(fn ($s) => (int) $s['zone_id'], $sites))));

        $result = ['sites' => array_column($sites, 'domain'), 'databases' => 0, 'zones' => [], 'kept_zones' => [], 'from' => $from, 'notes' => []];
        $this->db->transaction(function () use ($owner, $siteIds, $in, $zoneIds, &$result) {
            $this->db->query("UPDATE sites SET user_id = ? WHERE id IN ({$in})", [$owner['id'], ...$siteIds]);
            $result['databases'] = $this->db->query("UPDATE `databases` SET user_id = ? WHERE site_id IN ({$in})", [$owner['id'], ...$siteIds])->rowCount();
            foreach ($zoneIds as $zid) {
                $zone = $this->db->first('SELECT id, name FROM zones WHERE id = ?', [$zid]);
                if ($zone === null) {
                    continue;
                }
                // A zone other sites still use stays with its owner, so nobody loses sight of their own site's DNS.
                $others = (int) $this->db->scalar("SELECT COUNT(*) FROM sites WHERE zone_id = ? AND id NOT IN ({$in}) AND user_id <> ?", [$zid, ...$siteIds, $owner['id']]);
                if ($others > 0) {
                    $result['kept_zones'][] = $zone['name'];
                    continue;
                }
                $this->db->update('zones', ['user_id' => $owner['id']], 'id = ?', [$zid]);
                $result['zones'][] = $zone['name'];
            }
        });

        $dedicated = $this->db->all(
            "SELECT DISTINCT v.name FROM site_placements p JOIN servers v ON v.id = p.server_id
              WHERE p.site_id IN ({$in}) AND v.user_id IS NOT NULL AND v.user_id <> ?",
            [...$siteIds, $owner['id']],
        );
        foreach ($dedicated as $v) {
            $result['notes'][] = "It still runs on {$v['name']}, a server dedicated to another account.";
        }
        foreach ($result['kept_zones'] as $z) {
            $result['notes'][] = "The DNS zone {$z} stays with its owner: other sites use it.";
        }
        return $result;
    }
}
