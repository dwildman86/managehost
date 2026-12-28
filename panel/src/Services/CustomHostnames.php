<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Security\SecurityManager;

/**
 * Customers' own domains on a GhostParse Desk cloud site, through Cloudflare for SaaS custom hostnames
 * (docs/DESK-CLOUD.md). desk.acme.com then reaches the same Desk as acme.{site domain}: Desk cloud's
 * registry decides which organisation it is (desk-cloud org:domain).
 *
 *  - The site's zone gets a fallback origin, customers.{domain} (a proxied record ManageHost keeps with the
 *    site's others), which every custom hostname's CNAME points at.
 *  - Cloudflare proves the customer owns the name, and issues its certificate, with two TXT records the
 *    customer adds; the panel shows them until both are active, checking every couple of minutes.
 *  - Once active, every server serving the site answers for the name (nginx server_name).
 *  - Cloudflare connects to the origin with the customer's name as SNI, which the site's Origin CA
 *    certificate can't cover (Origin CA only signs names in the account's zones), so a configuration rule
 *    sets SSL to Full for names outside the site's domain. The origin still only talks to Cloudflare:
 *    Authenticated Origin Pulls, and the WAF, apply as for every other request.
 */
final class CustomHostnames
{
    /** The configuration rule's ref (SecurityManager::REF_PREFIX: kept apart from rules made by hand). */
    public const RULE_REF = SecurityManager::REF_PREFIX . 'saas_ssl';

    public function __construct(private readonly Database $db, private readonly Client $cf, private readonly ?JobQueue $jobs = null)
    {
    }

    /** Desk cloud: organisations' own domains (any other site has extra domains: ExtraDomains). @param array<string, mixed> $site */
    public static function supported(array $site): bool
    {
        return AppPresets::of($site) === AppPresets::DESK_CLOUD;
    }

    /** Where customers' CNAMEs point: Desk cloud's customers.{domain}, or domains.{domain} on any other site. @param array<string, mixed> $site */
    public static function fallback(array $site): string
    {
        return AppPresets::saasFallback($site) ?? 'domains.' . strtolower((string) $site['domain']);
    }

    /** @return list<array<string, mixed>> */
    public function forSite(int $siteId): array
    {
        $rows = $this->db->all('SELECT * FROM site_hostnames WHERE site_id = ? ORDER BY hostname', [$siteId]);
        foreach ($rows as &$r) {
            $r['records'] = json_decode((string) ($r['records'] ?? ''), true) ?: [];
            $r['live'] = $r['active_at'] !== null;
        }
        return $rows;
    }

    /** A name the customer owns, outside the platform's own zones. */
    public static function normalise(string $hostname): string
    {
        $h = strtolower(trim($hostname));
        $h = (string) preg_replace('#^https?://#', '', $h);
        $h = rtrim(explode('/', $h)[0], '.');
        return $h;
    }

    /** desk.acme.co.uk → [desk.acme.co.uk, acme.co.uk, co.uk]. @return list<string> */
    private static function suffixes(string $h): array
    {
        $labels = explode('.', $h);
        $out = [];
        for ($i = 0; $i < count($labels) - 1; $i++) {
            $out[] = implode('.', array_slice($labels, $i));
        }
        return $out ?: [$h];
    }

    /**
     * Add a customer's name: Cloudflare starts checking it, and the panel shows what to add at their DNS host.
     * @param array<string, mixed> $site
     * @return array<string, mixed> the new row
     */
    public function add(array $site, string $hostname, ?string $note, ?int $actor, string $mode = 'serve'): array
    {
        if (($site['edge'] ?? 'cloudflare') !== 'cloudflare' || !in_array($site['edge_target'] ?? null, [null, 'cloudflare'], true)
            || $this->db->scalar("SELECT 1 FROM edge_rollouts WHERE site_id = ? AND status IN ('queued','switching','monitoring','ready') LIMIT 1", [$site['id']])) {
            throw new ValidationException(['hostname' => 'Organisations\' own domains only work through Cloudflare for SaaS so far, and this site is on the WILDYE firewall (or being moved to it). Move it back to Cloudflare to add one.']);
        }
        $zone = $this->zone($site);
        $h = self::normalise($hostname);
        $domain = strtolower((string) $site['domain']);
        $errors = [];
        if (strlen($h) > 253 || !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/', $h)) {
            $errors['hostname'] = 'A domain name such as desk.example.com.';
        } elseif ($h === $domain || str_ends_with($h, '.' . $domain)) {
            $errors['hostname'] = "Names under {$domain} already reach the site.";
        } elseif ($this->db->scalar('SELECT 1 FROM zones WHERE name IN (' . implode(',', array_fill(0, count(self::suffixes($h)), '?')) . ") AND (dns_provider = 'cloudflare' OR user_id <> ?)", [...self::suffixes($h), (int) ($site['user_id'] ?? 0)])) {
            $errors['hostname'] = 'That name is in a zone this platform manages: it can\'t also be a customer\'s domain.';
        } elseif ($this->db->scalar('SELECT 1 FROM site_hostnames WHERE hostname = ?', [$h])) {
            $errors['hostname'] = 'That domain is already added.';
        } elseif ((int) $this->db->scalar('SELECT COUNT(*) FROM site_hostnames WHERE site_id = ?', [$site['id']]) >= (int) Config::get('custom_hostnames.max_per_site', 1000)) {
            $errors['hostname'] = 'This site has as many custom domains as it may (custom_hostnames.max_per_site).';
        }
        $note = trim((string) $note);
        if (strlen($note) > 255) {
            $errors['note'] = 'Keep the note under 255 characters.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $this->ensureFallback($site, $zone);
        try {
            $cf = $this->cf->createCustomHostname((string) $zone['cf_zone_id'], $h);
        } catch (CloudflareException $e) {
            // Added before (a retry after a timeout): take it over rather than fail.
            try {
                $cf = $this->cf->findCustomHostname((string) $zone['cf_zone_id'], $h);
            } catch (CloudflareException) {
                $cf = null;
            }
            if ($cf === null) {
                throw new ValidationException(['hostname' => 'Cloudflare refused it: ' . $e->getMessage()]);
            }
        }
        $id = $this->db->insert('site_hostnames', [
            'site_id' => (int) $site['id'],
            'hostname' => $h,
            'mode' => in_array($mode, ['serve', 'redirect'], true) ? $mode : 'serve',
            'route' => 'cloudflare',
            'note' => $note !== '' ? $note : null,
            'created_by' => $actor,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ] + $this->fromCloudflare($cf, $site));
        return $this->db->first('SELECT * FROM site_hostnames WHERE id = ?', [$id]) ?? [];
    }

    /**
     * Ask Cloudflare how one name is getting on. The first time it is active (ownership and certificate),
     * every server serving the site starts answering for it.
     * @param array<string, mixed> $row
     */
    public function check(array $row): string
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$row['site_id']]);
        if ($site === null) {
            return 'gone';
        }
        $zone = $this->zone($site);
        $cf = $row['cf_id'] ? $this->cf->customHostname((string) $zone['cf_zone_id'], (string) $row['cf_id']) : null;
        if ($cf === null) {
            // Removed at Cloudflare (by hand): add it again, so the customer's records keep working.
            $cf = $this->cf->createCustomHostname((string) $zone['cf_zone_id'], (string) $row['hostname']);
        }
        $data = $this->fromCloudflare($cf, $site) + ['checked_at' => gmdate('Y-m-d H:i:s')];
        $live = $data['status'] === 'active' && $data['ssl_status'] === 'active';
        $wasLive = $row['active_at'] !== null;
        if ($live && !$wasLive) {
            $data['active_at'] = gmdate('Y-m-d H:i:s');
        }
        $this->db->update('site_hostnames', $data, 'id = ?', [$row['id']]);
        if ($live && !$wasLive) {
            $this->refreshVhosts((int) $site['id']);
            return 'active';
        }
        return $data['status'];
    }

    /** Names still waiting (every couple of minutes, for two weeks), and live ones once a day. @return int names checked */
    public function checkDue(?int $now = null): int
    {
        $now ??= time();
        $rows = $this->db->all(
            "SELECT * FROM site_hostnames WHERE route = 'cloudflare' AND ((active_at IS NULL AND created_at > ? AND (checked_at IS NULL OR checked_at < ?))
                OR (active_at IS NOT NULL AND (checked_at IS NULL OR checked_at < ?))) ORDER BY checked_at LIMIT 50",
            [gmdate('Y-m-d H:i:s', $now - 14 * 86400), gmdate('Y-m-d H:i:s', $now - 110), gmdate('Y-m-d H:i:s', $now - 86400)],
        );
        $n = 0;
        foreach ($rows as $row) {
            try {
                $this->check($row);
            } catch (\Throwable $e) {
                $this->db->update('site_hostnames', ['error' => mb_substr($e->getMessage(), 0, 500), 'checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$row['id']]);
            }
            $n++;
        }
        return $n;
    }

    /** Stop answering for a name, here and at Cloudflare. @param array<string, mixed> $row */
    public function remove(array $row): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$row['site_id']]);
        if ($site !== null && $row['cf_id']) {
            $zone = $this->zone($site);
            $this->cf->deleteCustomHostname((string) $zone['cf_zone_id'], (string) $row['cf_id']);
        }
        $this->db->query('DELETE FROM site_hostnames WHERE id = ?', [$row['id']]);
        if ($site !== null && $row['active_at'] !== null) {
            $this->refreshVhosts((int) $site['id']);
        }
    }

    /**
     * The zone's fallback origin and the rule that lets Cloudflare reach the origin for names outside the
     * site's domain. Safe to run again.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $zone
     */
    public function ensureFallback(array $site, array $zone): void
    {
        $fallback = self::fallback($site);
        $zoneId = (string) $zone['cf_zone_id'];
        if (AppPresets::saasFallback($site) === null) {
            // Desk cloud keeps customers.{domain} with the site's other records; any other site gets it here.
            \ManageHost\Dns\Dns::forZone($this->db, $this->cf, $zone)->upsert(['type' => 'CNAME', 'name' => $fallback, 'content' => strtolower((string) $site['domain']),
                'proxied' => true, 'ttl' => 1, 'comment' => 'ManageHost: where extra domains point (Cloudflare for SaaS)']);
        }
        if (($zone['saas_fallback'] ?? null) !== $fallback) {
            $this->cf->setFallbackOrigin($zoneId, $fallback);
            $this->db->update('zones', ['saas_fallback' => $fallback], 'id = ?', [$zone['id']]);
        }
        $this->cf->putPhaseRules($zoneId, 'http_config_settings', SecurityManager::merge(
            $this->cf->getPhaseRules($zoneId, 'http_config_settings'),
            [self::sslRule((string) $zone['name'])],
        ));
    }

    /** SSL Full (not strict) for names outside the zone: the origin's certificate only covers the zone's names. @return array<string, mixed> */
    public static function sslRule(string $zoneName): array
    {
        $z = strtolower($zoneName);
        if (!preg_match('/^[a-z0-9.-]+$/', $z)) {
            throw new \InvalidArgumentException('bad zone name');
        }
        return [
            'ref' => self::RULE_REF,
            'description' => 'ManageHost: customers\' own domains (Cloudflare for SaaS) reach the origin over TLS it can\'t name',
            'expression' => "(http.host ne \"{$z}\" and not ends_with(http.host, \".{$z}\"))",
            'action' => 'set_config',
            'action_parameters' => ['ssl' => 'full'],
            'enabled' => true,
        ];
    }

    /**
     * What the customer adds at their DNS host: the CNAME, and the TXT records Cloudflare asks for.
     * @param array<string, mixed> $cf
     * @param array<string, mixed> $site
     * @return array{cf_id: string, status: string, ssl_status: string, records: string, error: ?string}
     */
    private function fromCloudflare(array $cf, array $site): array
    {
        $records = [['type' => 'CNAME', 'name' => (string) ($cf['hostname'] ?? ''), 'value' => self::fallback($site), 'purpose' => 'traffic']];
        $own = $cf['ownership_verification'] ?? null;
        if (is_array($own) && ($own['name'] ?? '') !== '' && ($cf['status'] ?? '') !== 'active') {
            $records[] = ['type' => strtoupper((string) ($own['type'] ?? 'txt')), 'name' => (string) $own['name'], 'value' => (string) $own['value'], 'purpose' => 'ownership'];
        }
        $ssl = (array) ($cf['ssl'] ?? []);
        foreach ((array) ($ssl['validation_records'] ?? []) as $v) {
            if (($ssl['status'] ?? '') !== 'active' && ($v['txt_name'] ?? '') !== '') {
                $records[] = ['type' => 'TXT', 'name' => (string) $v['txt_name'], 'value' => (string) $v['txt_value'], 'purpose' => 'certificate'];
            }
        }
        $errors = [...(array) ($cf['verification_errors'] ?? []), ...array_map(static fn ($e) => is_array($e) ? (string) ($e['message'] ?? '') : (string) $e, (array) ($ssl['validation_errors'] ?? []))];
        $errors = array_values(array_filter(array_map('strval', $errors)));
        return [
            'cf_id' => (string) ($cf['id'] ?? ''),
            'status' => mb_substr((string) ($cf['status'] ?? 'pending'), 0, 32),
            'ssl_status' => mb_substr((string) ($ssl['status'] ?? 'initializing'), 0, 48),
            'records' => json_encode($records, JSON_THROW_ON_ERROR),
            'error' => $errors ? mb_substr(implode('; ', $errors), 0, 500) : null,
        ];
    }

    /** The last extra domain through Cloudflare is gone: so is domains.{domain} (not Desk cloud's customers.{domain}). */
    public function dropFallbackIfUnused(int $siteId): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
        if ($site === null || AppPresets::saasFallback($site) !== null || !$site['zone_id']
            || $this->db->scalar("SELECT 1 FROM site_hostnames WHERE site_id = ? AND route = 'cloudflare' LIMIT 1", [$siteId])) {
            return;
        }
        $zone = $this->zone($site);
        $dns = \ManageHost\Dns\Dns::forZone($this->db, $this->cf, $zone);
        foreach ($dns->list(['name' => self::fallback($site), 'type' => 'CNAME']) as $r) {
            $dns->delete((string) $r['id']);
        }
    }

    /** @param array<string, mixed> $site @return array<string, mixed> */
    private function zone(array $site): array
    {
        $zone = $site['zone_id'] ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        if ($zone === null) {
            throw new ValidationException(['hostname' => 'The site has no Cloudflare zone yet: create it first.']);
        }
        return $zone;
    }

    private function refreshVhosts(int $siteId): void
    {
        if ($this->jobs !== null) {
            (new Placements($this->db))->fanOut($this->jobs, $siteId, 'site.vhost', [], null);
        }
    }
}
