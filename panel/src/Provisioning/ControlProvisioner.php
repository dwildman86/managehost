<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Control-plane side of a site's lifecycle: everything that needs the
 * Cloudflare API (zone, security rules, DNS, load balancing, certificates),
 * plus orchestration of the node jobs that do the local work. Nodes never
 * hold the Cloudflare token.
 */
final class ControlProvisioner
{
    private readonly Placements $placements;
    /** @var array<string, \ManageHost\Dns\DnsProvider> */
    private array $dnsProviders = [];

    public function __construct(
        private readonly Database $db,
        private readonly Client $cf,
        private readonly System $system,
        private readonly JobQueue $jobs,
        private readonly OriginCertificates $certs,
    ) {
        $this->placements = new Placements($db);
    }

    public function createSite(int $siteId, ?int $actor): void
    {
        $site = $this->load($siteId);
        try {
            if ($this->placements->serverIds($siteId) === []) {
                $this->placements->add($siteId, $this->placements->defaultServerFor((int) $site['user_id']));
            }
            // The site is made ready whatever happens to DNS: if it can't take over its name yet
            // (records in the way, a zone choice to make, or held back on purpose), it waits for "Go live".
            $this->goLive($siteId, false);
            // Read again: going live links the zone, and may choose the edge (Katapult DNS).
            $site = $this->load($siteId);
            $material = $this->issueCertificate($site);
            $this->system->log('installing on ' . count($this->placements->serverIds($siteId)) . ' node(s)');
            $then = [['type' => 'site.activated', 'payload' => ['site_id' => $siteId], 'site_id' => $siteId]];
            // Sites that start with configuration (staging copies, re-provisioning) get it applied once installed.
            $then = [...$then, ...(new \ManageHost\Services\SiteService($this->db, $this->jobs))->appSyncThen($site)];
            if ($this->db->scalar('SELECT 1 FROM site_env WHERE site_id = ? LIMIT 1', [$siteId])) {
                $then[] = ['type' => 'site.env_sync', 'payload' => ['site_id' => $siteId], 'site_id' => $siteId];
            }
            $this->fanOutCertificate($siteId, $material, 'site.install', $actor, $then);
        } catch (\Throwable $e) {
            $this->db->update('sites', ['status' => 'error', 'status_message' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$siteId]);
            throw $e;
        }
    }

    /** All placements installed: the site is live. */
    public function activateSite(int $siteId): void
    {
        $site = $this->db->first('SELECT status, domain FROM sites WHERE id = ?', [$siteId]);
        if ($site !== null && in_array($site['status'], ['pending', 'error'], true)) {
            $this->db->update('sites', ['status' => 'active', 'status_message' => null], 'id = ?', [$siteId]);
        }
        $this->system->log("site {$site['domain']} is active on every node");
    }

    public function deleteSite(int $siteId, ?int $actor): void
    {
        $site = $this->load($siteId);
        $this->certs->revokeId($site['cf_cert_id']);
        \ManageHost\Edge\EdgeCerts::forget($siteId);
        $this->deleteDnsRecords($site);
        $this->deleteCustomHostnames($site);
        (new LoadBalancer($this->db, $this->cf, $this->system))->remove($site);
        $this->db->query("UPDATE site_placements SET status = 'removing' WHERE site_id = ?", [$siteId]);
        $children = [];
        foreach ($this->placements->forSite($siteId, true) as $p) {
            // Shared network storage is purged once, by the first server; other servers only remove their own copy.
            $children[] = ['type' => 'site.uninstall', 'payload' => ['site_id' => $siteId, 'purge_storage' => $children === []], 'server_id' => (int) $p['server_id'], 'site_id' => $siteId];
        }
        $this->jobs->fanOut($children, [['type' => 'site.finalize_delete', 'payload' => ['site_id' => $siteId, 'domain' => $site['domain']]]], $actor);
    }

    public function finalizeDelete(int $siteId): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
        $this->db->query('UPDATE `databases` SET site_id = NULL WHERE site_id = ?', [$siteId]);
        $this->db->query('DELETE FROM sites WHERE id = ?', [$siteId]);
        $this->system->log("site #{$siteId} deleted from every node");
        if ($site !== null && $site['zone_id']) {
            $this->releaseZone((int) $site['zone_id']);
        }
    }

    /**
     * A zone no site uses any more: take ManageHost's rules out of it and stop
     * tracking it in the panel. The zone stays in the Cloudflare account, with
     * every record and rule ManageHost didn't add. Returns false if a site still
     * uses it.
     */
    public function releaseZone(int $zoneId): bool
    {
        $zone = $this->db->first('SELECT * FROM zones WHERE id = ?', [$zoneId]);
        if ($zone === null) {
            return true;
        }
        if ($this->db->scalar('SELECT 1 FROM sites WHERE zone_id = ? LIMIT 1', [$zoneId])) {
            return false;
        }
        foreach ((new \ManageHost\Security\SecurityManager($this->db, $this->cf))->removeFromZone($zone) as $warning) {
            $this->system->log("could not remove ManageHost's Cloudflare rules from {$zone['name']} (continuing): {$warning}");
        }
        $this->db->query('DELETE FROM zones WHERE id = ?', [$zoneId]);
        $this->system->log("{$zone['name']} is no longer managed by the panel; ManageHost's rules were removed and the zone stays in the Cloudflare account");
        return true;
    }

    /** @param list<array<string, mixed>> $then jobs once every server has the new certificate */
    public function reissueCertificate(int $siteId, ?int $actor, array $then = []): void
    {
        $site = $this->load($siteId);
        $old = $site['cf_cert_id'];
        $material = $this->issueCertificate($site);
        // Only revoke the old certificate once every node has the new one.
        $this->fanOutCertificate($siteId, $material, 'site.install_certificate', $actor, [...($old ? [
            ['type' => 'certificate.revoke', 'payload' => ['cert_id' => $old], 'site_id' => $siteId],
        ] : []), ...$then]);
    }

    /**
     * Install the site on one more server: a fresh certificate goes to every
     * server (full install on the new one), then the old one is revoked.
     * @param list<array<string, mixed>> $then
     */
    public function extendToServer(int $siteId, int $serverId, ?int $actor, array $then): void
    {
        $site = $this->load($siteId);
        $old = $site['cf_cert_id'];
        $material = $this->issueCertificate($site);
        $revoke = $old ? [['type' => 'certificate.revoke', 'payload' => ['cert_id' => $old], 'site_id' => $siteId]] : [];
        $this->fanOutCertificate($siteId, $material, 'site.install_certificate', $actor, [...$revoke, ...$then], [$serverId => 'site.install']);
    }

    /**
     * Point DNS at the nodes serving the site: a Cloudflare load balancer when
     * the site has several placements, otherwise proxied A/AAAA records.
     */
    /**
     * Link the zone and point the site's DNS at its servers. With $now = false
     * (creation), a site held back or blocked is left waiting ("pending") and
     * provisioning carries on; with $now = true ("Go live"), a block is an error.
     * Returns whether the site is live.
     */
    public function goLive(int $siteId, bool $now): bool
    {
        $site = $this->load($siteId);
        if (!$now && ($site['dns_state'] ?? 'live') === 'pending') {
            // Held back: the zone is still linked (or created), which changes no records and lets
            // Cloudflare issue the site's certificate; only the DNS switch waits.
            try {
                $zone = $this->ensureZone($site);
                $this->fitZone($site, $zone);
                $this->ensureSecurity($zone, (string) ($site['app_type'] ?? 'website'));
            } catch (GoLiveBlocked $e) {
                $this->db->update('sites', ['dns_message' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$siteId]);
            }
            $this->system->log('DNS left as it is until the site goes live');
            return false;
        }
        try {
            $zone = $this->ensureZone($site);
            $this->fitZone($site, $zone);
            $this->ensureSecurity($zone, (string) ($site['app_type'] ?? 'website'));
            $this->syncDns($siteId, true);
        } catch (GoLiveBlocked $e) {
            $this->db->update('sites', ['dns_state' => 'pending', 'dns_message' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$siteId]);
            if ($now) {
                throw $e;
            }
            $this->system->log('not live yet: ' . $e->getMessage() . ' The site is being made ready anyway.');
            return false;
        }
        $this->db->update('sites', ['dns_state' => 'live', 'dns_message' => null], 'id = ?', [$siteId]);
        return true;
    }

    public function syncDns(int $siteId, bool $goingLive = false): void
    {
        $site = $this->load($siteId);
        if (!$goingLive && ($site['dns_state'] ?? 'live') === 'pending') {
            $this->system->log('DNS not changed: the site isn\'t live yet');
            return;
        }
        $zone = $this->zoneFor($site) ?? throw new ProvisioningException('The site has no DNS zone yet');
        if (($zone['dns_provider'] ?? '') === 'external') {
            // The customer's own DNS: they point it at the edges, and the panel checks it.
            $this->system->log('DNS is with the customer\'s own provider: nothing to write (see the site\'s Edge page for the records)');
            return;
        }
        $placements = array_values(array_filter($this->placements->forSite($siteId), static fn ($p) => (int) $p['in_rotation'] === 1));
        if ($placements === []) {
            throw new ProvisioningException('No node is in rotation for this site');
        }
        $lb = new LoadBalancer($this->db, $this->cf, $this->system);
        $comment = 'Managed by ManageHost';
        $ids = [];
        $edge = (string) ($site['edge'] ?? 'cloudflare');
        $proxied = $edge === 'cloudflare';
        // Not through Cloudflare: short-lived records, so a switch back takes effect quickly.
        $ttl = $proxied ? 1 : max(60, (int) \ManageHost\Edge\EdgeNodes::config()['ttl']);
        if ($proxied && count($this->placements->forSite($siteId)) > 1 && $lb->sync($site, $zone, $placements)) {
            // Load balancer owns the hostname; remove plain records that would shadow it.
            foreach (json_decode((string) $site['dns_record_ids'], true) ?: [] as $recordId) {
                try {
                    $this->dns($zone)->delete((string) $recordId);
                } catch (\Throwable) {
                }
            }
        } else {
            $lb->remove($site);
            $want = [];
            $targets = $edge === 'wildye' ? array_map(static fn ($n) => ['public_ipv4' => $n['ipv4'], 'public_ipv6' => $n['ipv6']], \ManageHost\Edge\EdgeFailover::serving($this->db)) : $placements;
            if ($edge === 'wildye' && $targets === []) {
                throw new ProvisioningException('No WILDYE edge server is in service: add one (Edge servers) before pointing this site at the edge');
            }
            foreach ($targets as $p) {
                $addr = Placements::addresses($p);
                if ($addr['ipv4']) {
                    $want[] = ['type' => 'A', 'content' => $addr['ipv4']];
                }
                if ($addr['ipv6']) {
                    $want[] = ['type' => 'AAAA', 'content' => $addr['ipv6']];
                }
            }
            if (!array_filter($want, static fn ($r) => $r['type'] === 'A')) {
                throw new ProvisioningException('No public IPv4 address is known for the node(s) serving this site');
            }
            // Records in the way that we didn't create: a CNAME, or A/AAAA records for another host.
            $this->clearForeign($site, $zone, $site['domain'], ['CNAME' => null, 'A' => array_column(array_filter($want, static fn ($r) => $r['type'] === 'A'), 'content'), 'AAAA' => array_column(array_filter($want, static fn ($r) => $r['type'] === 'AAAA'), 'content')]);
            // Replace this hostname's A/AAAA records with exactly the wanted set.
            foreach (['A', 'AAAA'] as $type) {
                $existing = $this->dns($zone)->list(['name' => $site['domain'], 'type' => $type]);
                $wantContents = array_column(array_filter($want, static fn ($r) => $r['type'] === $type), 'content');
                $stale = [];
                foreach ($existing as $rec) {
                    if (in_array($rec['content'], $wantContents, true)) {
                        if ((bool) ($rec['proxied'] ?? false) !== $proxied) {
                            // Same address, other side of Cloudflare: switch it in place (no gap).
                            $this->dns($zone)->update((string) $rec['id'], ['type' => $type, 'name' => $site['domain'], 'content' => $rec['content'], 'proxied' => $proxied, 'ttl' => $ttl, 'comment' => $comment]);
                        }
                        $ids[] = (string) $rec['id'];
                        $wantContents = array_values(array_diff($wantContents, [$rec['content']]));
                    } else {
                        $stale[] = (string) $rec['id'];
                    }
                }
                // New records first, then the old ones go, so the name always has an address.
                foreach ($wantContents as $content) {
                    $ids[] = (string) $this->dns($zone)->create(['type' => $type, 'name' => $site['domain'], 'content' => $content, 'proxied' => $proxied, 'ttl' => $ttl, 'comment' => $comment])['id'];
                }
                foreach ($stale as $id) {
                    $this->dns($zone)->delete($id);
                }
            }
        }
        if ((int) $site['include_www']) {
            $this->clearForeign($site, $zone, 'www.' . $site['domain'], ['A' => [], 'AAAA' => [], 'CNAME' => [$site['domain']]]);
            $ids[] = $this->dns($zone)->upsert(['type' => 'CNAME', 'name' => 'www.' . $site['domain'], 'content' => $site['domain'], 'proxied' => $proxied, 'ttl' => $ttl, 'comment' => $comment]);
        }
        foreach (AppPresets::extraDnsNames($site) as $wild) {
            // Desk cloud: every organisation's address ({slug}.{domain}), and customers.{domain}, where
            // organisations' own domains point (Cloudflare for SaaS needs a record of its own there).
            // They follow the site's edge: through Cloudflare, or to the WILDYE edges like the domain.
            $this->clearForeign($site, $zone, $wild, ['A' => [], 'AAAA' => [], 'CNAME' => [$site['domain']]]);
            $ids[] = $this->dns($zone)->upsert(['type' => 'CNAME', 'name' => $wild, 'content' => $site['domain'], 'proxied' => $proxied, 'ttl' => $ttl, 'comment' => $comment]);
        }
        $this->db->update('sites', ['dns_record_ids' => json_encode(array_values(array_unique($ids)))], 'id = ?', [$siteId]);
        $this->system->log(match ($edge) {
            'wildye' => 'DNS points at the WILDYE edge servers, which send visitors on to ' . count($placements) . ' server(s)',
            'direct' => 'DNS points straight at ' . count($placements) . ' server(s), without a proxy',
            default => 'DNS points at ' . count($placements) . ' node(s), proxied through Cloudflare',
        });
    }

    // ------------------------------------------------------------------ helpers

    /**
     * DNS records at $name that ManageHost didn't create and that would clash
     * with ours. Records we created (dns_record_ids) or that already have the
     * wanted content are left for the caller. Others are removed only when an
     * admin chose to replace them (sites.dns_replace); otherwise provisioning
     * stops and says what is there. Removed records are logged so they can be
     * put back.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $zone
     * @param array<string, list<string>|null> $types type => contents we want (null: none of this type may stay)
     */
    private function clearForeign(array $site, array $zone, string $name, array $types): void
    {
        $ours = array_map('strval', json_decode((string) ($site['dns_record_ids'] ?? ''), true) ?: []);
        $foreign = [];
        foreach ($types as $type => $wanted) {
            foreach ($this->dns($zone)->list(['name' => $name, 'type' => $type]) as $rec) {
                if (in_array((string) $rec['id'], $ours, true) || ($wanted !== null && in_array((string) $rec['content'], $wanted, true))) {
                    continue;
                }
                $foreign[] = $rec;
            }
        }
        if ($foreign === []) {
            return;
        }
        $describe = implode(', ', array_map(static fn ($r) => "{$r['type']} {$r['name']} → {$r['content']}" . (!empty($r['proxied']) ? ' (proxied)' : ''), $foreign));
        if (!(int) ($site['dns_replace'] ?? 0)) {
            throw new GoLiveBlocked("{$name} already has DNS records ManageHost didn't create: {$describe}. If this site should take over the name, tick \"Replace existing DNS records\" and go live. Nothing has been changed.");
        }
        foreach ($foreign as $rec) {
            $this->dns($zone)->delete((string) $rec['id']);
        }
        $this->system->log("replaced existing DNS records at {$name} (as chosen): {$describe}");
    }

    /**
     * Let's Encrypt rather than Cloudflare's Origin CA: once a site is (or is
     * going) anywhere but Cloudflare's proxy. It keeps Let's Encrypt if it goes
     * back, since Cloudflare trusts those too, so a later switch is quick.
     * @param array<string, mixed> $site
     */
    public static function wantsLetsEncrypt(array $site): bool
    {
        return ($site['cert_issuer'] ?? 'cloudflare') === 'letsencrypt'
            || ($site['edge'] ?? 'cloudflare') !== 'cloudflare'
            || !in_array($site['edge_target'] ?? null, [null, 'cloudflare'], true);
    }

    /** @return array{id: string, expires_on: string, certificate: string, private_key: string} */
    private function issueCertificate(array $site): array
    {
        $hostnames = [$site['domain']];
        if ((int) $site['include_www']) {
            $hostnames[] = 'www.' . $site['domain'];
        }
        // Desk cloud: one certificate covers every organisation's address (custom domains are Cloudflare's).
        $hostnames = [...$hostnames, ...AppPresets::wildcardNames($site)];
        $zone = $this->zoneFor($site);
        if ($zone !== null && ($zone['dns_provider'] ?? '') === 'external') {
            // The customer's own DNS: the edge gets the public certificate itself (HTTP check through their
            // records); the site's servers get one from the platform's CA, which only the edges trust.
            if ($why = \ManageHost\Edge\OwnDns::wildcardRefused($site)) {
                throw new ProvisioningException($why);
            }
            $m = \ManageHost\Edge\OriginCa::issueMaterial($hostnames);
            $this->db->update('sites', ['cf_cert_id' => null, 'cert_issuer' => 'platform', 'cert_expires_at' => gmdate('Y-m-d H:i:s', strtotime($m['expires_on'])), 'cert_renew_error' => null], 'id = ?', [$site['id']]);
            return $m;
        }
        if (self::wantsLetsEncrypt($site)) {
            // Reached without Cloudflare (WILDYE firewall, direct): a certificate everyone trusts.
            $zone = $this->zoneFor($site) ?? throw new ProvisioningException('A Let\'s Encrypt certificate needs the site\'s DNS zone, and it has none yet');
            $m = (new \ManageHost\Edge\LetsEncrypt($this->cf, $this->system))->issueMaterial($hostnames, $this->dns($zone));
            // The edges serve it too, so a new edge has it straight away: it needn't ask Let's Encrypt
            // for each name itself (which waits on DNS pointing at it, and counts against rate limits).
            // A wildcard (Desk cloud) the edges couldn't get at all.
            \ManageHost\Edge\EdgeCerts::save($this->system, (int) $site['id'], $m);
        } else {
            $m = $this->certs->issueMaterial($hostnames);
        }
        $this->db->update('sites', [
            'cf_cert_id' => $m['id'] !== '' ? $m['id'] : null,
            'cert_issuer' => $m['id'] !== '' ? 'cloudflare' : 'letsencrypt',
            'cert_expires_at' => $m['expires_on'] !== '' ? gmdate('Y-m-d H:i:s', strtotime($m['expires_on'])) : null,
            'cert_renew_error' => null,
        ], 'id = ?', [$site['id']]);
        return $m;
    }

    /**
     * Send the certificate to every node serving the site, sealed to each
     * node's own key.
     * @param array{certificate: string, private_key: string} $m
     * @param list<array<string, mixed>> $then
     */
    private function fanOutCertificate(int $siteId, array $m, string $type, ?int $actor, array $then, array $typeFor = []): void
    {
        $children = [];
        $bundle = json_encode(['certificate' => $m['certificate'], 'private_key' => $m['private_key']], JSON_THROW_ON_ERROR);
        foreach ($this->placements->forSite($siteId) as $p) {
            if (!$p['public_key']) {
                throw new ProvisioningException("Node {$p['server_name']} has not registered its key yet");
            }
            $children[] = ['type' => $typeFor[(int) $p['server_id']] ?? $type, 'payload' => ['site_id' => $siteId, 'certificate' => Sealer::seal($bundle, $p['public_key'])], 'server_id' => (int) $p['server_id'], 'site_id' => $siteId];
        }
        $this->jobs->fanOut($children, $then, $actor);
    }

    /** Extra domains (and Desk cloud organisations' own) stop reaching the platform: Cloudflare for SaaS, and records we wrote. @param array<string, mixed> $site */
    private function deleteCustomHostnames(array $site): void
    {
        $zone = $this->zoneFor($site);
        foreach ($this->db->all('SELECT id, hostname, cf_id, zone_id, record_ids FROM site_hostnames WHERE site_id = ?', [$site['id']]) as $h) {
            try {
                \ManageHost\Services\ExtraDomains::deleteRecords($this->db, $this->cf, $h);
                if ($zone !== null && $h['cf_id']) {
                    $this->cf->deleteCustomHostname((string) $zone['cf_zone_id'], (string) $h['cf_id']);
                }
                $this->db->query('DELETE FROM site_hostnames WHERE id = ?', [$h['id']]);
            } catch (\Throwable $e) {
                $this->system->log("could not remove custom hostname {$h['hostname']} (continuing): {$e->getMessage()}");
            }
        }
    }

    private function deleteDnsRecords(array $site): void
    {
        $zone = $this->zoneFor($site);
        if ($zone === null || ($zone['dns_provider'] ?? '') === 'external') {
            return;
        }
        $ids = array_map('strval', json_decode((string) $site['dns_record_ids'], true) ?: []);
        // Also records ManageHost made for this site whose IDs weren't kept (older versions, retries).
        foreach ([$site['domain'], 'www.' . $site['domain'], ...AppPresets::extraDnsNames($site)] as $name) {
            try {
                foreach ($this->dns($zone)->list(['name' => $name]) as $r) {
                    if (str_starts_with((string) ($r['comment'] ?? ''), 'Managed by ManageHost') && in_array($r['type'], ['A', 'AAAA', 'CNAME'], true)) {
                        $ids[] = (string) $r['id'];
                    }
                }
            } catch (\Throwable $e) {
                $this->system->log("could not list DNS records for {$name} (continuing): {$e->getMessage()}");
            }
        }
        foreach (array_values(array_unique($ids)) as $recordId) {
            try {
                $this->dns($zone)->delete((string) $recordId);
                $this->system->log("deleted DNS record {$recordId}");
            } catch (\Throwable $e) {
                $this->system->log("could not delete DNS record {$recordId} (continuing): {$e->getMessage()}");
            }
        }
    }

    /** @return array<string, mixed> */
    private function load(int $siteId): array
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
        if ($site === null) {
            throw new ProvisioningException("Site {$siteId} no longer exists");
        }
        if (Validator::domain($site['domain']) !== $site['domain'] || !Validator::systemUser((string) $site['system_user'])) {
            throw new ProvisioningException("Site {$siteId} has invalid stored values; refusing to provision");
        }
        return $site;
    }

    /**
     * Find or create the Cloudflare zone for the site and make sure the
     * site's owner is allowed to use it.
     * @param array<string, mixed> $site
     * @return array<string, mixed>
     */
    private function ensureZone(array $site): array
    {
        $domain = $site['domain'];
        $tracked = $site['zone_id'] ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        if ($tracked === null) {
            $labels = explode('.', $domain);
            while ($tracked === null && count($labels) >= 2) {
                $tracked = $this->db->first('SELECT * FROM zones WHERE name = ?', [implode('.', $labels)]);
                array_shift($labels);
            }
        }

        if ($tracked !== null) {
            if ((int) $tracked['user_id'] !== (int) $site['user_id'] && !$this->isAdmin((int) $site['user_id'])) {
                throw new ProvisioningException("The DNS zone {$tracked['name']} belongs to another account");
            }
            $zone = $tracked;
        } else {
            $cfZone = $this->cf->findZoneForHost($domain);
            $managed = true;
            if ($cfZone !== null) {
                // In the platform's Cloudflare account but not tracked by the panel: admins only.
                if (!$this->isAdmin((int) $site['user_id'])) {
                    throw new ProvisioningException("The zone {$cfZone['name']} already exists in the Cloudflare account; ask an administrator to assign it");
                }
                $managed = $this->zoneChoice($site, $cfZone);
                $this->system->log("using existing Cloudflare zone {$cfZone['name']}" . ($managed ? '' : ', leaving its settings as they are (as chosen)'));
            } else {
                $this->system->log("creating Cloudflare zone {$domain}");
                $cfZone = $this->cf->createZone($domain);
            }
            $id = $this->db->insert('zones', [
                'user_id' => $site['user_id'],
                'name' => $cfZone['name'],
                'cf_zone_id' => $cfZone['id'],
                'status' => $cfZone['status'] ?? 'pending',
                'name_servers' => json_encode($cfZone['name_servers'] ?? []),
                'managed_settings' => $managed ? 1 : 0,
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $zone = $this->db->first('SELECT * FROM zones WHERE id = ?', [$id]);
            if ($managed) {
                $this->cf->hardenZone($cfZone['id']);
                $this->system->log('zone set to Full (strict) SSL, Always Use HTTPS, TLS 1.2+, HTTP/3');
            }
        }

        if ((int) $site['zone_id'] !== (int) $zone['id']) {
            $this->db->update('sites', ['zone_id' => $zone['id']], 'id = ?', [$site['id']]);
        }
        if (in_array($zone['dns_provider'] ?? 'cloudflare', ['katapult', 'external'], true)) {
            // Katapult or the customer's own provider answers the zone's DNS: Cloudflare's settings don't apply.
            return $zone;
        }
        if (Config::get('cloudflare.authenticated_origin_pulls', true) && !(int) $zone['aop_enabled']) {
            $this->cf->ensureAuthenticatedOriginPulls($zone['cf_zone_id']);
            $this->db->update('zones', ['aop_enabled' => 1], 'id = ?', [$zone['id']]);
            $zone['aop_enabled'] = 1;
            $this->system->log('enabled Authenticated Origin Pulls on the zone');
        }
        if (Config::get('cloudflare.tls_1_3', true) && empty($zone['tls13_at'])) {
            $warnings = $this->cf->ensureModernTls((string) $zone['cf_zone_id'], Client::originPostQuantumMode((string) Config::get('cloudflare.origin_post_quantum', 'auto')));
            $this->db->update('zones', ['tls13_at' => gmdate('Y-m-d H:i:s'), 'tls13_message' => $warnings ? mb_substr(implode(' | ', $warnings), 0, 500) : null], 'id = ?', [$zone['id']]);
            $zone['tls13_at'] = gmdate('Y-m-d H:i:s');
            $this->system->log('TLS 1.3 on at Cloudflare (post-quantum key agreement to visitors)' . ($warnings ? ': ' . implode(' | ', $warnings) : ''));
        }
        return $zone;
    }

    /**
     * An existing zone that already proxies other names: ManageHost's zone-wide
     * settings (SSL Full (strict) …) and security rules would apply to those
     * names too, so an admin chooses. Returns whether ManageHost manages the
     * zone's settings. Nothing is changed before the choice is made.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $cfZone
     */
    private function zoneChoice(array $site, array $cfZone): bool
    {
        $choice = (string) ($site['zone_settings'] ?? 'ask');
        $mine = [strtolower((string) $site['domain']), 'www.' . strtolower((string) $site['domain']), ...AppPresets::extraDnsNames($site)];
        $others = [];
        foreach ($this->cf->listDnsRecords((string) $cfZone['id']) as $r) {
            $name = strtolower((string) $r['name']);
            if (!empty($r['proxied']) && in_array($r['type'], ['A', 'AAAA', 'CNAME'], true) && !in_array($name, $mine, true)) {
                $others[$name] = true;
            }
        }
        if ($choice === 'keep') {
            $ssl = (string) $this->cf->zoneSetting((string) $cfZone['id'], 'ssl');
            if (!in_array($ssl, ['full', 'strict'], true)) {
                throw new GoLiveBlocked("The zone {$cfZone['name']} uses SSL mode \"{$ssl}\", which this site can't work with (it needs Full or Full (strict)). Choose \"Apply ManageHost's settings\", or change the zone's SSL mode in Cloudflare, then go live.");
            }
            return false;
        }
        if ($others === [] || $choice === 'apply') {
            return true;
        }
        $list = array_keys($others);
        $names = implode(', ', array_slice($list, 0, 8)) . (count($list) > 8 ? ' and ' . (count($list) - 8) . ' more' : '');
        throw new GoLiveBlocked("The zone {$cfZone['name']} already serves other proxied names through Cloudflare: {$names}. ManageHost's zone settings would apply to them too: SSL Full (strict) (a server without a valid certificate shows error 526), Always Use HTTPS, TLS 1.2+, HTTP/3 and ManageHost's Cloudflare security rules. Choose how to handle the zone settings, then go live. Nothing has been changed.");
    }

    /** Apply Cloudflare WAF rules the first time a zone is linked; plan limits only warn. */
    private function ensureSecurity(array $zone, string $appType = 'website'): void
    {
        if (($zone['security_synced_at'] ?? null) || !(int) ($zone['managed_settings'] ?? 1) || in_array($zone['dns_provider'] ?? 'cloudflare', ['katapult', 'external'], true)) {
            return;
        }
        $profile = $appType === 'api' ? 'api' : 'website';
        $settings = \ManageHost\Security\SecurityManager::defaults($profile);
        $warnings = (new \ManageHost\Security\SecurityManager($this->db, $this->cf))->sync($zone, $settings);
        $this->system->log("Cloudflare security rules applied ({$profile} profile)" . ($warnings ? ' with warnings: ' . implode(' | ', $warnings) : ''));
    }

    /**
     * A site added to a zone whose DNS Katapult answers can't use Cloudflare's
     * proxy: it starts on the WILDYE firewall instead. With no edge server in
     * service it isn't created, so its servers' addresses are never published.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $zone
     */
    private function fitZone(array $site, array $zone): void
    {
        if (($zone['dns_provider'] ?? 'cloudflare') !== 'katapult' && ($zone['dns_target'] ?? null) !== 'katapult') {
            return;
        }
        if (($site['edge'] ?? 'cloudflare') !== 'cloudflare' || ($site['edge_target'] ?? null) !== null) {
            return;
        }
        if ($why = \ManageHost\Edge\EdgeConfig::unsupported($site, 'direct', $this->db)) {
            throw new ProvisioningException("Katapult answers {$zone['name']}'s DNS, so Cloudflare can't proxy it. {$why} Move the zone's DNS back to Cloudflare first.");
        }
        if ((new \ManageHost\Edge\EdgeNodes($this->db))->inService() === []) {
            throw new ProvisioningException("Katapult answers {$zone['name']}'s DNS, so Cloudflare can't proxy it, and no WILDYE edge server is in service to stand in front of it instead. Add an edge server, or move the zone's DNS back to Cloudflare.");
        }
        $edge = 'wildye';
        $this->db->update('sites', ['edge' => $edge], 'id = ?', [$site['id']]);
        $this->system->log("Katapult answers {$zone['name']}'s DNS, so the site uses " . \ManageHost\Edge\EdgeSwitch::label($edge) . ' rather than Cloudflare\'s proxy');
    }

    /** Where the zone's records are written (Cloudflare or Katapult, both during a move). @param array<string, mixed> $zone */
    private function dns(array $zone): \ManageHost\Dns\DnsProvider
    {
        $key = $zone['id'] . '|' . ($zone['dns_provider'] ?? 'cloudflare') . '|' . ($zone['dns_target'] ?? '');
        return $this->dnsProviders[$key] ??= \ManageHost\Dns\Dns::forZone($this->db, $this->cf, $zone);
    }

    /** @param array<string, mixed> $site @return array<string, mixed>|null */
    private function zoneFor(array $site): ?array
    {
        return $site['zone_id'] ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
    }

    private function isAdmin(int $userId): bool
    {
        return $this->db->scalar('SELECT role FROM users WHERE id = ?', [$userId]) === 'admin';
    }
}
