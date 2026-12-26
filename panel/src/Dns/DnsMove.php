<?php
declare(strict_types=1);

namespace ManageHost\Dns;

use ManageHost\Cloud\KatapultException;
use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Services\JobQueue;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * Moving a zone's DNS between Cloudflare and Katapult. ManageHost can't
 * change a domain's nameservers (they are set at its registrar), so:
 *
 *  1. every record is copied to the new provider, and its nameservers are
 *     asked directly that they answer them the same;
 *  2. the panel shows the nameservers to set at the registrar. Until then
 *     every change is written to both providers;
 *  3. once public DNS shows the new nameservers, the move is done and the
 *     new provider is written alone.
 */
final class DnsMove
{
    public const CHOICES = ['cloudflare', 'katapult'];

    /** @var (\Closure(string): list<string>)|null tests: the domain's nameservers as public DNS shows them */
    public static ?\Closure $publicNs = null;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly Client $cf,
        private readonly System $system,
    ) {
    }

    /** Why the zone can't move to $to, or null. @param array<string, mixed> $zone */
    public function blocked(array $zone, string $to): ?string
    {
        return self::blockedIn($this->db, $zone, $to);
    }

    /** @param array<string, mixed> $zone */
    public static function blockedIn(Database $db, array $zone, string $to): ?string
    {
        if ($to !== 'katapult') {
            return null;
        }
        if ((!Config::secretSetOrHidden('katapult.api_token') && (string) Config::get('katapult.dns_token', '') === '') || !Config::secretSetOrHidden('katapult.organization')) {
            return 'Katapult isn\'t set up: set katapult.api_token (with the dns scope) and katapult.organization.';
        }
        foreach ($db->all("SELECT * FROM sites WHERE zone_id = ? AND status <> 'deleting'", [$zone['id']]) as $s) {
            if (($why = \ManageHost\Edge\EdgeConfig::unsupported($s, 'wildye', $db)) !== null) {
                return "{$s['domain']} needs Cloudflare's DNS. {$why}";
            }
            if ($s['edge'] === 'cloudflare' || $s['edge_target'] === 'cloudflare') {
                return "{$s['domain']} goes through Cloudflare's proxy, which needs Cloudflare's DNS. Move it to the WILDYE firewall first (its Edge page).";
            }
            if ($db->scalar("SELECT 1 FROM edge_rollouts WHERE site_id = ? AND status IN ('switching','monitoring','ready') LIMIT 1", [$s['id']])) {
                return "{$s['domain']} is being tried on the WILDYE firewall, with Cloudflare kept for a quick way back. Promote it on the roll-out page first.";
            }
            if ($s['edge_target'] !== null) {
                return "{$s['domain']} is moving to " . \ManageHost\Edge\EdgeSwitch::label((string) $s['edge_target']) . '. Wait for that to finish.';
            }
        }
        return null;
    }

    /** From the panel. @param array<string, mixed> $zone */
    public function request(array $zone, string $to, ?int $actor): int
    {
        if (!in_array($to, self::CHOICES, true)) {
            throw new ValidationException(['dns_provider' => 'Choose Cloudflare or Katapult.']);
        }
        if ($to === $zone['dns_provider'] && $zone['dns_target'] === null) {
            throw new ValidationException(['dns_provider' => 'The zone\'s DNS is already there.']);
        }
        if ($zone['dns_target'] !== null) {
            throw new ValidationException(['dns_provider' => 'A move is already under way. Finish it at the registrar, or cancel it.']);
        }
        if ($why = $this->blocked($zone, $to)) {
            throw new ValidationException(['dns_provider' => $why]);
        }
        $this->db->update('zones', ['dns_target' => $to, 'dns_target_ns' => null, 'dns_message' => 'Copying the records', 'dns_checked_at' => null], 'id = ?', [$zone['id']]);
        return $this->jobs->dispatch('zone.dns_move', ['zone_id' => (int) $zone['id']], $actor);
    }

    /** @param array<string, mixed> $zone */
    public function cancel(array $zone): void
    {
        $this->db->update('zones', ['dns_target' => null, 'dns_target_ns' => null, 'dns_message' => 'Move cancelled: ' . self::label((string) $zone['dns_provider']) . ' still answers the zone\'s DNS. Don\'t change the nameservers at the registrar.'], 'id = ?', [$zone['id']]);
    }

    /** The job zone.dns_move: copy everything, check the new nameservers answer, and say what to set at the registrar. */
    public function copy(int $zoneId): void
    {
        $zone = $this->load($zoneId);
        $to = $zone['dns_target'] ?? null;
        if ($to === null) {
            $this->system->log('no move under way (cancelled?)');
            return;
        }
        if ($why = $this->blocked($zone, (string) $to)) {
            $this->db->update('zones', ['dns_message' => "Stopped: {$why}"], 'id = ?', [$zoneId]);
            throw new ProvisioningException($why);
        }
        if ($to === 'katapult') {
            $api = Dns::katapult();
            $details = $api->dnsZone((string) $zone['name']);
            if ($details === null) {
                $details = $api->createDnsZone(Dns::organization(), (string) $zone['name'], Dns::defaultTtl());
                $this->system->log("created the zone {$zone['name']} at Katapult DNS");
            }
            // Katapult gives each domain its own nameservers (….katapultdns.com), which its API doesn't list.
            // Once the registrar points at them, public DNS shows them: those win over anything else.
            $public = self::katapultHosts(self::publicNs((string) $zone['name']));
            $ns = $public ?: $api->zoneNameservers(Dns::organization(), (string) $zone['name'], $details);
            $verified = (bool) ($details['verified'] ?? false);
            if (!$verified && $public !== []) {
                try {
                    $verified = (bool) ($api->verifyDnsZone((string) $zone['name'])['verified'] ?? false);
                    $this->system->log($verified ? "Katapult verified {$zone['name']}" : "Katapult hasn't verified {$zone['name']} yet");
                } catch (KatapultException $e) {
                    $this->system->log("Katapult couldn't verify {$zone['name']} yet: {$e->getMessage()}");
                }
            }
            if ($ns !== []) {
                $this->system->log("Katapult's nameservers for {$zone['name']}: " . implode(', ', $ns));
                $this->db->update('zones', ['katapult_ns' => json_encode($ns)], 'id = ?', [$zoneId]);
            }
        } else {
            $zone = $this->cloudflareZone($zone);
            $ns = array_map(static fn ($n) => strtolower(rtrim((string) $n, '.')), json_decode((string) $zone['name_servers'], true) ?: []);
        }
        if ($ns === []) {
            throw new ProvisioningException(self::label((string) $to) . ' gave no nameservers for the zone');
        }
        $sum = ZoneCopy::all(Dns::at($this->cf, $zone, (string) $zone['dns_provider']), Dns::at($this->cf, $zone, (string) $to), strtolower((string) $zone['name']));
        if ($sum['skipped'] !== []) {
            $msg = 'Stopped: these records go through Cloudflare\'s proxy and can\'t be copied: ' . implode(', ', array_slice($sum['skipped'], 0, 5));
            $this->db->update('zones', ['dns_message' => mb_substr($msg, 0, 500)], 'id = ?', [$zoneId]);
            throw new ProvisioningException($msg);
        }
        $this->system->log("copied the records to " . self::label((string) $to) . ": {$sum['created']} added, {$sum['updated']} changed, {$sum['deleted']} removed");
        if ($to === 'katapult') {
            $wrong = $this->answers($zone, Dns::at($this->cf, $zone, 'katapult'), $ns);
            if ($wrong !== [] && !$verified) {
                // Katapult serves a domain only once it has verified it, by its nameservers (or a TXT record).
                $msg = 'Records copied to Katapult. Katapult serves the domain only once it has verified it: set the nameservers its console shows for '
                    . "{$zone['name']} (they end in katapultdns.com) at the registrar, in place of Cloudflare's, not beside them. "
                    . ($public !== [] ? 'Public DNS shows ' . implode(', ', $public) . ' already; waiting for Katapult to verify it. ' : '')
                    . 'Checked again every five minutes; nothing changes for visitors until then.';
                $this->db->update('zones', ['dns_message' => mb_substr($msg, 0, 500)], 'id = ?', [$zoneId]);
                $this->system->log($msg);
                return;
            }
            if ($wrong !== []) {
                $msg = 'Katapult\'s nameservers don\'t answer every record yet (' . implode('; ', array_slice($wrong, 0, 3)) . '). Checking again shortly; don\'t change the nameservers yet.';
                $this->db->update('zones', ['dns_message' => mb_substr($msg, 0, 500)], 'id = ?', [$zoneId]);
                throw new ProvisioningException($msg);
            }
            $this->system->log('Katapult\'s nameservers answer every record');
        }
        $this->db->update('zones', [
            'dns_target_ns' => json_encode(array_values($ns)),
            ...($to === 'katapult' ? ['katapult_ns' => json_encode(array_values($ns))] : []),
            'dns_message' => 'Records copied. Now set the nameservers at the domain\'s registrar to: ' . implode(', ', $ns) . '. Changes are written to both until public DNS shows them.',
            'dns_checked_at' => gmdate('Y-m-d H:i:s'),
        ], 'id = ?', [$zoneId]);
    }

    /**
     * Every few minutes (control): zones waiting for the registrar are copied
     * again, and finished once public DNS shows the new nameservers.
     * @return list<string>
     */
    public function tick(?int $now = null): array
    {
        $now ??= time();
        $log = [];
        // Copies that stopped (Katapult's nameservers not answering yet, say) are tried again.
        foreach ($this->db->all("SELECT z.* FROM zones z WHERE z.dns_target IS NOT NULL AND z.dns_target_ns IS NULL AND (z.dns_checked_at IS NULL OR z.dns_checked_at < ?)
                                   AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.type = 'zone.dns_move' AND j.status IN ('queued','running') AND JSON_EXTRACT(j.payload, '$.zone_id') = z.id)", [gmdate('Y-m-d H:i:s', $now - 300)]) as $zone) {
            $this->db->update('zones', ['dns_checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$zone['id']]);
            try {
                $this->copy((int) $zone['id']);
                $log[] = "{$zone['name']}: records copied to " . self::label((string) $zone['dns_target']) . '; waiting for the registrar';
            } catch (\Throwable $e) {
                $log[] = "{$zone['name']}: not ready yet: {$e->getMessage()}";
            }
        }
        foreach ($this->db->all('SELECT * FROM zones WHERE dns_target IS NOT NULL AND dns_target_ns IS NOT NULL AND (dns_checked_at IS NULL OR dns_checked_at < ?)', [gmdate('Y-m-d H:i:s', $now - 300)]) as $zone) {
            $this->db->update('zones', ['dns_checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$zone['id']]);
            $to = (string) $zone['dns_target'];
            try {
                $sum = ZoneCopy::all(Dns::at($this->cf, $zone, (string) $zone['dns_provider']), Dns::at($this->cf, $zone, $to), strtolower((string) $zone['name']));
                if ($sum['skipped'] !== []) {
                    throw new ProvisioningException('these records go through Cloudflare\'s proxy, which Katapult can\'t do: ' . implode(', ', array_slice($sum['skipped'], 0, 5)) . '. Turn their proxy off');
                }
            } catch (\Throwable $e) {
                $this->db->update('zones', ['dns_message' => mb_substr('Copying the records failed, retried shortly: ' . $e->getMessage(), 0, 500)], 'id = ?', [$zone['id']]);
                $log[] = "{$zone['name']}: copy failed: {$e->getMessage()}";
                continue;
            }
            $want = json_decode((string) $zone['dns_target_ns'], true) ?: [];
            $seen = $to === 'katapult' ? self::katapultHosts(self::publicNs((string) $zone['name'])) : [];
            if ($seen !== [] && $seen !== $want) {
                // The registrar shows the domain's own Katapult nameservers: those are the ones to keep.
                $want = $seen;
                $this->db->update('zones', ['dns_target_ns' => json_encode($want), 'katapult_ns' => json_encode($want)], 'id = ?', [$zone['id']]);
            } elseif ($to === 'katapult' && ($fresh = $this->katapultNs($zone)) !== [] && $fresh !== $want) {
                // The domain's own set (older versions saved the organisation's list): show those instead.
                $want = $fresh;
                $this->db->update('zones', [
                    'dns_target_ns' => json_encode($want),
                    'dns_message' => 'Records copied. Now set the nameservers at the domain\'s registrar to: ' . implode(', ', $want) . '. Changes are written to both until public DNS shows them.',
                ], 'id = ?', [$zone['id']]);
                $log[] = "{$zone['name']}: Katapult's nameservers are " . implode(', ', $want);
            }
            $public = self::publicNs((string) $zone['name']);
            if ($public !== [] && array_diff($public, $want) === []) {
                $this->finish($zone, $now);
                $log[] = "{$zone['name']}: DNS now answered by " . self::label($to);
            } elseif ($public !== [] && array_intersect($public, $want) !== []) {
                $msg = 'The registrar lists ' . implode(', ', $public) . '. Remove ' . implode(', ', array_diff($public, $want))
                    . ': only ' . implode(', ', $want) . ' should be there. Changes are written to both until then.';
                $this->db->update('zones', ['dns_message' => mb_substr($msg, 0, 500)], 'id = ?', [$zone['id']]);
                $log[] = "{$zone['name']}: {$msg}";
            }
        }
        // Zones already at Katapult: keep each domain's own nameservers on record (checked daily).
        foreach ($this->db->all("SELECT * FROM zones WHERE dns_provider = 'katapult' AND dns_target IS NULL AND (katapult_ns IS NULL OR dns_checked_at IS NULL OR dns_checked_at < ?)", [gmdate('Y-m-d H:i:s', $now - 86400)]) as $zone) {
            $this->db->update('zones', ['dns_checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$zone['id']]);
            if (($ns = $this->katapultNs($zone)) !== [] && $ns !== (json_decode((string) $zone['katapult_ns'], true) ?: [])) {
                $log[] = "{$zone['name']}: Katapult's nameservers are " . implode(', ', $ns);
            }
        }
        return $log;
    }

    /**
     * The nameservers Katapult gave this domain, saved on the zone (katapult_ns). Empty if Katapult can't say.
     * @param array<string, mixed> $zone
     * @return list<string>
     */
    private function katapultNs(array $zone): array
    {
        try {
            $ns = self::katapultHosts(self::publicNs((string) $zone['name'])) ?: Dns::katapult()->zoneNameservers(Dns::organization(), (string) $zone['name']);
        } catch (\Throwable $e) {
            $this->system->log("couldn't read Katapult's nameservers for {$zone['name']}: {$e->getMessage()}");
            return [];
        }
        if ($ns !== []) {
            $this->db->update('zones', ['katapult_ns' => json_encode($ns)], 'id = ?', [$zone['id']]);
        }
        return $ns;
    }

    /** @param array<string, mixed> $zone */
    private function finish(array $zone, int $now): void
    {
        $to = (string) $zone['dns_target'];
        if ($to === 'katapult') {
            try {
                Dns::katapult()->verifyDnsZone((string) $zone['name']);
            } catch (KatapultException $e) {
                $this->system->log("Katapult couldn't verify {$zone['name']} yet: {$e->getMessage()}");
            }
        }
        $this->db->update('zones', [
            'dns_provider' => $to, 'dns_target' => null, 'dns_target_ns' => null, 'dns_moved_at' => gmdate('Y-m-d H:i:s', $now),
            'dns_message' => 'Since ' . gmdate('j M Y H:i', $now) . ' UTC.',
        ], 'id = ?', [$zone['id']]);
        // Each site's records are found again at the new provider.
        foreach ($this->db->all("SELECT id FROM sites WHERE zone_id = ? AND dns_state = 'live' AND status = 'active'", [$zone['id']]) as $s) {
            $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $s['id']], null, (int) $s['id']);
        }
    }

    /**
     * Records a nameserver answers differently from the provider's list.
     * @param array<string, mixed> $zone
     * @param list<string> $nameservers
     * @return list<string>
     */
    private function answers(array $zone, DnsProvider $p, array $nameservers): array
    {
        $want = [];
        foreach ($p->list() as $r) {
            if (in_array($r['type'], ['A', 'AAAA', 'CNAME', 'MX', 'TXT'], true)) {
                $want[$r['name'] . ' ' . $r['type']][] = strtolower(rtrim((string) $r['content'], '.'));
            }
        }
        $wrong = [];
        foreach (array_slice($nameservers, 0, 2) as $ns) {
            foreach ($want as $key => $contents) {
                [$name, $type] = explode(' ', $key);
                try {
                    $got = array_map(static fn ($c) => strtolower(rtrim($c, '.')), DnsQuery::ask($ns, $name, $type));
                } catch (\Throwable $e) {
                    $wrong[] = "{$ns}: {$e->getMessage()}";
                    break;
                }
                sort($got);
                sort($contents);
                if ($got !== array_values(array_unique($contents))) {
                    $wrong[] = "{$ns} answers {$type} {$name} with " . ($got === [] ? 'nothing' : implode(', ', $got));
                }
            }
        }
        return $wrong;
    }

    /** The Cloudflare zone, made again if Cloudflare removed it while DNS was elsewhere. @param array<string, mixed> $zone @return array<string, mixed> */
    private function cloudflareZone(array $zone): array
    {
        try {
            $cfZone = $this->cf->getZone((string) $zone['cf_zone_id']);
        } catch (CloudflareException) {
            $cfZone = null;
        }
        if ($cfZone === null || in_array($cfZone['status'] ?? '', ['deleted', 'moved'], true) && ($cfZone['name'] ?? '') !== $zone['name']) {
            $cfZone = $this->cf->findZone((string) $zone['name']) ?? $this->cf->createZone((string) $zone['name']);
            $this->system->log("Cloudflare zone {$zone['name']} made again (Cloudflare removes zones whose DNS is elsewhere)");
        }
        $this->db->update('zones', ['cf_zone_id' => $cfZone['id'], 'name_servers' => json_encode($cfZone['name_servers'] ?? []), 'status' => $cfZone['status'] ?? 'pending'], 'id = ?', [$zone['id']]);
        return $this->load((int) $zone['id']);
    }

    /** @return list<string> the domain's nameservers as public DNS shows them */
    public static function publicNs(string $domain): array
    {
        if (self::$publicNs !== null) {
            return (self::$publicNs)($domain);
        }
        $out = [];
        foreach (@dns_get_record($domain . '.', DNS_NS) ?: [] as $r) {
            $out[] = strtolower(rtrim((string) ($r['target'] ?? ''), '.'));
        }
        return array_values(array_unique(array_filter($out)));
    }

    /** The Katapult DNS hosts among nameservers (its per-domain ones end in katapultdns.com). @param list<string> $ns @return list<string> */
    public static function katapultHosts(array $ns): array
    {
        $out = array_values(array_filter(array_map(static fn ($n) => strtolower(rtrim((string) $n, '.')), $ns), static fn ($n) => (bool) preg_match('/(^|\.)(katapultdns\.com|katapult\.io)$/', $n)));
        sort($out);
        return $out;
    }

    public static function label(string $provider): string
    {
        return $provider === 'katapult' ? 'Katapult' : 'Cloudflare';
    }

    /** @return array<string, mixed> */
    private function load(int $zoneId): array
    {
        return $this->db->first('SELECT * FROM zones WHERE id = ?', [$zoneId]) ?? throw new ProvisioningException("Zone {$zoneId} no longer exists");
    }
}
