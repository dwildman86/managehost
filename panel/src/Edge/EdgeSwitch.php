<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\ControlProvisioner;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Moving a site between Cloudflare and the WILDYE firewall (or off a retired
 * direct setting), in an
 * order that keeps it up:
 *
 *  1. cert     a Let's Encrypt certificate on its servers (if it has none),
 *              which Cloudflare, the edge and browsers all accept;
 *  2. origins  its servers accept both the old and the new way in (no
 *              Cloudflare-only handshake, no edge-key check, firewall open as
 *              needed);
 *  3. edges    (to WILDYE) wait until every edge server in service has the
 *              site loaded;
 *  4. dns      the records change;
 *  5. settle   once visitors' resolvers have let go of the old addresses (TTL
 *              plus a minute), the servers close the old way in.
 */
final class EdgeSwitch
{
    /** Every site sits behind a proxy, so its servers' addresses stay hidden. 'direct' is only read, for a site set to it before it was retired. */
    public const CHOICES = ['cloudflare', 'wildye'];
    /** How long to wait for the edges to load a site before giving up. */
    public const EDGE_WAIT = 600;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
        private readonly ?ControlProvisioner $control = null,
    ) {
    }

    /** From the panel: start a switch. @param array<string, mixed> $site */
    public function request(array $site, string $to, ?int $actor): int
    {
        if (!in_array($to, self::CHOICES, true)) {
            throw new ValidationException(['edge' => $to === 'direct'
                ? 'Direct is no longer offered: every site stays behind Cloudflare or the WILDYE firewall, so its servers\' addresses stay hidden.'
                : 'Choose Cloudflare or the WILDYE firewall.']);
        }
        if ($to === $site['edge'] && $site['edge_target'] === null) {
            throw new ValidationException(['edge' => 'The site already uses this.']);
        }
        if ($site['edge_target'] !== null) {
            throw new ValidationException(['edge' => 'A switch is already under way. Wait for it to finish, or cancel it.']);
        }
        if ($why = EdgeConfig::unsupported($site, $to, $this->db)) {
            throw new ValidationException(['edge' => $why]);
        }
        if ($to === 'wildye' && (new EdgeNodes($this->db))->inService() === []) {
            throw new ValidationException(['edge' => 'No WILDYE edge server is in service yet. Add one under Edge servers first.']);
        }
        if (!$site['zone_id']) {
            throw new ValidationException(['edge' => 'The site has no DNS zone yet.']);
        }
        if ($to === 'cloudflare') {
            $zone = $this->db->first('SELECT name, dns_provider, dns_target FROM zones WHERE id = ?', [$site['zone_id']]);
            if ($zone !== null && $zone['dns_provider'] === 'external') {
                throw new ValidationException(['edge' => "{$zone['name']}'s DNS is with the customer's own provider and points at the WILDYE edge. Cloudflare can only proxy a zone whose DNS it answers."]);
            }
            if ($zone !== null && ($zone['dns_provider'] === 'katapult' || $zone['dns_target'] === 'katapult')) {
                throw new ValidationException(['edge' => "Katapult answers {$zone['name']}'s DNS" . ($zone['dns_provider'] === 'katapult' ? '' : ' (a move is under way)') . ', and only Cloudflare\'s DNS can proxy. Move the zone\'s DNS back to Cloudflare first (its DNS page).']);
            }
        }
        // Any switch, by hand or by the fallback moving it back, ends a fallback to Cloudflare.
        $this->db->update('sites', ['edge_target' => $to, 'edge_message' => 'Starting the switch', 'edge_fallback_at' => null], 'id = ?', [$site['id']]);
        return $this->jobs->dispatch('site.edge_switch', ['site_id' => (int) $site['id'], 'step' => 'cert', 'started' => time()], $actor, (int) $site['id']);
    }

    /** Stop a switch that can't finish: the site stays where it was. @param array<string, mixed> $site */
    public function cancel(array $site, ?int $actor): void
    {
        if ($site['edge_target'] === null) {
            return;
        }
        $this->db->update('sites', ['edge_target' => null, 'edge_message' => 'Switch cancelled; the site stays as it was'], 'id = ?', [$site['id']]);
        $this->settle((int) $site['id'], $actor);
    }

    /** The job site.edge_switch. @param array<string, mixed> $payload */
    public function step(int $siteId, array $payload, ?int $actor, ?int $now = null): void
    {
        $now ??= time();
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} no longer exists");
        $to = $site['edge_target'];
        if ($to === null) {
            $this->system->log('no switch under way (cancelled?)');
            return;
        }
        $started = (int) ($payload['started'] ?? $now);
        $next = fn (string $step, int $delay = 0): int => $this->jobs->dispatch('site.edge_switch', ['site_id' => $siteId, 'step' => $step, 'started' => $started], $actor, $siteId, null, null, null, $delay);
        $then = static fn (string $step): array => ['type' => 'site.edge_switch', 'site_id' => $siteId, 'payload' => ['site_id' => $siteId, 'step' => $step, 'started' => $started]];

        switch ((string) ($payload['step'] ?? 'cert')) {
            case 'cert':
                if ($to !== 'cloudflare' && $site['cert_issuer'] !== 'letsencrypt') {
                    $this->message($siteId, 'Getting a Let\'s Encrypt certificate for its servers');
                    $this->control()->reissueCertificate($siteId, $actor, [$then('origins')]);
                    return;
                }
                $next('origins');
                return;

            case 'origins':
                $this->message($siteId, 'Letting the new way in on its servers');
                $this->forPlacements($siteId, $actor, [$then($to === 'wildye' ? 'edges' : 'dns')]);
                return;

            case 'edges':
                $missing = $this->edgesWithout($siteId, $started);
                if ($missing === []) {
                    $next('dns');
                    return;
                }
                if ($now - $started > self::EDGE_WAIT) {
                    $this->message($siteId, 'Stopped: edge server(s) ' . implode(', ', $missing) . ' haven\'t loaded the site. DNS was not changed. Check them under Edge servers, then cancel and try again.');
                    throw new ProvisioningException('edge server(s) ' . implode(', ', $missing) . ' did not load the site in ' . intdiv(self::EDGE_WAIT, 60) . ' minutes; DNS left as it was');
                }
                $this->message($siteId, 'Waiting for the edge servers to load the site (' . implode(', ', $missing) . ')');
                $next('edges', 15);
                return;

            case 'dns':
                $from = (string) $site['edge'];
                $this->db->update('sites', ['edge' => $to, 'edge_target' => null], 'id = ?', [$siteId]);
                if (($site['dns_state'] ?? 'live') === 'live') {
                    try {
                        $this->control()->syncDns($siteId);
                    } catch (\Throwable $e) {
                        // Put it back as it was: the records didn't change (or not all did).
                        $this->db->update('sites', ['edge' => $from, 'edge_target' => $to], 'id = ?', [$siteId]);
                        $this->message($siteId, 'Stopped: DNS could not be changed: ' . $e->getMessage());
                        throw $e;
                    }
                }
                $ttl = max($from === 'cloudflare' ? 300 : 0, (int) EdgeNodes::config()['ttl']);
                $this->message($siteId, null);
                $this->system->log("now on " . self::label($to) . "; the old way in closes in " . intdiv($ttl + 60, 60) . ' minute(s), once resolvers have let go of the old addresses');
                $this->jobs->dispatch('site.edge_settle', ['site_id' => $siteId], $actor, $siteId, null, null, null, $ttl + 60);
                return;
        }
        throw new ProvisioningException('unknown switch step');
    }

    /** The job site.edge_settle: servers accept only the way in the site now uses. */
    public function settle(int $siteId, ?int $actor): void
    {
        $this->forPlacements($siteId, $actor, []);
    }

    /**
     * The edge servers in service that haven't reported the site loaded since $since.
     * @return list<string>
     */
    public function edgesWithout(int $siteId, int $since): array
    {
        $missing = [];
        foreach ((new EdgeNodes($this->db))->inService() as $n) {
            $report = json_decode((string) $n['report'], true);
            $at = isset($report['at']) ? (int) strtotime((string) $report['at']) : 0;
            $ids = array_map(static fn ($s) => (int) ($s['id'] ?? 0), (array) ($report['sites'] ?? []));
            if ($at < $since || !in_array($siteId, $ids, true)) {
                $missing[] = (string) $n['name'];
            }
        }
        return $missing;
    }

    /** Trust (edge addresses, key, firewall) and the vhost on every server of the site. @param list<array<string, mixed>> $then */
    private function forPlacements(int $siteId, ?int $actor, array $then): void
    {
        $children = [];
        foreach ((new Placements($this->db))->forSite($siteId) as $p) {
            $children[] = $this->trustJob($p) + ['site_id' => $siteId];
            $children[] = ['type' => 'site.vhost', 'payload' => ['site_id' => $siteId], 'server_id' => (int) $p['server_id'], 'site_id' => $siteId];
        }
        if ($children === []) {
            throw new ProvisioningException('The site is on no server');
        }
        $this->jobs->fanOut($children, $then, $actor);
    }

    /** server.edge_trust for one server. @param array<string, mixed> $server a servers row, or a placement (server_id, public_key) */
    public function trustJob(array $server): array
    {
        $id = (int) ($server['server_id'] ?? $server['id']);
        if (empty($server['public_key'])) {
            throw new ProvisioningException("Server #{$id} has not registered its key yet");
        }
        $nodes = new EdgeNodes($this->db);
        return ['type' => 'server.edge_trust', 'server_id' => $id, 'payload' => [
            'key' => Sealer::seal($nodes->settings()['origin_key'], (string) $server['public_key']),
            'edges' => $nodes->addresses(),
        ]];
    }

    /**
     * Every minute (control): servers that haven't had the current edge
     * addresses get them. Nothing while there are no edge servers.
     * @return int servers sent to
     */
    public function syncTrust(?int $actor = null): int
    {
        if (!$this->db->scalar("SELECT 1 FROM edge_nodes WHERE status <> 'retired' LIMIT 1")) {
            return 0;
        }
        $version = (int) $this->db->scalar('SELECT trust_version FROM edge_settings WHERE id = 1');
        $n = 0;
        foreach ($this->db->all(
            "SELECT * FROM servers WHERE status = 'active' AND kind = 'web' AND public_key IS NOT NULL AND (edge_trust_version IS NULL OR edge_trust_version <> ?)",
            [$version],
        ) as $server) {
            $job = $this->trustJob($server);
            $this->jobs->dispatch($job['type'], $job['payload'], $actor, null, null, $job['server_id']);
            $this->db->update('servers', ['edge_trust_version' => $version], 'id = ?', [$server['id']]);
            $n++;
        }
        return $n;
    }

    /** The edge servers changed: every server is sent the new addresses, and DNS of sites on the edge follows. */
    public function edgesChanged(?int $actor): void
    {
        (new EdgeNodes($this->db))->settings();
        $this->db->query('UPDATE edge_settings SET trust_version = trust_version + 1, updated_at = ? WHERE id = 1', [gmdate('Y-m-d H:i:s')]);
        $this->syncTrust($actor);
        $this->resyncDns($actor);
    }

    /** DNS of every site on the WILDYE firewall follows the edges in service (EdgeFailover::serving). */
    public function resyncDns(?int $actor): void
    {
        foreach ($this->db->all("SELECT id FROM sites WHERE edge = 'wildye' AND edge_target IS NULL AND dns_state = 'live'") as $s) {
            $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $s['id']], $actor, (int) $s['id']);
        }
    }

    public static function label(string $edge): string
    {
        return match ($edge) {
            'wildye' => 'the WILDYE firewall',
            'direct' => 'direct (no proxy)',
            default => 'Cloudflare',
        };
    }

    private function message(int $siteId, ?string $message): void
    {
        $this->db->update('sites', ['edge_message' => $message !== null ? mb_substr($message, 0, 500) : null], 'id = ?', [$siteId]);
        if ($message !== null) {
            $this->system->log($message);
        }
    }

    private function control(): ControlProvisioner
    {
        return $this->control ?? throw new ProvisioningException('Switching needs the control server');
    }
}
