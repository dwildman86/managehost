<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Cloudflare\Client;
use ManageHost\Cloudflare\CloudflareException;
use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Cloud\KatapultException;
use ManageHost\Dns\Dns;
use ManageHost\Dns\DnsMove;
use ManageHost\Dns\DnsProvider;
use ManageHost\Provisioning\System;
use ManageHost\Security\EdgeAnalytics;
use ManageHost\Services\DnsService;

final class DnsController extends Controller
{
    private function service(): DnsService
    {
        return new DnsService();
    }

    /** Where the zone's records live (Cloudflare or Katapult; both during a move). @param array<string, mixed> $zone */
    private function provider(array $zone): DnsProvider
    {
        if (($zone['dns_provider'] ?? '') === 'external') {
            throw new \ManageHost\Core\HttpException(422, "{$zone['name']}'s DNS is with the customer's own provider: records are set there, not here.");
        }
        return Dns::forZone($this->db(), static fn (): Client => Client::fromConfig(), $zone);
    }

    private function mover(): DnsMove
    {
        return new DnsMove($this->db(), $this->jobs(), Client::fromConfig(), new System());
    }

    /** Whether every name in the zone answers from Cloudflare (the only DNS that can proxy). @param array<string, mixed> $zone */
    private static function cloudflareOnly(array $zone): bool
    {
        return ($zone['dns_provider'] ?? 'cloudflare') === 'cloudflare' && ($zone['dns_target'] ?? null) === null;
    }

    public function index(Request $request): Response
    {
        [$scope, $p] = Access::scope('z.user_id');
        $zones = $this->db()->all(
            "SELECT z.*, u.email AS owner_email, (SELECT COUNT(*) FROM sites s WHERE s.zone_id = z.id) AS site_count,
                    (SELECT COUNT(*) FROM sites s WHERE s.zone_id = z.id AND s.edge = 'wildye') AS wildye_count
               FROM zones z JOIN users u ON u.id = z.user_id WHERE {$scope} ORDER BY z.name",
            $p,
        );
        return $this->view('dns/index', ['title' => 'DNS', 'zones' => $zones]);
    }

    public function show(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $records = [];
        $error = null;
        $external = ($zone['dns_provider'] ?? 'cloudflare') === 'external';
        try {
            $records = $external ? [] : $this->service()->records($this->provider($zone));
        } catch (CloudflareException | KatapultException $e) {
            $error = $e->getMessage();
        }
        $katapult = ($zone['dns_provider'] ?? 'cloudflare') === 'katapult';
        $other = $katapult ? 'cloudflare' : 'katapult';
        return $this->view('dns/show', [
            'title' => "DNS · {$zone['name']}",
            'zone' => $zone,
            'records' => $records,
            'error' => $error,
            'nameServers' => json_decode((string) ($katapult ? $zone['katapult_ns'] : $zone['name_servers']), true) ?: [],
            'dnsProvider' => $external ? 'external' : ($katapult ? 'katapult' : 'cloudflare'),
            'canProxy' => self::cloudflareOnly($zone),
            'moveTo' => $other,
            'moveBlocked' => $zone['dns_target'] === null && !$external ? DnsMove::blockedIn($this->db(), $zone, $other) : null,
            'types' => DnsService::TYPES,
            'managedIds' => $this->managedRecordIds((int) $zone['id']),
            'drift' => $this->db()->all("SELECT alert_key, severity, subject, detail FROM alerts WHERE status = 'open' AND alert_key IN (?, ?)", ["cloudflare.drift:{$zone['id']}", "cloudflare.exposed:{$zone['id']}"]),
            'security' => \ManageHost\Security\SecurityManager::settingsFor($zone),
            'edge' => $this->stopped((int) $zone['id'], false),
            'wildyeStopped' => $this->stopped((int) $zone['id'], true),
            'canRelease' => !$this->db()->scalar('SELECT 1 FROM sites WHERE zone_id = ? LIMIT 1', [$zone['id']]),
            'edgeSites' => $this->db()->all('SELECT id, domain, edge, edge_target, edge_message FROM sites WHERE zone_id = ? ORDER BY domain', [$zone['id']]),
            'edgeNodes' => (new \ManageHost\Edge\EdgeNodes($this->db()))->all(),
        ]);
    }

    /** Requests blocked and challenged in the last day, at Cloudflare or at the WILDYE edge. @return array{blocked: int, challenged: int} */
    private function stopped(int $zoneId, bool $wildye): array
    {
        $row = $this->db()->first(
            "SELECT COALESCE(SUM(CASE WHEN action IN ('block','drop','connection_close','force_connection_close','deny','ban') THEN events END), 0) AS blocked,
                    COALESCE(SUM(CASE WHEN action LIKE '%challenge' THEN events END), 0) AS challenged
               FROM edge_counts WHERE zone_id = ? AND bucket >= ? AND " . ($wildye ? 'source = ?' : 'source <> ?'),
            [$zoneId, gmdate('Y-m-d H:i:s', time() - 86400), \ManageHost\Edge\EdgeReports::SOURCE],
        );
        return ['blocked' => (int) ($row['blocked'] ?? 0), 'challenged' => (int) ($row['challenged'] ?? 0)];
    }

    /** What the WILDYE edge and Cloudflare stopped on this zone. */
    public function edge(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $range = array_key_exists($request->string('range'), EdgeAnalytics::RANGES) ? $request->string('range') : '24h';
        $source = in_array($request->string('source'), ['wildye', 'cloudflare'], true) ? $request->string('source') : null;
        return $this->view('dns/edge', [
            'title' => "Edge security · {$zone['name']}",
            'zone' => $zone,
            'range' => $range,
            'source' => $source,
            'o' => (new EdgeAnalytics($this->db()))->overview((int) $zone['id'], $range, null, $source),
        ]);
    }

    public function store(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $record = $this->service()->buildRecord($zone['name'], $request->post);
        if (!self::cloudflareOnly($zone)) {
            // Katapult answers (or is about to answer) this zone: nothing can be proxied.
            unset($record['proxied']);
        }
        try {
            $this->service()->create($this->provider($zone), $record);
        } catch (CloudflareException | KatapultException $e) {
            throw new ValidationException(['content' => $e->getMessage()]);
        }
        Auth::audit('dns.create', "{$record['type']} {$record['name']}");
        return $this->redirect("/dns/{$zone['id']}", "{$record['type']} record for {$record['name']} added.");
    }

    public function toggleProxy(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $recordId = $this->recordId($request);
        if (!self::cloudflareOnly($zone)) {
            return $this->redirect("/dns/{$zone['id']}", 'Katapult answers this zone\'s DNS (or is about to), and only Cloudflare\'s DNS can proxy.', 'error');
        }
        $this->service()->update($this->provider($zone), $recordId, ['proxied' => $request->bool('proxied')]);
        Auth::audit('dns.proxy', "{$zone['name']} {$recordId} " . ($request->bool('proxied') ? 'on' : 'off'));
        return $this->redirect("/dns/{$zone['id']}", 'Proxy setting updated.');
    }

    public function destroy(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $recordId = $this->recordId($request);
        if (in_array($recordId, $this->managedRecordIds((int) $zone['id']), true) && !$request->bool('force')) {
            return $this->redirect("/dns/{$zone['id']}", 'That record points a hosted site at this server. Delete the site instead, or confirm the forced delete.', 'error');
        }
        $this->service()->delete($this->provider($zone), $recordId);
        Auth::audit('dns.delete', "{$zone['name']} {$recordId}");
        return $this->redirect("/dns/{$zone['id']}", 'Record deleted.');
    }

    public function refresh(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $cfZone = Client::fromConfig()->getZone($zone['cf_zone_id']);
        $this->db()->update('zones', [
            'status' => (string) ($cfZone['status'] ?? $zone['status']),
            'name_servers' => json_encode($cfZone['name_servers'] ?? []),
        ], 'id = ?', [$zone['id']]);
        return $this->redirect("/dns/{$zone['id']}", 'Zone status: ' . ($cfZone['status'] ?? 'unknown') . '.');
    }

    public function purge(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        Client::fromConfig()->purgeCache($zone['cf_zone_id']);
        Auth::audit('dns.purge', $zone['name']);
        return $this->redirect("/dns/{$zone['id']}", "Cloudflare cache purged for {$zone['name']}.");
    }

    public function security(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $settings = \ManageHost\Security\SecurityManager::normalize($request->post);
        $warnings = (new \ManageHost\Security\SecurityManager($this->db(), Client::fromConfig()))->sync($zone, $settings);
        Auth::audit('zone.security', $zone['name'] . ' ' . json_encode($settings));
        return $warnings
            ? $this->redirect("/dns/{$zone['id']}#security", 'Saved, but Cloudflare rejected part of it: ' . implode(' | ', $warnings), 'warning')
            : $this->redirect("/dns/{$zone['id']}#security", ($zone['dns_provider'] ?? 'cloudflare') === 'katapult'
                ? 'Security settings saved. The WILDYE firewall picks them up within a minute.'
                : 'Security rules applied at Cloudflare and on the WILDYE firewall.');
    }

    public function endAttackMode(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $user = Auth::user();
        $line = (new \ManageHost\Security\AttackMode($this->db(), Client::fromConfig()))->end($zone, (string) ($user['email'] ?? 'an administrator'));
        Auth::audit('zone.attack_mode_end', $zone['name']);
        return $this->redirect("/dns/{$zone['id']}#security", $line . '.');
    }

    /**
     * Apply ManageHost's zone-wide settings and security rules to a zone an
     * admin chose to leave as it was when it was first linked.
     */
    public function manage(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $cf = Client::fromConfig();
        if ((int) ($zone['managed_settings'] ?? 1) === 1) {
            // Already managed: put back what someone changed in Cloudflare (CloudflareWatch found drift).
            $cf->hardenZone((string) $zone['cf_zone_id']);
            if ((int) $zone['aop_enabled'] === 1) {
                $cf->ensureAuthenticatedOriginPulls((string) $zone['cf_zone_id']);
            }
            if (!empty($zone['tls13_at'])) {
                $cf->ensureModernTls((string) $zone['cf_zone_id'], Client::originPostQuantumMode((string) \ManageHost\Core\Config::get('cloudflare.origin_post_quantum', 'auto')));
            }
            Auth::audit('zone.settings_reapplied', $zone['name']);
            try {
                (new \ManageHost\Security\CloudflareWatch($this->db(), $cf))->drift();
            } catch (\Throwable) {
                // the hourly check catches up
            }
            return $this->redirect("/dns/{$zone['id']}", 'ManageHost\'s settings are back on the zone: SSL Full (strict), Always Use HTTPS, TLS 1.2+, TLS 1.3 and origin pulls.');
        }
        $cf->hardenZone((string) $zone['cf_zone_id']);
        $this->db()->update('zones', ['managed_settings' => 1], 'id = ?', [$zone['id']]);
        $zone['managed_settings'] = 1;
        $warnings = (new \ManageHost\Security\SecurityManager($this->db(), $cf))->sync($zone, \ManageHost\Security\SecurityManager::settingsFor($zone));
        Auth::audit('zone.managed_settings', $zone['name']);
        $done = 'ManageHost\'s settings now apply to the whole zone: SSL Full (strict), Always Use HTTPS, TLS 1.2+, HTTP/3 and the security rules below.';
        return $warnings
            ? $this->redirect("/dns/{$zone['id']}", $done . ' Cloudflare rejected part of the rules: ' . implode(' | ', $warnings), 'warning')
            : $this->redirect("/dns/{$zone['id']}", $done);
    }

    /**
     * Stop managing a zone no site uses: remove ManageHost's Cloudflare rules
     * from it and drop it from the panel. The zone stays in the Cloudflare
     * account, with its other records and rules.
     */
    /** Admins: move the zone's DNS to Katapult or back to Cloudflare. */
    public function moveDns(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        $to = $request->string('dns_provider');
        $this->mover()->request($zone, $to, Auth::id());
        Auth::audit('dns.provider', "{$zone['name']} → {$to}");
        return $this->redirect("/dns/{$zone['id']}", 'Copying the records to ' . DnsMove::label($to) . '. The nameservers to set at the registrar appear here once they answer.');
    }

    public function cancelDnsMove(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        if ($zone['dns_target'] === null) {
            return $this->redirect("/dns/{$zone['id']}", 'No move is under way.');
        }
        $this->mover()->cancel($zone);
        Auth::audit('dns.provider_cancel', (string) $zone['name']);
        return $this->redirect("/dns/{$zone['id']}", 'Move cancelled. Leave the nameservers at the registrar as they are.');
    }

    public function release(Request $request): Response
    {
        $zone = Access::zone((int) $request->param('id'));
        if ($this->db()->scalar('SELECT 1 FROM sites WHERE zone_id = ? LIMIT 1', [$zone['id']])) {
            return $this->redirect("/dns/{$zone['id']}", 'Sites still use this zone: delete them first.', 'error');
        }
        $warnings = (new \ManageHost\Security\SecurityManager($this->db(), Client::fromConfig()))->removeFromZone($zone);
        $this->db()->query('DELETE FROM zones WHERE id = ?', [$zone['id']]);
        Auth::audit('zone.release', $zone['name']);
        $done = "{$zone['name']} was removed from the panel. It stays in your Cloudflare account; ManageHost's rules were taken out of it.";
        return $warnings
            ? $this->redirect('/dns', $done . ' Some rules couldn\'t be removed: ' . implode(' | ', $warnings), 'warning')
            : $this->redirect('/dns', $done);
    }

    private function recordId(Request $request): string
    {
        $id = $request->param('record');
        if (!preg_match('/^[a-f0-9]{32}$/', $id)) {
            throw new HttpException(404);
        }
        return $id;
    }

    /** @return list<string> */
    private function managedRecordIds(int $zoneId): array
    {
        $ids = [];
        foreach ($this->db()->all('SELECT dns_record_ids FROM sites WHERE zone_id = ?', [$zoneId]) as $row) {
            $ids = [...$ids, ...(json_decode((string) $row['dns_record_ids'], true) ?: [])];
        }
        return array_map('strval', $ids);
    }
}
