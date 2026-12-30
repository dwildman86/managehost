<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Edge\EdgeApi;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Edge\EdgeRules;
use ManageHost\Edge\EdgeSwitch;
use ManageHost\Provisioning\System;

/**
 * The WILDYE firewall in the panel: its edge servers (admins), each site's
 * choice of Cloudflare or WILDYE with its edge rules, and the signed
 * endpoints the edge servers call.
 */
final class EdgeController extends Controller
{
    // ------------------------------------------------------------ edge servers

    public function index(Request $request): Response
    {
        return $this->servers();
    }

    public function add(Request $request): Response
    {
        [$node, $key] = (new EdgeNodes($this->db()))->add($request->string('name'), $request->string('ipv4'), $request->string('ipv6'));
        Auth::audit('edge.add', "{$node['name']} {$node['ipv4']}");
        return $this->servers($node, $key);
    }

    /** A new edge server on Katapult, set up by itself. */
    public function create(Request $request): Response
    {
        $node = (new \ManageHost\Edge\EdgeCloud($this->db(), $this->jobs(), new System()))
            ->request($request->string('data_center') ?: null, $request->bool('put_in_service'), Auth::id());
        Auth::audit('edge.create', "{$node['name']} {$node['data_center']}");
        return $this->redirect('/edge', "Creating {$node['name']} in {$node['data_center']}. It installs itself in about 5 minutes.");
    }

    /** "Build edge firewalls": every edge still missing, built, put on the allowlist and put in service. */
    public function buildSet(Request $request): Response
    {
        $built = (new \ManageHost\Edge\EdgeCloud($this->db(), $this->jobs(), new System()))->buildSet(Auth::id());
        $names = implode(' and ', array_map(static fn (array $n): string => (string) $n['name'], $built));
        Auth::audit('edge.build', $names);
        return $this->redirect('/edge', "Building {$names}. Each installs itself, goes on the Katapult allowlist and into service in about 5 minutes.");
    }

    /** One edge server: its health, performance and updates. */
    public function show(Request $request): Response
    {
        $db = $this->db();
        $node = $db->first('SELECT * FROM edge_nodes WHERE id = ?', [(int) $request->param('id')]);
        if ($node === null) {
            throw new \ManageHost\Core\HttpException(404, 'No such edge server');
        }
        $range = array_key_exists($request->string('range'), \ManageHost\Edge\EdgeMetrics::RANGES) ? $request->string('range') : '24h';
        $metrics = new \ManageHost\Edge\EdgeMetrics($db);
        $replacing = $db->first("SELECT * FROM edge_nodes WHERE replaces_id = ? AND provider_state IN ('creating','building','installing') ORDER BY id DESC LIMIT 1", [$node['id']]);
        $replacement = $node['replaces_id'] && in_array($node['provider_state'], ['creating', 'building', 'installing'], true) ? $db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['replaces_id']]) : null;
        $building = (bool) $db->scalar("SELECT 1 FROM edge_nodes WHERE provider = 'katapult' AND provider_state IN ('creating','building','installing') LIMIT 1");
        return $this->view('edge_server', [
            'title' => (string) $node['name'],
            'node' => $node,
            'report' => json_decode((string) $node['report'], true) ?: [],
            'range' => $range,
            'series' => $metrics->series((int) $node['id'], $range),
            'totals' => $metrics->totals((int) $node['id'], $range),
            'build' => \ManageHost\Edge\EdgeMetrics::currentBuild(),
            'replacing' => $replacing,
            'replacement' => $replacement,
            'updateBlocked' => \ManageHost\Edge\EdgeUpdates::cannot($node),
            'agent' => $node['server_id'] !== null ? $db->first('SELECT id, name, status, last_seen_at, agent_version, provider_state, enrol_expires_at, edge_status, security_updates, pending_updates, reboot_required, updates_checked_at FROM servers WHERE id = ?', [$node['server_id']]) : null,
            'updateSettings' => \ManageHost\Edge\EdgeUpdates::settings(),
            'canReplace' => $node['provider'] === 'katapult' && $node['status'] !== 'retired' && !$building
                && !in_array($node['provider_state'], ['creating', 'building', 'installing', 'destroying', 'destroyed', 'failed'], true)
                && \ManageHost\Edge\EdgeCloud::unavailable() === null,
        ]);
    }

    /** Replace an edge with a fresh build; the old one serves until the new one is in service. */
    public function replace(Request $request): Response
    {
        $old = $this->node($request);
        $new = (new \ManageHost\Edge\EdgeCloud($this->db(), $this->jobs(), new System()))->replace((int) $old['id'], Auth::id());
        Auth::audit('edge.replace', "{$old['name']} by {$new['name']}");
        return $this->redirect('/edge/servers/' . (int) $new['id'], "Building {$new['name']} in place of {$old['name']}. {$old['name']} keeps serving until it's ready, in about 5 minutes.");
    }

    /** Update in place: the newest build and/or a restart, out of DNS while it happens. */
    public function update(Request $request): Response
    {
        $node = $this->node($request);
        $reboot = $request->string('reboot') === '1';
        $this->updates()->request((int) $node['id'], $reboot);
        Auth::audit('edge.update', (string) $node['name'] . ($reboot ? ' with restart' : ''));
        return $this->redirect('/edge/servers/' . (int) $node['id'], "{$node['name']} will leave DNS, " . ($reboot ? 'update if needed and restart' : 'take the newest build') . ', then come back once sites answer through it. Edges are updated one at a time.');
    }

    public function updateCancel(Request $request): Response
    {
        $node = $this->node($request);
        $this->updates()->cancel((int) $node['id']);
        Auth::audit('edge.update_cancel', (string) $node['name']);
        return $this->redirect('/edge/servers/' . (int) $node['id'], 'Cleared.');
    }

    public function updateAll(Request $request): Response
    {
        $n = $this->updates()->requestAll();
        Auth::audit('edge.update_all', (string) $n);
        return $this->redirect('/edge', $n > 0 ? "{$n} edge server(s) queued. Each leaves DNS in turn, updates, and comes back before the next starts." : 'Every edge server that can update itself is up to date.');
    }

    private function updates(): \ManageHost\Edge\EdgeUpdates
    {
        return new \ManageHost\Edge\EdgeUpdates($this->db(), $this->jobs(), new System());
    }

    /** Remove an edge server the panel created: out of service, then its Katapult server deleted. */
    public function destroy(Request $request): Response
    {
        $node = $this->node($request);
        if ($node['provider'] !== 'katapult') {
            throw new \ManageHost\Core\ValidationException(['edge' => 'Only edge servers created here can be removed here. Retire it, then delete the server yourself.']);
        }
        if ($node['status'] !== 'retired') {
            (new EdgeNodes($this->db()))->setStatus((int) $node['id'], 'retired');
            $this->switcher()->edgesChanged(Auth::id());
        }
        $this->jobs()->dispatch('edge.destroy', ['edge_id' => (int) $node['id']], Auth::id());
        Auth::audit('edge.destroy', (string) $node['name']);
        return $this->redirect('/edge', "{$node['name']} is out of DNS; its Katapult server is being deleted.");
    }

    /** The new server fetches its install package (single-use token, from its own address). */
    public function enrolPackage(Request $request): Response
    {
        $body = (new \ManageHost\Edge\EdgeCloud($this->db(), $this->jobs(), new System()))->package((int) $request->param('id'), (string) $request->param('token'), $request->ip());
        return new Response($body, 200, ['Content-Type' => 'application/gzip', 'Cache-Control' => 'no-store']);
    }

    /** ...then its key and starting config, which spends the token. */
    public function enrolCredentials(Request $request): Response
    {
        $id = (int) $request->param('id');
        $out = (new \ManageHost\Edge\EdgeCloud($this->db(), $this->jobs(), new System()))->credentials($id, (string) $request->param('token'), $request->ip());
        Auth::audit('edge.enrolled', "edge #{$id}", $request->ip());
        return new Response((string) json_encode($out, JSON_UNESCAPED_SLASHES), 200, ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
    }

    public function rotate(Request $request): Response
    {
        $node = $this->node($request);
        $key = (new EdgeNodes($this->db()))->rotateKey((int) $node['id']);
        Auth::audit('edge.rotate_key', (string) $node['name']);
        return $this->servers($node, $key);
    }

    public function status(Request $request): Response
    {
        $node = $this->node($request);
        $status = $request->string('status');
        (new EdgeNodes($this->db()))->setStatus((int) $node['id'], $status);
        Auth::audit('edge.status', "{$node['name']} {$status}");
        $this->switcher()->edgesChanged(Auth::id());
        return $this->redirect('/edge', match ($status) {
            'active' => "{$node['name']} is in service: sites on the WILDYE firewall now point at it too.",
            'paused' => "{$node['name']} is out of service: DNS no longer points at it (resolvers let go within a few minutes).",
            default => "{$node['name']} was retired.",
        });
    }

    // ------------------------------------------------------------ a site

    public function site(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $db = $this->db();
        $nodes = [];
        foreach ((new EdgeNodes($db))->inService() as $n) {
            $report = json_decode((string) $n['report'], true) ?: [];
            $mine = null;
            foreach ((array) ($report['sites'] ?? []) as $s) {
                if ((int) ($s['id'] ?? 0) === (int) $site['id']) {
                    $mine = $s;
                }
            }
            $nodes[] = ['node' => $n, 'online' => EdgeNodes::online($n), 'site' => $mine];
        }
        $hosts = [$site['domain'], 'www.' . $site['domain']];
        $recent = $db->all(
            "SELECT occurred_at, verdict, rule, reason, client_ip, method, uri FROM edge_pending WHERE site_id = ? AND verdict <> 'ban' ORDER BY occurred_at DESC LIMIT 30",
            [$site['id']],
        );
        $older = $site['zone_id'] ? $db->all(
            "SELECT occurred_at, action, rule, client_ip, method, path FROM edge_events WHERE zone_id = ? AND source = 'wildye' AND host IN (?, ?) AND occurred_at >= ? ORDER BY occurred_at DESC LIMIT 30",
            [$site['zone_id'], $hosts[0], $hosts[1], gmdate('Y-m-d H:i:s', time() - 7 * 86400)],
        ) : [];
        return $this->view('sites/edge', [
            'title' => "{$site['domain']} · Edge",
            'site' => $site,
            'nodes' => $nodes,
            'anyNodes' => (bool) $db->scalar("SELECT 1 FROM edge_nodes WHERE status = 'active' LIMIT 1"),
            'rules' => (new EdgeRules($db))->forSite((int) $site['id']),
            'recent' => $recent,
            'older' => $older,
            'unsupported' => \ManageHost\Edge\EdgeConfig::unsupported($site, 'wildye', $this->db()),
            'ownDns' => (bool) $db->scalar("SELECT 1 FROM zones WHERE id = ? AND dns_provider = 'external'", [(int) $site['zone_id']]),
            'ownDnsRecords' => \ManageHost\Edge\OwnDns::records($db, $site),
            'katapultDns' => (bool) $db->scalar("SELECT 1 FROM zones WHERE id = ? AND (dns_provider = 'katapult' OR dns_target = 'katapult')", [(int) $site['zone_id']]),
            'rollout' => $db->first("SELECT * FROM edge_rollouts WHERE site_id = ? AND status IN ('queued','switching','monitoring','ready') ORDER BY id DESC LIMIT 1", [$site['id']]),
            'monitored' => $db->all('SELECT occurred_at, rule, reason, client_ip, method, uri FROM edge_monitor WHERE site_id = ? ORDER BY occurred_at DESC LIMIT 30', [$site['id']]),
            'pending' => (bool) $db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type IN ('site.edge_switch','site.edge_settle','site.reissue_certificate') AND status IN ('queued','running') LIMIT 1", [$site['id']]),
        ]);
    }

    /** The site's own DNS: look it up now. */
    public function dnsCheck(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $zone = $site['zone_id'] ? $this->db()->first('SELECT dns_provider FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        if (($zone['dns_provider'] ?? '') !== 'external') {
            return $this->redirect("/sites/{$site['id']}", 'We host this site\'s DNS: its records are kept right by the panel.');
        }
        $r = (new \ManageHost\Edge\OwnDns())->check($this->db(), $site);
        return $this->redirect("/sites/{$site['id']}#own-dns", $r['message'], $r['ok'] ? 'success' : 'error');
    }

    public function switch(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $to = $request->string('edge');
        $this->switcher()->request($site, $to, Auth::id());
        Auth::audit('site.edge_switch', "{$site['domain']} {$site['edge']} → {$to}");
        return $this->redirect("/sites/{$site['id']}/edge", 'Moving the site to ' . EdgeSwitch::label($to) . '. Each step is below; visitors keep getting through throughout.');
    }

    public function cancel(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->switcher()->cancel($site, Auth::id());
        Auth::audit('site.edge_cancel', (string) $site['domain']);
        return $this->redirect("/sites/{$site['id']}/edge", 'Switch cancelled. The site stays on ' . EdgeSwitch::label((string) $site['edge']) . '.');
    }

    public function settings(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('edge_mode');
        $paranoia = $request->int('edge_paranoia', 1);
        $rps = $request->int('edge_rps', 0);
        $errors = [];
        if (!in_array($mode, ['normal', 'monitor', 'under_attack', 'off'], true)) {
            $errors['edge_mode'] = 'Choose a mode.';
        }
        if ($paranoia < 1 || $paranoia > 3) {
            $errors['edge_paranoia'] = 'Choose 1, 2 or 3.';
        }
        if ($rps < 0 || $rps > 10000) {
            $errors['edge_rps'] = 'Up to 10,000 a second, or 0 for the edge\'s default.';
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        $this->db()->update('sites', ['edge_mode' => $mode, 'edge_paranoia' => $paranoia, 'edge_rps' => $rps ?: null], 'id = ?', [$site['id']]);
        Auth::audit('site.edge_settings', "{$site['domain']} {$mode} PL{$paranoia}" . ($rps ? " {$rps}/s" : ''));
        return $this->redirect("/sites/{$site['id']}/edge", 'Saved. The edge servers pick it up within ' . (int) EdgeNodes::config()['interval_seconds'] . ' seconds.');
    }

    public function addRule(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        (new EdgeRules($this->db()))->add((int) $site['id'], $request->post, Auth::id());
        Auth::audit('site.edge_rule_add', "{$site['domain']} {$request->string('action')}: {$request->string('description')}");
        return $this->redirect("/sites/{$site['id']}/edge#rules", 'Rule added. The edge servers pick it up within ' . (int) EdgeNodes::config()['interval_seconds'] . ' seconds.');
    }

    public function deleteRule(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        (new EdgeRules($this->db()))->delete((int) $site['id'], (int) $request->param('rule'));
        Auth::audit('site.edge_rule_delete', "{$site['domain']} #{$request->param('rule')}");
        return $this->redirect("/sites/{$site['id']}/edge#rules", 'Rule removed.');
    }

    public function moveRule(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        (new EdgeRules($this->db()))->move((int) $site['id'], (int) $request->param('rule'), $request->string('dir') === 'up' ? -1 : 1);
        return $this->redirect("/sites/{$site['id']}/edge#rules");
    }

    // ------------------------------------------------------------ the edges' own calls

    public function api(Request $request): Response
    {
        $body = '';
        if ($request->method === 'POST') {
            $body = (string) file_get_contents('php://input', false, null, 0, EdgeApi::MAX_BODY + 1);
            if (strlen($body) > EdgeApi::MAX_BODY) {
                return Response::json(['error' => 'too large'], 413);
            }
        }
        $headers = [];
        foreach (['X-WFW-Node', 'X-WFW-Time', 'X-WFW-Signature', 'If-None-Match'] as $h) {
            $headers[strtolower($h)] = (string) ($request->server['HTTP_' . strtoupper(str_replace('-', '_', $h))] ?? '');
        }
        return (new EdgeApi($this->db()))->handle($request->method, $request->path, $headers, $body);
    }

    // ------------------------------------------------------------ helpers

    /** @param array<string, mixed>|null $shown @param string|null $key shown once */
    private function servers(?array $shown = null, ?string $key = null): Response
    {
        $db = $this->db();
        $nodes = (new EdgeNodes($db))->all();
        $range = array_key_exists((string) ($_GET['range'] ?? ''), \ManageHost\Security\EdgeAnalytics::RANGES) ? (string) $_GET['range'] : '24h';
        return $this->view('edge', [
            'title' => 'Edge servers',
            'stopped' => (new \ManageHost\Security\EdgeAnalytics($db))->overview(null, $range, null, 'wildye'),
            'build' => \ManageHost\Edge\EdgeMetrics::currentBuild(),
            'nodes' => $nodes,
            'shown' => $shown,
            'key' => $key,
            'controlUrl' => EdgeNodes::controlUrl(),
            'cloud' => \ManageHost\Edge\EdgeCloud::settings(),
            'cloudUnavailable' => \ManageHost\Edge\EdgeCloud::unavailable(),
            'config' => EdgeNodes::config(),
            'sites' => $db->all("SELECT id, domain, edge, edge_target, edge_mode, edge_fallback_at FROM sites WHERE edge <> 'cloudflare' OR edge_target IS NOT NULL OR edge_fallback_at IS NOT NULL ORDER BY domain"),
        ]);
    }

    /** @return array<string, mixed> */
    private function node(Request $request): array
    {
        $node = $this->db()->first("SELECT * FROM edge_nodes WHERE id = ? AND status <> 'retired'", [(int) $request->param('id')]);
        if ($node === null) {
            throw new \ManageHost\Core\HttpException(404, 'No such edge server');
        }
        return $node;
    }

    private function switcher(): EdgeSwitch
    {
        return new EdgeSwitch($this->db(), $this->jobs(), new System());
    }
}
