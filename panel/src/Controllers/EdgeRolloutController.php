<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Edge\EdgeRollout;
use ManageHost\Provisioning\System;

/** Platform → Edge servers → Roll-out (administrators). */
final class EdgeRolloutController extends Controller
{
    public function index(Request $request): Response
    {
        $db = $this->db();
        $rollout = $this->rollout();
        $entries = $db->all(
            "SELECT r.*, s.domain, s.edge, s.edge_mode, s.edge_message,
                    (SELECT COUNT(*) FROM edge_monitor m WHERE m.site_id = r.site_id AND r.started_at IS NOT NULL AND m.occurred_at >= r.started_at) AS hits
               FROM edge_rollouts r JOIN sites s ON s.id = r.site_id
              ORDER BY FIELD(r.status, 'monitoring','switching','ready','queued') = 0, FIELD(r.status, 'monitoring','switching','ready','queued'), r.position, r.id DESC
              LIMIT 200",
        );
        $open = array_values(array_filter($entries, static fn ($e) => in_array($e['status'], EdgeRollout::OPEN, true)));
        $past = array_slice(array_values(array_filter($entries, static fn ($e) => !in_array($e['status'], EdgeRollout::OPEN, true))), 0, 30);
        // What the edge would have stopped, for sites being watched or ready.
        $findings = [];
        foreach ($open as $e) {
            if (in_array($e['status'], ['monitoring', 'ready'], true) && (int) $e['hits'] > 0) {
                $findings[(int) $e['site_id']] = $db->all(
                    'SELECT rule, reason, COUNT(*) AS n, COUNT(DISTINCT client_ip) AS ips, MAX(occurred_at) AS last_at,
                            SUBSTRING_INDEX(GROUP_CONCAT(DISTINCT CONCAT(method, \' \', uri) ORDER BY occurred_at DESC SEPARATOR \'\n\'), \'\n\', 3) AS examples
                       FROM edge_monitor WHERE site_id = ? AND occurred_at >= ? GROUP BY rule, reason ORDER BY n DESC LIMIT 20',
                    [$e['site_id'], $e['started_at']],
                );
            }
        }
        $candidates = [];
        foreach ($db->all("SELECT * FROM sites WHERE status = 'active' AND edge = 'cloudflare' AND edge_target IS NULL ORDER BY domain") as $s) {
            $candidates[] = ['id' => (int) $s['id'], 'domain' => $s['domain'], 'why' => $rollout->ineligible($s)];
        }
        return $this->view('edge_rollout', [
            'title' => 'Edge roll-out',
            'open' => $open,
            'past' => $past,
            'findings' => $findings,
            'candidates' => $candidates,
            'paused' => $rollout->paused(),
            'nodes' => (new EdgeNodes($db))->inService(),
            'settings' => EdgeRollout::settings(),
        ]);
    }

    public function add(Request $request): Response
    {
        $ids = array_map('intval', (array) ($request->post['sites'] ?? []));
        $n = $this->rollout()->queue($ids, Auth::id());
        Auth::audit('edge.rollout_add', implode(',', $ids));
        return $this->redirect('/edge/rollout', "{$n} site(s) added. They move one at a time, each in monitor mode first.");
    }

    public function pause(Request $request): Response
    {
        $paused = $request->bool('paused');
        $this->rollout()->pause($paused);
        Auth::audit('edge.rollout_pause', $paused ? 'paused' : 'resumed');
        return $this->redirect('/edge/rollout', $paused ? 'Paused: no new site starts. Sites already on the edge are still checked, and rolled back if they fail.' : 'Resumed.');
    }

    public function promote(Request $request): Response
    {
        $this->rollout()->promote((int) $request->param('id'), Auth::id());
        Auth::audit('edge.rollout_promote', (string) $request->param('id'));
        return $this->redirect('/edge/rollout', 'Promoted: the edge now blocks for that site.');
    }

    public function rollback(Request $request): Response
    {
        $this->rollout()->rollback((int) $request->param('id'), 'by an administrator', Auth::id());
        Auth::audit('edge.rollout_rollback', (string) $request->param('id'));
        return $this->redirect('/edge/rollout', 'Going back to Cloudflare: DNS changes once Cloudflare is ready for it again.');
    }

    public function remove(Request $request): Response
    {
        $this->rollout()->remove((int) $request->param('id'));
        Auth::audit('edge.rollout_remove', (string) $request->param('id'));
        return $this->redirect('/edge/rollout', 'Taken out of the roll-out.');
    }

    private function rollout(): EdgeRollout
    {
        return new EdgeRollout($this->db(), $this->jobs(), new System());
    }
}
