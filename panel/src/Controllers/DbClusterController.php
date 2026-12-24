<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\DbClusters;
use ManageHost\Provisioning\DbProxy;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/** Database clusters (administrators). Changes run as control-plane jobs, which hold the vault. */
final class DbClusterController extends Controller
{
    public function index(Request $request): Response
    {
        return $this->view('db-clusters/index', [
            'title' => 'Database clusters',
            'clusters' => $this->db()->all(
                "SELECT c.*, p.name AS primary_name,
                        (SELECT GROUP_CONCAT(s.name ORDER BY s.id SEPARATOR ', ') FROM servers s WHERE s.db_cluster_id = c.id AND s.id <> c.primary_server_id) AS standbys,
                        (SELECT COUNT(DISTINCT d.site_id) FROM `databases` d JOIN servers s2 ON s2.id = d.server_id WHERE s2.db_cluster_id = c.id) AS sites
                   FROM db_clusters c JOIN servers p ON p.id = c.primary_server_id ORDER BY c.name",
            ),
            'nodes' => $this->db()->all("SELECT s.id, s.name, s.status, COALESCE(u.company, u.name) AS customer,
                                                (SELECT COUNT(*) FROM `databases` d WHERE d.server_id = s.id) AS dbs
                                           FROM servers s LEFT JOIN users u ON u.id = s.user_id
                                          WHERE s.role = 'node' AND s.kind <> 'email' AND s.status = 'active' AND s.public_key IS NOT NULL AND s.db_cluster_id IS NULL ORDER BY s.id"),
        ]);
    }

    public function store(Request $request): Response
    {
        try {
            $this->clusters()->validate($request->string('name'), $request->int('primary'), $request->int('replica'));
        } catch (ProvisioningException $e) {
            throw new ValidationException(['cluster' => $e->getMessage()]);
        }
        $this->jobs()->dispatch('db.cluster_action', ['action' => 'create', 'name' => $request->string('name'), 'primary' => $request->int('primary'), 'replica' => $request->int('replica')], Auth::id(), null, null, null, null, 0, 10);
        Auth::audit('db_cluster.create', $request->string('name'));
        return $this->redirect('/db-clusters', 'Building the cluster: the standby is copied from the primary, then follows it.');
    }

    public function show(Request $request): Response
    {
        $c = $this->cluster($request);
        return $this->view('db-clusters/show', [
            'title' => "Database cluster {$c['name']}",
            'c' => $c,
            'port' => DbProxy::port((int) $c['id']),
            'members' => $this->db()->all('SELECT * FROM servers WHERE db_cluster_id = ? ORDER BY id = ? DESC, id', [$c['id'], $c['primary_server_id']]),
            'events' => $this->db()->all('SELECT e.*, u.name AS user_name FROM db_cluster_events e LEFT JOIN users u ON u.id = e.created_by WHERE e.cluster_id = ? ORDER BY e.id DESC LIMIT 30', [$c['id']]),
            'sites' => $this->db()->all(
                'SELECT DISTINCT st.id, st.domain, st.status FROM `databases` d JOIN servers s ON s.id = d.server_id JOIN sites st ON st.id = d.site_id WHERE s.db_cluster_id = ? ORDER BY st.domain',
                [$c['id']],
            ),
            'busy' => in_array($c['status'], ['provisioning', 'switching', 'failing_over'], true)
                || (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE type IN ('db.cluster_action','db.cluster_step') AND status IN ('queued','running') LIMIT 1"),
        ]);
    }

    public function action(Request $request): Response
    {
        $c = $this->cluster($request);
        $action = $request->string('action');
        if (!in_array($action, ['switchover', 'failover', 'rejoin', 'remove'], true)) {
            throw new HttpException(400);
        }
        if ($action === 'remove' && $request->string('confirm') !== $c['name']) {
            return $this->redirect("/db-clusters/{$c['id']}", 'Type the cluster name to confirm.', 'error');
        }
        $this->jobs()->dispatch('db.cluster_action', ['action' => $action, 'cluster_id' => (int) $c['id'], 'server_id' => $request->int('server_id')], Auth::id(), null, null, null, null, 0, 10);
        Auth::audit("db_cluster.{$action}", $c['name']);
        $messages = [
            'switchover' => 'Switching over: the primary stops taking writes, the standby catches up exactly, then takes over.',
            'failover' => 'Failing over to the standby now.',
            'rejoin' => 'The server is rejoining as a standby with a fresh copy.',
            'remove' => 'Dissolving the cluster. Sites will connect to the primary directly.',
        ];
        return $this->redirect($action === 'remove' ? '/db-clusters' : "/db-clusters/{$c['id']}", $messages[$action]);
    }

    public function settings(Request $request): Response
    {
        $c = $this->cluster($request);
        $after = $request->int('failover_after_seconds', 90);
        $lag = $request->int('max_lag_seconds', 30);
        if ($after < 30 || $after > 3600) {
            throw new ValidationException(['failover_after_seconds' => 'Between 30 seconds and an hour.']);
        }
        if ($lag < 1 || $lag > 3600) {
            throw new ValidationException(['max_lag_seconds' => 'Between 1 second and an hour.']);
        }
        $this->db()->update('db_clusters', ['auto_failover' => $request->bool('auto_failover') ? 1 : 0, 'failover_after_seconds' => $after, 'max_lag_seconds' => $lag], 'id = ?', [$c['id']]);
        Auth::audit('db_cluster.settings', "{$c['name']} auto=" . ($request->bool('auto_failover') ? 'on' : 'off') . " after={$after} lag={$lag}");
        return $this->redirect("/db-clusters/{$c['id']}", 'Saved.');
    }

    private function clusters(): DbClusters
    {
        return new DbClusters($this->db(), $this->jobs(), new System());
    }

    /** @return array<string, mixed> */
    private function cluster(Request $request): array
    {
        return $this->db()->first('SELECT c.*, p.name AS primary_name FROM db_clusters c JOIN servers p ON p.id = c.primary_server_id WHERE c.id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
    }
}
