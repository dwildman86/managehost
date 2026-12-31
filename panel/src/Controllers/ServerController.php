<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\NodeManager;
use ManageHost\Services\MetricsService;

/** Servers: dedicated and high-availability nodes, their health and patching (administrators). */
final class ServerController extends Controller
{
    public function index(Request $request): Response
    {
        return $this->view('servers/index', [
            'title' => 'Servers',
            'servers' => $this->db()->all(
                "SELECT s.*, COALESCE(u.company, u.name) AS customer,
                        (SELECT COUNT(*) FROM site_placements p WHERE p.server_id = s.id AND p.status <> 'removing') AS sites
                   FROM servers s LEFT JOIN users u ON u.id = s.user_id WHERE s.status <> 'retired' ORDER BY s.id",
            ),
            'hosts' => (new \ManageHost\Services\SharedHosting($this->db()))->hosts(),
            'patching' => $this->db()->first("SELECT r.*, s.name FROM patch_runs r JOIN servers s ON s.id = r.server_id WHERE r.status IN ('queued','draining','running','waiting') ORDER BY r.id DESC LIMIT 1"),
            'cloud' => [
                'enabled' => \ManageHost\Cloud\CloudNodes::enabled(),
                'live' => (new \ManageHost\Cloud\CloudNodes($this->db(), $this->jobs(), new \ManageHost\Provisioning\System()))->liveCount(),
                'max' => (int) \ManageHost\Core\Config::get('katapult.max_nodes', 4),
                'memory' => (int) \ManageHost\Core\Config::get('katapult.memory_gb', 4),
                'recent' => $this->db()->all("SELECT id, name, provider_state, provider_message, provider_created_at FROM servers WHERE provider = 'katapult' AND (provider_state IN ('creating','building','enrolling','failed','destroying','stopping','stopped','starting','refreshing') OR provider_created_at > UTC_TIMESTAMP() - INTERVAL 1 DAY) ORDER BY id DESC LIMIT 10"),
            ],
        ]);
    }

    /** Create a Katapult pool server now (the autoscaler also does this when the pool is full). */
    public function cloudCreate(Request $request): Response
    {
        $why = null;
        $id = (new \ManageHost\Cloud\CloudNodes($this->db(), $this->jobs(), new \ManageHost\Provisioning\System()))->request(Auth::id(), 'Created by ' . (Auth::user()['name'] ?? 'an administrator'), $why);
        if ($id === null) {
            throw new \ManageHost\Core\ValidationException(['cloud' => "No new server: {$why}."]);
        }
        Auth::audit('server.cloud_create', "server #{$id}");
        $state = $this->db()->scalar('SELECT provider_state FROM servers WHERE id = ?', [$id]);
        return $this->redirect('/servers', $state === 'starting' ? 'Starting a stopped pool server: it updates itself and rejoins the pool in a few minutes.' : 'Creating a pool server at Katapult. It sets itself up and joins the pool in about 5–10 minutes.');
    }

    /** Remove an empty Katapult server. */
    public function cloudDestroy(Request $request): Response
    {
        $s = $this->db()->first("SELECT * FROM servers WHERE id = ? AND provider = 'katapult'", [(int) $request->param('id')]) ?? throw new \ManageHost\Core\HttpException(404);
        if ((int) $this->db()->scalar('SELECT COUNT(*) FROM site_placements WHERE server_id = ?', [$s['id']]) > 0) {
            throw new \ManageHost\Core\ValidationException(['cloud' => "{$s['name']} still serves sites. Remove them from it first."]);
        }
        $this->db()->update('servers', ['autoscale_pool' => 0, 'provider_message' => 'Removing'], 'id = ?', [$s['id']]);
        $this->jobs()->dispatch('cloud.destroy', ['server_id' => (int) $s['id']], Auth::id());
        Auth::audit('server.cloud_destroy', $s['name']);
        return $this->redirect('/servers', "Removing {$s['name']} at Katapult.");
    }

    public function show(Request $request): Response
    {
        $server = $this->server($request);
        $range = array_key_exists($request->string('range'), MetricsService::RANGES) ? $request->string('range') : '24h';
        return $this->view('servers/show', [
            'title' => $server['name'],
            'server' => $server,
            'range' => $range,
            'm' => (new MetricsService($this->db()))->server((int) $server['id'], $range),
            'sites' => $this->db()->all(
                "SELECT st.id, st.domain, st.status, p.status AS placement_status, p.in_rotation, p.rotation_hold, p.release_id,
                        (SELECT COUNT(*) FROM site_placements p2 WHERE p2.site_id = st.id AND p2.status <> 'removing') AS servers
                   FROM site_placements p JOIN sites st ON st.id = p.site_id WHERE p.server_id = ? ORDER BY st.domain",
                [$server['id']],
            ),
            'runs' => $this->db()->all('SELECT r.*, u.name AS user_name FROM patch_runs r LEFT JOIN users u ON u.id = r.created_by WHERE r.server_id = ? ORDER BY r.id DESC LIMIT 10', [$server['id']]),
            'customers' => $this->db()->all("SELECT id, name, company FROM users WHERE role = 'customer' AND is_active = 1 ORDER BY COALESCE(company, name)"),
            'email' => ($server['kind'] ?? 'web') === 'email' ? [
                'status' => \ManageHost\Email\EmailServers::status($server),
                'releases' => ($es = new \ManageHost\Email\EmailServers($this->db(), $this->jobs()))->releases(),
                'runs' => $es->runs((int) $server['id']),
                'busy' => $es->busy((int) $server['id']),
                'jobs' => $this->db()->all("SELECT id, type, status, payload, created_at FROM jobs WHERE server_id = ? AND type IN ('email.restart','email.nginx_reload') ORDER BY id DESC LIMIT 5", [$server['id']]),
            ] : null,
            'busy' => (bool) $this->db()->scalar("SELECT 1 FROM patch_runs WHERE status IN ('queued','draining','running','waiting') LIMIT 1")
                || (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE type IN ('server.patch_rolling','server.patch','server.patch_check','server.patch_finish') AND status IN ('queued','running') AND (server_id = ? OR server_id IS NULL) LIMIT 1", [$server['id']]),
        ]);
    }

    public function settings(Request $request): Response
    {
        $server = $this->server($request);
        $mode = $request->string('auto_patch');
        $day = $request->int('patch_day', -1);
        $hour = $request->int('patch_hour', -1);
        $errors = [];
        if (!in_array($mode, ['off', 'security', 'all'], true)) {
            $errors['auto_patch'] = 'Choose a policy.';
        }
        if ($day < 0 || $day > 6) {
            $errors['patch_day'] = 'Choose a day.';
        }
        if ($hour < 0 || $hour > 23) {
            $errors['patch_hour'] = 'Choose an hour.';
        }
        $userId = $request->int('user_id') ?: null;
        if ($userId !== null && !$this->db()->scalar("SELECT 1 FROM users WHERE id = ? AND role = 'customer'", [$userId])) {
            $errors['user_id'] = 'Unknown customer.';
        }
        if ($server['role'] === 'control' && $userId !== null) {
            $errors['user_id'] = 'The control server is shared by design.';
        }
        $storage = trim($request->string('shared_storage_path'));
        if ($storage !== '' && (!preg_match('#^/[A-Za-z0-9._/-]{1,200}$#', $storage) || str_contains($storage, '..') || in_array(rtrim($storage, '/'), ['', '/home', '/etc', '/var', '/usr', '/root'], true))) {
            $errors['shared_storage_path'] = 'An absolute mount point such as /mnt/managehost-files.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        if (($server['shared_storage_path'] ?? '') !== ($storage ?: null) && $storage === '' && $this->db()->scalar("SELECT 1 FROM site_placements p JOIN sites s ON s.id = p.site_id WHERE p.server_id = ? AND s.shared_storage = 'network' LIMIT 1", [$server['id']])) {
            throw new ValidationException(['shared_storage_path' => 'Sites on this server keep their shared files on network storage.']);
        }
        $this->db()->update('servers', ['shared_storage_path' => $storage !== '' ? rtrim($storage, '/') : null], 'id = ?', [$server['id']]);
        $this->db()->update('servers', ['auto_patch' => $mode, 'patch_day' => $day, 'patch_hour' => $hour, 'auto_reboot' => $request->bool('auto_reboot') ? 1 : 0, 'user_id' => $userId, 'autoscale_pool' => $server['role'] === 'node' && ($server['kind'] ?? 'web') !== 'email' && $request->bool('autoscale_pool') ? 1 : 0,
            'shared_host' => $userId === null && ($server['kind'] ?? 'web') !== 'email' && $request->bool('shared_host') ? 1 : 0], 'id = ?', [$server['id']]);
        Auth::audit('server.settings', "{$server['name']} patch={$mode} day={$day} hour={$hour}" . ($userId ? " dedicated={$userId}" : ''));
        return $this->redirect("/servers/{$server['id']}", 'Saved.');
    }

    public function check(Request $request): Response
    {
        $server = $this->server($request);
        $this->jobs()->dispatch('server.patch_check', [], Auth::id(), null, null, (int) $server['id']);
        return $this->redirect("/servers/{$server['id']}", 'Checking for updates…');
    }

    public function patch(Request $request): Response
    {
        $server = $this->server($request);
        $mode = $request->string('mode') === 'all' ? 'all' : 'security';
        $this->jobs()->dispatch('server.patch_rolling', ['server_id' => (int) $server['id'], 'mode' => $mode, 'trigger' => 'manual', 'reboot' => $request->bool('reboot'), 'queue' => []], Auth::id());
        Auth::audit('server.patch', "{$server['name']} {$mode}");
        return $this->redirect("/servers/{$server['id']}", "Patching {$server['name']}. Highly available sites move to their other servers first.");
    }

    public function patchAll(Request $request): Response
    {
        $ids = array_map('intval', array_column($this->db()->all("SELECT id FROM servers WHERE status = 'active' ORDER BY role = 'control', id"), 'id'));
        if ($ids === []) {
            return $this->redirect('/servers');
        }
        $mode = $request->string('mode') === 'all' ? 'all' : 'security';
        $first = array_shift($ids);
        $this->jobs()->dispatch('server.patch_rolling', ['server_id' => $first, 'mode' => $mode, 'trigger' => 'manual', 'reboot' => $request->bool('reboot'), 'queue' => $ids], Auth::id());
        Auth::audit('server.patch_all', $mode);
        return $this->redirect('/servers', 'Rolling update started: one server at a time, the control server last.');
    }

    public function approve(Request $request): Response
    {
        $server = $this->server($request);
        try {
            (new NodeManager($this->db()))->approve((int) $server['id'], trim($request->string('public_key')));
        } catch (\InvalidArgumentException $e) {
            throw new ValidationException(['public_key' => $e->getMessage()]);
        }
        Auth::audit('server.approve', $server['name']);
        return $this->redirect("/servers/{$server['id']}", "{$server['name']} approved. It will show as online at its next heartbeat.");
    }

    public function create(Request $request): Response
    {
        return $this->view('servers/create', [
            'title' => 'Add a server',
            'customers' => $this->db()->all("SELECT id, name, company, email FROM users WHERE role = 'customer' AND is_active = 1 ORDER BY COALESCE(company, name)"),
            'q' => array_map('strval', array_intersect_key($request->query, array_flip(['name', 'ipv4', 'ipv6', 'private_ip', 'customer', 'kind']))),
        ]);
    }

    /** Add or remove a server for a site (HA). */
    public function addToSite(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $serverId = $request->int('server_id');
        $this->jobs()->dispatch('site.placement_add', ['site_id' => (int) $site['id'], 'server_id' => $serverId], Auth::id(), (int) $site['id']);
        Auth::audit('site.placement_add', "{$site['domain']} server={$serverId}");
        return $this->redirect("/sites/{$site['id']}#servers", 'Adding the server. It joins the rotation once the live release is deployed on it.');
    }

    public function autoscale(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        (new \ManageHost\Services\AutoscaleService($this->db()))->configure($site, $request->post);
        Auth::audit('site.autoscale', "{$site['domain']} " . ($request->bool('autoscale_enabled') ? "on {$request->int('autoscale_min')}-{$request->int('autoscale_max')}" : 'off'));
        if (($warning = (new \ManageHost\Billing\Billing($this->db()))->afterChange((int) $site['user_id'])) !== null) {
            return $this->redirect("/sites/{$site['id']}#autoscaling", $warning, 'warning');
        }
        return $this->redirect("/sites/{$site['id']}#autoscaling", $request->bool('autoscale_enabled') ? 'Autoscaling is on. The site is checked every minute.' : 'Autoscaling is off. Servers it added stay until you remove them.');
    }

    public function removeFromSite(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $serverId = (int) $request->param('server');
        $this->jobs()->dispatch('site.placement_remove', ['site_id' => (int) $site['id'], 'server_id' => $serverId], Auth::id(), (int) $site['id']);
        Auth::audit('site.placement_remove', "{$site['domain']} server={$serverId}");
        return $this->redirect("/sites/{$site['id']}#servers", 'Draining the server, then removing the site from it.');
    }

    /** Move the site to another server (SiteMove): copied, switched, then removed from the old one. */
    public function moveSite(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $serverId = $request->int('server_id');
        $move = new \ManageHost\Provisioning\SiteMove($this->db(), $this->jobs(), new \ManageHost\Provisioning\System());
        $why = $move->refusal($site, $serverId);
        if ($why !== null) {
            return $this->redirect("/sites/{$site['id']}#servers", "Not moved: {$why}.", 'error');
        }
        $move->start((int) $site['id'], $serverId, Auth::id());
        $name = (string) $this->db()->scalar('SELECT name FROM servers WHERE id = ?', [$serverId]);
        return $this->redirect("/sites/{$site['id']}#move", "Moving {$site['domain']} to {$name}. It serves throughout; its databases are read-only from the copy to the switch.");
    }

    public function cancelMove(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $id = (int) $this->db()->scalar("SELECT id FROM site_moves WHERE site_id = ? ORDER BY id DESC LIMIT 1", [$site['id']]);
        try {
            (new \ManageHost\Provisioning\SiteMove($this->db(), $this->jobs(), new \ManageHost\Provisioning\System()))->cancel($id, Auth::id());
        } catch (\ManageHost\Provisioning\ProvisioningException $e) {
            return $this->redirect("/sites/{$site['id']}#move", $e->getMessage(), 'error');
        }
        return $this->redirect("/sites/{$site['id']}#move", 'Move cancelled: the site stays where it was.');
    }

    /** @return array<string, mixed> */
    private function server(Request $request): array
    {
        return $this->db()->first('SELECT s.*, COALESCE(u.company, u.name) AS customer FROM servers s LEFT JOIN users u ON u.id = s.user_id WHERE s.id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
    }
}
