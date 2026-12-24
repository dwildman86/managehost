<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Config;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Services\DeployService;

final class DeployController extends Controller
{
    private function service(): DeployService
    {
        return new DeployService($this->db(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $deployments = $this->db()->all(
            'SELECT d.*, u.name AS user_name FROM deployments d LEFT JOIN users u ON u.id = d.triggered_by WHERE d.site_id = ? ORDER BY d.id DESC LIMIT 25',
            [$site['id']],
        );
        $panel = (string) Config::get('app.panel_domain', '');
        return $this->view('sites/deploy', [
            'title' => "{$site['domain']} · Deployments",
            'site' => $site,
            'deployments' => $deployments,
            'available' => $this->service()->availableReleases($site),
            'webhookUrl' => $panel !== '' ? "https://{$panel}/hooks/deploy/{$site['id']}" : "/hooks/deploy/{$site['id']}",
            'inProgress' => (bool) array_filter($deployments, static fn ($d) => in_array($d['status'], ['queued', 'building', 'built'], true)),
            'servers' => $this->db()->all('SELECT s.name, p.release_id FROM site_placements p JOIN servers s ON s.id = p.server_id WHERE p.site_id = ? ORDER BY p.id', [$site['id']]),
            'checks' => self::checksBy($this->db(), (int) $site['id']),
            'drift' => self::driftRows($this->db(), (int) $site['id']),
        ]);
    }

    public function settings(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->configure($site, array_map('strval', array_intersect_key($request->post, array_flip([
            'deploy_repo', 'deploy_branch', 'docroot', 'app_preset', 'build_commands', 'release_commands', 'shared_paths', 'keep_releases', 'shared_storage',
        ]))));
        Auth::audit('site.deploy_settings', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/deploy", 'Deployment settings saved.');
    }

    /** The latest code check of each deployment, by deployment id. @return array<int, array<string, mixed>> */
    public static function checksBy(\ManageHost\Core\Database $db, int $siteId): array
    {
        $out = [];
        try {
            foreach ($db->all('SELECT * FROM code_checks WHERE site_id = ? ORDER BY id DESC LIMIT 25', [$siteId]) as $c) {
                $out[(int) $c['deployment_id']] ??= $c;
            }
        } catch (\Throwable) {
        }
        return $out;
    }

    /** @return list<array<string, mixed>> */
    public static function driftRows(\ManageHost\Core\Database $db, int $siteId): array
    {
        try {
            return $db->all('SELECT d.*, s.name AS server_name FROM code_drift d JOIN servers s ON s.id = d.server_id WHERE d.site_id = ? ORDER BY s.name', [$siteId]);
        } catch (\Throwable) {
            return [];
        }
    }

    /** One deployment's code check: every finding. */
    public function check(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $check = $this->db()->first('SELECT * FROM code_checks WHERE id = ? AND site_id = ?', [(int) $request->param('check'), $site['id']])
            ?? throw new \ManageHost\Core\HttpException(404, 'Not found');
        $findings = (array) json_decode((string) $check['findings'], true);
        $filter = $request->string('severity');
        if (in_array($filter, ['high', 'medium', 'low'], true)) {
            $findings = array_values(array_filter($findings, static fn ($f) => ($f['severity'] ?? '') === $filter || !empty($f['blocking'])));
        }
        return $this->view('sites/code-check', [
            'title' => "{$site['domain']} · Code check",
            'site' => $site, 'check' => $check, 'findings' => $findings, 'filter' => $filter,
            'deployment' => $this->db()->first('SELECT id, release_id, commit_sha, commit_message, status FROM deployments WHERE id = ?', [(int) $check['deployment_id']]),
        ]);
    }

    public function codeChecks(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('code_checks');
        if (!in_array($mode, ['block', 'warn', 'off'], true)) {
            throw new \ManageHost\Core\HttpException(400, 'Unknown setting');
        }
        $this->db()->update('sites', ['code_checks' => $mode], 'id = ?', [$site['id']]);
        Auth::audit('site.code_checks', "{$site['domain']}: {$mode}");
        return $this->redirect("/sites/{$site['id']}/deploy#code", match ($mode) {
            'block' => 'Syntax errors, broken composer.json and committed secrets now stop a deploy.',
            'warn' => 'Code checks now report problems without stopping deploys.',
            default => 'Code checks are off.',
        });
    }

    /** Compare the live code with its deploy now, or accept what's there as the reference. */
    public function driftCheck(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $accept = $request->string('accept') === '1';
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.drift_check', ['accept' => $accept], Auth::id());
        Auth::audit($accept ? 'site.drift_accept' : 'site.drift_check', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/deploy#code", $accept ? 'The live files are being recorded as the reference on each server.' : 'Checking the live code on each server. Refresh in a minute.');
    }

    public function guard(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('deploy_guard');
        if (!in_array($mode, \ManageHost\Apm\DeployGuard::MODES, true)) {
            throw new \ManageHost\Core\HttpException(400, 'Unknown setting');
        }
        $this->db()->update('sites', ['deploy_guard' => $mode], 'id = ?', [$site['id']]);
        Auth::audit('site.deploy_guard', "{$site['domain']}: {$mode}");
        return $this->redirect("/sites/{$site['id']}/deploy", match ($mode) {
            'rollback' => 'Each deploy is now watched, and rolled back if it makes things clearly worse.',
            'alert' => 'Each deploy is now watched, and you are alerted if it makes things clearly worse.',
            default => 'Deploys are no longer watched.',
        });
    }

    public function deploy(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $id = $this->service()->deploy($site, Auth::id());
        Auth::audit('site.deploy', "{$site['domain']} #{$id}");
        return $this->redirect("/deployments/{$id}", 'Deployment started.');
    }

    public function rollback(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $id = $this->service()->rollback($site, (int) $request->param('deployment'), Auth::id());
        Auth::audit('site.rollback', "{$site['domain']} #{$id}");
        return $this->redirect("/deployments/{$id}", 'Rolling back. Every server switches together.');
    }

    public function rotateKey(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->rotateKey($site);
        Auth::audit('site.deploy_key_rotate', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/deploy", 'New deploy key generated. Replace the old key in your Git host.');
    }

    public function rotateWebhook(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->rotateWebhookSecret($site);
        Auth::audit('site.webhook_rotate', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/deploy", 'New webhook secret generated. Update it in your Git host.');
    }

    public function deployment(Request $request): Response
    {
        $d = $this->db()->first('SELECT * FROM deployments WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        $site = Access::site((int) $d['site_id']);
        $nodes = $this->db()->all('SELECT n.*, s.name AS server_name FROM deployment_nodes n JOIN servers s ON s.id = n.server_id WHERE n.deployment_id = ? ORDER BY s.id', [$d['id']]);
        if ($request->wantsJson()) {
            return Response::json(['status' => $d['status'], 'nodes' => array_map(static fn ($n) => ['server' => $n['server_name'], 'status' => $n['status']], $nodes)]);
        }
        return $this->view('sites/deployment', [
            'title' => "Deployment #{$d['id']}",
            'site' => $site,
            'd' => $d,
            'nodes' => $nodes,
            'jobs' => \ManageHost\Services\JobQueue::withLogs($this->db(), $this->db()->all("SELECT * FROM jobs WHERE site_id = ? AND created_at >= ? AND (type LIKE 'release.%' OR type LIKE 'site.deploy%' OR type = 'site.rollback') ORDER BY id LIMIT 50", [$site['id'], $d['started_at']])),
        ]);
    }

    /** Signed push webhook (no session, no CSRF: the HMAC is the authentication). */
    public function webhook(Request $request): Response
    {
        $body = (string) file_get_contents('php://input', false, null, 0, DeployService::MAX_WEBHOOK_BYTES + 1);
        $headers = [];
        foreach ($request->server as $k => $v) {
            if (str_starts_with((string) $k, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr((string) $k, 5)))] = (string) $v;
            }
        }
        [$status, $message] = $this->service()->webhook((int) $request->param('id'), $headers, $body);
        if ($status === 202 && str_starts_with($message, 'deployment')) {
            Auth::audit('site.deploy_webhook', $message, $request->ip());
        }
        return Response::json(['message' => $message], $status);
    }
}
