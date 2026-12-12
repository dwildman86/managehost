<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Services\AppConfigService;
use ManageHost\Services\EnvironmentService;

/** Application (workers, scheduler, Redis) and Environment (variables, staging, protection) tabs. */
final class AppController extends Controller
{
    private function app(): AppConfigService
    {
        return new AppConfigService($this->db(), $this->jobs());
    }

    private function env(): EnvironmentService
    {
        return new EnvironmentService($this->db(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        return $this->view('sites/app', [
            'title' => "{$site['domain']} · Application",
            'site' => $site,
            'workers' => $this->db()->all('SELECT * FROM site_workers WHERE site_id = ? ORDER BY name', [$site['id']]),
            'servers' => (int) $this->db()->scalar("SELECT COUNT(*) FROM site_placements WHERE site_id = ? AND status <> 'removing'", [$site['id']]),
            'health' => (function () use ($site): array {
                try {
                    return \ManageHost\Provisioning\AppHealth::site($this->db(), (int) $site['id'], time());
                } catch (\PDOException) {
                    return [];
                }
            })(),
            'pending' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type IN ('site.app_sync','site.app_services','site.env_sync','site.write_env') AND status IN ('queued','running') LIMIT 1", [$site['id']]),
        ]);
    }

    public function saveWorker(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->app()->saveWorker($site, $request->string('worker_name'), (string) ($request->post['worker_command'] ?? ''), $request->int('worker_processes', 1), Auth::id());
        Auth::audit('site.worker_save', "{$site['domain']} {$request->string('worker_name')}");
        return $this->redirect("/sites/{$site['id']}/app", 'Worker saved. Supervisor is applying it on every server.');
    }

    public function deleteWorker(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->app()->deleteWorker($site, (int) $request->param('worker'), Auth::id());
        Auth::audit('site.worker_delete', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/app", 'Worker removed.');
    }

    public function scheduler(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->app()->setScheduler($site, (string) ($request->post['scheduler_command'] ?? ''), Auth::id());
        Auth::audit('site.scheduler', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/app", 'Scheduler updated.');
    }

    public function redis(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->app()->setRedis($site, $request->bool('redis_enabled'), $request->int('redis_maxmemory_mb', 128), Auth::id());
        Auth::audit('site.redis', "{$site['domain']} " . ($request->bool('redis_enabled') ? 'on' : 'off'));
        return $this->redirect("/sites/{$site['id']}/app", $request->bool('redis_enabled') ? 'Redis is starting. Connection details are added to the environment.' : 'Redis turned off.');
    }

    public function environment(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $secret = Session::get('_secret');
        Session::forget('_secret');
        return $this->view('sites/environment', [
            'title' => "{$site['domain']} · Environment",
            'site' => $site,
            'secret' => is_array($secret) ? $secret : null,
            'vars' => $this->db()->all('SELECT id, name, value, is_secret, managed, updated_at FROM site_env WHERE site_id = ? ORDER BY managed DESC, name', [$site['id']]),
            'parent' => $site['parent_site_id'] ? $this->db()->first('SELECT id, domain FROM sites WHERE id = ?', [$site['parent_site_id']]) : null,
            'stagings' => $this->db()->all('SELECT id, domain, status, deploy_branch, current_release FROM sites WHERE parent_site_id = ? ORDER BY domain', [$site['id']]),
            'refreshes' => ($site['environment'] ?? '') === 'staging' ? (new \ManageHost\Services\StagingRefresh($this->db(), $this->jobs()))->recent((int) $site['id']) : [],
            'pending' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type IN ('site.env_sync','site.write_env') AND status IN ('queued','running') LIMIT 1", [$site['id']]),
        ]);
    }

    public function setVar(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->env()->set($site, $request->string('env_name'), (string) ($request->post['env_value'] ?? ''), $request->bool('env_secret'), Auth::id());
        Auth::audit('site.env_set', "{$site['domain']} " . strtoupper($request->string('env_name')));
        return $this->redirect("/sites/{$site['id']}/environment", 'Saved and published to every server.');
    }

    public function updateVars(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $rows = $request->post['vars'] ?? [];
        try {
            $count = $this->env()->update($site, is_array($rows) ? $rows : [], Auth::id());
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}/environment", implode(' ', $e->errors), 'error');
        }
        if ($count === 0) {
            return $this->redirect("/sites/{$site['id']}/environment", 'Nothing changed.');
        }
        Auth::audit('site.env_update', "{$site['domain']} {$count}");
        return $this->redirect("/sites/{$site['id']}/environment", "{$count} variable(s) saved and published to every server.");
    }

    public function importVars(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $count = $this->env()->import($site, (string) ($request->post['env_import'] ?? ''), Auth::id());
        Auth::audit('site.env_import', "{$site['domain']} {$count}");
        return $this->redirect("/sites/{$site['id']}/environment", "{$count} variable(s) imported. Names that look sensitive were stored as secrets.");
    }

    public function deleteVar(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->env()->delete($site, (int) $request->param('var'), Auth::id());
        Auth::audit('site.env_delete', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/environment", 'Variable removed.');
    }

    public function copyFromParent(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            (new \ManageHost\Services\SiteService($this->db(), $this->jobs()))->copyFromParent($site, (int) Auth::id());
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}/environment", implode(' ', $e->errors), 'error');
        }
        Auth::audit('site.staging_copy', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/environment", 'Copying production\'s files into staging. Staging\'s current files are replaced.');
    }

    public function refreshData(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            $result = (new \ManageHost\Services\StagingRefresh($this->db(), $this->jobs()))->start($site, $request->bool('anonymise'), (int) Auth::id());
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}/environment#refresh", implode(' ', $e->errors), 'error');
        }
        Auth::audit('site.staging_refresh', $site['domain'] . ($request->bool('anonymise') ? '' : ' (not anonymised)'));
        if ($result['password'] !== null) {
            Session::put('_secret', ['title' => 'Password for every user in the staging copy', 'user' => 'any user', 'password' => $result['password']]);
        }
        return $this->redirect("/sites/{$site['id']}/environment#refresh", 'Copying production\'s data into staging' . ($result['created'] ? ' (staging\'s own databases are being created: ' . implode(', ', $result['created']) . ')' : '') . '.');
    }

    public function stagingRules(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        (new \ManageHost\Services\StagingRefresh($this->db(), $this->jobs()))->saveRules($site, (string) ($request->post['staging_rules'] ?? ''));
        Auth::audit('site.staging_rules', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/environment#refresh", 'Anonymisation rules saved.');
    }

    public function staging(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $result = $this->env()->createStaging($site, $request->string('staging_label', 'staging'), $request->string('staging_branch', 'staging'), (int) Auth::id());
        Auth::audit('site.staging_create', $site['domain']);
        Session::put('_secret', ['title' => 'Staging password', 'user' => $result['user'], 'password' => $result['password']]);
        return $this->redirect("/sites/{$result['site_id']}/environment", 'Staging environment is being created.');
    }

    public function protection(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $password = $this->env()->setProtection($site, $request->bool('enabled'), Auth::id());
        Auth::audit('site.protection', "{$site['domain']} " . ($password ? 'on' : 'off'));
        if ($password !== null) {
            $fresh = $this->db()->first('SELECT basic_auth_user FROM sites WHERE id = ?', [$site['id']]);
            Session::put('_secret', ['title' => 'Site password', 'user' => $fresh['basic_auth_user'], 'password' => $password]);
        }
        return $this->redirect("/sites/{$site['id']}/environment", $password ? null : 'Password protection removed.');
    }
}
