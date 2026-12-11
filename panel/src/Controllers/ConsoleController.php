<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\SiteCommand;
use ManageHost\Services\ConsoleService;
use ManageHost\Services\Placements;

/** Administrators: run php, composer and artisan commands as a site's user. */
final class ConsoleController extends Controller
{
    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $console = new ConsoleService($this->db(), $this->jobs());
        $job = null;
        if ($request->int('job') > 0) {
            $job = $this->db()->first("SELECT * FROM jobs WHERE id = ? AND site_id = ? AND type = 'site.command'", [$request->int('job'), $site['id']]);
        }
        $job = \ManageHost\Services\JobQueue::withLog($this->db(), $job);
        $payload = $job !== null ? (json_decode((string) $job['payload'], true) ?: []) : [];
        return $this->view('sites/console', [
            'title' => "{$site['domain']} · Console",
            'site' => $site,
            'job' => $job,
            'command' => (string) ($payload['command'] ?? ''),
            'dir' => (string) ($payload['dir'] ?? ''),
            'timeout' => (int) ($payload['timeout'] ?? SiteCommand::defaultTimeout()),
            'servers' => (new Placements($this->db()))->forSite((int) $site['id']),
            'serverId' => $job !== null ? (int) $job['server_id'] : 0,
            'history' => $console->history((int) $site['id']),
        ]);
    }

    public function run(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            $id = (new ConsoleService($this->db(), $this->jobs()))->run(
                $site,
                (string) ($request->post['command'] ?? ''),
                $request->string('dir'),
                $request->int('timeout'),
                Auth::id(),
                $request->int('server') ?: null,
            );
        } catch (ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}/console", implode(' ', $e->errors), 'error');
        }
        return $this->redirect("/sites/{$site['id']}/console?job={$id}");
    }
}
