<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Security\Containment;

/** Freeze a site, isolate a server (administrators). The work and the audit entries are in Containment. */
final class ContainmentController extends Controller
{
    private function containment(): Containment
    {
        return new Containment($this->db(), $this->jobs());
    }

    private function reason(Request $request, string $default): string
    {
        $reason = trim($request->string('reason'));
        return $reason !== '' ? mb_substr($reason, 0, 255) : $default;
    }

    public function freeze(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->containment()->freezeSite((int) $site['id'], $this->reason($request, 'Frozen by ' . (Auth::user()['name'] ?? 'an administrator')), Auth::id());
        (new \ManageHost\Security\Incidents($this->db(), $this->jobs()))->note($site, Auth::id(), 'contain', 'Site frozen: holding page, processes stopped, databases read-only.');
        return $this->redirect($request->string('back') === 'incident' ? "/sites/{$site['id']}/incident#contain" : "/sites/{$site['id']}", "{$site['domain']} is frozen: it shows a holding page, its processes are stopped and its databases are read-only.");
    }

    public function unfreeze(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->containment()->unfreezeSite((int) $site['id'], Auth::id());
        (new \ManageHost\Security\Incidents($this->db(), $this->jobs()))->note($site, Auth::id(), 'reopen', 'Site unfrozen.');
        return $this->redirect($request->string('back') === 'incident' ? "/sites/{$site['id']}/incident#reopen" : "/sites/{$site['id']}", "{$site['domain']} is unfrozen. It's still marked compromised until you mark it clean.");
    }

    public function isolate(Request $request): Response
    {
        $id = (int) $request->param('id');
        $server = $this->db()->first('SELECT id, name FROM servers WHERE id = ?', [$id]) ?? throw new HttpException(404);
        try {
            $this->containment()->isolateServer($id, $this->reason($request, 'Isolated by ' . (Auth::user()['name'] ?? 'an administrator')), Auth::id());
        } catch (ValidationException $e) {
            return $this->redirect("/servers/{$id}", implode(' ', $e->errors), 'error');
        }
        return $this->redirect("/servers/{$id}", "{$server['name']} is being isolated. Its database account is locked within " . (Containment::LOCK_AFTER / 60) . ' minutes.');
    }

    public function release(Request $request): Response
    {
        $id = (int) $request->param('id');
        $server = $this->db()->first('SELECT id, name FROM servers WHERE id = ?', [$id]) ?? throw new HttpException(404);
        $this->containment()->releaseServer($id, Auth::id());
        return $this->redirect("/servers/{$id}", "{$server['name']} is being released.");
    }
}
