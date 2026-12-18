<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Services\DatabaseService;

final class DatabaseController extends Controller
{
    private function service(): DatabaseService
    {
        return new DatabaseService($this->db(), $this->jobs());
    }

    public function index(Request $request): Response
    {
        [$scope, $p] = Access::scope('d.user_id');
        [$siteScope, $sp] = Access::scope('s.user_id');
        $secret = Session::get('_secret');
        Session::forget('_secret');
        return $this->view('databases/index', [
            'title' => 'Databases',
            'databases' => $this->db()->all(
                "SELECT d.*, s.domain, u.email AS owner_email, u.role AS owner_role, COALESCE(u.company, u.name) AS owner_name FROM `databases` d
                   LEFT JOIN sites s ON s.id = d.site_id JOIN users u ON u.id = d.user_id
                  WHERE {$scope} ORDER BY d.name",
                $p,
            ),
            'sites' => $this->db()->all("SELECT s.id, s.domain, COALESCE(u.company, u.name) AS owner_name, u.role AS owner_role FROM sites s JOIN users u ON u.id = s.user_id WHERE {$siteScope} ORDER BY s.domain", $sp),
            'customers' => Auth::isAdmin() ? $this->db()->all("SELECT id, name, company FROM users WHERE role = 'customer' AND is_active = 1 ORDER BY COALESCE(company, name)") : [],
            'prefix' => 'u' . Auth::accountId() . '_',
            'secret' => is_array($secret) ? $secret : null,
            'host' => 'localhost',
        ]);
    }

    public function store(Request $request): Response
    {
        $siteId = $request->int('site_id') ?: null;
        $owner = $this->account();
        if (Auth::isAdmin() && $siteId === null && $request->int('owner_id') > 0) {
            $owner = $this->db()->first("SELECT * FROM users WHERE id = ? AND is_active = 1", [$request->int('owner_id')]) ?? $owner;
        }
        [, $name, $user, $password] = $this->service()->create($owner, $request->string('name'), $siteId, Auth::id());
        Auth::audit('database.create', $name);
        Session::put('_secret', ['title' => "Database {$name} created", 'database' => $name, 'user' => $user, 'password' => $password]);
        return $this->redirect('/databases');
    }

    public function password(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        $password = $this->service()->resetPassword($database, Auth::id());
        $updated = $this->service()->passwordToSite($database, $password, Auth::id());
        Auth::audit('database.password', $database['name'] . ($updated ? ' (site settings: ' . implode(', ', $updated) . ')' : ''));
        Session::put('_secret', ['title' => "New password for {$database['db_user']}", 'database' => $database['name'], 'user' => $database['db_user'], 'password' => $password]);
        return $this->redirect('/databases', $updated
            ? 'The site\'s ' . implode(' and ', $updated) . ' now has the new password. An app that caches its configuration (Laravel\'s config:cache, Symfony\'s cache) needs a deploy to read it.'
            : 'Nothing in a site\'s settings names this database: put the new password wherever the app keeps it.');
    }

    /** Plant a decoy customer in this database's users or customers table (Decoys). */
    public function decoy(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        (new \ManageHost\Security\Decoys($this->db(), $this->jobs()))->plant($database, (int) Auth::id());
        Auth::audit('database.decoy', $database['name']);
        return $this->redirect("/sites/{$database['site_id']}#databases", 'Adding a decoy customer to ' . $database['name'] . '. Tell the customer: it shows in their own lists of users.');
    }

    public function removeDecoy(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        $decoy = $this->db()->first("SELECT * FROM decoys WHERE database_id = ? AND status IN ('planting','planted','failed') ORDER BY id DESC LIMIT 1", [$database['id']])
            ?? throw new \ManageHost\Core\HttpException(404);
        (new \ManageHost\Security\Decoys($this->db(), $this->jobs()))->remove($decoy, (int) Auth::id());
        Auth::audit('database.decoy_remove', "{$database['name']}: {$decoy['email']}");
        return $this->redirect("/sites/{$database['site_id']}#databases", 'Removing the decoy customer. Mail to its address is still watched, in case the data was copied earlier.');
    }

    /** When the app's user may change its tables: during deploys and console commands only, or always. */
    public function schema(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        $mode = $request->string('schema_changes');
        try {
            $this->service()->setSchemaChanges($database, $mode, Auth::id());
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect('/databases', implode(' ', $e->errors), 'error');
        }
        Auth::audit('database.schema_changes', "{$database['name']}: {$mode}");
        return $this->redirect('/databases', $mode === 'always'
            ? "{$database['db_user']} can now change {$database['name']}'s tables at any time."
            : "{$database['db_user']} now works with rows only; table changes happen during deploys and console commands.");
    }

    /** Point-in-time recovery: admins only (it replaces the database's contents). */
    public function rewind(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        $at = strtotime($request->string('at') . ' UTC');
        try {
            $this->service()->rewind($database, $at === false ? 0 : $at, Auth::id());
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect('/databases', implode(' ', $e->errors), 'error');
        }
        Auth::audit('database.rewind', "{$database['name']} to " . gmdate('Y-m-d H:i:s', (int) $at) . ' UTC');
        return $this->redirect('/databases', "{$database['name']} is being put back as it was at " . gmdate('Y-m-d H:i', (int) $at) . ' UTC. Its current contents are backed up first.');
    }

    public function destroy(Request $request): Response
    {
        $database = Access::database((int) $request->param('id'));
        if ($request->string('confirm') !== $database['name']) {
            return $this->redirect('/databases', 'Type the database name exactly to confirm deletion.', 'error');
        }
        $this->service()->delete($database, Auth::id());
        Auth::audit('database.delete', $database['name']);
        return $this->redirect('/databases', "{$database['name']} will be dropped.");
    }
}
