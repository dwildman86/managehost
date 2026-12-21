<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Services\DeskCloudService;

/**
 * A Desk cloud site's Desk cloud tab (administrators): desk-cloud's code and settings, and its own account.
 */
final class DeskCloudController extends Controller
{
    private function service(): DeskCloudService
    {
        return new DeskCloudService($this->db(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        return $this->view('sites/desk-cloud', [
            'title' => "{$site['domain']} · Desk cloud",
            'site' => $site,
            'applies' => DeskCloudService::applies($site),
            'cloudUser' => AppPresets::cloudUser($site),
            'config' => (string) ($site['desk_cloud_config'] ?? '') ?: DeskCloudService::configTemplate($site),
            'jobs' => $this->db()->all("SELECT id, type, status, log, created_at, finished_at FROM jobs
                WHERE site_id = ? AND type IN ('site.desk_cloud_publish','site.desk_cloud') ORDER BY id DESC LIMIT 8", [$site['id']]),
        ]);
    }

    public function code(Request $request): Response
    {
        $site = $this->cloudSite($request);
        $this->service()->setCode($site, $request->string('repo'), $request->string('branch'));
        Auth::audit('site.desk_cloud_code', "{$site['domain']}: " . $request->string('repo'));
        return $this->redirect("/sites/{$site['id']}/desk-cloud", 'Saved. Add the deploy key at the repository (read-only), then Update code.');
    }

    public function update(Request $request): Response
    {
        $site = $this->cloudSite($request);
        $job = $this->service()->dispatch($site, 'code', (int) Auth::id());
        Auth::audit('site.desk_cloud_update', "{$site['domain']} · job #{$job}");
        return $this->redirect("/sites/{$site['id']}/desk-cloud", 'Fetching desk-cloud onto every server, then bringing its tables up to date.');
    }

    public function settings(Request $request): Response
    {
        $site = $this->cloudSite($request);
        $admin = $request->string('admin');
        $this->service()->saveSettings($site, $request->string('config'), trim($admin) === '' ? null : $admin);
        $fresh = $this->db()->first('SELECT * FROM sites WHERE id = ?', [$site['id']]) ?? $site;
        $job = $this->service()->dispatch($fresh, 'settings', (int) Auth::id());
        Auth::audit('site.desk_cloud_settings', "{$site['domain']}" . (trim($admin) !== '' ? ' (admin.php replaced)' : '') . " · job #{$job}");
        return $this->redirect("/sites/{$site['id']}/desk-cloud", 'Saved and sent to every server.');
    }

    /** @return array<string, mixed> */
    private function cloudSite(Request $request): array
    {
        $site = Access::site((int) $request->param('id'));
        if (!DeskCloudService::applies($site)) {
            throw new \ManageHost\Core\HttpException(404, 'Not a GhostParse Desk cloud site.');
        }
        return $site;
    }
}
