<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Services\CustomHostnames;

/**
 * A Desk cloud site's Domains tab (administrators): organisations' own domains, through Cloudflare for SaaS.
 */
final class HostnameController extends Controller
{
    private function service(): CustomHostnames
    {
        return new CustomHostnames($this->db(), Client::fromConfig(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        return $this->view('sites/hostnames', [
            'title' => "{$site['domain']} · Domains",
            'site' => $site,
            'supported' => CustomHostnames::supported($site),
            'hostnames' => $this->db()->scalar('SELECT 1 FROM site_hostnames WHERE site_id = ? LIMIT 1', [$site['id']]) ? $this->service()->forSite((int) $site['id']) : [],
            'fallback' => AppPresets::saasFallback($site),
            'billingHost' => AppPresets::billingHost($site),
        ]);
    }

    public function add(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $row = $this->service()->add($site, $request->string('hostname'), $request->string('note'), (int) Auth::id());
        Auth::audit('site.hostname_add', "{$site['domain']}: {$row['hostname']}");
        return $this->redirect("/sites/{$site['id']}/hostnames", "{$row['hostname']} added: the customer adds the records shown, then it goes live by itself.");
    }

    public function check(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $row = $this->row($site, $request);
        $status = $this->service()->check($row);
        return $this->redirect("/sites/{$site['id']}/hostnames", "{$row['hostname']}: {$status}.");
    }

    public function remove(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $row = $this->row($site, $request);
        $this->service()->remove($row);
        Auth::audit('site.hostname_remove', "{$site['domain']}: {$row['hostname']}");
        return $this->redirect("/sites/{$site['id']}/hostnames", "{$row['hostname']} removed: the site no longer answers for it.");
    }

    /** @param array<string, mixed> $site @return array<string, mixed> */
    private function row(array $site, Request $request): array
    {
        $row = $this->db()->first('SELECT * FROM site_hostnames WHERE id = ? AND site_id = ?', [(int) $request->param('hostname'), $site['id']]);
        if ($row === null) {
            throw new \ManageHost\Core\HttpException(404, 'No such domain on this site.');
        }
        return $row;
    }
}
