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
use ManageHost\Services\ExtraDomains;

/**
 * A site's Domains tab (administrators): its extra domains, which redirect to the site or show it too
 * (ExtraDomains). On a Desk cloud site, organisations' own domains, through Cloudflare for SaaS.
 */
final class HostnameController extends Controller
{
    private function service(): CustomHostnames
    {
        return new CustomHostnames($this->db(), Client::fromConfig(), $this->jobs());
    }

    private function extra(): ExtraDomains
    {
        return new ExtraDomains($this->db(), Client::fromConfig(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        if (CustomHostnames::supported($site)) {
            return $this->view('sites/hostnames', [
                'title' => "{$site['domain']} · Domains",
                'site' => $site,
                'supported' => true,
                'hostnames' => $this->db()->scalar('SELECT 1 FROM site_hostnames WHERE site_id = ? LIMIT 1', [$site['id']]) ? $this->service()->forSite((int) $site['id']) : [],
                'fallback' => AppPresets::saasFallback($site),
                'billingHost' => AppPresets::billingHost($site),
            ]);
        }
        $extra = $this->extra();
        return $this->view('sites/domains', [
            'title' => "{$site['domain']} · Domains",
            'site' => $site,
            'route' => $extra->route($site),
            'domains' => $extra->forSite((int) $site['id']),
            'fallback' => CustomHostnames::fallback($site),
        ]);
    }

    public function add(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        if (CustomHostnames::supported($site)) {
            $row = $this->service()->add($site, $request->string('hostname'), $request->string('note'), (int) Auth::id());
            Auth::audit('site.hostname_add', "{$site['domain']}: {$row['hostname']}");
            return $this->redirect("/sites/{$site['id']}/hostnames", "{$row['hostname']} added: the customer adds the records shown, then it goes live by itself.");
        }
        $mode = $request->string('mode', 'redirect');
        $rows = $this->extra()->add($site, $request->string('hostname'), $mode, $request->bool('www'), (int) Auth::id());
        $names = implode(' and ', array_column($rows, 'hostname'));
        Auth::audit('site.domain_add', "{$site['domain']}: {$names} ({$mode})");
        $live = array_filter($rows, static fn ($r) => $r['active_at'] !== null);
        return $this->redirect("/sites/{$site['id']}/hostnames", $live !== [] && count($live) === count($rows)
            ? "{$names} added and live: the site's servers answer for it within a minute."
            : "{$names} added. Once the DNS records shown are in place it goes live by itself (checked every couple of minutes).");
    }

    public function check(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $row = $this->row($site, $request);
        $status = CustomHostnames::supported($site) ? $this->service()->check($row) : $this->extra()->check($row);
        return $this->redirect("/sites/{$site['id']}/hostnames", "{$row['hostname']}: " . match ($status) {
            'active' => 'live',
            'pending' => 'waiting for its DNS records',
            'moved' => 'still live, but its DNS has changed: see below',
            default => $status,
        } . '.');
    }

    public function remove(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $row = $this->row($site, $request);
        if (CustomHostnames::supported($site)) {
            $this->service()->remove($row);
        } else {
            $this->extra()->remove($row);
        }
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
