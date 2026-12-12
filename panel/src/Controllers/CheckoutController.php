<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Security\CheckoutMonitor;

/** Checkout monitoring: the pages that lead to payment, what's on them, and their Content-Security-Policy. */
final class CheckoutController extends Controller
{
    private function monitor(): CheckoutMonitor
    {
        return new CheckoutMonitor($this->db(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $pages = $this->db()->all('SELECT * FROM checkout_pages WHERE site_id = ? ORDER BY path', [$site['id']]);
        $checks = [];
        foreach ($pages as $p) {
            foreach (array_unique(array_filter([(int) $p['last_check_id'], (int) $p['baseline_id']])) as $cid) {
                $checks[$cid] = $this->db()->first('SELECT c.*, u.name AS approver FROM checkout_checks c LEFT JOIN users u ON u.id = c.approved_by WHERE c.id = ?', [$cid]);
            }
        }
        return $this->view('sites/checkout', [
            'title' => "{$site['domain']} · Checkout",
            'site' => $site,
            'pages' => $pages,
            'checks' => $checks,
            'history' => $this->db()->all('SELECT c.id, c.page_id, c.checked_at, c.result, c.trigger_type, c.approved_at FROM checkout_checks c JOIN checkout_pages p ON p.id = c.page_id WHERE p.site_id = ? ORDER BY c.id DESC LIMIT 30', [$site['id']]),
            'reports' => $this->db()->all('SELECT * FROM csp_reports WHERE site_id = ? ORDER BY id DESC LIMIT 100', [$site['id']]),
            'reportCount' => (int) $this->db()->scalar('SELECT COUNT(*) FROM csp_reports WHERE site_id = ? AND received_at >= UTC_TIMESTAMP() - INTERVAL 7 DAY', [$site['id']]),
            'checking' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'checkout.check' AND status IN ('queued','running') LIMIT 1", [$site['id']]),
            'pending' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'site.vhost' AND status IN ('queued','running') LIMIT 1", [$site['id']]),
            'policy' => $this->monitor()->compileCsp((int) $site['id']),
            'hours' => CheckoutMonitor::checkHours(),
        ]);
    }

    public function addPage(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            $page = $this->monitor()->addPage($site, $request->string('path'), $request->string('processor'), $request->string('extra_hosts'), Auth::id());
        } catch (ProvisioningException $e) {
            return $this->redirect("/sites/{$site['id']}/checkout", $e->getMessage(), 'error');
        }
        Auth::audit('site.checkout_page_add', "{$site['domain']}{$page['path']} ({$page['processor']})");
        return $this->redirect("/sites/{$site['id']}/checkout", "Monitoring {$page['path']}. The first check is running: approve it as the baseline once you've looked through it.");
    }

    public function check(Request $request): Response
    {
        [$site, $page] = $this->page($request);
        $queued = $this->monitor()->queueCheck((int) $page['id'], 'manual', Auth::id());
        return $this->redirect("/sites/{$site['id']}/checkout", $queued ? "Checking {$page['path']}…" : "{$page['path']} is already being checked.");
    }

    public function removePage(Request $request): Response
    {
        [$site, $page] = $this->page($request);
        $this->monitor()->removePage($page, Auth::id());
        Auth::audit('site.checkout_page_remove', "{$site['domain']}{$page['path']}");
        return $this->redirect("/sites/{$site['id']}/checkout", "{$page['path']} is no longer monitored.");
    }

    public function approve(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $checkId = (int) $request->param('check');
        $page = $this->db()->first('SELECT p.* FROM checkout_checks c JOIN checkout_pages p ON p.id = c.page_id WHERE c.id = ? AND p.site_id = ?', [$checkId, $site['id']]);
        if ($page === null) {
            throw new HttpException(404);
        }
        try {
            $this->monitor()->approve($checkId, (int) Auth::id());
        } catch (ProvisioningException $e) {
            return $this->redirect("/sites/{$site['id']}/checkout", $e->getMessage(), 'error');
        }
        Auth::audit('site.checkout_approve', "{$site['domain']}{$page['path']} check #{$checkId}");
        return $this->redirect("/sites/{$site['id']}/checkout", "Approved: the scripts on {$page['path']} in check #{$checkId} are now the authorised list.");
    }

    public function csp(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('checkout_csp_mode');
        try {
            $this->monitor()->setCspMode($site, $mode, Auth::id());
        } catch (ProvisioningException $e) {
            return $this->redirect("/sites/{$site['id']}/checkout#csp", $e->getMessage(), 'error');
        }
        Auth::audit('site.checkout_csp', "{$site['domain']} {$mode}");
        return $this->redirect("/sites/{$site['id']}/checkout#csp", match ($mode) {
            'enforce' => 'Policy enforced on the checkout pages: browsers refuse anything not on it. Applying on every server.',
            'report' => 'Policy sent in report-only mode: nothing is blocked, and browsers report what would be. Applying on every server.',
            default => 'Policy off for the checkout pages.',
        });
    }

    /** @return array{0: array<string, mixed>, 1: array<string, mixed>} */
    private function page(Request $request): array
    {
        $site = Access::site((int) $request->param('id'));
        $page = $this->db()->first('SELECT * FROM checkout_pages WHERE id = ? AND site_id = ?', [(int) $request->param('page'), $site['id']]);
        if ($page === null) {
            throw new HttpException(404);
        }
        return [$site, $page];
    }
}
