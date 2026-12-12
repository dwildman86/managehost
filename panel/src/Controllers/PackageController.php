<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Security\PackageAudit;

/** Known vulnerabilities in a site's packages: for administrators and the site's owner alike. */
final class PackageController extends Controller
{
    public function index(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            $findings = PackageAudit::site($this->db(), (int) $site['id']);
            $summary = PackageAudit::summary($this->db(), (int) $site['id']);
            $fixed = $this->db()->all('SELECT * FROM site_vulns_fixed WHERE site_id = ? AND fixed_at >= ? ORDER BY fixed_at DESC LIMIT 50', [$site['id'], gmdate('Y-m-d H:i:s', time() - 90 * 86400)]);
        } catch (\PDOException) {
            [$findings, $summary, $fixed] = [[], ['packages' => 0, 'by_ecosystem' => [], 'checked_at' => null], []];
        }
        return $this->view('sites/packages', [
            'title' => "{$site['domain']} · Packages",
            'site' => $site,
            'findings' => $findings,
            'summary' => $summary,
            'fixed' => $fixed,
            'wordfence' => trim((string) \ManageHost\Core\Config::get('audit.wordfence_key', '')) !== '',
        ]);
    }
}
