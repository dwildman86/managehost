<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Security\Checkup;
use ManageHost\Security\EdgeAnalytics;
use ManageHost\Security\VulnScan;

final class SecurityController extends Controller
{
    public function checkup(Request $request): Response
    {
        $db = $this->db();
        return $this->view('security', ['title' => 'Security checkup'] + (new Checkup($db))->run() + [
            'scans' => $db->all('SELECT * FROM vuln_scans ORDER BY id DESC LIMIT 8'),
        ]);
    }

    /** Every zone's edge security, next to what reached the servers. */
    public function edge(Request $request): Response
    {
        $edge = new EdgeAnalytics($this->db());
        $range = array_key_exists($request->string('range'), EdgeAnalytics::RANGES) ? $request->string('range') : '24h';
        return $this->view('security-edge', ['title' => 'Edge security', 'o' => $edge->overview(null, $range), 'p' => $edge->platform($range), 'problem' => $edge->problem()]);
    }

    public function events(Request $request): Response
    {
        return $this->view('security-events', ['title' => 'Security events', 'events' => (new \ManageHost\Security\SecurityEvents($this->db()))->recent(30)]);
    }

    public function scan(Request $request): Response
    {
        try {
            $id = VulnScan::start($this->db(), $this->jobs(), 'manual', (int) $this->user()['id']);
        } catch (ProvisioningException $e) {
            return $this->redirect('/security#scans', $e->getMessage(), 'error');
        }
        Auth::audit('vulnscan.start', "scan #{$id}");
        return $this->redirect("/security/scans/{$id}", 'Scan started. Each server checks its packages and sites, then the control server scans the network: allow up to an hour.');
    }

    public function showScan(Request $request): Response
    {
        $db = $this->db();
        $scan = $db->first('SELECT v.*, u.name AS started_by FROM vuln_scans v LEFT JOIN users u ON u.id = v.created_by WHERE v.id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        $findings = $db->all(
            "SELECT f.*, s.name AS server_name, x.domain FROM vuln_findings f JOIN servers s ON s.id = f.server_id LEFT JOIN sites x ON x.id = f.site_id
              WHERE f.scan_id = ? ORDER BY FIELD(f.severity, 'critical','high','medium','low'), f.cvss DESC, s.name, f.ref",
            [$scan['id']],
        );
        $hosts = $db->all('SELECT h.*, s.name FROM vuln_scan_hosts h JOIN servers s ON s.id = h.server_id WHERE h.scan_id = ? ORDER BY s.name', [$scan['id']]);
        // What the previous finished scan had that this one no longer does: fixed.
        $previous = $db->scalar("SELECT MAX(id) FROM vuln_scans WHERE id < ? AND status = 'done'", [$scan['id']]);
        $fixed = 0;
        if ($previous !== null && $scan['status'] === 'done') {
            $fixed = (int) $db->scalar(
                'SELECT COUNT(*) FROM vuln_findings p WHERE p.scan_id = ? AND NOT EXISTS (SELECT 1 FROM vuln_findings c WHERE c.scan_id = ? AND c.server_id = p.server_id AND c.ref = p.ref AND c.kind = p.kind AND c.site_id <=> p.site_id)',
                [$previous, $scan['id']],
            );
        }
        return $this->view('security-scan', ['title' => "Vulnerability scan #{$scan['id']}", 'scan' => $scan, 'findings' => $findings, 'hosts' => $hosts, 'fixed' => $fixed, 'previous' => $previous]);
    }
}
