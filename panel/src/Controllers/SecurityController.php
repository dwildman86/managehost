<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Security\Checkup;
use ManageHost\Security\CisScan;
use ManageHost\Security\EdgeAnalytics;
use ManageHost\Security\VulnScan;

final class SecurityController extends Controller
{
    public function checkup(Request $request): Response
    {
        $db = $this->db();
        return $this->view('security', ['title' => 'Security checkup'] + (new Checkup($db))->run() + [
            'scans' => $db->all('SELECT * FROM vuln_scans ORDER BY id DESC LIMIT 8'),
            'cis' => self::cisLatest($db),
        ]);
    }

    /** Every zone's edge security, next to what reached the servers. */
    public function edge(Request $request): Response
    {
        $edge = new EdgeAnalytics($this->db());
        $range = array_key_exists($request->string('range'), EdgeAnalytics::RANGES) ? $request->string('range') : '24h';
        return $this->view('security-edge', ['title' => 'Edge security', 'o' => $edge->overview(null, $range), 'p' => $edge->platform($range), 'problem' => $edge->problem()]);
    }

    /** The live threat map. The page asks mapFeed() every 10 seconds. */
    public function map(Request $request): Response
    {
        return $this->view('security-map', [
            'title' => 'Live threat map',
            'scripts' => ['/assets/threat-map.js'],
            'geo' => \ManageHost\Security\GeoIp::status(),
            'edgeProblem' => (new EdgeAnalytics($this->db()))->problem(),
        ]);
    }

    public function mapFeed(Request $request): Response
    {
        $now = time();
        $since = (int) $request->string('since');
        return Response::json((new \ManageHost\Security\ThreatMap($this->db()))->feed($since > 0 ? $since : $now - 300, (int) $request->string('edge'), $now));
    }

    public function mapCountry(Request $request): Response
    {
        $cc = strtoupper((string) $request->param('cc'));
        if (!preg_match('/^[A-Z]{2}$/', $cc)) {
            throw new HttpException(404, 'No such country.');
        }
        return Response::json((new \ManageHost\Security\ThreatMap($this->db()))->country($cc));
    }

    /** The daily log review: the newest (or the one asked for) and the last 30 days. */
    public function logs(Request $request): Response
    {
        $db = $this->db();
        $id = (int) $request->param('id');
        $review = $id > 0 ? $db->first('SELECT r.*, u.name AS reviewer FROM log_reviews r LEFT JOIN users u ON u.id = r.reviewed_by WHERE r.id = ?', [$id])
            : $db->first('SELECT r.*, u.name AS reviewer FROM log_reviews r LEFT JOIN users u ON u.id = r.reviewed_by ORDER BY r.day DESC LIMIT 1');
        if ($id > 0 && $review === null) {
            throw new HttpException(404, 'No such log review.');
        }
        return $this->view('security-logs', [
            'title' => 'Log review',
            'review' => $review,
            'history' => $db->all('SELECT id, day, verdict, attention, line_count, reviewed_at FROM log_reviews ORDER BY day DESC LIMIT 30'),
            'enabled' => \ManageHost\Security\LogReview::enabled(),
            'started' => \ManageHost\Security\LogReview::cursor($db) > 0,
        ]);
    }

    public function logReviewed(Request $request): Response
    {
        $id = (int) $request->param('id');
        (new \ManageHost\Security\LogReview($this->db()))->acknowledge($id, (int) Auth::id(), $request->string('note'));
        Auth::audit('log_review.reviewed', "Log review #{$id} marked reviewed");
        return $this->redirect("/security/logs/{$id}", 'Marked as reviewed.');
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

    /** The newest CIS scan and each server's latest result. @return array{scans: list<array>, hosts: list<array>} */
    private static function cisLatest(\ManageHost\Core\Database $db): array
    {
        try {
            $scans = $db->all('SELECT * FROM cis_scans ORDER BY id DESC LIMIT 6');
            $hosts = $db->all(
                "SELECT h.*, s.name FROM cis_scan_hosts h JOIN servers s ON s.id = h.server_id
                  WHERE h.scan_id = (SELECT MAX(x.scan_id) FROM cis_scan_hosts x WHERE x.server_id = h.server_id AND x.status <> 'queued')
                  ORDER BY s.name",
            );
        } catch (\PDOException) {
            return ['scans' => [], 'hosts' => []]; // not migrated yet
        }
        return ['scans' => $scans, 'hosts' => $hosts];
    }

    public function cisScan(Request $request): Response
    {
        try {
            $id = CisScan::start($this->db(), $this->jobs(), 'manual', (int) $this->user()['id']);
        } catch (ProvisioningException $e) {
            return $this->redirect('/security#cis', $e->getMessage(), 'error');
        }
        Auth::audit('cisscan.start', "CIS scan #{$id}");
        return $this->redirect("/security/cis/{$id}", 'CIS scan started. Each server checks itself at idle priority and changes nothing: allow a few minutes.');
    }

    public function showCis(Request $request): Response
    {
        $db = $this->db();
        $scan = $db->first('SELECT c.*, u.name AS started_by FROM cis_scans c LEFT JOIN users u ON u.id = c.created_by WHERE c.id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        return $this->view('security-cis', [
            'title' => "CIS benchmark scan #{$scan['id']}",
            'scan' => $scan,
            'hosts' => $db->all('SELECT h.*, s.name FROM cis_scan_hosts h JOIN servers s ON s.id = h.server_id WHERE h.scan_id = ? ORDER BY s.name', [$scan['id']]),
            'rules' => CisScan::workingList($db, (int) $scan['id']),
        ]);
    }

    /** The working list as a spreadsheet: one row per failing rule. */
    public function cisCsv(Request $request): Response
    {
        $db = $this->db();
        $id = (int) $request->param('id');
        $db->scalar('SELECT id FROM cis_scans WHERE id = ?', [$id]) ?? throw new HttpException(404);
        $out = fopen('php://temp', 'w+');
        fputcsv($out, ['CIS section', 'Rule', 'Title', 'Severity', 'Result', 'Servers', 'Server count', 'Phase', 'Expected exception', 'Check or decide first', 'Fix', 'Risk to customers'], ',', '"', '');
        foreach (CisScan::workingList($db, $id) as $r) {
            fputcsv($out, [$r['cis_ref'] ?? '', $r['rule'], $r['title'], $r['severity'], $r['result'], implode(', ', $r['servers']), count($r['servers']),
                CisScan::PHASES[$r['phase']], $r['exception'] ?? '', $r['decision'] ?? '', '', ''], ',', '"', '');
        }
        rewind($out);
        $csv = (string) stream_get_contents($out);
        Auth::audit('cisscan.export', "CIS scan #{$id} working list");
        return new Response($csv, 200, [
            'Content-Type' => 'text/csv; charset=utf-8',
            'Content-Disposition' => "attachment; filename=\"cis-scan-{$id}.csv\"",
            'Cache-Control' => 'no-store',
        ]);
    }
}
