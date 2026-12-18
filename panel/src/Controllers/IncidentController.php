<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\ValidationException;
use ManageHost\Security\Evidence;
use ManageHost\Security\Firewall;
use ManageHost\Security\Incidents;

/** Incident response for one site (administrators): the runbook's steps as buttons. */
final class IncidentController extends Controller
{
    private function incidents(): Incidents
    {
        return new Incidents($this->db(), $this->jobs());
    }

    /** @return array{0: array<string, mixed>, 1: array<string, mixed>} the site and its open incident */
    private function open(Request $request): array
    {
        $site = Access::site((int) $request->param('id'));
        $incident = $this->incidents()->current($site);
        if ($incident === null) {
            throw new ValidationException(['incident' => 'Open an incident for this site first.']);
        }
        return [$site, $incident];
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $db = $this->db();
        $incident = $this->incidents()->current($site)
            ?? ($request->int('incident') > 0 ? $db->first('SELECT * FROM incidents WHERE id = ? AND site_id = ?', [$request->int('incident'), $site['id']]) : null);
        $parts = $incident ? $db->all('SELECT p.*, s.name AS server_name FROM incident_parts p LEFT JOIN servers s ON s.id = p.server_id WHERE p.incident_id = ? ORDER BY p.server_id', [$incident['id']]) : [];
        foreach ($parts as &$p) {
            $p['summary'] = (array) json_decode((string) $p['summary'], true);
        }
        unset($p);
        $firstAlert = $site['compromised_at'] ?? $site['frozen_at'] ?? null;
        $secrets = Session::get('_incident_secrets') ?? [];
        Session::forget('_incident_secrets');
        return $this->view('sites/incident', [
            'title' => "{$site['domain']} · Incident response",
            'site' => $site,
            'incident' => $incident,
            'past' => $db->all("SELECT * FROM incidents WHERE site_id = ? AND status = 'closed' ORDER BY id DESC LIMIT 10", [$site['id']]),
            'log' => $incident ? $db->all('SELECT l.*, u.name AS user_name FROM incident_log l LEFT JOIN users u ON u.id = l.user_id WHERE l.incident_id = ? ORDER BY l.id', [$incident['id']]) : [],
            'parts' => $parts,
            'servers' => $db->all("SELECT s.id, s.name, s.isolated_at FROM site_placements p JOIN servers s ON s.id = p.server_id WHERE p.site_id = ? ORDER BY s.id", [$site['id']]),
            'events' => $db->all('SELECT * FROM security_events WHERE site_id = ? ORDER BY id DESC LIMIT 20', [$site['id']]),
            'databases' => $db->all("SELECT id, name FROM `databases` WHERE site_id = ? AND status = 'active' ORDER BY id", [$site['id']]),
            'wordpress' => \ManageHost\Provisioning\AppPresets::isWordPress($site),
            'wpManaged' => \ManageHost\Provisioning\AppPresets::isWordPress($site) && \ManageHost\Services\WordPressService::managesCode($site),
            'defaultAlert' => $firstAlert ? substr((string) $firstAlert, 0, 16) : gmdate('Y-m-d H:i'),
            'report' => $incident ? $this->incidents()->report($incident, $site, (string) (Auth::user()['name'] ?? '')) : '',
            'secrets' => $secrets,
            'collecting' => $incident !== null && $incident['evidence_status'] === 'collecting',
        ]);
    }

    public function start(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $incident = $this->incidents()->open($site, $request->string('first_alert_at'), Auth::id());
        Auth::audit('incident.open', "{$site['domain']} {$incident['name']}");
        if ($request->bool('collect')) {
            $this->incidents()->collectEvidence($incident, Auth::id());
            return $this->redirect("/sites/{$site['id']}/incident", "{$incident['name']} opened. Collecting the evidence now, on every server holding the site.");
        }
        return $this->redirect("/sites/{$site['id']}/incident", "{$incident['name']} opened.");
    }

    public function evidence(Request $request): Response
    {
        [$site, $incident] = $this->open($request);
        $this->incidents()->collectEvidence($incident, Auth::id());
        Auth::audit('incident.evidence', "{$site['domain']} {$incident['name']}");
        return $this->redirect("/sites/{$site['id']}/incident#evidence", 'Collecting the evidence, on every server holding the site.');
    }

    public function download(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $incident = $this->db()->first("SELECT * FROM incidents WHERE id = ? AND site_id = ? AND evidence_status = 'ready'", [(int) $request->param('incident'), $site['id']]) ?? throw new HttpException(404);
        $path = Evidence::downloadPath((int) $incident['id']);
        if (!is_file($path)) {
            throw new HttpException(410, 'The archive is no longer here: it is kept on the control server at ' . $incident['evidence_path'] . '.');
        }
        Auth::audit('incident.evidence_download', "{$site['domain']} {$incident['name']}");
        $this->incidents()->log((int) $incident['id'], Auth::id(), 'evidence', 'Evidence archive downloaded by ' . (Auth::user()['name'] ?? 'an administrator') . '.');
        set_time_limit(0);
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        header('Content-Type: application/gzip');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', (string) $incident['name']) . '.tar.gz"');
        header('Content-Length: ' . filesize($path));
        header('Cache-Control: no-store');
        header('X-Accel-Buffering: no');
        $fh = fopen($path, 'rb');
        while ($fh && !feof($fh) && !connection_aborted()) {
            echo fread($fh, 1024 * 1024);
            flush();
        }
        if ($fh) {
            fclose($fh);
        }
        exit;
    }

    public function note(Request $request): Response
    {
        [$site, $incident] = $this->open($request);
        $text = trim($request->string('text'));
        if ($text === '') {
            throw new ValidationException(['text' => 'Write what you saw, did or decided.']);
        }
        $this->incidents()->log((int) $incident['id'], Auth::id(), 'note', mb_substr($text, 0, 5000));
        return $this->redirect("/sites/{$site['id']}/incident#log");
    }

    /** Step 2: ban an address the events name, at the edge, for 30 days. */
    public function ban(Request $request): Response
    {
        [$site, $incident] = $this->open($request);
        $ip = $request->string('ip');
        $cidr = (new Firewall($this->db(), Client::fromConfig()))->ban($ip, "incident {$incident['name']}", 'manual', 30 * 86400, Auth::id());
        Auth::audit('firewall.ban', "{$cidr} (incident {$incident['name']})");
        $this->incidents()->log((int) $incident['id'], Auth::id(), 'contain', "Banned {$cidr} at the edge, on every site, for 30 days.");
        return $this->redirect("/sites/{$site['id']}/incident#contain", "{$cidr} banned at the edge for 30 days.");
    }

    /** Step 5 for WordPress: clean copies of core, every plugin and every theme. */
    public function wordpress(Request $request): Response
    {
        [$site] = $this->open($request);
        $this->incidents()->reinstallWordPress($site, (int) Auth::id());
        Auth::audit('incident.wordpress_reinstall', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/incident#rebuild", 'Reinstalling WordPress, every plugin and every theme from WordPress.org. The WordPress tab shows anything that isn\'t on WordPress.org.');
    }

    /** Step 6: rotate every secret chosen. */
    public function rotate(Request $request): Response
    {
        [$site] = $this->open($request);
        $what = array_map('strval', array_filter((array) $request->input('rotate', []), 'is_scalar'));
        [$done, $secrets] = $this->incidents()->rotate($site, $what, (int) Auth::id());
        Auth::audit('incident.rotate', "{$site['domain']}: " . implode(', ', $what));
        if ($secrets !== []) {
            Session::put('_incident_secrets', $secrets);
        }
        return $this->redirect("/sites/{$site['id']}/incident#rotate", 'Done: ' . implode('; ', $done) . '.');
    }

    public function close(Request $request): Response
    {
        [$site, $incident] = $this->open($request);
        $this->incidents()->close($incident, Auth::id());
        Auth::audit('incident.close', "{$site['domain']} {$incident['name']}");
        return $this->redirect("/sites/{$site['id']}/incident?incident={$incident['id']}", "{$incident['name']} closed.");
    }
}
