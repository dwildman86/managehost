<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Alerts\Alerts;
use ManageHost\Core\Auth;
use ManageHost\Core\Config;
use ManageHost\Core\Request;
use ManageHost\Core\Response;

/** What the platform has alerted about, who gets the emails, and a test. */
final class AlertController extends Controller
{
    public function index(Request $request): Response
    {
        return $this->view('alerts', [
            'title' => 'Alerts',
            'open' => $this->db()->all("SELECT * FROM alerts WHERE status = 'open' ORDER BY FIELD(severity, 'critical', 'warning', 'info'), opened_at DESC"),
            'recent' => $this->db()->all("SELECT * FROM alerts WHERE status = 'resolved' AND COALESCE(resolved_at, opened_at) > UTC_TIMESTAMP() - INTERVAL 7 DAY ORDER BY COALESCE(resolved_at, opened_at) DESC LIMIT 100"),
            'deliveries' => $this->db()->all('SELECT * FROM alert_deliveries ORDER BY id DESC LIMIT 15'),
            'recipients' => (new Alerts($this->db()))->recipients(),
            'admins' => $this->db()->all("SELECT name, email, alert_emails FROM users WHERE role = 'admin' AND is_active = 1 ORDER BY name"),
            'from' => (string) Config::get('alerts.from', ''),
            'enabled' => (bool) Config::get('alerts.enabled', true),
            'deadman' => \ManageHost\Alerts\Deadman::state($this->db()),
            'pushLast' => $this->db()->first("SELECT * FROM alert_deliveries WHERE channel = 'push' ORDER BY id DESC LIMIT 1"),
            'webpushLast' => $this->db()->first("SELECT * FROM alert_deliveries WHERE channel = 'webpush' ORDER BY id DESC LIMIT 1"),
            'webpushDevices' => (int) $this->db()->scalar("SELECT COUNT(*) FROM push_subscriptions s JOIN users u ON u.id = s.user_id WHERE u.role = 'admin' AND u.is_active = 1"),
            'testPending' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE type = 'alerts.test' AND status IN ('queued','running') LIMIT 1"),
        ]);
    }

    /** The control worker holds the GhostParse key, so the test runs there. */
    public function test(Request $request): Response
    {
        $id = $this->jobs()->dispatch('alerts.test', [], Auth::id());
        Auth::audit('alerts.test');
        return $this->redirect("/jobs/{$id}", 'Sending a test alert to every recipient.');
    }
}
