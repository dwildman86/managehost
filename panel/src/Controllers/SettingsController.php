<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Validator;

final class SettingsController extends Controller
{
    public function show(Request $request): Response
    {
        $token = (string) config('cloudflare.api_token', '');
        return $this->view('settings', [
            'title' => 'Server settings',
            'update' => update_status(),
            'updates' => $this->db()->all("SELECT * FROM audit_log WHERE action LIKE 'panel.update%' ORDER BY id DESC LIMIT 10"),
            'settings' => [
                'ManageHost version' => MH_VERSION,
                'Panel domain' => config('app.panel_domain', '—'),
                'Server IPv4' => config('server.ipv4', '—'),
                'Server IPv6' => config('server.ipv6') ?: 'not configured',
                'PHP versions' => implode(', ', Validator::phpVersions()),
                'Database engine' => $this->dbVersion(),
                'Sites root' => config('paths.sites_root', '/home/sites'),
                'Cloudflare account' => config('cloudflare.account_id', '—'),
                'Cloudflare API token' => $token !== '' ? substr($token, 0, 4) . str_repeat('•', 12) : 'not set',
                'Authenticated Origin Pulls' => config('cloudflare.authenticated_origin_pulls', true) ? 'on' : 'off',
                'Worker heartbeat' => $this->workerStatus(),
            ],
        ]);
    }

    public function verify(Request $request): Response
    {
        try {
            $result = Client::fromConfig()->verifyToken();
            return $this->redirect('/settings', 'Cloudflare API token is ' . ($result['status'] ?? 'valid') . '.');
        } catch (\Throwable $e) {
            return $this->redirect('/settings', $e->getMessage(), 'error');
        }
    }

    public function audit(Request $request): Response
    {
        return $this->view('audit', [
            'title' => 'Audit log',
            'entries' => $this->db()->all('SELECT a.*, u.email FROM audit_log a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 200'),
        ]);
    }

    private function dbVersion(): string
    {
        $version = (string) $this->db()->scalar('SELECT VERSION()');
        $comment = (string) $this->db()->scalar('SELECT @@version_comment');
        return trim("{$version} · {$comment}");
    }

    private function workerStatus(): string
    {
        $stuck = (int) $this->db()->scalar("SELECT COUNT(*) FROM jobs WHERE status = 'queued' AND created_at < UTC_TIMESTAMP() - INTERVAL 2 MINUTE");
        $last = $this->db()->scalar("SELECT MAX(started_at) FROM jobs");
        return $stuck > 0 ? "{$stuck} job(s) waiting over 2 minutes — is managehost-worker running?" : 'ok · last job ' . time_ago($last);
    }
}
