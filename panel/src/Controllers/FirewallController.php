<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Security\Firewall;
use ManageHost\Security\SecurityManager;

final class FirewallController extends Controller
{
    private function firewall(): Firewall
    {
        return new Firewall($this->db(), Client::fromConfig());
    }

    public function index(Request $request): Response
    {
        return $this->view('firewall', [
            'title' => 'Firewall',
            'bans' => $this->db()->all('SELECT b.*, u.email FROM blocked_ips b LEFT JOIN users u ON u.id = b.created_by ORDER BY b.id DESC LIMIT 500'),
            'counts' => $this->db()->first("SELECT COUNT(*) AS total, SUM(source <> 'manual') AS f2b, SUM(source = 'manual') AS manual, SUM(created_at > UTC_TIMESTAMP() - INTERVAL 1 DAY) AS today FROM blocked_ips"),
            'zones' => $this->db()->all('SELECT id, name, security_synced_at, security_message FROM zones ORDER BY name'),
            'probePaths' => SecurityManager::PROBE_PATHS,
            'loginPaths' => SecurityManager::LOGIN_PATHS,
        ] + (filter_var($request->string('ip'), FILTER_VALIDATE_IP) !== false ? ['old' => ['ip' => $request->string('ip')]] : []));
    }

    public function ban(Request $request): Response
    {
        $ttl = match ($request->string('duration')) {
            '1h' => 3600, '1d' => 86400, '7d' => 604800, '30d' => 2592000, default => null,
        };
        $reason = mb_substr($request->string('reason') ?: 'manual ban', 0, 200);
        $cidr = $this->firewall()->ban($request->string('ip'), $reason, 'manual', $ttl, Auth::id());
        Auth::audit('firewall.ban', "{$cidr} ({$reason})");
        return $this->redirect('/firewall', "{$cidr} is now blocked at Cloudflare on every site.");
    }

    public function unban(Request $request): Response
    {
        $ip = $request->string('ip');
        $this->firewall()->unban($ip);
        Auth::audit('firewall.unban', $ip);
        return $this->redirect('/firewall', "{$ip} unblocked.");
    }

    public function reconcile(Request $request): Response
    {
        $r = $this->firewall()->reconcile();
        return $this->redirect('/firewall', "Cloudflare list synced: {$r['added']} added, {$r['removed']} removed.");
    }

    public function syncZones(Request $request): Response
    {
        $manager = new SecurityManager($this->db(), Client::fromConfig());
        $problems = [];
        foreach ($this->db()->all('SELECT * FROM zones') as $zone) {
            foreach ($manager->sync($zone) as $w) {
                $problems[] = "{$zone['name']}: {$w}";
            }
        }
        Auth::audit('firewall.sync_zones');
        return $problems
            ? $this->redirect('/firewall', 'Applied with warnings: ' . implode(' | ', array_slice($problems, 0, 5)), 'warning')
            : $this->redirect('/firewall', 'Security rules re-applied to every zone.');
    }
}
