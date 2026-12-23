<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Reports\Dashboard;
use ManageHost\Core\Request;
use ManageHost\Core\Response;

final class DashboardController extends Controller
{
    public function index(Request $request): Response
    {
        $db = $this->db();
        [$siteScope, $p] = Access::scope('user_id');
        [$jobScope, $jp] = Access::scope('created_by');

        $stats = [
            'sites' => (int) $db->scalar("SELECT COUNT(*) FROM sites WHERE {$siteScope}", $p),
            'sites_active' => (int) $db->scalar("SELECT COUNT(*) FROM sites WHERE status = 'active' AND {$siteScope}", $p),
            'databases' => (int) $db->scalar("SELECT COUNT(*) FROM `databases` WHERE {$siteScope}", $p),
            'zones' => (int) $db->scalar("SELECT COUNT(*) FROM zones WHERE {$siteScope}", $p),
            'customers' => (int) $db->scalar("SELECT COUNT(*) FROM users WHERE role = 'customer' AND is_active = 1"),
            'jobs_pending' => (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running') AND type NOT IN ('site.log_tail', 'autoscale.evaluate') AND {$jobScope}", $jp),
            'jobs_failed' => (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE status = 'failed' AND type NOT IN ('site.log_tail', 'autoscale.evaluate') AND finished_at > UTC_TIMESTAMP() - INTERVAL 1 DAY AND {$jobScope}", $jp),
        ];

        $admin = Auth::isAdmin();
        $now = time();
        $siteIds = $admin ? null : array_map('intval', array_column($db->all("SELECT id FROM sites WHERE {$siteScope}", $p), 'id'));
        $zoneIds = $admin ? null : array_map('intval', array_column($db->all("SELECT id FROM zones WHERE {$siteScope}", $p), 'id'));
        $data = new Dashboard($db, $siteIds, $zoneIds, $now);

        // A customer's activity: what they started, and anything done to their sites.
        $feedScope = $admin ? ['1 = 1', []]
            : ($siteIds ? ['(j.created_by = ? OR j.site_id IN (' . implode(',', array_fill(0, count($siteIds), '?')) . '))', [Auth::accountId(), ...$siteIds]] : ['j.created_by = ?', [Auth::accountId()]]);

        $sites = $data->siteRows($db->all("SELECT * FROM sites WHERE status <> 'deleting' AND {$siteScope} ORDER BY id DESC LIMIT 8", $p));
        $backups = $data->backups();
        try {
            $tz = new \DateTimeZone((string) config('app.timezone', 'UTC'));
        } catch (\Exception) {
            $tz = new \DateTimeZone('UTC');
        }
        $hour = (int) (new \DateTimeImmutable('@' . $now))->setTimezone($tz)->format('G');

        return $this->view('dashboard', [
            'title' => 'Dashboard',
            'stats' => $stats,
            'admin' => $admin,
            'greeting' => Dashboard::greeting($hour),
            'attacks' => $data->attacks(),
            'served' => $data->served(),
            'backups' => $backups,
            'sites' => $sites,
            'attention' => $data->attention($admin, $sites, $backups, $stats['jobs_failed']),
            'feed' => $data->feed($admin, $feedScope),
            'customers' => $admin ? $this->customerCounts() : null,
            'servers' => $admin ? (int) $db->scalar("SELECT COUNT(*) FROM servers WHERE status = 'active'") : null,
            'server' => $this->serverStats(),
        ]);
    }

    /** @return array{active: int, paying: int, trialing: int, past_due: int} */
    private function customerCounts(): array
    {
        $r = $this->db()->all(
            "SELECT COUNT(*) AS active,
                    COALESCE(SUM(CASE WHEN billing_status = 'active' THEN 1 ELSE 0 END), 0) AS paying,
                    COALESCE(SUM(CASE WHEN billing_status = 'trialing' THEN 1 ELSE 0 END), 0) AS trialing,
                    COALESCE(SUM(CASE WHEN billing_status IN ('past_due','unpaid') THEN 1 ELSE 0 END), 0) AS past_due
               FROM users WHERE role = 'customer' AND is_active = 1",
        )[0] ?? [];
        return array_map('intval', $r + ['active' => 0, 'paying' => 0, 'trialing' => 0, 'past_due' => 0]);
    }

    /** @return array<string, mixed> */
    private function serverStats(): array
    {
        $load = function_exists('sys_getloadavg') ? (sys_getloadavg() ?: [0, 0, 0]) : [0, 0, 0];
        $mem = ['total' => 0, 'available' => 0];
        if (is_readable('/proc/meminfo')) {
            foreach (file('/proc/meminfo') ?: [] as $line) {
                if (preg_match('/^(MemTotal|MemAvailable):\s+(\d+)/', $line, $m)) {
                    $mem[$m[1] === 'MemTotal' ? 'total' : 'available'] = (int) $m[2] * 1024;
                }
            }
        }
        $diskPath = '/';
        return [
            'load' => $load,
            'cpus' => (int) (is_readable('/proc/cpuinfo') ? substr_count((string) file_get_contents('/proc/cpuinfo'), 'processor') : 1) ?: 1,
            'mem_total' => $mem['total'],
            'mem_used' => max(0, $mem['total'] - $mem['available']),
            'disk_total' => (int) @disk_total_space($diskPath),
            'disk_used' => (int) @disk_total_space($diskPath) - (int) @disk_free_space($diskPath),
        ];
    }
}
