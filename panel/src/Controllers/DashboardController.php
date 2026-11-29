<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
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
            'jobs_failed' => (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE status = 'failed' AND finished_at > UTC_TIMESTAMP() - INTERVAL 1 DAY AND {$jobScope}", $jp),
        ];

        return $this->view('dashboard', [
            'title' => 'Dashboard',
            'stats' => $stats,
            'sites' => $db->all("SELECT * FROM sites WHERE {$siteScope} ORDER BY id DESC LIMIT 6", $p),
            'jobs' => $db->all("SELECT * FROM jobs WHERE type NOT IN ('site.log_tail', 'autoscale.evaluate') AND {$jobScope} ORDER BY id DESC LIMIT 8", $jp),
            'server' => $this->serverStats(),
        ]);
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
