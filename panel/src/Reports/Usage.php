<?php
declare(strict_types=1);

namespace ManageHost\Reports;

use ManageHost\Core\Database;
use ManageHost\Provisioning\SiteLimits;

/**
 * Each site's use against its share (the Usage page): disk (SiteUsage, hourly), its databases'
 * size (Capacity::databaseSizes, hourly) and this month's traffic (site_daily, plus today so far).
 */
final class Usage
{
    public function __construct(private readonly Database $db)
    {
    }

    /**
     * @param int|null $accountId one customer's sites; null for every site (admins)
     * @return list<array<string, mixed>>
     */
    public function sites(?int $accountId, ?int $now = null): array
    {
        $now ??= time();
        $month = gmdate('Y-m-01', $now);
        $today = gmdate('Y-m-d', $now);
        $where = $accountId === null ? '' : ' AND s.user_id = ' . (int) $accountId;
        $rows = $this->db->all(
            "SELECT s.*, COALESCE(NULLIF(u.company, ''), u.name) AS customer,
                    (SELECT COALESCE(SUM(d.size_mb), 0) FROM `databases` d WHERE d.site_id = s.id AND d.status = 'active') AS db_mb,
                    (SELECT COUNT(*) FROM `databases` d WHERE d.site_id = s.id AND d.status = 'active') AS db_count,
                    (SELECT COALESCE(SUM(x.requests), 0) FROM site_daily x WHERE x.site_id = s.id AND x.day >= ? AND x.day < ?) AS month_requests,
                    (SELECT COALESCE(SUM(x.bytes_out), 0) FROM site_daily x WHERE x.site_id = s.id AND x.day >= ? AND x.day < ?) AS month_bytes,
                    (SELECT COALESCE(SUM(m.requests), 0) FROM site_metrics m WHERE m.site_id = s.id AND m.minute >= ?) AS today_requests,
                    (SELECT COALESCE(SUM(m.bytes_out), 0) FROM site_metrics m WHERE m.site_id = s.id AND m.minute >= ?) AS today_bytes
               FROM sites s JOIN users u ON u.id = s.user_id
              WHERE s.status IN ('active','suspended'){$where}
              ORDER BY s.disk_bytes IS NULL, s.disk_bytes DESC, s.domain",
            [$month, $today, $month, $today, "{$today} 00:00:00", "{$today} 00:00:00"],
        );
        $out = [];
        foreach ($rows as $s) {
            $limits = SiteLimits::for($this->db, $s);
            $diskGb = (int) $limits['disk_gb'];
            $out[] = [
                'id' => (int) $s['id'],
                'domain' => (string) $s['domain'],
                'customer' => (string) $s['customer'],
                'status' => (string) $s['status'],
                'shared' => $limits['shared'],
                'disk_bytes' => $s['disk_bytes'] !== null ? (int) $s['disk_bytes'] : null,
                'disk_files' => $s['disk_files'] !== null ? (int) $s['disk_files'] : null,
                'disk_limit_bytes' => $diskGb > 0 ? $diskGb * 1073741824 : null,
                'files_limit' => $diskGb > 0 ? $diskGb * \ManageHost\Provisioning\SiteUsage::FILES_PER_GB : null,
                'checked_at' => $s['usage_checked_at'],
                'db_mb' => (float) $s['db_mb'],
                'db_count' => (int) $s['db_count'],
                'requests' => (int) $s['month_requests'] + (int) $s['today_requests'],
                'bytes_out' => (int) $s['month_bytes'] + (int) $s['today_bytes'],
                'workers' => (int) $limits['workers'],
                'db_connections' => (int) $limits['db_connections'],
            ];
        }
        return $out;
    }

    public static function bytes(?int $b): string
    {
        if ($b === null) {
            return '–';
        }
        foreach (['TB' => 1099511627776, 'GB' => 1073741824, 'MB' => 1048576, 'KB' => 1024] as $unit => $size) {
            if ($b >= $size) {
                return number_format($b / $size, $b >= 10 * $size ? 0 : 1) . ' ' . $unit;
            }
        }
        return $b . ' B';
    }
}
