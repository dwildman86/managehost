<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/** Basic health figures for this server, read from /proc and the filesystem. */
final class Health
{
    /** @var array{int, int}|null previous [busy, total] CPU jiffies */
    private static ?array $lastCpu = null;

    /** @return array<string, mixed> columns of the servers table */
    public static function snapshot(): array
    {
        $mem = ['MemTotal' => 0, 'MemAvailable' => 0];
        foreach (@file('/proc/meminfo') ?: [] as $line) {
            if (preg_match('/^(MemTotal|MemAvailable):\s+(\d+)/', $line, $m)) {
                $mem[$m[1]] = (int) $m[2];
            }
        }
        $os = '';
        foreach (@file('/etc/os-release') ?: [] as $line) {
            if (str_starts_with($line, 'PRETTY_NAME=')) {
                $os = trim(substr($line, 12), "\"'\n");
            }
        }
        $total = (float) @disk_total_space('/');
        $free = (float) @disk_free_space('/');
        return [
            'load1' => round((sys_getloadavg() ?: [0])[0], 2),
            'cpu_count' => max(1, substr_count((string) @file_get_contents('/proc/cpuinfo'), "\nprocessor") + 1),
            'mem_total_mb' => intdiv($mem['MemTotal'], 1024),
            'mem_used_mb' => intdiv(max(0, $mem['MemTotal'] - $mem['MemAvailable']), 1024),
            'disk_total_gb' => round($total / 1073741824, 1),
            'disk_used_gb' => round(($total - $free) / 1073741824, 1),
            'os_release' => mb_substr($os, 0, 100),
            'kernel' => mb_substr(php_uname('r'), 0, 100),
            'reboot_required' => is_file('/var/run/reboot-required') ? 1 : 0,
            'booted_at' => preg_match('/^btime (\d+)/m', (string) @file_get_contents('/proc/stat'), $b) ? gmdate('Y-m-d H:i:s', (int) $b[1]) : null,
        ];
    }

    /** Whole-machine CPU use since the previous call (null on the first call). */
    public static function cpuPercent(): ?float
    {
        $line = strtok((string) @file_get_contents('/proc/stat'), "\n");
        if (!$line || !str_starts_with($line, 'cpu ')) {
            return null;
        }
        $v = array_map('intval', preg_split('/\s+/', trim(substr($line, 4))) ?: []);
        $idle = ($v[3] ?? 0) + ($v[4] ?? 0);
        $total = array_sum($v);
        $prev = self::$lastCpu;
        self::$lastCpu = [$total - $idle, $total];
        if ($prev === null || $total <= $prev[1]) {
            return null;
        }
        return round(100 * (($total - $idle) - $prev[0]) / ($total - $prev[1]), 2);
    }
}
