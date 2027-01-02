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

    /** @var array{at: float, c: array{rx_bytes: int, tx_bytes: int, rx_packets: int, tx_packets: int}}|null */
    private static ?array $lastNet = null;

    /** Interfaces that aren't the wire: loopback, containers, bridges, tunnels made by software. */
    private const VIRTUAL_IFACE = '/^(lo|veth|docker|br-|virbr|cni|flannel|cali|vxlan|tap|dummy|ifb)/';

    /**
     * Totals of /proc/net/dev across the physical interfaces.
     * @return array{rx_bytes: int, tx_bytes: int, rx_packets: int, tx_packets: int}|null
     */
    public static function netCounters(string $procNetDev): ?array
    {
        $sum = ['rx_bytes' => 0, 'tx_bytes' => 0, 'rx_packets' => 0, 'tx_packets' => 0];
        $found = false;
        foreach (explode("\n", $procNetDev) as $line) {
            if (!preg_match('/^\s*([^\s:]+):\s*(.*)$/', $line, $m) || preg_match(self::VIRTUAL_IFACE, $m[1])) {
                continue;
            }
            $f = preg_split('/\s+/', trim($m[2])) ?: [];
            if (count($f) < 10) {
                continue;
            }
            $found = true;
            $sum['rx_bytes'] += (int) $f[0];
            $sum['rx_packets'] += (int) $f[1];
            $sum['tx_bytes'] += (int) $f[8];
            $sum['tx_packets'] += (int) $f[9];
        }
        return $found ? $sum : null;
    }

    /**
     * Rates between two readings; null when a counter went backwards
     * (a reboot or an interface reset) or no time passed.
     * @param array{rx_bytes: int, tx_bytes: int, rx_packets: int, tx_packets: int} $prev
     * @param array{rx_bytes: int, tx_bytes: int, rx_packets: int, tx_packets: int} $cur
     * @return array{rx_bps: int, tx_bps: int, rx_pps: int, tx_pps: int}|null
     */
    public static function netRates(array $prev, array $cur, float $seconds): ?array
    {
        if ($seconds < 1) {
            return null;
        }
        foreach ($cur as $k => $v) {
            if ($v < $prev[$k]) {
                return null;
            }
        }
        return [
            'rx_bps' => (int) round(($cur['rx_bytes'] - $prev['rx_bytes']) * 8 / $seconds),
            'tx_bps' => (int) round(($cur['tx_bytes'] - $prev['tx_bytes']) * 8 / $seconds),
            'rx_pps' => (int) round(($cur['rx_packets'] - $prev['rx_packets']) / $seconds),
            'tx_pps' => (int) round(($cur['tx_packets'] - $prev['tx_packets']) / $seconds),
        ];
    }

    /** This machine's traffic since the previous call (null on the first call). @return array{rx_bps: int, tx_bps: int, rx_pps: int, tx_pps: int}|null */
    public static function network(): ?array
    {
        $cur = self::netCounters((string) @file_get_contents('/proc/net/dev'));
        if ($cur === null) {
            return null;
        }
        $now = microtime(true);
        $prev = self::$lastNet;
        self::$lastNet = ['at' => $now, 'c' => $cur];
        return $prev === null ? null : self::netRates($prev['c'], $cur, $now - $prev['at']);
    }

    /**
     * Add the traffic to this minute's server_metrics row. Its own query, so a
     * server updated before control has the columns still beats.
     */
    public static function recordNetwork(\ManageHost\Core\Database $db, int $serverId, int $now): void
    {
        $rates = self::network();
        if ($rates === null) {
            return;
        }
        try {
            $db->query(
                'UPDATE server_metrics SET rx_bps = ?, tx_bps = ?, rx_pps = ?, tx_pps = ? WHERE server_id = ? AND minute = ?',
                [$rates['rx_bps'], $rates['tx_bps'], $rates['rx_pps'], $rates['tx_pps'], $serverId, gmdate('Y-m-d H:i:00', $now)],
            );
        } catch (\PDOException $e) {
            fwrite(STDERR, "network: {$e->getMessage()}\n");
        }
    }
}
