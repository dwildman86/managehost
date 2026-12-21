<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/**
 * What runs out before CPU, memory or disk do, and services that have
 * stopped: read by each server's heartbeat once a minute and kept on the
 * server's row (servers.resources) for the alerts.
 *
 *  - failed: every systemd unit in the failed state (our managehost-* units,
 *    nginx, PHP-FPM, MySQL, Redis, the sentinel, anything added later);
 *  - oom: processes the kernel killed for want of memory;
 *  - inodes: the fullest filesystem by inodes (millions of small files fill
 *    a disk that still shows free space);
 *  - files: open file handles against the kernel's limit;
 *  - mysql: connections against max_connections, and connections refused
 *    because it was full.
 *
 * The parsing is in pure functions, unit-tested.
 */
final class Resources
{
    /**
     * @param array<string, mixed>|null $previous the last reading (carries the OOM history and counters)
     * @return array<string, mixed>
     */
    public static function collect(?System $system, ?MysqlAdmin $mysql, ?array $previous, int $now): array
    {
        $run = static function (array $cmd) use ($system): string {
            if ($system === null) {
                return '';
            }
            try {
                [$code, $out] = $system->run($cmd, false);
                return $code === 0 ? (string) $out : '';
            } catch (\Throwable) {
                return '';
            }
        };
        $out = ['at' => gmdate('Y-m-d H:i:s', $now)];
        $out['failed'] = self::failedUnits($run(['systemctl', 'list-units', '--state=failed', '--no-legend', '--plain', '--no-pager']));
        // Why, in the unit's own words: its last few log lines (the first three units).
        foreach (array_slice($out['failed'], 0, 3) as $unit) {
            $why = self::why($run(['journalctl', '-u', $unit, '-n', '20', '--no-pager', '-o', 'cat']));
            if ($why !== '') {
                $out['failed_why'][$unit] = $why;
            }
        }

        $vm = self::vmstat((string) @file_get_contents('/proc/vmstat'));
        $boot = preg_match('/^btime (\d+)/m', (string) @file_get_contents('/proc/stat'), $b) ? (int) $b[1] : 0;
        $out += self::oom($vm['oom_kill'] ?? null, $boot, $previous, $now, static fn (): string => $run(['journalctl', '-k', '--since', '-10 min', '--no-pager', '-o', 'short-iso']));

        $out['inodes'] = self::inodes($run(['df', '-i', '-P', '-x', 'tmpfs', '-x', 'devtmpfs', '-x', 'squashfs', '-x', 'overlay', '-x', 'efivarfs']));
        $out['files'] = self::fileNr((string) @file_get_contents('/proc/sys/fs/file-nr'));
        if ($mysql !== null) {
            $out['mysql'] = self::mysql($mysql->connections(), $previous['mysql'] ?? null);
        }
        return $out;
    }

    /** The lines worth reading from a unit's log: its errors, else its last lines; at most 4, each cut to 200 characters. */
    public static function why(string $log): string
    {
        $lines = array_values(array_filter(array_map('trim', preg_split('/\R/', $log) ?: []), static fn ($l) => $l !== ''
            && !preg_match('/^(Starting|Started|Stopping|Stopped|Finished) |: (Deactivated successfully|Consumed .* CPU time)|Main process exited|Failed with result|Failed to start/i', $l)));
        $errors = array_values(array_filter($lines, static fn ($l) => (bool) preg_match('/error|fail|denied|no such|not found|invalid|unknown|cannot|can\'t|refus/i', $l)));
        $pick = array_slice($errors !== [] ? $errors : $lines, -4);
        return implode("\n", array_map(static fn ($l) => mb_substr($l, 0, 200), $pick));
    }

    /** @return list<string> failed units, minus resources.ignore_units */
    public static function failedUnits(string $listUnits): array
    {
        $ignore = array_map('strval', (array) Config::get('resources.ignore_units', []));
        $units = [];
        foreach (preg_split('/\R/', $listUnits) ?: [] as $line) {
            $line = trim(ltrim(trim($line), '●* '));
            if ($line === '' || !preg_match('/^(\S+\.(?:service|timer|socket|mount|path|target|scope|slice|swap|automount))\s/', $line . ' ', $m)) {
                continue;
            }
            $unit = $m[1];
            foreach ($ignore as $pattern) {
                if ($pattern !== '' && fnmatch($pattern, $unit)) {
                    continue 2;
                }
            }
            $units[] = $unit;
        }
        sort($units);
        return array_values(array_unique($units));
    }

    /** @return array<string, int> */
    public static function vmstat(string $text): array
    {
        $out = [];
        foreach (preg_split('/\R/', $text) ?: [] as $line) {
            if (preg_match('/^(\w+)\s+(\d+)$/', trim($line), $m)) {
                $out[$m[1]] = (int) $m[2];
            }
        }
        return $out;
    }

    /**
     * New OOM kills since the last reading (the counter is per boot).
     * @param array<string, mixed>|null $previous
     * @param callable(): string $kernelLog
     * @return array{oom_total: int|null, oom_boot: int, oom_at: string|null, oom_detail: string|null, oom_count: int}
     */
    public static function oom(?int $total, int $boot, ?array $previous, int $now, callable $kernelLog): array
    {
        $out = [
            'oom_total' => $total, 'oom_boot' => $boot,
            'oom_at' => $previous['oom_at'] ?? null, 'oom_detail' => $previous['oom_detail'] ?? null, 'oom_count' => (int) ($previous['oom_count'] ?? 0),
        ];
        if ($total === null || $previous === null || !isset($previous['oom_total'])) {
            return $out; // first reading: only learn the counter
        }
        $sameBoot = (int) ($previous['oom_boot'] ?? 0) === $boot;
        $new = $sameBoot ? $total - (int) $previous['oom_total'] : $total;
        if ($new > 0) {
            $killed = self::oomVictims($kernelLog());
            $out['oom_at'] = gmdate('Y-m-d H:i:s', $now);
            $out['oom_count'] = $new;
            $out['oom_detail'] = mb_substr($killed !== [] ? implode('; ', array_slice($killed, -5)) : "{$new} process(es)", 0, 500);
        }
        return $out;
    }

    /** "php-fpm8.4 (pid 1234, 812 MB, uid 100012)" for each "Out of memory: Killed process" line. @return list<string> */
    public static function oomVictims(string $kernelLog): array
    {
        $out = [];
        foreach (preg_split('/\R/', $kernelLog) ?: [] as $line) {
            if (preg_match('/Killed process (\d+) \(([^)]+)\)(?:.*?anon-rss:(\d+)kB)?(?:.*?UID:(\d+))?/i', $line, $m)) {
                $out[] = $m[2] . ' (pid ' . $m[1] . (isset($m[3]) && $m[3] !== '' ? ', ' . (int) round((int) $m[3] / 1024) . ' MB' : '') . (isset($m[4]) && $m[4] !== '' ? ', uid ' . $m[4] : '') . ')';
            }
        }
        return $out;
    }

    /** The fullest filesystem by inodes, from `df -i -P`. @return array{mount: string, pct: int}|null */
    public static function inodes(string $df): ?array
    {
        $worst = null;
        foreach (array_slice(preg_split('/\R/', trim($df)) ?: [], 1) as $line) {
            $cols = preg_split('/\s+/', trim($line));
            if (count($cols) < 6 || !preg_match('/^(\d+)%$/', $cols[4], $m) || (int) $cols[1] === 0) {
                continue;
            }
            $pct = (int) $m[1];
            if ($worst === null || $pct > $worst['pct']) {
                $worst = ['mount' => $cols[5], 'pct' => $pct];
            }
        }
        return $worst;
    }

    /** Open file handles from /proc/sys/fs/file-nr ("allocated unused max"). @return array{used: int, max: int, pct: int}|null */
    public static function fileNr(string $text): ?array
    {
        $p = preg_split('/\s+/', trim($text));
        if (count($p) < 3 || (int) $p[2] <= 0) {
            return null;
        }
        $used = max(0, (int) $p[0] - (int) $p[1]);
        return ['used' => $used, 'max' => (int) $p[2], 'pct' => (int) floor($used * 100 / (int) $p[2])];
    }

    /**
     * @param array<string, int>|null $c Threads_connected, Max_used_connections, max_connections, Connection_errors_max_connections
     * @param array<string, mixed>|null $previous
     * @return array<string, mixed>|null
     */
    public static function mysql(?array $c, ?array $previous): ?array
    {
        if ($c === null || (int) ($c['max_connections'] ?? 0) <= 0) {
            return null;
        }
        $max = (int) $c['max_connections'];
        $errors = (int) ($c['Connection_errors_max_connections'] ?? 0);
        // The counter resets when MySQL restarts.
        $refused = $previous !== null && isset($previous['refused_total']) && $errors >= (int) $previous['refused_total'] ? $errors - (int) $previous['refused_total'] : 0;
        return [
            'connected' => (int) ($c['Threads_connected'] ?? 0), 'max' => $max,
            'pct' => (int) floor((int) ($c['Threads_connected'] ?? 0) * 100 / $max),
            'peak' => (int) ($c['Max_used_connections'] ?? 0),
            'refused_total' => $errors, 'refused' => $refused,
        ];
    }

    /**
     * The alerts a reading raises: [key suffix, severity, subject, detail].
     * @param array<string, mixed> $r
     * @return list<array{0: string, 1: string, 2: string, 3: string}>
     */
    public static function problems(array $r, string $name, int $now): array
    {
        $out = [];
        $failed = (array) ($r['failed'] ?? []);
        if ($failed !== []) {
            $ours = array_values(array_filter($failed, static fn ($u) => (bool) preg_match('/^(managehost|mysql|nginx|php.*-fpm|redis|supervisor|fail2ban|suricata|auditd|chrony|ssh|clamav)/', (string) $u)));
            $out[] = ['failed', $ours !== [] ? 'critical' : 'warning',
                count($failed) === 1 ? "{$failed[0]} has failed on {$name}" : count($failed) . " services have failed on {$name}",
                'Failed: ' . implode(', ', array_slice($failed, 0, 12)) . (count($failed) > 12 ? ', …' : '') . '.'
                . implode('', array_map(static fn ($u, $w) => "\n{$u} said:\n{$w}", array_keys((array) ($r['failed_why'] ?? [])), (array) ($r['failed_why'] ?? [])))
                . "\nMore with `systemctl status <unit>` and `journalctl -u <unit> -n 50` on {$name}; once it's running, `systemctl reset-failed <unit>` clears it. Units you expect to fail can go in resources.ignore_units."];
        }
        $warnInodes = (int) Config::get('resources.inode_percent', 85);
        if (isset($r['inodes']['pct']) && (int) $r['inodes']['pct'] >= $warnInodes) {
            $pct = (int) $r['inodes']['pct'];
            $out[] = ['inodes', $pct >= 95 ? 'critical' : 'warning', "{$name} is running out of inodes ({$pct}% on {$r['inodes']['mount']})",
                'Each file uses one, so millions of small files (sessions, cache, mail queues) stop new files being written while the disk still shows free space. Find them with `du --inodes -x -d 3 ' . $r['inodes']['mount'] . ' | sort -n | tail`.'];
        }
        $warnFiles = (int) Config::get('resources.files_percent', 80);
        if (isset($r['files']['pct']) && (int) $r['files']['pct'] >= $warnFiles) {
            $out[] = ['files', (int) $r['files']['pct'] >= 95 ? 'critical' : 'warning', "{$name} is near its limit of open files ({$r['files']['pct']}%)",
                "{$r['files']['used']} of {$r['files']['max']} handles in use. Something is leaking connections or files: `lsof -n | awk '{print \$1}' | sort | uniq -c | sort -n | tail`."];
        }
        if (isset($r['mysql'])) {
            $m = $r['mysql'];
            $warnDb = (int) Config::get('resources.mysql_percent', 85);
            if ((int) ($m['refused'] ?? 0) > 0) {
                $out[] = ['mysql', 'critical', "MySQL on {$name} refused {$m['refused']} connection(s): too many connections",
                    "All {$m['max']} connections were in use (max_connections). Sites got \"Too many connections\" errors. Look for slow queries holding connections (Insights → Slow queries) or raise max_connections."];
            } elseif ((int) ($m['pct'] ?? 0) >= $warnDb) {
                $out[] = ['mysql', 'warning', "MySQL on {$name} is using {$m['pct']}% of its connections",
                    "{$m['connected']} of {$m['max']} (max_connections). When they run out, sites get \"Too many connections\" errors."];
            }
        }
        if (!empty($r['oom_at']) && strtotime($r['oom_at'] . ' UTC') >= $now - 3600) {
            $out[] = ['oom:' . $r['oom_at'], 'warning', "{$name} ran out of memory and killed " . ((int) ($r['oom_count'] ?? 1) === 1 ? 'a process' : "{$r['oom_count']} processes"),
                'Killed: ' . ($r['oom_detail'] ?: 'unknown') . '. A page or job may have failed with it. Check the server\'s memory graph, PHP workers (pm.max_children × memory_limit) and MySQL\'s buffer pool against the memory it has.'];
        }
        return $out;
    }
}
