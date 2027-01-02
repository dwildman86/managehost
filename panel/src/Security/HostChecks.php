<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Provisioning\System;

/**
 * A server's own host settings for the security checkup, read as root with
 * its update check: SSH sign-in, time sync, the firewall and fail2ban.
 * Parsing is kept in pure functions so it's unit-tested.
 */
final class HostChecks
{
    public function __construct(private readonly System $system)
    {
    }

    /** @return array<string, string> setting => value ('yes'/'no', or what sshd reports; 'unknown' when it can't be read) */
    public function collect(): array
    {
        [$code, $sshd] = $this->try(['sshd', '-T']);
        [, $ntp] = $this->try(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value']);
        [, $ufw] = $this->try(['ufw', 'status', 'verbose']);
        [, $listening] = $this->try(['ss', '-Hltnu']);
        [, $f2b] = $this->try(['systemctl', 'is-active', 'fail2ban']);
        [, $auditd] = $this->try(['systemctl', 'is-active', 'auditd']);
        [$rulesCode, $rules] = $this->try(['auditctl', '-l']);
        [, $ids] = Ids::enabled() ? $this->try(['systemctl', 'is-active', 'suricata']) : [0, 'off'];
        // Edge and email servers don't run Suricata: a unit that isn't there is off, not stopped.
        if (trim($ids) !== 'active' && trim($this->try(['systemctl', 'show', '-p', 'LoadState', '--value', 'suricata'])[1]) === 'not-found') {
            $ids = 'off';
        }
        return [
            ...($code === 0 ? self::sshd($sshd) : ['ssh_password' => 'unknown', 'ssh_root' => 'unknown']),
            'time_sync' => self::yesNo(trim($ntp)),
            'firewall' => str_contains($ufw, 'Status: active') ? 'yes' : (str_contains($ufw, 'Status: inactive') ? 'no' : 'unknown'),
            ...self::firewallRules($ufw, $listening),
            ...self::strayFiles($this->findStrayFiles()),
            'fail2ban' => trim($f2b) === 'active' ? 'yes' : (trim($f2b) === '' ? 'unknown' : 'no'),
            'auditd' => trim($auditd) === 'active' ? 'yes' : (trim($auditd) === '' ? 'unknown' : 'no'),
            'ids' => match (trim($ids)) { 'active' => 'yes', 'off' => 'off', '' => 'unknown', default => 'no' },
            'audit_rules' => $rulesCode === 0 ? (str_contains($rules, 'mh-') ? 'yes' : 'no') : 'unknown',
            ...self::integrity(Integrity::available() ? Integrity::status() : false),
            ...self::malware(Malware::available() ? Malware::status() : false, Malware::available() ? Malware::signatures() : 'off'),
            // Nodes: is the control database's certificate checked (control connects locally)?
            'db_tls' => Config::get('node.role', 'control') === 'control' ? 'n/a' : (Config::get('db.ssl_verify') ? 'yes' : 'no'),
            // Only the control server may hold storage credentials (BackupBroker).
            'backup_credentials' => \ManageHost\Backup\BackupCredentials::misplaced() ? 'yes' : 'no',
        ];
    }

    /**
     * From `sshd -T` (the settings in force, lower-case): whether passwords
     * are accepted anywhere, and how root may sign in.
     * @return array{ssh_password: string, ssh_root: string}
     */
    public static function sshd(string $output): array
    {
        $password = $kbd = null;
        $root = 'unknown';
        foreach (preg_split('/\R/', $output) ?: [] as $line) {
            $parts = preg_split('/\s+/', trim($line), 2);
            if (count($parts) !== 2) {
                continue;
            }
            [$key, $value] = [strtolower($parts[0]), strtolower($parts[1])];
            match ($key) {
                'passwordauthentication' => $password = $value,
                'kbdinteractiveauthentication', 'challengeresponseauthentication' => $kbd ??= $value,
                'permitrootlogin' => $root = $value,
                default => null,
            };
        }
        if ($password === null) {
            return ['ssh_password' => 'unknown', 'ssh_root' => $root];
        }
        // Keyboard-interactive with PAM asks for the same password.
        return ['ssh_password' => $password === 'yes' || $kbd === 'yes' ? 'yes' : 'no', 'ssh_root' => $root];
    }

    /**
     * The last integrity check, for host checks. false: AIDE isn't set up.
     * @param array<string, mixed>|null|false $s
     * @return array{integrity: string, integrity_detail: string}
     */
    public static function integrity(array|null|false $s, ?int $now = null): array
    {
        if ($s === false || $s === null) {
            return ['integrity' => $s === false ? 'off' : 'none', 'integrity_detail' => ''];
        }
        $state = (string) ($s['status'] ?? 'error');
        if ($state !== 'changed' && (int) strtotime((string) ($s['checked_at'] ?? '')) < ($now ?? time()) - 3 * 86400) {
            $state = 'stale';
        }
        $detail = $state === 'error' ? (string) ($s['error'] ?? '') : Integrity::summary($s);
        if ($state === 'changed') {
            $paths = [...(array) ($s['changed'] ?? []), ...(array) ($s['added'] ?? []), ...(array) ($s['packages'] ?? []), ...(array) ($s['removed'] ?? [])];
            $detail .= ': ' . implode(', ', array_slice($paths, 0, 5)) . (count($paths) > 5 ? ', …' : '');
        }
        return ['integrity' => $state, 'integrity_detail' => mb_substr($detail, 0, 500)];
    }

    /**
     * The last malware scan, for host checks. false: ClamAV isn't installed.
     * @param array<string, mixed>|null|false $s
     * @return array{malware: string, malware_detail: string, av_signatures: string}
     */
    public static function malware(array|null|false $s, string $signatures, ?int $now = null): array
    {
        if ($s === false || $s === null) {
            return ['malware' => $s === false ? 'off' : 'none', 'malware_detail' => '', 'av_signatures' => $signatures];
        }
        $state = (string) ($s['status'] ?? 'error');
        $found = (array) ($s['found'] ?? []);
        if ($state !== 'found' && (int) strtotime((string) ($s['checked_at'] ?? '')) < ($now ?? time()) - 3 * 86400) {
            $state = 'stale';
        }
        $detail = match (true) {
            $found !== [] => count($found) . ' file(s): ' . implode('; ', array_map(static fn ($f) => "{$f['path']} ({$f['signature']})", array_slice($found, 0, 3))) . (count($found) > 3 ? '; …' : ''),
            in_array($state, ['error', 'skipped'], true) => (string) ($s['error'] ?? ''),
            default => '',
        };
        return ['malware' => $found !== [] ? 'found' : $state, 'malware_detail' => mb_substr($detail, 0, 500), 'av_signatures' => $signatures];
    }

    /** ufw's application profiles that ManageHost's servers use, by port. */
    private const UFW_APPS = ['openssh' => ['22'], 'nginx full' => ['80', '443'], 'nginx http' => ['80'], 'nginx https' => ['443']];

    /**
     * The firewall's rules against what is listening (CIS: default deny, and a
     * rule for every open port; oscap can't run these checks itself). From
     * `ufw status verbose` and `ss -Hltnu`. Ports listening only on loopback
     * are left out, as are the DHCP client's.
     * @return array{firewall_default: string, firewall_ports: string, firewall_ports_detail: string}
     */
    public static function firewallRules(string $ufw, string $listening): array
    {
        if (!str_contains($ufw, 'Status: active')) {
            return ['firewall_default' => 'unknown', 'firewall_ports' => 'unknown', 'firewall_ports_detail' => ''];
        }
        $default = preg_match('/^Default:\s*(\w+)\s*\(incoming\)/mi', $ufw, $m) ? strtolower($m[1]) : '';
        $ruled = [];
        $rules = false;
        foreach (preg_split('/\R/', $ufw) ?: [] as $line) {
            if (preg_match('/^To\s+Action\s+From/', $line)) {
                $rules = true;
                continue;
            }
            if (!$rules || trim($line) === '' || str_starts_with(trim($line), '--')) {
                continue;
            }
            $to = strtolower(trim(preg_replace('/\s*\(v6\)/', '', (string) preg_split('/\s{2,}/', trim($line))[0])));
            foreach (self::UFW_APPS[$to] ?? [] as $port) {
                $ruled["{$port}/tcp"] = $ruled["{$port}/udp"] = true;
            }
            if (preg_match('/^([\d,:]+)(?:\/(tcp|udp))?\b/', $to, $m)) {
                foreach (explode(',', $m[1]) as $part) {
                    [$from, $upto] = array_map('intval', explode(':', $part . ':' . $part));
                    for ($p = $from; $p <= min($upto, $from + 1000); $p++) {
                        foreach (($m[2] ?? '') !== '' ? [$m[2]] : ['tcp', 'udp'] as $proto) {
                            $ruled["{$p}/{$proto}"] = true;
                        }
                    }
                }
            }
        }
        $open = [];
        foreach (preg_split('/\R/', $listening) ?: [] as $line) {
            $cols = preg_split('/\s+/', trim($line));
            if (count($cols) < 5 || !preg_match('/^(.*):(\d+)$/', $cols[4], $m)) {
                continue;
            }
            [$proto, $addr, $port] = [$cols[0] === 'udp' ? 'udp' : 'tcp', trim($m[1], '[]'), $m[2]];
            if (preg_match('/^(127\.|::1$|::ffff:127\.)|%lo$/', $addr) || ($proto === 'udp' && in_array($port, ['68', '546'], true))) {
                continue;
            }
            if (!isset($ruled["{$port}/{$proto}"])) {
                $open["{$port}/{$proto}"] = true;
            }
        }
        ksort($open, SORT_NATURAL);
        return [
            'firewall_default' => in_array($default, ['deny', 'reject'], true) ? 'yes' : ($default === '' ? 'unknown' : 'no'),
            'firewall_ports' => $open ? 'unruled' : 'yes',
            'firewall_ports_detail' => implode(', ', array_keys($open)),
        ];
    }

    /**
     * Files anyone can write to, and files whose owner or group no longer
     * exists, on the local disks (CIS; oscap can't run these checks itself).
     * Listed for fixing by hand: some could be a site's.
     * @return array{stray_files: string, stray_files_detail: string}
     */
    public static function strayFiles(?string $found): array
    {
        if ($found === null) {
            return ['stray_files' => 'unknown', 'stray_files_detail' => ''];
        }
        $writable = $unowned = [];
        foreach (preg_split('/\R/', $found) ?: [] as $line) {
            if (str_starts_with($line, 'w /')) {
                $writable[] = substr($line, 2);
            } elseif (str_starts_with($line, 'o /')) {
                $unowned[] = substr($line, 2);
            }
        }
        if (!$writable && !$unowned) {
            return ['stray_files' => 'none', 'stray_files_detail' => ''];
        }
        $say = static fn (array $paths, string $what): string => $paths
            ? count($paths) . " {$what} (" . implode(', ', array_slice($paths, 0, 5)) . (count($paths) > 5 ? ', …' : '') . ')'
            : '';
        return ['stray_files' => 'found', 'stray_files_detail' => mb_substr(implode('; ', array_filter([$say($writable, 'writable by anyone'), $say($unowned, 'without an owner or group')])), 0, 500)];
    }

    /** One pass over the local disks, gently. null: it couldn't finish. */
    private function findStrayFiles(): ?string
    {
        [$code, $mounts] = $this->try(['findmnt', '-rn', '-o', 'TARGET', '-t', 'ext2,ext3,ext4,xfs,btrfs,zfs']);
        $roots = array_values(array_filter(array_map('trim', explode("\n", $mounts)), static fn ($m) => str_starts_with($m, '/')));
        if ($code !== 0 || $roots === []) {
            return null;
        }
        [$code, $out] = $this->try(['nice', '-n', '19', 'ionice', '-c', '3', 'timeout', '300', 'find', ...$roots, '-xdev',
            '(', '-type', 'f', '-perm', '-0002', '-printf', 'w %p\n', ')', '-o', '(', '(', '-nouser', '-o', '-nogroup', ')', '-printf', 'o %p\n', ')']);
        // find exits 1 for files that vanished while it ran; 124 is the time limit.
        return $code === 0 || $code === 1 ? $out : null;
    }

    /** Collect and save this server's checks (update check, scans). */
    public static function store(\ManageHost\Core\Database $db, System $system): array
    {
        $checks = (new self($system))->collect();
        $db->update('servers', ['host_checks' => json_encode($checks), 'host_checked_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [\ManageHost\Services\Placements::localServerId()]);
        return $checks;
    }

    /** Run a read-only command; a missing tool reads as no output. @return array{0: int, 1: string} */
    private function try(array $command): array
    {
        try {
            return $this->system->run($command, false);
        } catch (\Throwable) {
            return [127, ''];
        }
    }

    private static function yesNo(string $value): string
    {
        return match (strtolower($value)) {
            'yes' => 'yes',
            'no' => 'no',
            default => 'unknown',
        };
    }
}
