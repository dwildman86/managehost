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
        [, $ufw] = $this->try(['ufw', 'status']);
        [, $f2b] = $this->try(['systemctl', 'is-active', 'fail2ban']);
        [, $auditd] = $this->try(['systemctl', 'is-active', 'auditd']);
        [$rulesCode, $rules] = $this->try(['auditctl', '-l']);
        [, $ids] = Ids::enabled() ? $this->try(['systemctl', 'is-active', 'suricata']) : [0, 'off'];
        return [
            ...($code === 0 ? self::sshd($sshd) : ['ssh_password' => 'unknown', 'ssh_root' => 'unknown']),
            'time_sync' => self::yesNo(trim($ntp)),
            'firewall' => str_contains($ufw, 'Status: active') ? 'yes' : (str_contains($ufw, 'Status: inactive') ? 'no' : 'unknown'),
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
