<?php
declare(strict_types=1);

namespace ManageHost\Security;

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
        [$code, $sshd] = $this->system->run(['sshd', '-T'], false);
        [, $ntp] = $this->system->run(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value'], false);
        [, $ufw] = $this->system->run(['ufw', 'status'], false);
        [, $f2b] = $this->system->run(['systemctl', 'is-active', 'fail2ban'], false);
        return [
            ...($code === 0 ? self::sshd($sshd) : ['ssh_password' => 'unknown', 'ssh_root' => 'unknown']),
            'time_sync' => self::yesNo(trim($ntp)),
            'firewall' => str_contains($ufw, 'Status: active') ? 'yes' : (str_contains($ufw, 'Status: inactive') ? 'no' : 'unknown'),
            'fail2ban' => trim($f2b) === 'active' ? 'yes' : (trim($f2b) === '' ? 'unknown' : 'no'),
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

    private static function yesNo(string $value): string
    {
        return match (strtolower($value)) {
            'yes' => 'yes',
            'no' => 'no',
            default => 'unknown',
        };
    }
}
