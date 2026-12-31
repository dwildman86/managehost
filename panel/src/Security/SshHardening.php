<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * CIS Phase B: the SSH server's own settings (docs/CIS-PLAN.md §3, Phase B).
 *
 * Applied by hand, one server at a time: `mh security ssh-harden` checks
 * that someone can still get in, writes the settings, has sshd check them
 * and reloads it, then puts the old settings back by itself after ten
 * minutes unless `mh security confirm-ssh` is run from a NEW SSH session
 * (proof that a fresh login works). Once confirmed, updates and admin-login
 * changes keep the settings current (reapply).
 *
 * Root signs in only while no administrator login (Account page) with a
 * key exists on the server; once one does, root login is off and admins use
 * sudo. Root's own keys are left in place, so switching back is one setting.
 */
final class SshHardening
{
    public const DROPIN = '/etc/ssh/sshd_config.d/05-managehost-cis.conf';
    public const ADMINS_DROPIN = '/etc/ssh/sshd_config.d/95-managehost-cis-admins.conf';
    public const STATE = '/etc/managehost/cis-ssh.json';
    public const BANNER = '/etc/issue.net';
    public const REVERT_UNIT = 'managehost-ssh-revert';
    public const REVERT_SECONDS = 600;
    public const BANNER_TEXT = "Authorised access only. Activity on this system is monitored and recorded.\n";

    /** Strongest first; only those this OpenSSH knows are used. Post-quantum key exchange leads. */
    private const KEX = ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com', 'curve25519-sha256', 'curve25519-sha256@libssh.org',
        'ecdh-sha2-nistp521', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512', 'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group14-sha256'];
    private const CIPHERS = ['chacha20-poly1305@openssh.com', 'aes256-gcm@openssh.com', 'aes128-gcm@openssh.com', 'aes256-ctr', 'aes192-ctr', 'aes128-ctr'];
    private const MACS = ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512', 'hmac-sha2-256'];

    public function __construct(private readonly System $system)
    {
    }

    /**
     * The settings file. $rootLogin: false once administrators have their own logins.
     * @param array{kex: list<string>, ciphers: list<string>, macs: list<string>} $supported what `ssh -Q` lists
     */
    public static function render(bool $rootLogin, array $supported): string
    {
        $pick = static fn (array $want, array $have): string => implode(',', array_values(array_intersect($want, $have)) ?: $want);
        $groups = $rootLogin ? 'root ' . ServerLogins::GROUP . ' mh-sftp mh-ssh' : ServerLogins::GROUP . ' mh-sftp mh-ssh';
        return "# Managed by ManageHost (CIS Level 1, Phase B) -> " . self::DROPIN . "\n"
            . "# Read before the other files, so these win. Change with: mh security ssh-harden\n"
            . 'PermitRootLogin ' . ($rootLogin ? 'prohibit-password' : 'no') . "\n"
            . ($rootLogin ? "# Root signs in until an administrator login (Account page) with a key is on this server.\n" : "# Administrators sign in as themselves and use sudo.\n")
            . "PasswordAuthentication no\n"
            . "KbdInteractiveAuthentication no\n"
            . "PermitEmptyPasswords no\n"
            . "HostbasedAuthentication no\n"
            . "IgnoreRhosts yes\n"
            . "PermitUserEnvironment no\n"
            . "MaxAuthTries 4\n"
            . "MaxSessions 10\n"
            . "MaxStartups 10:30:60\n"
            . "LoginGraceTime 60\n"
            . "ClientAliveInterval 300\n"
            . "ClientAliveCountMax 3\n"
            . "LogLevel VERBOSE\n"
            . "DisableForwarding yes\n"
            . "GSSAPIAuthentication no\n"
            . 'Banner ' . self::BANNER . "\n"
            . 'KexAlgorithms ' . $pick(self::KEX, $supported['kex']) . "\n"
            . 'Ciphers ' . $pick(self::CIPHERS, $supported['ciphers']) . "\n"
            . 'MACs ' . $pick(self::MACS, $supported['macs']) . "\n"
            . "AllowGroups {$groups}\n";
    }

    /**
     * Comment out PermitRootLogin in other settings files (a server image's
     * 10-template-spec.conf says yes). Ours is read first and wins, so this changes
     * nothing sshd does; CIS checks every line. A copy is kept as <file>.mh-pre-cis.
     * @param list<string> $ours
     * @return list<string> the files changed
     */
    public static function quietOtherRootLogin(string $dir, array $ours): array
    {
        $changed = [];
        foreach (glob($dir . '/*.conf') ?: [] as $f) {
            if (in_array($f, $ours, true) || !is_file($f) || is_link($f)) {
                continue;
            }
            $text = (string) @file_get_contents($f);
            $new = (string) preg_replace('/^([ \t]*)(PermitRootLogin\b.*)$/mi', '$1# $2  # turned off by ManageHost: ' . basename(self::DROPIN) . ' sets it', $text);
            if ($new === $text) {
                continue;
            }
            if (!is_file($f . '.mh-pre-cis')) {
                @copy($f, $f . '.mh-pre-cis');
                @chmod($f . '.mh-pre-cis', 0600);
            }
            if (@file_put_contents($f, $new) !== false) {
                $changed[] = $f;
            }
        }
        return $changed;
    }

    /** Administrators may tunnel (a database client through SSH, say); nobody else may. */
    public static function renderAdmins(): string
    {
        return "# Managed by ManageHost (CIS Level 1, Phase B) -> " . self::ADMINS_DROPIN . "\n"
            . 'Match Group ' . ServerLogins::GROUP . "\n"
            . "    DisableForwarding no\n"
            . "    AllowTcpForwarding local\n"
            . "    AllowAgentForwarding no\n"
            . "    X11Forwarding no\n"
            . "    PermitTunnel no\n";
    }

    /**
     * Administrator logins on this server that can sign in: in the group, not
     * locked, with at least one key.
     * @return list<string>
     */
    public static function admins(): array
    {
        $out = [];
        foreach ((array) (posix_getgrnam(ServerLogins::GROUP)['members'] ?? []) as $name) {
            $pw = posix_getpwnam((string) $name);
            if ($pw === false || str_ends_with((string) $pw['shell'], 'nologin')) {
                continue;
            }
            $keys = @file_get_contents(rtrim((string) $pw['dir'], '/') . '/.ssh/authorized_keys');
            if (is_string($keys) && preg_match('/^(ssh-|ecdsa-|sk-)/m', $keys)) {
                $out[] = (string) $name;
            }
        }
        return $out;
    }

    /** Whether root has a key it can sign in with. */
    public static function rootHasKey(): bool
    {
        $keys = @file_get_contents('/root/.ssh/authorized_keys');
        return is_string($keys) && preg_match('/^(\S+ )?(ssh-|ecdsa-|sk-)/m', $keys) === 1;
    }

    /** @return array<string, mixed>|null */
    public static function state(): ?array
    {
        $s = @file_get_contents(self::STATE);
        $d = is_string($s) ? json_decode($s, true) : null;
        return is_array($d) ? $d : null;
    }

    /**
     * Problems that stop the settings being applied: nobody could get in afterwards.
     * @return list<string>
     */
    public function preflight(): array
    {
        $problems = [];
        if (self::admins() === [] && !self::rootHasKey()) {
            $problems[] = 'nobody could sign in afterwards: there is no administrator login with a key (Account page, Server login) and root has no key';
        }
        if (!is_file('/etc/ssh/sshd_config')) {
            $problems[] = 'no /etc/ssh/sshd_config';
        }
        return $problems;
    }

    /** Write the settings and check them; on any failure the previous files are put back. Returns whether anything changed. */
    private function write(): bool
    {
        $files = [self::DROPIN => self::render(self::admins() === [], $this->supported()), self::ADMINS_DROPIN => self::renderAdmins()];
        $before = [];
        $changed = false;
        foreach ($files as $path => $content) {
            $before[$path] = is_file($path) ? (string) file_get_contents($path) : null;
            $changed = $changed || $before[$path] !== $content;
        }
        if (@file_get_contents(self::BANNER) !== self::BANNER_TEXT) {
            $this->system->writeFile(self::BANNER, self::BANNER_TEXT, 0644, 'root', 'root');
        }
        // Every settings file owner-only, ours and others' (Ubuntu's and cloud-init's are 0644): sshd reads them as root.
        foreach (glob(dirname(self::DROPIN) . '/*') ?: [] as $f) {
            if (is_file($f) && !is_link($f) && (fileperms($f) & 0077) !== 0) {
                @chmod($f, 0600);
            }
        }
        self::quietOtherRootLogin(dirname(self::DROPIN), array_keys($files));
        if (!$changed) {
            return false;
        }
        foreach ($files as $path => $content) {
            $this->system->writeFile($path, $content, 0600, 'root', 'root');
        }
        [$code, $out] = $this->system->run(['sshd', '-t'], false);
        if ($code !== 0) {
            $this->restore($before);
            throw new ProvisioningException('sshd rejected the settings, so the previous ones were kept: ' . trim($out));
        }
        // Another settings file read first (or the main file, where Include isn't at its top) would win: check what sshd will really use.
        [$code, $out] = $this->system->run(['sshd', '-T', '-C', 'user=' . ServerLogins::GROUP . '-check,host=localhost,addr=127.0.0.1'], false);
        $wrong = $code === 0 ? self::overridden($out, self::admins() === []) : ['sshd -T failed: ' . trim($out)];
        if ($wrong !== []) {
            $this->restore($before);
            throw new ProvisioningException('Another SSH setting overrides ours, so the previous settings were kept: ' . implode('; ', $wrong)
                . '. Look in /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/ for it.');
        }
        // try-reload: on Ubuntu 24.04 sshd may be socket-activated and not running yet; it reads the files when it starts.
        $this->system->run(['systemctl', 'try-reload-or-restart', 'ssh']);
        return true;
    }

    /** Stop the revert timer and clear what's left of an earlier one, so its name can be used again. */
    private function disarm(): void
    {
        $this->system->run(['systemctl', 'stop', self::REVERT_UNIT . '.timer', self::REVERT_UNIT . '.service'], false);
        $this->system->run(['systemctl', 'reset-failed', self::REVERT_UNIT . '.timer', self::REVERT_UNIT . '.service'], false);
    }

    /**
     * Settings sshd would use (sshd -T output) that aren't ours, and limits
     * from elsewhere that could keep administrators out.
     * @return list<string>
     */
    public static function overridden(string $effective, bool $rootLogin): array
    {
        $have = [];
        foreach (explode("\n", strtolower($effective)) as $line) {
            [$k, $v] = array_pad(explode(' ', trim($line), 2), 2, '');
            $have[$k][] = $v;
        }
        $want = ['permitrootlogin' => $rootLogin ? 'without-password' : 'no', 'passwordauthentication' => 'no', 'kbdinteractiveauthentication' => 'no',
            'maxauthtries' => '4', 'permituserenvironment' => 'no', 'disableforwarding' => 'yes', 'banner' => self::BANNER];
        $wrong = [];
        foreach ($want as $k => $v) {
            $got = $have[$k][0] ?? '';
            // sshd -T writes prohibit-password as without-password on older versions.
            if ($got !== $v && !($v === 'without-password' && $got === 'prohibit-password')) {
                $wrong[] = "{$k} is {$got}, not {$v}";
            }
        }
        if (!in_array(ServerLogins::GROUP, $have['allowgroups'] ?? [], true)) {
            $wrong[] = 'AllowGroups does not include ' . ServerLogins::GROUP;
        }
        foreach (['allowusers', 'denyusers', 'denygroups'] as $k) {
            if (($have[$k] ?? []) !== []) {
                $wrong[] = "{$k} is set elsewhere (" . implode(' ', $have[$k]) . ')';
            }
        }
        return $wrong;
    }

    /**
     * Who will no longer be able to sign in: other accounts with keys, and
     * root's keys once root login is off. Told before, not refused.
     * @return list<string>
     */
    public static function lockedOut(bool $rootLogin): array
    {
        $out = [];
        $ok = [ServerLogins::GROUP, 'mh-sftp', 'mh-ssh'];
        foreach (file('/etc/passwd') ?: [] as $line) {
            [$name, , $uid, $gid, , $home, $shell] = array_pad(explode(':', trim($line)), 7, '');
            if ($name === 'root' || $name === '' || str_ends_with($shell, 'nologin') || str_ends_with($shell, 'false')) {
                continue;
            }
            $groups = [];
            foreach ($ok as $g) {
                if (in_array($name, (array) (posix_getgrnam($g)['members'] ?? []), true) || (posix_getgrnam($g)['gid'] ?? -1) === (int) $gid) {
                    $groups[] = $g;
                }
            }
            $keys = @file_get_contents(rtrim($home, '/') . '/.ssh/authorized_keys');
            if ($groups === [] && is_string($keys) && preg_match('/^(\S+ )?(ssh-|ecdsa-|sk-)/m', $keys)) {
                $out[] = "{$name} has SSH keys but isn't an administrator login, so it can no longer sign in";
            }
        }
        if (!$rootLogin && ($keys = @file_get_contents('/root/.ssh/authorized_keys')) !== false) {
            $names = [];
            foreach (explode("\n", $keys) as $line) {
                if (preg_match('/^(?:\S+ )?(?:ssh-|ecdsa-|sk-)\S+ \S+(?: (.+))?$/', trim($line), $m)) {
                    $names[] = trim($m[1] ?? '') ?: 'a key with no comment';
                }
            }
            if ($names) {
                $out[] = "root's keys stop working for SSH (" . implode(', ', $names) . '); they stay in place';
            }
        }
        return $out;
    }

    /** @param array<string, ?string> $files */
    private function restore(array $files): void
    {
        foreach ($files as $path => $content) {
            if ($content === null) {
                $this->system->removeFile($path);
            } else {
                $this->system->writeFile($path, $content, 0600, 'root', 'root');
            }
        }
    }

    /**
     * Apply, with the automatic revert armed. Returns what to tell the person.
     * @return list<string>
     */
    public function apply(int $now): array
    {
        if ($problems = $this->preflight()) {
            throw new ProvisioningException('Not applied: ' . implode('; ', $problems));
        }
        $before = [];
        foreach ([self::DROPIN, self::ADMINS_DROPIN] as $path) {
            $before[$path] = is_file($path) ? (string) file_get_contents($path) : null;
        }
        $state = self::state();
        // Keep the very first "before", so a second run inside the window still reverts to the original.
        if (($state['status'] ?? '') === 'pending' && isset($state['previous'])) {
            $before = (array) $state['previous'];
        }
        // Owner-only, as CIS asks: the main settings file and the host keys.
        $this->system->run(['chmod', '0600', '/etc/ssh/sshd_config'], false);
        foreach (glob('/etc/ssh/ssh_host_*_key') ?: [] as $key) {
            $this->system->run(['chmod', '0600', $key], false);
        }
        $this->write();
        $this->system->writeFile(self::STATE, (string) json_encode(['status' => 'pending', 'applied_at' => $now, 'previous' => $before]), 0600, 'root', 'root');
        $this->disarm();
        $this->system->run(['systemd-run', '--unit=' . self::REVERT_UNIT, '--on-active=' . self::REVERT_SECONDS, '--timer-property=AccuracySec=10s',
            PHP_BINARY, '/usr/local/bin/mh', 'security', 'ssh-revert']);
        $admins = self::admins();
        return [
            'SSH settings applied and sshd reloaded. This session stays open.',
            ...array_map(static fn (string $l): string => "Note: {$l}.", self::lockedOut($admins === [])),
            $admins === [] ? 'Root can still sign in with its key (no administrator login with a key is on this server yet).'
                : 'Root login is off. Administrators who can sign in here: ' . implode(', ', $admins) . '.',
            'Now open a NEW SSH session to this server and run: sudo mh security confirm-ssh',
            'If that isn\'t done within ' . intdiv(self::REVERT_SECONDS, 60) . ' minutes, the previous settings are put back by themselves.',
        ];
    }

    /** Called by the timer: put the previous settings back unless they were confirmed. */
    public function revert(): string
    {
        $state = self::state();
        if (($state['status'] ?? '') !== 'pending') {
            return 'nothing to put back (' . ($state['status'] ?? 'never applied') . ')';
        }
        $this->restore((array) ($state['previous'] ?? []));
        [$code, $out] = $this->system->run(['sshd', '-t'], false);
        if ($code === 0) {
            $this->system->run(['systemctl', 'try-reload-or-restart', 'ssh'], false);
        }
        $state['status'] = 'reverted';
        $state['reverted_at'] = time();
        $this->system->writeFile(self::STATE, (string) json_encode($state), 0600, 'root', 'root');
        return $code === 0 ? 'the previous SSH settings were put back (not confirmed in time)' : 'previous settings restored, but sshd -t reports: ' . trim($out);
    }

    /**
     * Confirm from a new session: the SSH login this command runs under must
     * have started after the settings were applied.
     */
    public function confirm(int $sessionStarted): string
    {
        $state = self::state();
        if (($state['status'] ?? '') !== 'pending') {
            return ($state['status'] ?? '') === 'confirmed' ? 'already confirmed' : throw new ProvisioningException('There is nothing to confirm: run mh security ssh-harden first.');
        }
        if ($sessionStarted <= (int) $state['applied_at']) {
            throw new ProvisioningException('Run this from a NEW SSH session (this one started before the settings changed), so we know a fresh login works.');
        }
        $this->disarm();
        $state['status'] = 'confirmed';
        $state['confirmed_at'] = time();
        unset($state['previous']);
        $this->system->writeFile(self::STATE, (string) json_encode($state), 0600, 'root', 'root');
        return 'Confirmed. The settings stay, and updates keep them current.';
    }

    /** After updates and admin-login changes: keep confirmed settings current (root login follows the admin logins). */
    public function reapply(): ?string
    {
        if ((self::state()['status'] ?? '') !== 'confirmed') {
            return null;
        }
        if (self::admins() === [] && !self::rootHasKey()) {
            return 'SSH settings left as they were: nobody would be able to sign in';
        }
        return $this->write() ? 'SSH settings updated (root login ' . (self::admins() === [] ? 'on' : 'off') . ')' : null;
    }

    /** When the SSH login this process belongs to started (unix time), or 0 if it isn't under one. */
    public static function sessionStarted(): int
    {
        $btime = 0;
        foreach (file('/proc/stat') ?: [] as $line) {
            if (str_starts_with($line, 'btime ')) {
                $btime = (int) substr($line, 6);
            }
        }
        $ticks = 100;
        $pid = getmypid();
        for ($i = 0; $i < 30 && $pid > 1; $i++) {
            $stat = @file_get_contents("/proc/{$pid}/stat");
            if (!is_string($stat) || !preg_match('/^\d+ \((.*)\) (.*)$/s', $stat, $m)) {
                return 0;
            }
            $f = explode(' ', $m[2]);
            // An sshd process for a login is named "sshd" (or sshd-session on newer OpenSSH); the listener is its parent.
            if (in_array($m[1], ['sshd', 'sshd-session'], true) && (int) $f[1] !== 1) {
                return $btime + intdiv((int) $f[19], $ticks);
            }
            $pid = (int) $f[1];
        }
        return 0;
    }

    /** @return array{kex: list<string>, ciphers: list<string>, macs: list<string>} */
    private function supported(): array
    {
        $q = function (string $what): array {
            [$code, $out] = $this->system->run(['ssh', '-Q', $what], false);
            return $code === 0 ? array_values(array_filter(array_map('trim', explode("\n", $out)))) : [];
        };
        return ['kex' => $q('kex'), 'ciphers' => $q('cipher'), 'macs' => $q('mac')];
    }
}
