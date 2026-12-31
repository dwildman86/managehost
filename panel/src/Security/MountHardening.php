<?php

declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * CIS Phase C: mount options for the places anyone can write. /dev/shm, /tmp and /var/tmp
 * get nodev,nosuid,noexec, so nothing dropped there can be run directly.
 *
 * /tmp and /var/tmp become bind mounts of folders on the same disk (not tmpfs: SQL imports
 * and backups can be large, and RAM is better spent on PHP and MySQL). Our lines sit in a
 * marked block of /etc/fstab, checked with findmnt --verify before they're kept. /dev/shm
 * changes at once; /tmp and /var/tmp at the next reboot, so nothing in use is pulled away.
 */
final class MountHardening
{
    public const BEGIN = '# BEGIN ManageHost CIS mounts (mh security mounts)';
    public const END = '# END ManageHost CIS mounts';
    public const SOURCE = '/var/lib/managehost-mounts';
    public const OPTIONS = 'nodev,nosuid,noexec';
    private const FSTAB = '/etc/fstab';

    public function __construct(private readonly System $system, private readonly string $fstab = self::FSTAB)
    {
    }

    /**
     * Our block for the targets not already in fstab another way (those are left alone).
     * @param array<string, string> $others target => the fstab line that already mounts it
     */
    public static function block(array $others): string
    {
        $lines = [self::BEGIN];
        if (!isset($others['/dev/shm'])) {
            $lines[] = 'tmpfs /dev/shm tmpfs defaults,' . self::OPTIONS . ' 0 0';
        }
        foreach (['/tmp' => 'tmp', '/var/tmp' => 'var-tmp'] as $target => $dir) {
            if (!isset($others[$target])) {
                $lines[] = self::SOURCE . "/{$dir} {$target} none bind," . self::OPTIONS . ' 0 0';
            }
        }
        $lines[] = self::END;
        return implode("\n", $lines) . "\n";
    }

    /** fstab without our block. */
    public static function strip(string $fstab): string
    {
        return (string) preg_replace('/^' . preg_quote(self::BEGIN, '/') . '\n.*?^' . preg_quote(self::END, '/') . '\n?/ms', '', $fstab);
    }

    /**
     * Lines outside our block that already mount one of our targets.
     * @return array<string, string>
     */
    public static function others(string $fstab): array
    {
        $out = [];
        foreach (explode("\n", self::strip($fstab)) as $line) {
            $f = preg_split('/\s+/', trim($line)) ?: [];
            if (count($f) >= 2 && !str_starts_with($f[0], '#') && in_array($f[1], ['/dev/shm', '/tmp', '/var/tmp'], true)) {
                $out[$f[1]] = trim($line);
            }
        }
        return $out;
    }

    /**
     * Where each target stands now: missing options, from /proc/self/mountinfo-style findmnt output.
     * @return array<string, array{mounted: bool, missing: list<string>}>
     */
    public static function current(callable $findmnt): array
    {
        $out = [];
        foreach (['/dev/shm', '/tmp', '/var/tmp'] as $target) {
            $opts = trim((string) $findmnt($target));
            $have = $opts === '' ? [] : explode(',', $opts);
            $out[$target] = ['mounted' => $opts !== '', 'missing' => array_values(array_diff(explode(',', self::OPTIONS), $have))];
        }
        return $out;
    }

    /**
     * Programs running right now from a place that's about to be noexec. Ours never do; an
     * attacker's often do. Either way they'd fail to start again after the change.
     * @return list<string>
     */
    public static function runningFromTemp(): array
    {
        $out = [];
        foreach (glob('/proc/[0-9]*/exe') ?: [] as $link) {
            $exe = @readlink($link);
            if (is_string($exe) && preg_match('#^/(tmp|var/tmp|dev/shm)/#', $exe)) {
                $out[] = basename(dirname($link)) . ' ' . $exe;
            }
        }
        return $out;
    }

    /** @return list<string> */
    public function status(): array
    {
        $fstab = (string) @file_get_contents($this->fstab);
        $ours = str_contains($fstab, self::BEGIN);
        $lines = ['Phase C: ' . ($ours ? 'set in /etc/fstab' : 'not applied')];
        foreach (self::current($this->findmnt(...)) as $target => $s) {
            $lines[] = sprintf('  %-9s %s', $target, !$s['mounted'] ? 'not a mount of its own' . ($ours ? ' (until the next reboot)' : '')
                : ($s['missing'] === [] ? 'nodev,nosuid,noexec' : 'missing ' . implode(',', $s['missing']) . ($ours ? ' (until the next reboot)' : '')));
        }
        foreach (self::others($fstab) as $target => $line) {
            $lines[] = "  {$target} is mounted by another fstab line, left as it is: {$line}";
        }
        foreach (self::runningFromTemp() as $p) {
            $lines[] = "  Running from a temporary folder: {$p}";
        }
        return $lines;
    }

    /**
     * Write our block, check fstab, remount /dev/shm now.
     * @return list<string>
     */
    public function apply(): array
    {
        $before = (string) @file_get_contents($this->fstab);
        if ($before === '') {
            throw new ProvisioningException('/etc/fstab is missing or empty: not changing it');
        }
        $others = self::others($before);
        foreach (['tmp' => '/tmp', 'var-tmp' => '/var/tmp'] as $dir => $target) {
            if (isset($others[$target])) {
                continue;
            }
            $src = self::SOURCE . "/{$dir}";
            if (!is_dir($src)) {
                $this->system->run(['install', '-d', '-m', '0755', self::SOURCE]);
                $this->system->run(['install', '-d', '-m', '1777', $src]);
                // /var/tmp is kept across reboots: bring what's there now along.
                if ($target === '/var/tmp' && is_dir('/var/tmp')) {
                    $this->system->run(['cp', '-a', '/var/tmp/.', "{$src}/"]);
                }
            }
            chmod($src, 01777);
        }
        $after = rtrim(self::strip($before), "\n") . "\n\n" . self::block($others);
        if ($after !== $before) {
            // Only problems our lines add count: an older line findmnt dislikes isn't ours to judge.
            $already = $this->verifyErrors();
            copy($this->fstab, $this->fstab . '.managehost-before-cis');
            file_put_contents($this->fstab, $after);
            [$errors, $out] = $this->verifyErrorsWithOutput();
            if ($errors > $already) {
                file_put_contents($this->fstab, $before);
                throw new ProvisioningException('findmnt found a problem, so /etc/fstab was put back: ' . trim($out));
            }
            $this->system->run(['systemctl', 'daemon-reload'], false);
        }
        $lines = [$after !== $before ? 'Written to /etc/fstab (the previous copy is /etc/fstab.managehost-before-cis).' : '/etc/fstab already has these settings.'];
        if (!isset($others['/dev/shm'])) {
            [$code, $out] = $this->system->run(['mount', '-o', 'remount,' . self::OPTIONS, '/dev/shm'], false);
            $lines[] = $code === 0 ? '/dev/shm: nodev,nosuid,noexec now.' : '/dev/shm: could not be changed now (' . trim($out) . '); it will be at the next reboot.';
        }
        foreach ($others as $target => $line) {
            $lines[] = "{$target} is mounted by another fstab line, so it was left as it is: {$line}";
        }
        foreach (self::runningFromTemp() as $p) {
            $lines[] = "Warning: running from a temporary folder, which won't start from there after the reboot: {$p}";
        }
        $lines[] = '/tmp and /var/tmp change at the next reboot. Reboot this server when it suits (one server at a time), then check with: sudo mh security mounts';
        return $lines;
    }

    /**
     * Take our block out. /dev/shm gets exec back now; /tmp and /var/tmp return to plain folders at the next reboot.
     * @return list<string>
     */
    public function revert(): array
    {
        $before = (string) @file_get_contents($this->fstab);
        if (!str_contains($before, self::BEGIN)) {
            return ['Phase C is not in /etc/fstab: nothing to undo.'];
        }
        file_put_contents($this->fstab, rtrim(self::strip($before), "\n") . "\n");
        $this->system->run(['systemctl', 'daemon-reload'], false);
        $this->system->run(['mount', '-o', 'remount,exec,suid,dev', '/dev/shm'], false);
        return ['Removed from /etc/fstab. /dev/shm allows running programs again now; /tmp and /var/tmp go back to plain folders at the next reboot.'];
    }

    private function verifyErrors(): int
    {
        return $this->verifyErrorsWithOutput()[0];
    }

    /** @return array{0: int, 1: string} errors and parse errors findmnt --verify finds in fstab */
    private function verifyErrorsWithOutput(): array
    {
        [$code, $out] = $this->system->run(['findmnt', '--verify', '--tab-file', $this->fstab], false);
        if (preg_match('/(\d+) parse errors?, (\d+) errors?/', $out, $m)) {
            return [(int) $m[1] + (int) $m[2], $out];
        }
        return [$code === 0 ? 0 : 1, $out];
    }

    private function findmnt(string $target): string
    {
        [$code, $out] = $this->system->run(['findmnt', '-n', '-o', 'OPTIONS', '--mountpoint', $target], false);
        return $code === 0 ? trim($out) : '';
    }
}
