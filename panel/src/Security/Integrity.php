<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * File integrity monitoring (PCI DSS 11.5.2) with AIDE.
 *
 * Every day `mh integrity check` compares programs, libraries, /boot, /etc
 * and the panel's code with a baseline. Anything added, removed or changed
 * is reported until an administrator accepts it (`mh integrity accept`).
 * Updates and patching take a new baseline themselves.
 *
 * Package updates (unattended or not) also change watched files. When apt
 * has run since the baseline, a change is accepted only if a package owns
 * the file AND dpkg still verifies it against that package's checksums.
 * Everything else, such as a new file in /usr/local/bin or an edited
 * config, is still reported. `dpkg --verify` runs on every check too, so a
 * packaged program altered behind dpkg's back shows up. Files that already
 * failed verification when the baseline was taken (replaced through
 * alternatives or package hooks) are reported only if they change again.
 */
final class Integrity
{
    private const KEEP = 100; // paths kept per list in the status file

    public function __construct(private readonly System $system)
    {
    }

    public static function stateDir(): string
    {
        return rtrim((string) Config::get('paths.integrity', '/var/lib/managehost-state/integrity'), '/');
    }

    public static function configFile(): string
    {
        return (string) Config::get('paths.aide_conf', '/etc/managehost/aide.conf');
    }

    /** @return array<string, mixed>|null the last check's result */
    public static function status(): ?array
    {
        $s = @file_get_contents(self::stateDir() . '/status.json');
        $s = is_string($s) ? json_decode($s, true) : null;
        return is_array($s) ? $s : null;
    }

    public static function available(): bool
    {
        return is_file(self::configFile()) && (is_executable('/usr/bin/aide') || is_executable('/usr/sbin/aide'));
    }

    /** Take a new baseline of how things are now. */
    public function accept(string $reason): void
    {
        self::available() || throw new ProvisioningException('AIDE is not set up on this server (the installer adds it)');
        $dir = self::stateDir();
        $this->system->ensureDir($dir, 0750, 'root', 'root');
        [$code, $out] = $this->system->run(['nice', '-n', '19', 'aide', '--init', '-c', self::configFile()], false);
        if (!is_file("{$dir}/aide.db.new")) {
            throw new ProvisioningException('AIDE could not take a baseline: ' . mb_substr(trim($out), -400) . " (exit {$code})");
        }
        rename("{$dir}/aide.db.new", "{$dir}/aide.db");
        chmod("{$dir}/aide.db", 0600);
        // Packaged files that already differ (replaced by alternatives, hooks, pip) belong to the baseline too.
        [, $verify] = $this->system->run(['dpkg', '--verify'], false);
        $known = [];
        foreach (self::parseDpkgVerify($verify) as $path) {
            $known[$path] = is_file($path) ? (string) hash_file('sha256', $path) : '';
        }
        file_put_contents("{$dir}/dpkg-baseline.json", json_encode($known, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        $line = gmdate('c') . " baseline taken: {$reason}\n";
        file_put_contents("{$dir}/history.log", $line, FILE_APPEND);
        $this->system->log("integrity baseline taken ({$reason})");
        $this->write(['status' => 'clean', 'checked_at' => gmdate('c'), 'baseline_at' => gmdate('c'), 'baseline_reason' => $reason,
            'added' => [], 'removed' => [], 'changed' => [], 'packages' => [], 'counts' => ['added' => 0, 'removed' => 0, 'changed' => 0, 'packages' => 0], 'accepted_after_updates' => 0]);
    }

    /** @return array<string, mixed> the result, also saved for host checks */
    public function check(): array
    {
        self::available() || throw new ProvisioningException('AIDE is not set up on this server (the installer adds it)');
        $dir = self::stateDir();
        if (!is_file("{$dir}/aide.db")) {
            $this->accept('first baseline');
            return self::status() ?? [];
        }
        [$code, $out] = $this->system->run(['nice', '-n', '19', 'aide', '--check', '-c', self::configFile()], false);
        if ($code >= 14) { // 14+ are AIDE's own errors; 0-7 are differences found
            $result = ['status' => 'error', 'error' => mb_substr(trim($out), -400)] + (self::status() ?? []);
            $result['checked_at'] = gmdate('c');
            $this->write($result);
            return $result;
        }
        $found = self::parseAide($out);

        // Package updates since the baseline explain changes to files they own that dpkg still verifies.
        [, $verify] = $this->system->run(['dpkg', '--verify'], false);
        $tampered = self::newFailures(self::parseDpkgVerify($verify), self::knownFailures());
        $accepted = 0;
        $baselineAt = (int) @filemtime("{$dir}/aide.db");
        $aptRan = (int) @filemtime('/var/log/dpkg.log') > $baselineAt;
        if ($aptRan && ($found['added'] || $found['removed'] || $found['changed'])) {
            $owned = $this->owned([...$found['added'], ...$found['changed']]);
            $explained = static fn (string $p): bool => isset($owned[$p]) && !in_array($p, $tampered, true);
            foreach (['added', 'changed'] as $k) {
                $keep = array_values(array_filter($found[$k], static fn ($p) => !$explained($p)));
                $accepted += count($found[$k]) - count($keep);
                $found[$k] = $keep;
            }
            // Removed files can't be verified; removals that came with package updates are accepted when nothing else is left.
            if (!$found['added'] && !$found['changed']) {
                $accepted += count($found['removed']);
                $found['removed'] = [];
            }
            if (!$found['added'] && !$found['changed'] && !$found['removed'] && !$tampered) {
                $this->accept("package updates ({$accepted} file(s))");
                $result = self::status() ?? [];
                $result['accepted_after_updates'] = $accepted;
                $this->write($result);
                return $result;
            }
        }

        $clean = !$found['added'] && !$found['removed'] && !$found['changed'] && !$tampered;
        $previous = self::status() ?? [];
        $result = [
            'status' => $clean ? 'clean' : 'changed',
            'checked_at' => gmdate('c'),
            'baseline_at' => $previous['baseline_at'] ?? gmdate('c', $baselineAt),
            'baseline_reason' => $previous['baseline_reason'] ?? null,
            'added' => array_slice($found['added'], 0, self::KEEP),
            'removed' => array_slice($found['removed'], 0, self::KEEP),
            'changed' => array_slice($found['changed'], 0, self::KEEP),
            'packages' => array_slice($tampered, 0, self::KEEP),
            'counts' => ['added' => count($found['added']), 'removed' => count($found['removed']), 'changed' => count($found['changed']), 'packages' => count($tampered)],
            'accepted_after_updates' => $accepted,
        ];
        $this->write($result);
        if (!$clean) {
            $this->system->log(sprintf('integrity: %d added, %d removed, %d changed, %d packaged file(s) failing verification', ...array_values($result['counts'])));
        }
        return $result;
    }

    /** One line for host checks and lists. @param array<string, mixed> $s */
    public static function summary(array $s): string
    {
        $c = (array) ($s['counts'] ?? []);
        $parts = [];
        foreach (['added' => 'added', 'removed' => 'removed', 'changed' => 'changed', 'packages' => 'packaged files failing dpkg --verify'] as $k => $label) {
            if ((int) ($c[$k] ?? 0) > 0) {
                $parts[] = ((int) $c[$k]) . " {$label}";
            }
        }
        return implode(', ', $parts);
    }

    /**
     * AIDE's report (report_level=list_entries): the paths under "Added",
     * "Removed" and "Changed entries". Directories whose only change is
     * their contents are left out: the files themselves are listed.
     * @return array{added: list<string>, removed: list<string>, changed: list<string>}
     */
    public static function parseAide(string $report): array
    {
        $out = ['added' => [], 'removed' => [], 'changed' => []];
        $section = null;
        foreach (preg_split('/\R/', $report) ?: [] as $line) {
            if (preg_match('/^(Added|Removed|Changed) entries:\s*$/', $line, $m)) {
                $section = strtolower($m[1]);
                continue;
            }
            if (preg_match('/^(Detailed information|The attributes of)/', $line)) {
                $section = null;
                continue;
            }
            if ($section === null || !preg_match('/^([a-zA-Z!?])\S*.*?: (\/.*)$/', $line, $m)) {
                continue;
            }
            if ($section === 'changed' && $m[1] === 'd') {
                continue;
            }
            $out[$section][] = $m[2];
        }
        return $out;
    }

    /**
     * `dpkg --verify`: packaged files whose checksum no longer matches.
     * Configuration files (marked c) are meant to be edited and are left out.
     * @return list<string>
     */
    public static function parseDpkgVerify(string $output): array
    {
        $out = [];
        foreach (preg_split('/\R/', $output) ?: [] as $line) {
            if (preg_match('/^(\S{9}) ([ c]) (\/.+)$/', $line, $m) && $m[2] !== 'c' && $m[1][2] === '5') {
                $out[] = $m[3];
            }
        }
        return $out;
    }

    /** @return array<string, string> path => sha256 when the baseline was taken */
    private static function knownFailures(): array
    {
        $s = @file_get_contents(self::stateDir() . '/dpkg-baseline.json');
        $s = is_string($s) ? json_decode($s, true) : null;
        return is_array($s) ? $s : [];
    }

    /**
     * Packaged files failing verification that weren't at the baseline, or
     * whose contents changed again since.
     * @param list<string> $failing @param array<string, string> $known @return list<string>
     */
    public static function newFailures(array $failing, array $known, ?callable $hash = null): array
    {
        $hash ??= static fn (string $p): string => is_file($p) ? (string) hash_file('sha256', $p) : '';
        return array_values(array_filter($failing, static fn ($p) => !isset($known[$p]) || $known[$p] !== $hash($p)));
    }

    /** `dpkg -S` output: the paths some package owns. @return array<string, true> */
    public static function parseDpkgSearch(string $output): array
    {
        $out = [];
        foreach (preg_split('/\R/', $output) ?: [] as $line) {
            if (!str_starts_with($line, 'diversion ') && preg_match('/^[^\/\s][^\/]*: (\/.+)$/', $line, $m)) {
                $out[$m[1]] = true;
            }
        }
        return $out;
    }

    /** @param list<string> $paths @return array<string, true> */
    private function owned(array $paths): array
    {
        $owned = [];
        foreach (array_chunk($paths, 300) as $chunk) {
            [, $out] = $this->system->run(['dpkg', '-S', ...$chunk], false);
            $owned += self::parseDpkgSearch($out);
        }
        return $owned;
    }

    /** @param array<string, mixed> $status */
    private function write(array $status): void
    {
        $dir = self::stateDir();
        $this->system->ensureDir($dir, 0750, 'root', 'root');
        file_put_contents("{$dir}/status.json.tmp", json_encode($status, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        rename("{$dir}/status.json.tmp", "{$dir}/status.json");
    }
}
