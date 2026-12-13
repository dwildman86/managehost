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
 *
 * The panel itself rewrites configuration under /etc in normal work: a
 * site's WAF rules, Redis and database-proxy settings, the isolation rules.
 * Every file it writes or removes there is recorded (content hash, mode,
 * owner, group) in managed.json. A change is explained when the file is
 * exactly what the panel last wrote, or gone because the panel removed it.
 * The same file edited by anyone else, or its permissions changed, is
 * still reported. A new baseline starts the record again.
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
        // The baseline now holds what the panel wrote: start its record again.
        self::updateManaged(static fn (array $m): array => []);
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

        // Files the panel wrote (or removed) itself since the baseline, exactly as it left them.
        $managed = self::explainManaged($found, self::managed());
        $found = $managed['found'];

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
            'accepted_managed' => $managed['count'],
        ];
        $this->write($result);
        if (!$clean) {
            $this->system->log(sprintf('integrity: %d added, %d removed, %d changed, %d packaged file(s) failing verification', ...array_values($result['counts'])));
        }
        return $result;
    }

    private static function managedFile(): string
    {
        return self::stateDir() . '/managed.json';
    }

    /**
     * Note a file the panel wrote ($content) or removed (null) under /etc.
     * Does nothing where integrity monitoring isn't set up.
     */
    public static function recordManaged(string $path, ?string $content, int $mode = 0644, ?string $owner = null, ?string $group = null): void
    {
        // Where AIDE watches files the panel writes; elsewhere nothing is recorded.
        if (!str_starts_with($path, (string) Config::get('paths.integrity_managed', '/etc/')) || !is_dir(self::stateDir())) {
            return;
        }
        $entry = null;
        if ($content !== null) {
            clearstatcache(true, $path);
            $st = @stat($path);
            $entry = ['sha256' => hash('sha256', $content), 'mode' => $mode & 07777,
                'uid' => $st ? (int) $st['uid'] : null, 'gid' => $st ? (int) $st['gid'] : null];
        }
        try {
            self::updateManaged(static function (array $m) use ($path, $entry): array {
                $m[$path] = $entry;
                return $m;
            });
        } catch (\Throwable $e) {
            error_log("integrity: could not record {$path}: {$e->getMessage()}");
        }
    }

    /** @return array<string, array{sha256: string, mode: int, uid: ?int, gid: ?int}|null> */
    public static function managed(): array
    {
        $m = json_decode((string) @file_get_contents(self::managedFile()), true);
        return is_array($m) ? $m : [];
    }

    /** @param callable(array<string, mixed>): array<string, mixed> $change */
    private static function updateManaged(callable $change): void
    {
        if (!is_dir(self::stateDir())) {
            return;
        }
        $fh = fopen(self::managedFile(), 'c+');
        if ($fh === false) {
            throw new \RuntimeException('cannot open ' . self::managedFile());
        }
        try {
            flock($fh, LOCK_EX);
            $m = json_decode((string) stream_get_contents($fh), true);
            $m = $change(is_array($m) ? $m : []);
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string) json_encode($m, JSON_UNESCAPED_SLASHES));
            fflush($fh);
            @chmod(self::managedFile(), 0600);
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    /**
     * Take out of AIDE's findings the files that are exactly as the panel left them.
     * @param array{added: list<string>, removed: list<string>, changed: list<string>} $found
     * @param array<string, mixed> $managed
     * @param callable(string): ?array{sha256: string, mode: int, uid: int, gid: int} $probe how a file is now (tests)
     * @return array{found: array{added: list<string>, removed: list<string>, changed: list<string>}, count: int}
     */
    public static function explainManaged(array $found, array $managed, ?callable $probe = null): array
    {
        $probe ??= static function (string $p): ?array {
            clearstatcache(true, $p);
            $st = @stat($p);
            if ($st === false || !is_file($p)) {
                return null;
            }
            return ['sha256' => (string) hash_file('sha256', $p), 'mode' => $st['mode'] & 07777, 'uid' => (int) $st['uid'], 'gid' => (int) $st['gid']];
        };
        $count = 0;
        $asWritten = static function (string $p) use ($managed, $probe): bool {
            $want = $managed[$p] ?? null;
            if (!is_array($want)) {
                return false;
            }
            $now = $probe($p);
            return $now !== null && $now['sha256'] === $want['sha256'] && $now['mode'] === (int) $want['mode']
                && ($want['uid'] === null || $now['uid'] === (int) $want['uid']) && ($want['gid'] === null || $now['gid'] === (int) $want['gid']);
        };
        foreach (['added', 'changed'] as $k) {
            $keep = array_values(array_filter($found[$k], static fn (string $p): bool => !$asWritten($p)));
            $count += count($found[$k]) - count($keep);
            $found[$k] = $keep;
        }
        $keep = array_values(array_filter($found['removed'], static fn (string $p): bool => !(array_key_exists($p, $managed) && $managed[$p] === null && $probe($p) === null)));
        $count += count($found['removed']) - count($keep);
        $found['removed'] = $keep;
        return ['found' => $found, 'count' => $count];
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
