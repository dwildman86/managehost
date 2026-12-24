<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Database;

/**
 * Is the code that's live still the code that was deployed?
 *
 * When a release is built, a manifest of every file in it (sha256, and the target of each
 * link) is written outside the release, root-owned, where the site's user can't change it.
 * Each server then compares its live release with the manifest every hour (and on demand):
 * files added, changed or removed since the deploy are reported, and a PHP file among them,
 * the usual sign of a web shell, raises a critical alert.
 *
 * Shared folders (storage, uploads) are links out of the release and aren't followed: they're
 * meant to change. "Accept" re-records the manifest from the live files, after a change that
 * was meant (a hotfix made on the server).
 */
final class CodeDrift
{
    /** Past this many files only PHP files are fingerprinted (the rest are counted). */
    public const MAX_FILES = 60000;
    public const MAX_LIST = 200;
    public const PHP = '/\.(php|phtml|php[3-8]|phar|inc|phps|pht)$/i';
    /** Written by apps at run time inside their code, not code: ignored. */
    public const RUNTIME = [
        '#(^|/)bootstrap/cache/#', '#(^|/)var/(cache|log|sessions)/#', '#(^|/)\.phpunit\.result\.cache$#', '#(^|/)storage/framework/#',
        '#(^|/)wp-content/(cache|upgrade|uploads)/#', '#(^|/)\.user\.ini$#', '#(^|/)error_log$#', '#\.log$#',
    ];

    public function __construct(private readonly Database $db)
    {
    }

    public static function manifestPath(string $home, string $releaseId): string
    {
        return "{$home}/releases/.manifests/{$releaseId}.json";
    }

    /**
     * Fingerprint every file under $dir.
     * @return array{files: array<string, string>, partial: bool}
     */
    public static function fingerprint(string $dir): array
    {
        $dir = rtrim($dir, '/');
        $files = [];
        $count = 0;
        $partial = false;
        // Without FOLLOW_SYMLINKS, linked folders (shared storage) are listed but not entered.
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::SELF_FIRST);
        foreach ($it as $path => $f) {
            /** @var \SplFileInfo $f */
            $rel = substr((string) $path, strlen($dir) + 1);
            if (self::runtime($rel)) {
                continue;
            }
            if ($f->isLink()) {
                $files[$rel] = 'link:' . (string) @readlink((string) $path);
                continue; // never followed
            }
            if ($f->isDir()) {
                continue;
            }
            $count++;
            if ($count > self::MAX_FILES && !preg_match(self::PHP, $rel)) {
                $partial = true;
                continue;
            }
            $files[$rel] = (string) @hash_file('sha256', (string) $path);
        }
        ksort($files);
        return ['files' => $files, 'partial' => $partial];
    }

    /** Record what a release holds (at the end of its build). */
    public static function record(string $home, string $releaseId, string $dir): int
    {
        $fp = self::fingerprint($dir);
        $path = self::manifestPath($home, $releaseId);
        if (!is_dir(dirname($path))) {
            mkdir(dirname($path), 0700, true);
        }
        $tmp = $path . '.tmp';
        file_put_contents($tmp, json_encode(['release' => $releaseId, 'at' => gmdate('c'), 'partial' => $fp['partial'], 'files' => $fp['files']], JSON_UNESCAPED_SLASHES));
        chmod($tmp, 0600);
        rename($tmp, $path);
        return count($fp['files']);
    }

    /**
     * Compare a release folder with its manifest.
     * @return array{status: string, added: list<string>, changed: list<string>, removed: list<string>, php: int}
     */
    public static function compare(string $home, string $releaseId, string $dir): array
    {
        $m = json_decode((string) @file_get_contents(self::manifestPath($home, $releaseId)), true);
        if (!is_array($m) || !is_array($m['files'] ?? null)) {
            return ['status' => 'unknown', 'added' => [], 'changed' => [], 'removed' => [], 'php' => 0];
        }
        $want = $m['files'];
        $have = self::fingerprint($dir)['files'];
        $added = array_values(array_diff(array_keys($have), array_keys($want)));
        $removed = array_values(array_diff(array_keys($want), array_keys($have)));
        $changed = [];
        foreach ($have as $f => $h) {
            if (isset($want[$f]) && $want[$f] !== $h) {
                $changed[] = $f;
            }
        }
        if (!empty($m['partial'])) {
            // Files beyond the limit were only counted: unfingerprinted ones aren't news.
            $added = array_values(array_filter($added, static fn ($f) => preg_match(self::PHP, $f)));
            $removed = array_values(array_filter($removed, static fn ($f) => preg_match(self::PHP, $f)));
        }
        $php = count(array_filter([...$added, ...$changed], static fn ($f) => preg_match(self::PHP, $f) || str_starts_with((string) ($have[$f] ?? ''), 'link:')));
        return [
            'status' => $added === [] && $changed === [] && $removed === [] ? 'clean' : 'changed',
            'added' => $added, 'changed' => $changed, 'removed' => $removed, 'php' => $php,
        ];
    }

    private static function runtime(string $rel): bool
    {
        foreach (self::RUNTIME as $re) {
            if (preg_match($re, $rel)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check one site on this server and record the result.
     * @param array<string, mixed> $site with id, system_user
     */
    public function check(array $site, int $serverId, string $home, bool $accept = false, ?int $now = null): ?array
    {
        $now ??= time();
        $current = @readlink("{$home}/current");
        if (!is_string($current) || !preg_match('#^releases/([\w.-]+)$#', $current, $m) || !is_dir("{$home}/{$current}")) {
            return null; // not deployed from git here
        }
        $releaseId = $m[1];
        $dir = "{$home}/releases/{$releaseId}";
        if ($accept) {
            self::record($home, $releaseId, $dir);
        }
        $r = self::compare($home, $releaseId, $dir);
        if ($r['status'] === 'unknown') {
            // Released before v0.77.0: start from what's there now.
            self::record($home, $releaseId, $dir);
            $r = self::compare($home, $releaseId, $dir);
        }
        $list = [];
        foreach (['added' => 'added', 'changed' => 'changed', 'removed' => 'removed'] as $k => $what) {
            foreach (array_slice($r[$k], 0, self::MAX_LIST) as $f) {
                $list[] = ['file' => $f, 'what' => $what, 'php' => (bool) preg_match(self::PHP, $f)];
            }
        }
        usort($list, static fn ($a, $b) => [$b['php'], $a['file']] <=> [$a['php'], $b['file']]);
        $row = [
            'release_id' => $releaseId, 'status' => $r['status'],
            'added' => count($r['added']), 'changed' => count($r['changed']), 'removed' => count($r['removed']), 'php_changes' => $r['php'],
            'findings' => json_encode(array_slice($list, 0, self::MAX_LIST), JSON_UNESCAPED_SLASHES), 'checked_at' => gmdate('Y-m-d H:i:s', $now),
        ];
        $siteId = (int) $site['id'];
        if ($this->db->scalar('SELECT 1 FROM code_drift WHERE site_id = ? AND server_id = ?', [$siteId, $serverId])) {
            $this->db->update('code_drift', $row, 'site_id = ? AND server_id = ?', [$siteId, $serverId]);
        } else {
            $this->db->insert('code_drift', $row + ['site_id' => $siteId, 'server_id' => $serverId]);
        }
        return $row;
    }

    /** Remove the manifests of releases that are gone. */
    public static function prune(string $home): void
    {
        foreach (glob("{$home}/releases/.manifests/*.json") ?: [] as $f) {
            if (!is_dir("{$home}/releases/" . basename($f, '.json'))) {
                @unlink($f);
            }
        }
    }
}
