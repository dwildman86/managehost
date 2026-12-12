<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\System;

/**
 * What each site on this server is built from: the packages in its composer.lock
 * and package-lock.json, read again whenever the live release changes (and daily).
 * The control server looks them up against advisory databases (PackageAudit).
 *
 * Lockfiles are read as the site user, with a time and size limit, so a site
 * can't point us at anything it couldn't read itself.
 */
final class Packages
{
    private const MAX_BYTES = 20 * 1024 * 1024;
    private const RESCAN = 86400;

    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    /** @return int sites whose packages were read again */
    public function collect(int $serverId, ?string $statePath = null, ?int $now = null): int
    {
        $now ??= time();
        $statePath ??= rtrim((string) \ManageHost\Core\Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/packages.json';
        $state = json_decode((string) @file_get_contents($statePath), true);
        $state = is_array($state) ? $state : [];
        $next = [];
        $done = 0;
        $sites = $this->db->all(
            "SELECT s.id, s.system_user FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE p.status = 'active' AND s.status = 'active'",
            [$serverId],
        );
        foreach ($sites as $s) {
            $id = (int) $s['id'];
            $user = (string) $s['system_user'];
            if (!Validator::systemUser($user)) {
                continue;
            }
            $files = self::lockfiles(Paths::siteHome($user));
            $mark = sha1(json_encode($files) ?: '');
            $old = $state[$id] ?? null;
            if (is_array($old) && ($old['mark'] ?? '') === $mark && (int) ($old['at'] ?? 0) > $now - self::RESCAN) {
                $next[$id] = $old;
                continue;
            }
            $packages = [];
            foreach ($files as $path => $_) {
                $data = $this->readAsUser($path, $user);
                if ($data === null || !is_array(json_decode($data, true))) {
                    continue 2; // unreadable or cut short: try again next run rather than forget what it has
                }
                $packages = array_merge($packages, str_ends_with($path, 'composer.lock') ? self::composer($data) : self::npm($data));
            }
            $this->store($id, $packages, $now);
            $next[$id] = ['mark' => $mark, 'at' => $now];
            $done++;
        }
        @file_put_contents($statePath, json_encode($next), LOCK_EX);
        return $done;
    }

    /**
     * The lockfiles of the code that is live: the current release, or the site's home and public/.
     * @return array<string, string> path => "inode:mtime:size"
     */
    public static function lockfiles(string $home): array
    {
        $roots = is_link("{$home}/current") ? ["{$home}/current"] : [$home, "{$home}/public"];
        $out = [];
        foreach (['composer.lock', 'package-lock.json'] as $name) {
            foreach ($roots as $root) {
                $path = "{$root}/{$name}";
                clearstatcache(true, $path);
                $st = @stat($path);
                if ($st !== false && ($st['mode'] & 0170000) === 0100000) {
                    $real = realpath($path) ?: $path;
                    $out[$path] = "{$real}:{$st['ino']}:{$st['mtime']}:{$st['size']}";
                    break;
                }
            }
        }
        return $out;
    }

    /** @return list<array{ecosystem: string, name: string, version: string, dev: int}> */
    public static function composer(string $json): array
    {
        $lock = json_decode($json, true);
        if (!is_array($lock)) {
            return [];
        }
        $out = [];
        foreach (['packages' => 0, 'packages-dev' => 1] as $key => $dev) {
            foreach ((array) ($lock[$key] ?? []) as $p) {
                if (!is_array($p) || !is_string($p['name'] ?? null) || !is_string($p['version'] ?? null)) {
                    continue;
                }
                $version = self::version($p['version']);
                if ($version === null || !preg_match('#^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$#', $p['name'])) {
                    continue; // dev-main and the like have no advisories to match
                }
                $out[] = ['ecosystem' => 'Packagist', 'name' => $p['name'], 'version' => $version, 'dev' => $dev];
            }
        }
        return $out;
    }

    /** package-lock.json, lockfile versions 1 to 3. @return list<array{ecosystem: string, name: string, version: string, dev: int}> */
    public static function npm(string $json): array
    {
        $lock = json_decode($json, true);
        if (!is_array($lock)) {
            return [];
        }
        $seen = [];
        if (is_array($lock['packages'] ?? null)) {
            foreach ($lock['packages'] as $path => $p) {
                if (!is_string($path) || ($i = strrpos($path, 'node_modules/')) === false || !is_array($p) || !empty($p['link'])) {
                    continue;
                }
                $name = substr($path, $i + strlen('node_modules/'));
                self::addNpm($seen, $name, $p['version'] ?? null, !empty($p['dev']));
            }
        } else {
            $walk = static function (array $deps) use (&$walk, &$seen): void {
                foreach ($deps as $name => $p) {
                    if (is_string($name) && is_array($p)) {
                        self::addNpm($seen, $name, $p['version'] ?? null, !empty($p['dev']));
                        if (is_array($p['dependencies'] ?? null)) {
                            $walk($p['dependencies']);
                        }
                    }
                }
            };
            $walk((array) ($lock['dependencies'] ?? []));
        }
        return array_values($seen);
    }

    /** @param array<string, array{ecosystem: string, name: string, version: string, dev: int}> $seen */
    private static function addNpm(array &$seen, string $name, mixed $version, bool $dev): void
    {
        if (!is_string($version) || !preg_match('#^(@[a-z0-9._~-]+/)?[a-z0-9._~-]+$#i', $name) || ($v = self::version($version)) === null) {
            return;
        }
        $key = "{$name}@{$v}";
        if (isset($seen[$key])) {
            $seen[$key]['dev'] = min($seen[$key]['dev'], (int) $dev); // needed at runtime anywhere wins
            return;
        }
        $seen[$key] = ['ecosystem' => 'npm', 'name' => mb_substr($name, 0, 214), 'version' => $v, 'dev' => (int) $dev];
    }

    /** A plain release version ("v1.2.3" → "1.2.3"), or null for branches, paths and URLs. */
    public static function version(string $v): ?string
    {
        $v = ltrim(trim($v), 'vV');
        return preg_match('/^\d+(\.\d+)*([-+][0-9A-Za-z.+-]+)?$/', $v) && strlen($v) <= 100 ? $v : null;
    }

    /** @param list<array{ecosystem: string, name: string, version: string, dev: int}> $packages */
    private function store(int $siteId, array $packages, int $now): void
    {
        $at = gmdate('Y-m-d H:i:s', $now);
        $this->db->transaction(function () use ($siteId, $packages, $at): void {
            $this->db->query("DELETE FROM site_packages WHERE site_id = ? AND ecosystem IN ('Packagist','npm')", [$siteId]);
            foreach (array_chunk($packages, 200) as $chunk) {
                $this->db->query(
                    'INSERT INTO site_packages (site_id, ecosystem, name, version, dev, seen_at) VALUES ' . implode(', ', array_fill(0, count($chunk), '(?, ?, ?, ?, ?, ?)'))
                    . ' ON DUPLICATE KEY UPDATE dev = LEAST(dev, VALUES(dev)), seen_at = VALUES(seen_at)',
                    array_merge(...array_map(static fn ($p) => [$siteId, $p['ecosystem'], $p['name'], $p['version'], $p['dev'], $at], $chunk)),
                );
            }
        });
    }

    private function readAsUser(string $path, string $user): ?string
    {
        [$code, $out] = $this->system->run([
            'timeout', '20', 'runuser', '-u', $user, '--',
            'dd', "if={$path}", 'bs=1048576', 'iflag=count_bytes', 'count=' . self::MAX_BYTES, 'status=none',
        ], false);
        return $code === 0 ? (string) $out : null;
    }
}
