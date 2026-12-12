<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Known vulnerabilities in the packages sites run.
 *
 *  - Composer and npm packages (site_packages, from the lockfiles) are looked up
 *    in OSV (osv.dev), which gathers GitHub's, PHP's and npm's advisories. New
 *    versions are looked up within minutes of a deploy; everything again daily.
 *  - WordPress core, plugins and themes (from the WordPress manager's inventory)
 *    are matched against Wordfence Intelligence's free vulnerability feed, when an
 *    API key is set (audit.wordfence_key).
 *
 * Findings go to site_vulns with when each was first seen; those that go away are
 * recorded as fixed. Alerts email new critical and high findings in runtime packages.
 */
final class PackageAudit
{
    public const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'];
    private const OSV = 'https://api.osv.dev/v1';
    private const WORDFENCE = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner';

    /** @var \Closure(string, string, ?string, array<string, string>): array{0: int, 1: string} */
    private \Closure $http;

    /** @param ?\Closure(string, string, ?string, array<string, string>): array{0: int, 1: string} $http method, url, JSON body, headers → status, body */
    public function __construct(private readonly Database $db, ?\Closure $http = null)
    {
        $this->http = $http ?? self::curl(...);
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('audit.enabled', true);
    }

    /**
     * Look up what's new or due, then bring each site's findings up to date.
     * @return array{looked_up: int, findings: int}
     */
    public function run(?int $now = null, int $limit = 1000): array
    {
        $now ??= time();
        $this->wordpressInventory($now);
        $looked = $this->lookUp($now, $limit);
        if (trim((string) Config::get('audit.wordfence_key', '')) !== '') {
            $this->wordfence($now);
        }
        return ['looked_up' => $looked, 'findings' => $this->refresh($now)];
    }

    /** WordPress core, plugins and themes as the WordPress manager last listed them. */
    private function wordpressInventory(int $now): void
    {
        $at = gmdate('Y-m-d H:i:s', $now);
        foreach ($this->db->all("SELECT w.site_id, w.core_version, w.plugins, w.themes FROM wordpress_sites w JOIN sites s ON s.id = w.site_id WHERE s.status = 'active'") as $w) {
            $rows = [];
            if (($v = Packages::version((string) $w['core_version'])) !== null) {
                $rows[] = ['wordpress-core', 'wordpress', $v];
            }
            foreach (['plugins' => 'wordpress-plugin', 'themes' => 'wordpress-theme'] as $col => $eco) {
                foreach ((array) json_decode((string) $w[$col], true) as $p) {
                    if (is_array($p) && is_string($p['name'] ?? null) && preg_match('/^[a-z0-9_.-]{1,200}$/i', $p['name']) && ($v = Packages::version((string) ($p['version'] ?? ''))) !== null) {
                        $rows[] = [$eco, strtolower($p['name']), $v];
                    }
                }
            }
            $this->db->transaction(function () use ($w, $rows, $at): void {
                $this->db->query("DELETE FROM site_packages WHERE site_id = ? AND ecosystem LIKE 'wordpress-%'", [$w['site_id']]);
                foreach ($rows as [$eco, $name, $version]) {
                    $this->db->query('INSERT IGNORE INTO site_packages (site_id, ecosystem, name, version, dev, seen_at) VALUES (?, ?, ?, ?, 0, ?)', [$w['site_id'], $eco, $name, $version, $at]);
                }
            });
        }
    }

    /** Composer and npm package versions never looked up, then those looked up longest ago (daily). */
    private function lookUp(int $now, int $limit): int
    {
        $due = $this->db->all(
            "SELECT DISTINCT p.ecosystem, p.name, p.version FROM site_packages p
               LEFT JOIN package_checks c ON c.ecosystem = p.ecosystem AND c.name = p.name AND c.version = p.version
              WHERE p.ecosystem IN ('Packagist','npm') AND (c.checked_at IS NULL OR c.checked_at < ?)
              ORDER BY c.checked_at IS NOT NULL, c.checked_at LIMIT " . max(1, $limit),
            [gmdate('Y-m-d H:i:s', $now - 86400)],
        );
        if ($due === []) {
            return 0;
        }
        $at = gmdate('Y-m-d H:i:s', $now);
        $details = [];
        foreach (array_chunk($due, 500) as $chunk) {
            $queries = array_map(static fn ($p) => ['package' => ['ecosystem' => $p['ecosystem'], 'name' => $p['name']], 'version' => $p['version']], $chunk);
            [$status, $body] = ($this->http)('POST', self::OSV . '/querybatch', json_encode(['queries' => $queries]) ?: '', []);
            $results = json_decode($body, true)['results'] ?? null;
            if ($status !== 200 || !is_array($results) || count($results) !== count($chunk)) {
                throw new \RuntimeException("OSV lookup failed (HTTP {$status})");
            }
            foreach ($chunk as $i => $p) {
                $ids = [];
                foreach ((array) ($results[$i]['vulns'] ?? []) as $v) {
                    if (is_string($v['id'] ?? null) && preg_match('/^[A-Za-z0-9._:-]{1,100}$/', $v['id'])) {
                        $ids[] = $v['id'];
                    }
                }
                $vulns = [];
                foreach ($ids as $id) {
                    $details[$id] ??= $this->osvVuln($id);
                    if ($details[$id] !== null) {
                        $vulns[$id] = $details[$id];
                    }
                }
                $this->db->transaction(function () use ($p, $vulns, $at): void {
                    $this->db->query('DELETE FROM package_vulns WHERE ecosystem = ? AND name = ? AND version = ?', [$p['ecosystem'], $p['name'], $p['version']]);
                    foreach ($vulns as $id => $v) {
                        $this->db->insert('package_vulns', [
                            'ecosystem' => $p['ecosystem'], 'name' => $p['name'], 'version' => $p['version'], 'vuln_id' => $id,
                            'aliases' => $v['aliases'], 'summary' => $v['summary'], 'severity' => $v['severity'],
                            'fixed' => self::osvFixed($v['affected'], $p['ecosystem'], $p['name'], $p['version']), 'url' => $v['url'],
                        ]);
                    }
                    $this->db->query(
                        'INSERT INTO package_checks (ecosystem, name, version, checked_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE checked_at = VALUES(checked_at)',
                        [$p['ecosystem'], $p['name'], $p['version'], $at],
                    );
                });
            }
        }
        return count($due);
    }

    /** @return ?array{aliases: ?string, summary: string, severity: string, url: string, affected: array<mixed>} */
    private function osvVuln(string $id): ?array
    {
        [$status, $body] = ($this->http)('GET', self::OSV . '/vulns/' . rawurlencode($id), null, []);
        $v = json_decode($body, true);
        if ($status !== 200 || !is_array($v)) {
            return null;
        }
        $aliases = array_values(array_filter((array) ($v['aliases'] ?? []), 'is_string'));
        $summary = trim((string) ($v['summary'] ?? '')) ?: trim(strtok((string) ($v['details'] ?? ''), "\n") ?: '') ?: $id;
        $url = "https://osv.dev/vulnerability/{$id}";
        foreach ((array) ($v['references'] ?? []) as $r) {
            if (($r['type'] ?? '') === 'ADVISORY' && is_string($r['url'] ?? null) && str_starts_with($r['url'], 'https://')) {
                $url = $r['url'];
                break;
            }
        }
        return [
            'aliases' => $aliases === [] ? null : mb_substr(implode(', ', $aliases), 0, 255),
            'summary' => mb_substr($summary, 0, 500),
            'severity' => self::osvSeverity($v),
            'url' => mb_substr($url, 0, 500),
            'affected' => (array) ($v['affected'] ?? []),
        ];
    }

    /** GitHub's label when the advisory has one, else from a CVSS score. @param array<string, mixed> $v */
    public static function osvSeverity(array $v): string
    {
        $label = strtolower((string) ($v['database_specific']['severity'] ?? ''));
        $map = ['critical' => 'critical', 'high' => 'high', 'moderate' => 'medium', 'medium' => 'medium', 'low' => 'low'];
        if (isset($map[$label])) {
            return $map[$label];
        }
        foreach ((array) ($v['severity'] ?? []) as $s) {
            if (is_numeric($s['score'] ?? null)) {
                return self::fromScore((float) $s['score']);
            }
        }
        return 'unknown';
    }

    public static function fromScore(float $score): string
    {
        return match (true) {
            $score >= 9.0 => 'critical',
            $score >= 7.0 => 'high',
            $score >= 4.0 => 'medium',
            $score > 0 => 'low',
            default => 'unknown',
        };
    }

    /** The lowest fixed version above the installed one, for this package. @param array<mixed> $affected */
    public static function osvFixed(array $affected, string $ecosystem, string $name, string $version): ?string
    {
        $best = null;
        foreach ($affected as $a) {
            if (!is_array($a) || ($a['package']['ecosystem'] ?? '') !== $ecosystem || strcasecmp((string) ($a['package']['name'] ?? ''), $name) !== 0) {
                continue;
            }
            foreach ((array) ($a['ranges'] ?? []) as $r) {
                foreach ((array) ($r['events'] ?? []) as $e) {
                    $fixed = is_string($e['fixed'] ?? null) ? ltrim($e['fixed'], 'vV') : null;
                    if ($fixed !== null && version_compare($fixed, $version, '>') && ($best === null || version_compare($fixed, $best, '<'))) {
                        $best = $fixed;
                    }
                }
            }
        }
        return $best === null ? null : mb_substr($best, 0, 100);
    }

    /** WordPress findings from Wordfence's feed, downloaded at most daily. */
    private function wordfence(int $now): void
    {
        $dir = rtrim((string) Config::get('paths.audit', '/var/lib/managehost/audit'), '/');
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new \RuntimeException("can't create {$dir}");
        }
        $file = "{$dir}/wordfence-scanner.json";
        $matched = "{$dir}/wordfence-matched";
        clearstatcache();
        $fresh = false;
        if (!is_file($file) || filemtime($file) < $now - 86400) {
            $fresh = true;
            [$status, $body] = ($this->http)('GET', self::WORDFENCE, null, ['Authorization' => 'Bearer ' . trim((string) Config::get('audit.wordfence_key'))]);
            if ($status !== 200 || !str_starts_with(ltrim($body), '{')) {
                throw new \RuntimeException("Wordfence feed download failed (HTTP {$status})");
            }
            file_put_contents("{$file}.tmp", $body, LOCK_EX);
            rename("{$file}.tmp", $file);
            unset($body);
        }
        // Matching reads the whole feed: hourly is enough for plugins updated in between.
        if (!$fresh && is_file($matched) && filemtime($matched) > $now - 3600) {
            return;
        }
        $installed = [];
        foreach ($this->db->all("SELECT DISTINCT ecosystem, name, version FROM site_packages WHERE ecosystem LIKE 'wordpress-%'") as $p) {
            $installed[substr($p['ecosystem'], 10) . ':' . $p['name']][] = $p['version'];
        }
        if ($installed === []) {
            return;
        }
        $previous = ini_set('memory_limit', '1536M');
        $feed = json_decode((string) file_get_contents($file), true);
        $found = [];
        foreach (is_array($feed) ? $feed : [] as $v) {
            foreach (is_array($v) ? (array) ($v['software'] ?? []) : [] as $sw) {
                $key = ($sw['type'] ?? '') . ':' . strtolower((string) ($sw['slug'] ?? ''));
                foreach ($installed[$key] ?? [] as $version) {
                    if (self::wordfenceAffects((array) ($sw['affected_versions'] ?? []), $version)) {
                        $found[] = ['wordpress-' . $sw['type'], strtolower((string) $sw['slug']), $version, $v, $sw];
                    }
                }
            }
        }
        unset($feed);
        if ($previous !== false) {
            ini_set('memory_limit', $previous);
        }
        $this->db->transaction(function () use ($found, $installed, $now): void {
            $this->db->query("DELETE FROM package_vulns WHERE ecosystem LIKE 'wordpress-%'");
            foreach ($found as [$eco, $slug, $version, $v, $sw]) {
                $id = (string) ($v['id'] ?? '');
                if (!preg_match('/^[A-Za-z0-9._:-]{1,100}$/', $id)) {
                    continue;
                }
                $cves = array_values(array_filter([(string) ($v['cve'] ?? '')]));
                $fixed = null;
                foreach ((array) ($sw['patched_versions'] ?? []) as $p) {
                    if (is_string($p) && version_compare($p, $version, '>') && ($fixed === null || version_compare($p, $fixed, '<'))) {
                        $fixed = $p;
                    }
                }
                $this->db->query(
                    'INSERT IGNORE INTO package_vulns (ecosystem, name, version, vuln_id, aliases, summary, severity, fixed, url) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    [$eco, $slug, $version, "WF-{$id}", $cves === [] ? null : implode(', ', $cves), mb_substr((string) ($v['title'] ?? $id), 0, 500),
                     self::wordfenceSeverity($v), $fixed === null ? null : mb_substr($fixed, 0, 100), "https://www.wordfence.com/threat-intel/vulnerabilities/id/{$id}"],
                );
            }
            $at = gmdate('Y-m-d H:i:s', $now);
            foreach ($installed as $key => $versions) {
                [$type, $slug] = explode(':', $key, 2);
                foreach ($versions as $version) {
                    $this->db->query(
                        'INSERT INTO package_checks (ecosystem, name, version, checked_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE checked_at = VALUES(checked_at)',
                        ["wordpress-{$type}", $slug, $version, $at],
                    );
                }
            }
        });
        @touch($matched, $now);
    }

    /** @param array<mixed> $ranges Wordfence's affected_versions: {label: {from_version, from_inclusive, to_version, to_inclusive}} */
    public static function wordfenceAffects(array $ranges, string $version): bool
    {
        foreach ($ranges as $r) {
            if (!is_array($r)) {
                continue;
            }
            $from = (string) ($r['from_version'] ?? '*');
            $to = (string) ($r['to_version'] ?? '*');
            $aboveFrom = $from === '*' || version_compare($version, $from, !empty($r['from_inclusive']) ? '>=' : '>');
            $belowTo = $to === '*' || version_compare($version, $to, !empty($r['to_inclusive']) ? '<=' : '<');
            if ($aboveFrom && $belowTo) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string, mixed> $v */
    private static function wordfenceSeverity(array $v): string
    {
        $rating = strtolower((string) ($v['cvss']['rating'] ?? ''));
        if (in_array($rating, ['critical', 'high', 'medium', 'low'], true)) {
            return $rating;
        }
        return is_numeric($v['cvss']['score'] ?? null) ? self::fromScore((float) $v['cvss']['score']) : 'unknown';
    }

    /** Bring site_vulns in line with what sites run now; record what went away as fixed. */
    private function refresh(int $now): int
    {
        $at = gmdate('Y-m-d H:i:s', $now);
        return (int) $this->db->transaction(function () use ($at): int {
            $current = [];
            foreach ($this->db->all(
                'SELECT p.site_id, p.ecosystem, p.name, p.version, p.dev, v.vuln_id, v.severity FROM site_packages p
                   JOIN package_vulns v ON v.ecosystem = p.ecosystem AND v.name = p.name AND v.version = p.version',
            ) as $r) {
                $k = "{$r['site_id']}|{$r['ecosystem']}|{$r['name']}|{$r['vuln_id']}";
                if (!isset($current[$k]) || (int) $r['dev'] < (int) $current[$k]['dev']) {
                    $current[$k] = $r;
                }
            }
            foreach ($this->db->all('SELECT site_id, ecosystem, name, vuln_id, severity FROM site_vulns') as $old) {
                $k = "{$old['site_id']}|{$old['ecosystem']}|{$old['name']}|{$old['vuln_id']}";
                if (!isset($current[$k])) {
                    $this->db->query('DELETE FROM site_vulns WHERE site_id = ? AND ecosystem = ? AND name = ? AND vuln_id = ?', [$old['site_id'], $old['ecosystem'], $old['name'], $old['vuln_id']]);
                    $this->db->insert('site_vulns_fixed', ['site_id' => $old['site_id'], 'vuln_id' => $old['vuln_id'], 'name' => $old['name'], 'severity' => $old['severity'], 'fixed_at' => $at]);
                }
            }
            foreach ($current as $r) {
                $this->db->query(
                    'INSERT INTO site_vulns (site_id, ecosystem, name, vuln_id, version, severity, dev, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE version = VALUES(version), severity = VALUES(severity), dev = VALUES(dev)',
                    [$r['site_id'], $r['ecosystem'], $r['name'], $r['vuln_id'], $r['version'], $r['severity'], $r['dev'], $at],
                );
            }
            return count($current);
        });
    }

    /**
     * A site's findings, worst first, with the advisory.
     * @return list<array<string, mixed>>
     */
    public static function site(Database $db, int $siteId): array
    {
        return $db->all(
            "SELECT f.*, v.summary, v.aliases, v.fixed, v.url FROM site_vulns f
               JOIN package_vulns v ON v.ecosystem = f.ecosystem AND v.name = f.name AND v.version = f.version AND v.vuln_id = f.vuln_id
              WHERE f.site_id = ? ORDER BY f.dev, FIELD(f.severity, 'critical','high','medium','low','unknown'), f.name, f.vuln_id",
            [$siteId],
        );
    }

    /** @return array{packages: int, by_ecosystem: array<string, int>, checked_at: ?string} */
    public static function summary(Database $db, int $siteId): array
    {
        $by = [];
        foreach ($db->all('SELECT ecosystem, COUNT(*) AS n FROM site_packages WHERE site_id = ? GROUP BY ecosystem', [$siteId]) as $r) {
            $by[(string) $r['ecosystem']] = (int) $r['n'];
        }
        $checked = $db->scalar(
            'SELECT MIN(c.checked_at) FROM site_packages p LEFT JOIN package_checks c ON c.ecosystem = p.ecosystem AND c.name = p.name AND c.version = p.version WHERE p.site_id = ?',
            [$siteId],
        );
        return ['packages' => array_sum($by), 'by_ecosystem' => $by, 'checked_at' => $checked !== null ? (string) $checked : null];
    }

    public static function prune(Database $db): void
    {
        try {
            // Versions no site runs any more, and fixes older than a year.
            $db->query('DELETE c FROM package_checks c LEFT JOIN site_packages p ON p.ecosystem = c.ecosystem AND p.name = c.name AND p.version = c.version WHERE p.site_id IS NULL');
            $db->query('DELETE v FROM package_vulns v LEFT JOIN site_packages p ON p.ecosystem = v.ecosystem AND p.name = v.name AND p.version = v.version WHERE p.site_id IS NULL');
            $db->query('DELETE p FROM site_packages p LEFT JOIN sites s ON s.id = p.site_id WHERE s.id IS NULL');
            $db->query('DELETE FROM site_vulns_fixed WHERE fixed_at < ?', [gmdate('Y-m-d H:i:s', time() - 400 * 86400)]);
        } catch (\PDOException) {
            // not migrated yet
        }
    }

    /** @param array<string, string> $headers @return array{0: int, 1: string} */
    private static function curl(string $method, string $url, ?string $body, array $headers): array
    {
        $ch = curl_init($url);
        $h = ['Accept: application/json', 'User-Agent: ManageHost-audit'];
        foreach ($headers as $k => $v) {
            $h[] = "{$k}: {$v}";
        }
        if ($body !== null) {
            $h[] = 'Content-Type: application/json';
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h,
            CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 300, CURLOPT_ENCODING => '', CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        ]);
        $out = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        return [$out === false ? 0 : $status, $out === false ? '' : (string) $out];
    }
}
