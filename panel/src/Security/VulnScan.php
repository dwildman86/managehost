<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/**
 * Internal vulnerability scans (PCI DSS 11.3.1).
 *
 * A scan runs on every server at once (`vulnscan.host` jobs), then on the
 * control server (`vulnscan.finish`):
 *
 *  - packages: an authenticated check of what's installed against Ubuntu's
 *    security notices (USN OVAL data, evaluated by OpenSCAP);
 *  - dependencies: `composer audit` of each site's composer.lock;
 *  - network: nmap from the control server against every server's
 *    addresses, flagging ports that shouldn't be open and old TLS.
 *
 * Findings are ranked critical/high/medium/low. Packages use Ubuntu's own
 * priority for the notice (it weighs how the flaw can be reached on Ubuntu),
 * with the highest CVSS score kept alongside. High-risk findings are fixed
 * and the scan run again until it is clean (11.3.1.1, 11.3.1.3). Scans run
 * every security.vuln_scan_days (default 30; PCI asks for at least every
 * three months) and on demand.
 */
final class VulnScan
{
    public const SEVERITIES = ['critical', 'high', 'medium', 'low'];

    /** Services that should never be reachable over the network. */
    private const RISKY_PORTS = [21 => 'FTP', 23 => 'Telnet', 69 => 'TFTP', 110 => 'POP3', 143 => 'IMAP', 512 => 'rexec', 513 => 'rlogin', 514 => 'rsh',
        2375 => 'Docker API', 5900 => 'VNC', 6379 => 'Redis', 9200 => 'Elasticsearch', 11211 => 'Memcached', 27017 => 'MongoDB'];

    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    public static function stateDir(): string
    {
        return rtrim((string) Config::get('paths.vulnscan', '/var/lib/managehost-state/vulnscan'), '/');
    }

    // ------------------------------------------------------------ control

    /** Start a scan of every server. Returns the scan id. */
    public static function start(Database $db, JobQueue $queue, string $trigger, ?int $userId): int
    {
        if ($db->scalar("SELECT id FROM vuln_scans WHERE status = 'running' AND started_at > UTC_TIMESTAMP() - INTERVAL 1 DAY LIMIT 1")) {
            throw new ProvisioningException('A scan is already running');
        }
        // Not the edges or the email server: their agents only run updates, patching, logins and checks (their
        // packages are watched by Patching and kept current by unattended-upgrades), so the job would only fail there.
        $servers = $db->all("SELECT id FROM servers WHERE status IN ('active','offline') AND kind NOT IN ('edge','email') AND (role = 'control' OR public_key IS NOT NULL) ORDER BY id");
        $scanId = $db->insert('vuln_scans', ['status' => 'running', 'trigger_type' => $trigger, 'created_by' => $userId, 'started_at' => gmdate('Y-m-d H:i:s')]);
        $children = [];
        foreach ($servers as $s) {
            $db->insert('vuln_scan_hosts', ['scan_id' => $scanId, 'server_id' => (int) $s['id'], 'status' => 'queued']);
            $children[] = ['type' => 'vulnscan.host', 'payload' => ['scan_id' => $scanId], 'server_id' => (int) $s['id']];
        }
        $finish = ['type' => 'vulnscan.finish', 'payload' => ['scan_id' => $scanId]];
        $queue->fanOut($children, [$finish], $userId, [$finish]);
        return $scanId;
    }

    /** Control maintenance: start the scheduled scan when one is due. */
    public static function startIfDue(Database $db, JobQueue $queue): ?int
    {
        $days = (int) Config::get('security.vuln_scan_days', 30);
        if ($days <= 0) {
            return null;
        }
        $last = $db->scalar('SELECT MAX(started_at) FROM vuln_scans');
        if ($last !== null && strtotime($last . ' UTC') > time() - $days * 86400) {
            return null;
        }
        try {
            return self::start($db, $queue, 'schedule', null);
        } catch (ProvisioningException) {
            return null;
        }
    }

    /** Control: scan the network, total the findings, finish. */
    public function finish(int $scanId): void
    {
        $scan = $this->db->first('SELECT * FROM vuln_scans WHERE id = ?', [$scanId]) ?? throw new ProvisioningException("Scan {$scanId} not found");
        if ($scan['status'] !== 'running') {
            return;
        }
        $errors = [];
        try {
            $this->networkScan($scanId);
        } catch (\Throwable $e) {
            $errors[] = 'network scan: ' . $e->getMessage();
        }
        // Hosts whose job never reported (failed for good, or the server was offline).
        $this->db->query("UPDATE vuln_scan_hosts SET status = 'failed', detail = COALESCE(detail, 'did not report'), finished_at = UTC_TIMESTAMP() WHERE scan_id = ? AND status = 'queued'", [$scanId]);
        foreach ($this->db->all("SELECT h.detail, s.name FROM vuln_scan_hosts h JOIN servers s ON s.id = h.server_id WHERE h.scan_id = ? AND h.status = 'failed'", [$scanId]) as $h) {
            $errors[] = "{$h['name']}: " . ($h['detail'] ?? 'failed');
        }
        $counts = array_fill_keys(self::SEVERITIES, 0);
        foreach ($this->db->all('SELECT severity, COUNT(*) AS n FROM vuln_findings WHERE scan_id = ? GROUP BY severity', [$scanId]) as $r) {
            $counts[$r['severity']] = (int) $r['n'];
        }
        $this->db->update('vuln_scans', $counts + [
            'status' => 'done',
            'finished_at' => gmdate('Y-m-d H:i:s'),
            'error' => $errors ? mb_substr(implode('; ', $errors), 0, 1000) : null,
        ], 'id = ?', [$scanId]);
        $this->system->log(sprintf('scan finished: %d critical, %d high, %d medium, %d low', ...array_values($counts)));
        // Scans are the evidence for the assessment: keep two years.
        $this->db->query('DELETE FROM vuln_scans WHERE started_at < UTC_TIMESTAMP() - INTERVAL 2 YEAR');
    }

    private function networkScan(int $scanId): void
    {
        if (!is_executable('/usr/bin/nmap')) {
            throw new ProvisioningException('nmap is not installed on the control server (update.sh adds it)');
        }
        $targets = [];
        foreach ($this->db->all("SELECT id, public_ipv4, public_ipv6, private_ip FROM servers WHERE status IN ('active','offline') ORDER BY id") as $s) {
            foreach (['public_ipv4', 'public_ipv6', 'private_ip'] as $col) {
                $ip = trim((string) $s[$col]);
                if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP)) {
                    $targets[(string) inet_ntop((string) inet_pton($ip))] = (int) $s['id'];
                }
            }
        }
        $v4 = array_keys(array_filter($targets, static fn ($id, $ip) => !str_contains((string) $ip, ':'), ARRAY_FILTER_USE_BOTH));
        $v6 = array_keys(array_filter($targets, static fn ($id, $ip) => str_contains((string) $ip, ':'), ARRAY_FILTER_USE_BOTH));
        $expected = array_map('intval', (array) Config::get('security.scan_expected_ports', [22, 80, 443, 3306]));
        foreach ([[$v4, []], [$v6, ['-6']]] as [$ips, $flags]) {
            if ($ips === []) {
                continue;
            }
            $ports = (string) Config::get('security.scan_ports', '1-65535');
            [$code, $xml] = $this->system->run(['nmap', ...$flags, '-Pn', '-sT', '-sV', '--version-light', '--open', '-T4', '--max-retries', '2',
                '--host-timeout', '30m', '-p', $ports, '--script', 'ssl-enum-ciphers', '-oX', '-', ...$ips], false);
            if ($code !== 0 && !str_contains($xml, '<nmaprun')) {
                throw new ProvisioningException('nmap failed: ' . mb_substr(trim($xml), -300));
            }
            foreach (self::parseNmap($xml) as $ip => $open) {
                $ip = (string) inet_ntop((string) inet_pton((string) $ip));
                foreach (self::networkFindings($open, $expected) as $f) {
                    $this->insert($scanId, $targets[$ip] ?? null, null, 'network', $f + ['detail' => "Seen on {$ip}. " . $f['detail']]);
                }
            }
        }
    }

    // ------------------------------------------------------------ each server

    /** On each server: packages and the sites' dependencies. */
    public function host(int $scanId, int $serverId): string
    {
        $this->db->query('DELETE FROM vuln_findings WHERE scan_id = ? AND server_id = ? AND kind <> ?', [$scanId, $serverId, 'network']);
        $notes = [];
        $advisories = null;
        try {
            $found = $this->packageScan();
            $advisories = count($found);
            foreach ($found as $f) {
                $this->insert($scanId, $serverId, null, 'package', $f);
            }
        } catch (ProvisioningException $e) {
            $notes[] = 'packages: ' . $e->getMessage();
        }
        $sites = $this->db->all("SELECT s.id, s.domain, s.system_user FROM sites s JOIN site_placements p ON p.site_id = s.id WHERE p.server_id = ? AND s.status <> 'deleting' AND s.system_user IS NOT NULL ORDER BY s.id", [$serverId]);
        $audited = 0;
        foreach ($sites as $site) {
            try {
                $deps = $this->dependencyScan((string) $site['system_user']);
                if ($deps === null) {
                    continue;
                }
                $audited++;
                foreach ($deps as $f) {
                    $this->insert($scanId, $serverId, (int) $site['id'], 'dependency', $f + ['detail' => "{$site['domain']}: " . ($f['detail'] ?? '')]);
                }
            } catch (ProvisioningException $e) {
                $notes[] = "{$site['domain']}: " . $e->getMessage();
            }
        }
        $detail = sprintf('%s; %d site(s) with Composer dependencies audited', $advisories === null ? 'packages not checked' : "{$advisories} security notice(s) apply", $audited)
            . ($notes ? '. ' . implode('; ', $notes) : '');
        $this->db->update('vuln_scan_hosts', [
            'status' => $advisories === null ? 'failed' : 'done',
            'advisories' => $advisories,
            'detail' => mb_substr($detail, 0, 1000),
            'finished_at' => gmdate('Y-m-d H:i:s'),
        ], 'scan_id = ? AND server_id = ?', [$scanId, $serverId]);
        return $detail;
    }

    /**
     * Ubuntu's security notices that apply to this server's packages.
     * @return list<array<string, mixed>>
     */
    public function packageScan(): array
    {
        if (!is_executable('/usr/bin/oscap')) {
            throw new ProvisioningException('OpenSCAP is not installed (update.sh adds openscap-scanner)');
        }
        $oval = $this->ovalFile();
        [$code, $out] = $this->system->run(['nice', '-n', '10', 'oscap', 'oval', 'eval', $oval], false);
        $true = self::parseOscap($out);
        if ($code !== 0 && $true === []) {
            throw new ProvisioningException('oscap failed: ' . mb_substr(trim($out), -300));
        }
        return self::ovalFindings($oval, $true);
    }

    /** Ubuntu's USN OVAL data for this release, downloaded at most once a day. */
    private function ovalFile(): string
    {
        $release = @parse_ini_file('/etc/os-release', false, INI_SCANNER_RAW) ?: [];
        $codename = preg_replace('/[^a-z]/', '', strtolower((string) ($release['VERSION_CODENAME'] ?? '')));
        $codename !== '' || throw new ProvisioningException('Cannot tell which Ubuntu release this is');
        $dir = self::stateDir();
        $this->system->ensureDir($dir, 0750, 'root', 'root');
        $xml = "{$dir}/com.ubuntu.{$codename}.usn.oval.xml";
        if (is_file($xml) && filemtime($xml) > time() - 20 * 3600) {
            return $xml;
        }
        $url = str_replace('{codename}', $codename, (string) Config::get('security.oval_url', 'https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.usn.oval.xml.bz2'));
        [$code, $out] = $this->system->run(['curl', '-fsSL', '--max-time', '300', '-o', "{$xml}.bz2", $url], false);
        if ($code !== 0) {
            @unlink("{$xml}.bz2");
            if (is_file($xml)) {
                return $xml; // yesterday's data is better than none
            }
            throw new ProvisioningException("could not download Ubuntu's security data: " . mb_substr(trim($out), -200));
        }
        [$code, $out] = $this->system->run(['bunzip2', '-f', "{$xml}.bz2"], false);
        if ($code !== 0 || !is_file($xml)) {
            throw new ProvisioningException('could not unpack the security data: ' . mb_substr(trim($out), -200));
        }
        touch($xml);
        return $xml;
    }

    /**
     * `composer audit` of a site's composer.lock (null when it has none).
     * Run as root but with plugins and scripts off: it only reads the lock file.
     * @return list<array<string, mixed>>|null
     */
    public function dependencyScan(string $systemUser): ?array
    {
        $home = Paths::siteHome($systemUser);
        $dir = null;
        foreach (["{$home}/current", "{$home}/public", $home] as $candidate) {
            if (is_file("{$candidate}/composer.lock")) {
                $dir = $candidate;
                break;
            }
        }
        if ($dir === null) {
            return null;
        }
        $composer = (string) Config::get('paths.composer', '/usr/local/bin/composer');
        is_file($composer) || throw new ProvisioningException('Composer is not installed');
        [$code, $out] = $this->system->run([PHP_BINARY, $composer, 'audit', '--locked', '--format=json', '--no-interaction', '--no-plugins', '--no-scripts', '--abandoned=ignore', "--working-dir={$dir}"],
            false, null, ['COMPOSER_ALLOW_SUPERUSER' => '1', 'COMPOSER_HOME' => self::stateDir() . '/composer', 'HOME' => self::stateDir(), 'PATH' => '/usr/local/bin:/usr/bin:/bin']);
        $json = substr($out, (int) strpos($out, '{'));
        $found = self::parseComposerAudit($json);
        if ($found === null) {
            throw new ProvisioningException('composer audit failed: ' . mb_substr(trim($out), -200) . " (exit {$code})");
        }
        return $found;
    }

    /** @param array<string, mixed> $f */
    private function insert(int $scanId, ?int $serverId, ?int $siteId, string $kind, array $f): void
    {
        if ($serverId === null) {
            return;
        }
        $this->db->insert('vuln_findings', [
            'scan_id' => $scanId,
            'server_id' => $serverId,
            'site_id' => $siteId,
            'kind' => $kind,
            'severity' => in_array($f['severity'] ?? '', self::SEVERITIES, true) ? $f['severity'] : 'medium',
            'ref' => mb_substr((string) $f['ref'], 0, 100),
            'title' => mb_substr((string) $f['title'], 0, 255),
            'detail' => isset($f['detail']) ? mb_substr((string) $f['detail'], 0, 4000) : null,
            'fix' => isset($f['fix']) ? mb_substr((string) $f['fix'], 0, 500) : null,
            'cvss' => isset($f['cvss']) ? (float) $f['cvss'] : null,
        ]);
    }

    // ------------------------------------------------------------ parsing (pure)

    /** `oscap oval eval` output: the definitions that are true (apply). @return array<string, true> */
    public static function parseOscap(string $output): array
    {
        preg_match_all('/^Definition (oval:[^\s:]+:def:\d+): true$/m', $output, $m);
        return array_fill_keys($m[1], true);
    }

    /**
     * The findings for the true definitions, read from the OVAL file without
     * loading all of it.
     * @param array<string, true> $true
     * @return list<array<string, mixed>>
     */
    public static function ovalFindings(string $file, array $true): array
    {
        if ($true === []) {
            return [];
        }
        $reader = new \XMLReader();
        if (!$reader->open($file, null, LIBXML_NONET | LIBXML_COMPACT)) {
            throw new ProvisioningException("Cannot read {$file}");
        }
        $out = [];
        while ($reader->read()) {
            if ($reader->nodeType !== \XMLReader::ELEMENT || $reader->localName !== 'definition') {
                continue;
            }
            $id = (string) $reader->getAttribute('id');
            if (!isset($true[$id])) {
                $reader->next();
                continue;
            }
            $node = $reader->expand();
            if ($node instanceof \DOMElement) {
                $out[] = self::definition($node);
            }
            $reader->next();
        }
        $reader->close();
        usort($out, static fn ($a, $b) => [array_search($a['severity'], self::SEVERITIES, true), -($a['cvss'] ?? 0)] <=> [array_search($b['severity'], self::SEVERITIES, true), -($b['cvss'] ?? 0)]);
        return $out;
    }

    /** @return array<string, mixed> */
    private static function definition(\DOMElement $def): array
    {
        $text = static function (string $tag) use ($def): string {
            $n = $def->getElementsByTagName($tag)->item(0);
            return $n ? trim((string) $n->textContent) : '';
        };
        $title = $text('title');
        $ref = preg_match('/^(USN-\d+-\d+)/', $title, $m) ? $m[1] : (string) $def->getAttribute('id');
        $cves = [];
        $cvss = null;
        foreach ($def->getElementsByTagName('cve') as $cve) {
            $cves[] = trim((string) $cve->textContent);
            $score = $cve->getAttribute('cvss_score');
            if ($score !== '' && is_numeric($score)) {
                $cvss = max($cvss ?? 0.0, (float) $score);
            }
        }
        $packages = [];
        $esm = false;
        foreach ($def->getElementsByTagName('criterion') as $c) {
            $comment = (string) $c->getAttribute('comment');
            if (preg_match('/^(\S+) source package/', $comment, $m)) {
                $packages[$m[1]] = true;
            }
            $esm = $esm || str_contains($comment, 'esm-');
        }
        $description = preg_replace('/\s+/', ' ', $text('description')) ?? '';
        $description = trim(explode('Update Instructions:', $description)[0]);
        $cveList = array_slice(array_unique($cves), 0, 10);
        return [
            'severity' => self::ubuntuSeverity($text('severity')),
            'ref' => $ref,
            'title' => preg_replace('/^USN-\d+-\d+ -- /', '', $title) . ($packages ? ' (' . implode(', ', array_keys($packages)) . ')' : ''),
            'detail' => mb_substr($description, 0, 1500) . ($cveList ? ' ' . implode(', ', $cveList) . (count($cves) > 10 ? ', …' : '') : ''),
            'fix' => $esm ? 'Fixed through Ubuntu Pro (ESM): attach the server with `pro attach`, then install security updates' : 'Install security updates (the server\'s patch window, or Servers → Update now)',
            'cvss' => $cvss,
        ];
    }

    public static function ubuntuSeverity(string $s): string
    {
        return match (strtolower(trim($s))) {
            'critical' => 'critical',
            'high' => 'high',
            'low', 'negligible' => 'low',
            default => 'medium',
        };
    }

    /**
     * `composer audit --format=json`. Null when the output isn't an audit.
     * @return list<array<string, mixed>>|null
     */
    public static function parseComposerAudit(string $json): ?array
    {
        $data = json_decode($json, true);
        if (!is_array($data) || !array_key_exists('advisories', $data)) {
            return null;
        }
        $out = [];
        foreach ((array) $data['advisories'] as $package => $list) {
            foreach ((array) $list as $a) {
                $sev = strtolower((string) ($a['severity'] ?? ''));
                $out[] = [
                    'severity' => in_array($sev, self::SEVERITIES, true) ? $sev : 'medium',
                    'ref' => (string) (($a['cve'] ?? '') ?: ($a['advisoryId'] ?? 'advisory')),
                    'title' => mb_substr((string) ($a['title'] ?? 'Security advisory'), 0, 200) . " ({$package})",
                    'detail' => "{$package} " . ($a['affectedVersions'] ?? '') . (isset($a['link']) ? ". {$a['link']}" : ''),
                    'fix' => "Update {$package} (composer update {$package}) and deploy",
                ];
            }
        }
        return $out;
    }

    /**
     * nmap's XML: the open ports on each address.
     * @return array<string, list<array{port: int, proto: string, service: string, product: string, tls: array{protocols: list<string>, grade: ?string}|null}>>
     */
    public static function parseNmap(string $xml): array
    {
        $start = strpos($xml, '<?xml') !== false ? strpos($xml, '<?xml') : strpos($xml, '<nmaprun');
        if ($start === false) {
            return [];
        }
        $doc = @simplexml_load_string(substr($xml, $start), 'SimpleXMLElement', LIBXML_NONET);
        if ($doc === false) {
            return [];
        }
        $out = [];
        foreach ($doc->host as $host) {
            $ip = '';
            foreach ($host->address as $a) {
                if (in_array((string) $a['addrtype'], ['ipv4', 'ipv6'], true)) {
                    $ip = (string) $a['addr'];
                }
            }
            if ($ip === '') {
                continue;
            }
            $out[$ip] = [];
            foreach ($host->ports->port ?? [] as $p) {
                if ((string) $p->state['state'] !== 'open') {
                    continue;
                }
                $tls = null;
                foreach ($p->script as $script) {
                    if ((string) $script['id'] !== 'ssl-enum-ciphers') {
                        continue;
                    }
                    $protocols = [];
                    foreach ($script->table as $t) {
                        if (preg_match('/^(SSLv|TLSv)/', (string) $t['key'])) {
                            $protocols[] = (string) $t['key'];
                        }
                    }
                    $grade = null;
                    foreach ($script->elem as $e) {
                        if ((string) $e['key'] === 'least strength') {
                            $grade = (string) $e;
                        }
                    }
                    $tls = ['protocols' => $protocols, 'grade' => $grade];
                }
                $out[$ip][] = [
                    'port' => (int) $p['portid'],
                    'proto' => (string) $p['protocol'],
                    'service' => (string) ($p->service['name'] ?? ''),
                    'product' => trim((string) ($p->service['product'] ?? '') . ' ' . (string) ($p->service['version'] ?? '')),
                    'tls' => $tls,
                ];
            }
        }
        return $out;
    }

    /**
     * What an address exposes, judged against the ports the platform uses.
     * @param list<array{port: int, proto: string, service: string, product: string, tls: array{protocols: list<string>, grade: ?string}|null}> $open
     * @param list<int> $expected
     * @return list<array<string, mixed>>
     */
    public static function networkFindings(array $open, array $expected): array
    {
        $out = [];
        foreach ($open as $p) {
            $label = "{$p['port']}/{$p['proto']}" . ($p['service'] !== '' ? " ({$p['service']})" : '');
            $what = $p['product'] !== '' ? " Reported as {$p['product']}." : '';
            if (isset(self::RISKY_PORTS[$p['port']])) {
                $out[] = ['severity' => 'high', 'ref' => "port {$p['port']}", 'title' => self::RISKY_PORTS[$p['port']] . " is reachable on {$label}",
                    'detail' => 'This service sends data in clear text or has no authentication by default.' . $what, 'fix' => 'Stop the service, or bind it to 127.0.0.1, or close the port with ufw'];
            } elseif (!in_array($p['port'], $expected, true)) {
                $out[] = ['severity' => 'medium', 'ref' => "port {$p['port']}", 'title' => "Unexpected open port {$label}",
                    'detail' => 'ManageHost doesn\'t use this port.' . $what, 'fix' => 'Close it with ufw, or add it to security.scan_expected_ports if it is meant to be open'];
            }
            if ($p['tls'] !== null) {
                $old = array_values(array_intersect($p['tls']['protocols'], ['SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1']));
                if ($old) {
                    $out[] = ['severity' => 'high', 'ref' => "tls {$p['port']}", 'title' => 'Old TLS versions accepted on ' . $label,
                        'detail' => implode(', ', $old) . ' must not be offered (PCI DSS 4.2.1).', 'fix' => 'Allow TLS 1.2 and 1.3 only'];
                } elseif ($p['tls']['grade'] !== null && $p['tls']['grade'] !== 'A') {
                    $out[] = ['severity' => 'medium', 'ref' => "tls {$p['port']}", 'title' => "Weak TLS ciphers on {$label}",
                        'detail' => "The weakest cipher offered is graded {$p['tls']['grade']}.", 'fix' => 'Remove the weak ciphers from the server\'s TLS settings'];
                }
            }
        }
        return $out;
    }
}
