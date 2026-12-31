<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Services\JobQueue;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * Measures every server against the CIS Ubuntu Linux Benchmark, Level 1 – Server
 * (docs/CIS-PLAN.md §2). Read-only: `oscap xccdf eval` without --remediate,
 * at idle priority. Each server records its score and the rules it fails;
 * the control server then compares with each server's previous scan.
 *
 * Content: ComplianceAsCode's Ubuntu 24.04 data stream, bundled in
 * resources/cis (Ubuntu's own ssg package has no Ubuntu content).
 */
final class CisScan
{
    public const PROFILE = 'xccdf_org.ssgproject.content_profile_cis_level1_server';
    public const BENCHMARK = 'CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, Level 1 – Server';
    public const CONTENT_VERSION = '0.1.83';
    public const CONTENT_SHA256 = 'a194696d464e7a8c3249e1e16c27245a2a5b91a8922e1190c787aed59cfff346';
    private const RULE_PREFIX = 'xccdf_org.ssgproject.content_rule_';
    /** The data stream's own OS check: without it, 26.04 would mark every rule "not applicable". */
    private const PLATFORM_2404 = '<xccdf-1.2:platform idref="cpe:/o:canonical:ubuntu_linux:24.04::~~lts~~~"/>';

    /** Where each failure gets fixed (docs/CIS-PLAN.md §3). */
    public const PHASES = [
        'A' => 'Phase A: low-risk settings',
        'B' => 'Phase B: SSH',
        'C' => 'Phase C: mounts',
        'D' => 'Phase D: accounts and passwords',
        'E' => 'Phase E: logging and audit',
    ];

    /** Rules the plan already expects to keep as recorded exceptions (§4), by id prefix. */
    public const EXPECTED_EXCEPTIONS = [
        'package_nginx_removed' => 'Web servers need nginx',
        'package_apache2_removed' => 'Only where a site needs it',
        'firewall_single_service_active' => 'ufw is the host firewall; the per-site egress lock is its own nftables table',
        'nftables_' => 'ufw is the host firewall, not a hand-written nftables rule set',
        'set_nftables_' => 'ufw is the host firewall, not a hand-written nftables rule set',
        'partition_for_' => 'Separate partitions: single-disk servers (Level 2 in the 24.04 benchmark)',
        'sshd_use_strong_kex' => 'Post-quantum key exchange (ML-KEM) leads: newer than the benchmark\'s list, which the check reads as exact',
        'sshd_set_loglevel_info' => 'LogLevel VERBOSE, which the benchmark itself allows (it also logs which key signed in); the check accepts only INFO',
        'kernel_module_squashfs_disabled' => 'Only where snaps are used',
        'service_rpcbind_disabled' => 'Only where NFS storage is used',
        'package_rpcbind_removed' => 'Only where NFS storage is used',
        // The benchmark offers alternatives; the profile checks all of them.
        'package_timesyncd_installed' => 'Time is kept by chrony, which CIS accepts instead of timesyncd',
        'service_chronyd_disabled' => 'Time is kept by chrony, which CIS accepts instead of timesyncd',
        'package_ufw_removed' => 'ufw is the host firewall (CIS accepts ufw or nftables)',
        'service_nftables_enabled' => 'ufw is the host firewall (CIS accepts ufw or nftables)',
        'package_rsync_removed' => 'Deploys, backups and migrations use rsync (the rsync daemon stays off)',
        'service_nginx_disabled' => 'Web servers and the control panel run on nginx',
    ];

    /** Rules to check or decide before anything is changed. */
    public const DECISIONS = [
        'aide_build_database' => 'AIDE already runs daily with our own config and database path: move to Ubuntu\'s defaults or record an exception',
        'aide_periodic_checking_systemd_timer' => 'AIDE already runs daily from our own schedule: move to Ubuntu\'s timer or record an exception',
        'no_empty_passwords_unix' => 'Most likely Ubuntu\'s default nullok in PAM rather than an account without a password: confirm, then remove nullok (Phase D)',
        'grub2_password' => 'Not in the plan yet: a GRUB password with unattended boot (--unrestricted) only guards editing boot entries',
        'grub2_uefi_password' => 'Not in the plan yet: a GRUB password with unattended boot (--unrestricted) only guards editing boot entries',
        'set_ufw_' => 'Check ufw status verbose first: likely a real gap in the ufw rules',
        'ufw_rules_for_open_ports' => 'Check ufw status verbose first: every listening port should have a rule',
        'sysctl_net_ipv4_ip_forward' => 'Check no server routes traffic before turning forwarding off',
        'sysctl_net_ipv6_conf_all_forwarding' => 'Check no server routes traffic before turning forwarding off',
        'sysctl_net_ipv6_conf_all_accept_ra' => 'Check Katapult\'s IPv6 doesn\'t rely on router advertisements (one node first)',
        'all_apparmor_profiles_in_enforce_complain_mode' => 'aa-status lists the profiles in another mode (Ubuntu 24.04 ships some as "unconfined"): review each one',
        'file_permissions_unauthorized_world_writable' => 'Not changed automatically, as site files could be among them: list with find / -xdev -type f -perm -0002 and fix each',
        'file_permissions_ungroupowned' => 'Not changed automatically: list with find / -xdev -nogroup and fix each',
        'chronyd_configure_pool_and_server' => 'chrony uses Ubuntu\'s NTP pool; CIS also wants a server line (Katapult\'s or another)',
        'sshd_disable_root_login' => 'Phase B turns root login off once an administrator login is on the server. The check wants every PermitRootLogin line to say no: list them with grep -rn PermitRootLogin /etc/ssh/sshd_config /etc/ssh/sshd_config.d',
        'disable_users_coredumps' => 'Ours sets * hard core 0. The check reads the first core line in each file in /etc/security/limits.d: list them with grep -rn core /etc/security/limits.d',
        'package_ftp_removed' => 'Phase A removes ftp unless other packages would go with it: see apt-get -s purge ftp',
        'sysctl_net_ipv6_conf_default_accept_ra' => 'Check Katapult\'s IPv6 doesn\'t rely on router advertisements (one node first)',
    ];

    public static function decision(string $rule): ?string
    {
        foreach (self::DECISIONS as $prefix => $what) {
            if (str_starts_with($rule, $prefix)) {
                return $what;
            }
        }
        return null;
    }

    public static function exception(string $rule): ?string
    {
        foreach (self::EXPECTED_EXCEPTIONS as $prefix => $why) {
            if (str_starts_with($rule, $prefix)) {
                return $why;
            }
        }
        return null;
    }

    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    public static function stateDir(): string
    {
        return rtrim((string) Config::get('paths.cis', '/var/lib/managehost-state/cis'), '/');
    }

    // ------------------------------------------------------------ control

    /** Start a scan of every ManageHost server (not email servers: they are planned separately). */
    public static function start(Database $db, JobQueue $queue, string $trigger, ?int $userId): int
    {
        if ($db->scalar("SELECT id FROM cis_scans WHERE status = 'running' AND started_at > UTC_TIMESTAMP() - INTERVAL 1 DAY LIMIT 1")) {
            throw new ProvisioningException('A CIS scan is already running');
        }
        $servers = self::servers($db);
        $servers || throw new ProvisioningException('There are no servers to scan');
        $scanId = $db->insert('cis_scans', ['status' => 'running', 'trigger_type' => $trigger, 'created_by' => $userId, 'started_at' => gmdate('Y-m-d H:i:s')]);
        $children = [];
        foreach ($servers as $id) {
            $db->insert('cis_scan_hosts', ['scan_id' => $scanId, 'server_id' => $id, 'status' => 'queued']);
            $children[] = ['type' => 'cisscan.host', 'payload' => ['scan_id' => $scanId], 'server_id' => $id];
        }
        $finish = ['type' => 'cisscan.finish', 'payload' => ['scan_id' => $scanId]];
        $queue->fanOut($children, [$finish], $userId, [$finish]);
        return $scanId;
    }

    /** @return list<int> */
    public static function servers(Database $db): array
    {
        return array_map('intval', array_column($db->all(
            "SELECT id FROM servers WHERE status IN ('active','offline') AND kind = 'web' AND (role = 'control' OR public_key IS NOT NULL) ORDER BY id",
        ), 'id'));
    }

    /** Control maintenance: the weekly scan (security.cis_scan_days; 0 turns it off). */
    public static function startIfDue(Database $db, JobQueue $queue): ?int
    {
        $days = (int) Config::get('security.cis_scan_days', 7);
        if ($days <= 0) {
            return null;
        }
        $last = $db->scalar('SELECT MAX(started_at) FROM cis_scans');
        if ($last !== null && strtotime($last . ' UTC') > time() - $days * 86400) {
            return null;
        }
        try {
            return self::start($db, $queue, 'schedule', null);
        } catch (ProvisioningException) {
            return null;
        }
    }

    /** Control: compare each server with its previous scan, then close the scan. */
    public function finish(int $scanId): void
    {
        $scan = $this->db->first('SELECT * FROM cis_scans WHERE id = ?', [$scanId]) ?? throw new ProvisioningException("CIS scan {$scanId} not found");
        if ($scan['status'] !== 'running') {
            return;
        }
        $this->db->query("UPDATE cis_scan_hosts SET status = 'failed', detail = COALESCE(detail, 'did not report'), finished_at = UTC_TIMESTAMP() WHERE scan_id = ? AND status = 'queued'", [$scanId]);
        $errors = [];
        foreach ($this->db->all("SELECT h.server_id, h.status, h.detail, s.name FROM cis_scan_hosts h JOIN servers s ON s.id = h.server_id WHERE h.scan_id = ?", [$scanId]) as $h) {
            if ($h['status'] !== 'done') {
                $errors[] = "{$h['name']}: " . ($h['detail'] ?? 'failed');
                continue;
            }
            $server = (int) $h['server_id'];
            $previous = $this->db->scalar(
                "SELECT MAX(scan_id) FROM cis_scan_hosts WHERE server_id = ? AND scan_id < ? AND status = 'done'",
                [$server, $scanId],
            );
            if ($previous === null) {
                continue; // first measurement: the baseline
            }
            $now = $this->failing($scanId, $server);
            $before = $this->failing((int) $previous, $server);
            $this->db->update('cis_scan_hosts', [
                'new_failures' => count(array_diff_key($now, $before)),
                'fixed' => count(array_diff_key($before, $now)),
            ], 'scan_id = ? AND server_id = ?', [$scanId, $server]);
        }
        $this->db->update('cis_scans', [
            'status' => 'done',
            'finished_at' => gmdate('Y-m-d H:i:s'),
            'error' => $errors ? mb_substr(implode('; ', $errors), 0, 1000) : null,
        ], 'id = ?', [$scanId]);
        $this->system->log('CIS scan finished' . ($errors ? ' with errors: ' . implode('; ', $errors) : ''));
        // The evidence for the hardening work and any audit: keep two years.
        $this->db->query('DELETE FROM cis_scans WHERE started_at < UTC_TIMESTAMP() - INTERVAL 2 YEAR');
    }

    /** @return array<string, true> */
    private function failing(int $scanId, int $serverId): array
    {
        return array_fill_keys(array_column($this->db->all("SELECT rule FROM cis_failures WHERE scan_id = ? AND server_id = ? AND result = 'fail'", [$scanId, $serverId]), 'rule'), true);
    }

    /**
     * The working list: each failing rule once, with the servers it fails on
     * and the phase of the plan that fixes it.
     * @return list<array{rule: string, title: string, severity: string, cis_ref: ?string, result: string, phase: string, exception: ?string, decision: ?string, servers: list<string>}>
     */
    public static function workingList(Database $db, int $scanId): array
    {
        $rules = [];
        foreach ($db->all(
            'SELECT f.rule, f.title, f.severity, f.cis_ref, f.result, s.name FROM cis_failures f JOIN servers s ON s.id = f.server_id WHERE f.scan_id = ? ORDER BY s.name',
            [$scanId],
        ) as $f) {
            $r = &$rules[$f['rule']];
            $r ??= ['rule' => $f['rule'], 'title' => $f['title'], 'severity' => $f['severity'], 'cis_ref' => $f['cis_ref'], 'result' => $f['result'], 'phase' => self::phase($f['rule']), 'exception' => self::exception($f['rule']), 'decision' => self::decision($f['rule']), 'servers' => []];
            $r['servers'][] = $f['name'];
            unset($r);
        }
        $rules = array_values($rules);
        usort($rules, static fn ($a, $b) => [$a['phase'], self::refKey($a['cis_ref']), $a['rule']] <=> [$b['phase'], self::refKey($b['cis_ref']), $b['rule']]);
        return $rules;
    }

    /** "5.1.20" sorts after "5.1.3". */
    private static function refKey(?string $ref): string
    {
        return $ref === null ? '~' : implode('.', array_map(static fn ($p) => str_pad($p, 3, '0', STR_PAD_LEFT), explode('.', $ref)));
    }

    /** Which phase of the plan fixes a rule, from its ComplianceAsCode id. */
    public static function phase(string $rule): string
    {
        return match (true) {
            str_contains($rule, 'sshd_') || str_contains($rule, 'ssh_') || $rule === 'disable_host_auth' => 'B',
            str_starts_with($rule, 'grub2_') => 'A',
            (bool) preg_match('/^(mount_option_|partition_for_)/', $rule) => 'C',
            (bool) preg_match('/(audit|journald|rsyslog|aide_|logrotate|var_log|syslog)/', $rule) => 'E',
            (bool) preg_match('/(^accounts?_|pam|passw|sudo|faillock|pwquality|login_defs|umask|shadow|_su_|use_pam_wheel|no_empty_passwords|root_path|tmout|shells)/', $rule) => 'D',
            default => 'A',
        };
    }

    // ------------------------------------------------------------ each server

    /** Scan this server and record the result. Returns a one-line summary. */
    public function host(int $scanId, int $serverId): string
    {
        $this->db->query('DELETE FROM cis_failures WHERE scan_id = ? AND server_id = ?', [$scanId, $serverId]);
        try {
            $r = $this->scan();
        } catch (ProvisioningException $e) {
            $this->db->update('cis_scan_hosts', ['status' => 'failed', 'detail' => mb_substr($e->getMessage(), 0, 1000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'scan_id = ? AND server_id = ?', [$scanId, $serverId]);
            throw $e;
        }
        foreach ($r['failures'] as $f) {
            $this->db->insert('cis_failures', ['scan_id' => $scanId, 'server_id' => $serverId] + $f);
        }
        $this->db->update('cis_scan_hosts', [
            'status' => 'done',
            'os' => mb_substr($r['os'], 0, 40),
            'passed' => $r['counts']['pass'],
            'failed' => $r['counts']['fail'],
            'other' => $r['counts']['other'],
            'score' => $r['score'],
            'detail' => mb_substr($r['summary'], 0, 1000),
            'finished_at' => gmdate('Y-m-d H:i:s'),
        ], 'scan_id = ? AND server_id = ?', [$scanId, $serverId]);
        return $r['summary'];
    }

    /**
     * Run the benchmark on this machine. Changes nothing.
     * @return array{os: string, score: ?float, counts: array{pass: int, fail: int, other: int, notapplicable: int}, failures: list<array<string, mixed>>, summary: string}
     */
    public function scan(): array
    {
        if (!is_executable('/usr/bin/oscap')) {
            throw new ProvisioningException('OpenSCAP is not installed (update.sh adds openscap-scanner)');
        }
        $release = @parse_ini_file('/etc/os-release', false, INI_SCANNER_RAW) ?: [];
        if (strtolower((string) ($release['ID'] ?? '')) !== 'ubuntu') {
            throw new ProvisioningException('The CIS scan is for Ubuntu servers only');
        }
        $version = (string) ($release['VERSION_ID'] ?? '');
        $os = 'Ubuntu ' . $version;
        [$file, $note] = $this->content($version);
        [$code, $out] = $this->system->run(['nice', '-n', '19', 'ionice', '-c', '3', 'oscap', 'xccdf', 'eval', '--profile', self::PROFILE, $file], false);
        $results = self::parseResults($out);
        // oscap exits 2 when any rule fails: that's a normal result.
        if (($code !== 0 && $code !== 2) || $results === []) {
            throw new ProvisioningException("oscap failed (exit {$code}): " . mb_substr(trim($out), -300));
        }
        $rules = $this->rules($file);
        return self::summarise($results, $rules, $os, $note);
    }

    /**
     * @param array<string, string> $results rule => result
     * @param array<string, array{title: string, severity: string, cis: ?string}> $rules
     */
    public static function summarise(array $results, array $rules, string $os, string $note = ''): array
    {
        $counts = ['pass' => 0, 'fail' => 0, 'other' => 0, 'notapplicable' => 0];
        $failures = [];
        foreach ($results as $rule => $result) {
            match ($result) {
                'pass' => $counts['pass']++,
                'fail' => $counts['fail']++,
                'error', 'unknown', 'notchecked' => $counts['other']++,
                default => $counts['notapplicable']++, // notapplicable, notselected, informational
            };
            if (in_array($result, ['fail', 'error', 'unknown'], true)) {
                $meta = $rules[$rule] ?? null;
                $failures[] = [
                    'rule' => mb_substr($rule, 0, 150),
                    'result' => $result,
                    'severity' => in_array($meta['severity'] ?? '', ['high', 'medium', 'low'], true) ? $meta['severity'] : 'unknown',
                    'cis_ref' => $meta['cis'] ?? null,
                    'title' => mb_substr($meta['title'] ?? $rule, 0, 255),
                ];
            }
        }
        $checked = $counts['pass'] + $counts['fail'];
        $score = $checked > 0 ? round($counts['pass'] * 100 / $checked, 2) : null;
        $summary = sprintf('%s: %d of %d checks pass (%s%%); %d fail', $os, $counts['pass'], $checked, $score === null ? '–' : rtrim(rtrim(number_format($score, 1), '0'), '.'), $counts['fail'])
            . ($counts['other'] ? "; {$counts['other']} could not be checked" : '')
            . "; {$counts['notapplicable']} don't apply here"
            . ($note !== '' ? ". {$note}" : '');
        return ['os' => $os, 'score' => $score, 'counts' => $counts, 'failures' => $failures, 'summary' => $summary];
    }

    /** `oscap xccdf eval` output: rule => result, without the rule-id prefix. @return array<string, string> */
    public static function parseResults(string $output): array
    {
        $results = [];
        $rule = null;
        // oscap writes "Rule\r\t<id>" (a carriage return before the tab), so lines split on \n only.
        foreach (explode("\n", $output) as $line) {
            if (!preg_match('/^(Rule|Result)\r?\t\s*(\S+)/', $line, $m)) {
                continue;
            }
            if ($m[1] === 'Rule') {
                $rule = str_starts_with($m[2], self::RULE_PREFIX) ? substr($m[2], strlen(self::RULE_PREFIX)) : $m[2];
            } elseif ($rule !== null) {
                $results[$rule] = strtolower($m[2]);
                $rule = null;
            }
        }
        return $results;
    }

    /**
     * The data stream to scan with, unpacked from resources/cis and checked.
     * Not on 24.04: a copy without the 24.04-only platform check, so the
     * rules are evaluated (CIS has no 26.04 benchmark yet).
     * @return array{0: string, 1: string} file, note
     */
    public function content(string $osVersion): array
    {
        $dir = self::stateDir();
        $this->system->ensureDir($dir, 0750, 'root', 'root');
        $xml = "{$dir}/ssg-ubuntu2404-ds.xml";
        if (!is_file($xml) || hash_file('sha256', $xml) !== self::CONTENT_SHA256) {
            $packed = MH_ROOT . '/resources/cis/ssg-ubuntu2404-ds.xml.xz';
            is_file($packed) || throw new ProvisioningException('The CIS benchmark content is missing from this release (resources/cis)');
            @unlink($xml);
            copy($packed, "{$xml}.xz") || throw new ProvisioningException("Could not copy the CIS content to {$dir}");
            [$code, $out] = $this->system->run(['xz', '-d', '-f', "{$xml}.xz"], false);
            if ($code !== 0 || !is_file($xml)) {
                @unlink("{$xml}.xz");
                throw new ProvisioningException('Could not unpack the CIS content: ' . mb_substr(trim($out), -200));
            }
            if (hash_file('sha256', $xml) !== self::CONTENT_SHA256) {
                @unlink($xml);
                throw new ProvisioningException('The CIS content does not match its checksum: not scanning with it');
            }
        }
        if ($osVersion === '24.04') {
            return [$xml, ''];
        }
        $any = "{$dir}/ssg-ubuntu2404-ds-any-release.xml";
        if (!is_file($any) || filemtime($any) < filemtime($xml)) {
            $copy = str_replace(self::PLATFORM_2404, '', (string) file_get_contents($xml), $n);
            $n === 1 || throw new ProvisioningException('Could not adapt the 24.04 content for this release');
            file_put_contents($any, $copy) || throw new ProvisioningException("Could not write {$any}");
        }
        return [$any, "Scored against the 24.04 benchmark: CIS hasn't published one for {$osVersion} yet"];
    }

    /**
     * Each rule's title, severity and CIS section, read once from the data
     * stream and cached beside it.
     * @return array<string, array{title: string, severity: string, cis: ?string}>
     */
    public function rules(string $file): array
    {
        $cache = self::stateDir() . '/rules-' . substr(self::CONTENT_SHA256, 0, 12) . '.json';
        if (is_file($cache)) {
            $rules = json_decode((string) file_get_contents($cache), true);
            if (is_array($rules) && $rules !== []) {
                return $rules;
            }
        }
        $rules = self::readRules($file);
        file_put_contents($cache, json_encode($rules, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        return $rules;
    }

    /** @return array<string, array{title: string, severity: string, cis: ?string}> */
    public static function readRules(string $file): array
    {
        $reader = new \XMLReader();
        $reader->open($file, null, LIBXML_NONET | LIBXML_COMPACT) || throw new ProvisioningException("Cannot read {$file}");
        $rules = [];
        while ($reader->read()) {
            if ($reader->nodeType !== \XMLReader::ELEMENT || $reader->localName !== 'Rule') {
                continue;
            }
            $id = (string) $reader->getAttribute('id');
            $severity = (string) $reader->getAttribute('severity');
            $node = $reader->expand();
            if (!$node instanceof \DOMElement || !str_starts_with($id, self::RULE_PREFIX)) {
                continue;
            }
            $title = '';
            $cis = null;
            foreach ($node->childNodes as $child) {
                if (!$child instanceof \DOMElement) {
                    continue;
                }
                if ($child->localName === 'title' && $title === '') {
                    $title = trim(preg_replace('/\s+/', ' ', $child->textContent) ?? '');
                } elseif ($child->localName === 'reference' && $cis === null && str_starts_with($child->getAttribute('href'), 'https://www.cisecurity.org/benchmark/ubuntu_linux')) {
                    $cis = trim($child->textContent) ?: null;
                }
            }
            $rules[substr($id, strlen(self::RULE_PREFIX))] = ['title' => $title, 'severity' => $severity, 'cis' => $cis];
            $reader->next();
        }
        $reader->close();
        return $rules;
    }
}
