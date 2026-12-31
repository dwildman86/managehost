<?php
declare(strict_types=1);

namespace ManageHost\Reports;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Mail\GhostParse;
use ManageHost\Mail\MailException;
use ManageHost\Edge\EdgeReports;
use ManageHost\Security\EdgeAnalytics;

/**
 * The monthly report each customer gets: what the platform did for their
 * sites last month, in plain words they can forward to their own clients.
 *
 * On the 1st the control server makes every customer's report for the month
 * before (kept in value_reports, so it reads the same later) and emails it to
 * the customer and their team, unless they switched it off. Customers find
 * every month's report under Reports in the panel; it prints to a clean PDF.
 *
 * Traffic and firewall figures come from site_daily, which rolls up the
 * per-minute metrics (kept 30 days) once a day, so a 31-day month is whole.
 */
final class ValueReport
{
    /** @var callable|null */
    private $mailTransport;

    public function __construct(private readonly Database $db, ?callable $mailTransport = null)
    {
        $this->mailTransport = $mailTransport;
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('reports.enabled', true);
    }

    // ------------------------------------------------------------ periods

    /** @return array{int, int} the month's first second and the next month's */
    public static function bounds(string $period): array
    {
        if (!preg_match('/^(\d{4})-(0[1-9]|1[0-2])$/', $period, $m)) {
            throw new \InvalidArgumentException("Not a month: {$period}");
        }
        $start = gmmktime(0, 0, 0, (int) $m[2], 1, (int) $m[1]);
        return [$start, gmmktime(0, 0, 0, (int) $m[2] + 1, 1, (int) $m[1])];
    }

    public static function previousPeriod(int $now): string
    {
        return gmdate('Y-m', gmmktime(0, 0, 0, (int) gmdate('n', $now) - 1, 1, (int) gmdate('Y', $now)));
    }

    public static function label(string $period): string
    {
        return gmdate('F Y', self::bounds($period)[0]);
    }

    // ------------------------------------------------------------ daily roll-up

    /** Roll the last few complete days of per-minute figures into site_daily (idempotent). */
    public static function rollup(Database $db, ?int $now = null, int $days = 3): int
    {
        $now ??= time();
        $today = intdiv($now, 86400) * 86400;
        $from = gmdate('Y-m-d H:i:s', $today - $days * 86400);
        $to = gmdate('Y-m-d H:i:s', $today);
        $rows = [];
        foreach ($db->all(
            'SELECT site_id, DATE(minute) AS day, SUM(requests) AS requests, SUM(s4xx) AS s4xx, SUM(s5xx) AS s5xx, SUM(bytes_out) AS bytes_out,
                    SUM(p50_ms * requests) AS p50w, SUM(p95_ms * requests) AS p95w, SUM(CASE WHEN p50_ms IS NULL THEN 0 ELSE requests END) AS timed,
                    SUM(waf_blocked) AS waf_blocked, SUM(waf_detected) AS waf_detected
               FROM site_metrics WHERE minute >= ? AND minute < ? GROUP BY site_id, DATE(minute)',
            [$from, $to],
        ) as $r) {
            $timed = (int) $r['timed'];
            $rows["{$r['site_id']}|{$r['day']}"] = [
                'site_id' => (int) $r['site_id'], 'day' => (string) $r['day'], 'requests' => (int) $r['requests'], 's4xx' => (int) $r['s4xx'], 's5xx' => (int) $r['s5xx'],
                'bytes_out' => (int) $r['bytes_out'], 'p50_ms' => $timed > 0 ? (int) round((float) $r['p50w'] / $timed) : null, 'p95_ms' => $timed > 0 ? (int) round((float) $r['p95w'] / $timed) : null,
                'waf_blocked' => (int) $r['waf_blocked'], 'waf_detected' => (int) $r['waf_detected'], 'probes' => 0,
            ];
        }
        foreach ($db->all('SELECT site_id, DATE(occurred_at) AS day, COUNT(*) AS n FROM probe_alerts WHERE occurred_at >= ? AND occurred_at < ? GROUP BY site_id, DATE(occurred_at)', [$from, $to]) as $p) {
            $key = "{$p['site_id']}|{$p['day']}";
            $rows[$key] ??= ['site_id' => (int) $p['site_id'], 'day' => (string) $p['day'], 'requests' => 0, 's4xx' => 0, 's5xx' => 0, 'bytes_out' => 0, 'p50_ms' => null, 'p95_ms' => null, 'waf_blocked' => 0, 'waf_detected' => 0, 'probes' => 0];
            $rows[$key]['probes'] = (int) $p['n'];
        }
        $db->transaction(function () use ($db, $rows, $from, $to): void {
            $db->query('DELETE FROM site_daily WHERE day >= ? AND day < ?', [substr($from, 0, 10), substr($to, 0, 10)]);
            foreach ($rows as $row) {
                $db->insert('site_daily', $row);
            }
        });
        return count($rows);
    }

    public static function prune(Database $db, ?int $now = null): void
    {
        $db->query('DELETE FROM site_daily WHERE day < ?', [gmdate('Y-m-d', ($now ?? time()) - 400 * 86400)]);
    }

    // ------------------------------------------------------------ building

    /**
     * Everything in one customer's report for a month.
     * @return array<string, mixed>
     */
    public function build(int $accountId, string $period): array
    {
        [$start, $end] = self::bounds($period);
        $from = gmdate('Y-m-d H:i:s', $start);
        $to = gmdate('Y-m-d H:i:s', $end);
        $account = $this->db->first('SELECT id, name, company FROM users WHERE id = ?', [$accountId]) ?? throw new \RuntimeException("No account #{$accountId}");
        $sites = $this->db->all(
            "SELECT s.*, z.name AS zone_name, z.attack_mode_since FROM sites s LEFT JOIN zones z ON z.id = s.zone_id
              WHERE s.user_id = ? AND s.created_at < ? AND s.status IN ('active','suspended') ORDER BY s.environment = 'staging', s.domain",
            [$accountId, $to],
        );
        // Each zone's edge figures go with its site when it's the only one; otherwise they're shown once, for the domain.
        $perZone = [];
        foreach ($sites as $s) {
            if ($s['zone_id']) {
                $perZone[(int) $s['zone_id']][] = (int) $s['id'];
            }
        }
        $edge = [];
        foreach (array_keys($perZone) as $zoneId) {
            // Split by who stopped it: our own edge servers, or Cloudflare (before a site moved, or standing in).
            $edge[$zoneId] = ['blocked' => 0, 'challenged' => 0, 'wildye' => ['blocked' => 0, 'challenged' => 0], 'cloudflare' => ['blocked' => 0, 'challenged' => 0]];
            foreach ($this->db->all('SELECT action, source, SUM(events) AS n FROM edge_counts WHERE zone_id = ? AND bucket >= ? AND bucket < ? GROUP BY action, source', [$zoneId, $from, $to]) as $r) {
                $kind = EdgeAnalytics::classify((string) $r['action']);
                if (isset($edge[$zoneId][$kind])) {
                    $by = $r['source'] === EdgeReports::SOURCE ? 'wildye' : 'cloudflare';
                    $edge[$zoneId][$kind] += (int) $r['n'];
                    $edge[$zoneId][$by][$kind] += (int) $r['n'];
                }
            }
            $edge[$zoneId]['attack_mode'] = (int) $this->db->scalar("SELECT COUNT(*) FROM attack_mode_events WHERE zone_id = ? AND action = 'on' AND created_at >= ? AND created_at < ?", [$zoneId, $from, $to]);
        }

        $totals = ['sites' => 0, 'requests' => 0, 'bytes' => 0, 's5xx' => 0, 'edge_blocked' => 0, 'edge_challenged' => 0, 'attack_mode' => 0, 'waf_blocked' => 0, 'probes' => 0,
            'backups' => 0, 'backups_failed' => 0, 'restore_tests' => 0, 'deploys' => 0, 'wordpress_checked' => 0, 'checkout_checks' => 0, 'errors' => 0, 'errors_resolved' => 0, 'p50w' => 0, 'timed' => 0];
        $out = [];
        foreach ($sites as $s) {
            $id = (int) $s['id'];
            $d = $this->db->first(
                'SELECT COALESCE(SUM(requests), 0) AS requests, COALESCE(SUM(bytes_out), 0) AS bytes, COALESCE(SUM(s5xx), 0) AS s5xx,
                        COALESCE(SUM(waf_blocked), 0) AS waf_blocked, COALESCE(SUM(probes), 0) AS probes,
                        SUM(p50_ms * requests) AS p50w, SUM(p95_ms * requests) AS p95w, SUM(CASE WHEN p50_ms IS NULL THEN 0 ELSE requests END) AS timed
                   FROM site_daily WHERE site_id = ? AND day >= ? AND day < ?',
                [$id, gmdate('Y-m-d', $start), gmdate('Y-m-d', $end)],
            ) ?? [];
            $requests = (int) ($d['requests'] ?? 0);
            $timed = (int) ($d['timed'] ?? 0);
            $backups = $this->db->first(
                "SELECT SUM(CASE WHEN status = 'done' THEN 1 ELSE 0 END) AS ok, SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed, MAX(CASE WHEN status = 'done' THEN finished_at END) AS last
                   FROM backups WHERE site_id = ? AND kind = 'site' AND started_at >= ? AND started_at < ?",
                [$id, $from, $to],
            ) ?? [];
            $zoneId = $s['zone_id'] ? (int) $s['zone_id'] : null;
            $wp = $this->db->first('SELECT core_version, core_update, integrity, checked_at FROM wordpress_sites WHERE site_id = ?', [$id]);
            $site = [
                'domain' => (string) $s['domain'],
                'staging' => $s['environment'] === 'staging',
                'requests' => $requests,
                'bytes' => (int) ($d['bytes'] ?? 0),
                'error_rate' => $requests > 0 ? round((int) $d['s5xx'] / $requests * 100, 3) : null,
                'p50_ms' => $timed > 0 ? (int) round((float) $d['p50w'] / $timed) : null,
                'p95_ms' => $timed > 0 ? (int) round((float) $d['p95w'] / $timed) : null,
                'waf_blocked' => (int) ($d['waf_blocked'] ?? 0),
                'probes' => (int) ($d['probes'] ?? 0),
                'edge' => null,
                'edge_shared' => null,
                'backups' => (int) ($backups['ok'] ?? 0),
                'backups_failed' => (int) ($backups['failed'] ?? 0),
                'last_backup' => $backups['last'] ?? null,
                'restore_tests' => (int) $this->db->scalar("SELECT COUNT(*) FROM restore_tests WHERE site_id = ? AND created_at >= ? AND created_at < ? AND status IN ('ready','removed') AND (verdict IS NULL OR verdict = 'works')", [$id, $from, $to]),
                'deploys' => (int) $this->db->scalar("SELECT COUNT(*) FROM deployments WHERE site_id = ? AND started_at >= ? AND started_at < ? AND status IN ('active','superseded')", [$id, $from, $to]),
                'wordpress' => $wp === null ? null : ['version' => $wp['core_version'], 'update' => $wp['core_update'], 'integrity' => $wp['integrity']],
                'checkout_checks' => (int) $this->db->scalar('SELECT COUNT(*) FROM checkout_checks c JOIN checkout_pages p ON p.id = c.page_id WHERE p.site_id = ? AND c.checked_at >= ? AND c.checked_at < ?', [$id, $from, $to]),
                'protections' => self::protections($s),
                'errors' => $this->errors($id, $from, $to),
                'packages' => $this->packages($id, $from, $to),
            ];
            if ($zoneId !== null && isset($edge[$zoneId])) {
                if (count($perZone[$zoneId]) === 1) {
                    $site['edge'] = $edge[$zoneId];
                } elseif ($perZone[$zoneId][0] === $id) {
                    $site['edge'] = $edge[$zoneId];
                    $site['edge_shared'] = (string) $s['zone_name'];
                }
            }
            $out[] = $site;
            $totals['sites']++;
            $totals['requests'] += $requests;
            $totals['bytes'] += $site['bytes'];
            $totals['s5xx'] += (int) ($d['s5xx'] ?? 0);
            $totals['waf_blocked'] += $site['waf_blocked'];
            $totals['probes'] += $site['probes'];
            $totals['backups'] += $site['backups'];
            $totals['backups_failed'] += $site['backups_failed'];
            $totals['restore_tests'] += $site['restore_tests'];
            $totals['deploys'] += $site['deploys'];
            $totals['errors'] += $site['errors']['occurrences'] ?? 0;
            $totals['errors_resolved'] += $site['errors']['resolved'] ?? 0;
            $totals['checkout_checks'] += $site['checkout_checks'];
            $totals['wordpress_checked'] += $wp !== null ? 1 : 0;
            $totals['p50w'] += (float) ($d['p50w'] ?? 0);
            $totals['timed'] += $timed;
        }
        foreach ($edge as $e) {
            $totals['edge_blocked'] += $e['blocked'];
            $totals['edge_challenged'] += $e['challenged'];
            $totals['attack_mode'] += $e['attack_mode'];
        }
        $totals['p50_ms'] = $totals['timed'] > 0 ? (int) round($totals['p50w'] / $totals['timed']) : null;
        $totals['error_rate'] = $totals['requests'] > 0 ? round($totals['s5xx'] / $totals['requests'] * 100, 3) : null;
        unset($totals['p50w'], $totals['timed']);

        // Security updates on the servers that ran these sites.
        $patches = $this->db->first(
            "SELECT COUNT(*) AS runs, COALESCE(SUM(package_count), 0) AS packages FROM patch_runs r
              WHERE r.status = 'done' AND r.finished_at >= ? AND r.finished_at < ?
                AND r.server_id IN (SELECT p.server_id FROM site_placements p JOIN sites s ON s.id = p.site_id WHERE s.user_id = ?)",
            [$from, $to, $accountId],
        ) ?? [];
        $totals['patch_runs'] = (int) ($patches['runs'] ?? 0);
        $totals['packages'] = (int) ($patches['packages'] ?? 0);
        $totals['blocklist'] = (int) $this->db->scalar('SELECT COUNT(*) FROM blocked_ips');
        $totals['vuln_scans'] = (int) $this->db->scalar("SELECT COUNT(*) FROM vuln_scans WHERE status = 'done' AND started_at >= ? AND started_at < ?", [$from, $to]);

        return [
            'period' => $period,
            'label' => self::label($period),
            'account' => ['id' => (int) $account['id'], 'name' => (string) ($account['company'] ?: $account['name'])],
            'totals' => $totals,
            'highlights' => self::highlights($totals),
            'sites' => $out,
            'made_at' => gmdate('Y-m-d H:i:s'),
        ];
    }

    /**
     * What's switched on for a site, in words.
     * @param array<string, mixed> $s
     * @return list<string>
     */
    public static function protections(array $s): array
    {
        $p = [match ($s['edge'] ?? 'cloudflare') {
            'wildye' => 'The WILDYE Firewall in front of the site: our own UK edge servers, with encrypted connections (TLS 1.3 with post-quantum key agreement), attack filtering, bot and AI-crawler controls and the platform-wide blocklist'
                . (($s['edge_mode'] ?? 'normal') === 'monitor' ? ', watching before it starts blocking' : '') . ', and Cloudflare standing by',
            'direct' => null,
            default => 'Cloudflare in front of the site: encrypted connections (TLS 1.3), attack filtering and the platform-wide blocklist',
        }];
        $p[] = match ($s['waf_mode'] ?? 'off') {
            'block' => 'Web application firewall blocking attacks such as SQL injection and cross-site scripting',
            'detect' => 'Web application firewall watching for attacks',
            default => null,
        };
        $p[] = ($s['probe_mode'] ?? 'off') !== 'off' ? 'Scanning detection: addresses probing for weaknesses are slowed or banned' : null;
        $p[] = ($s['backup_frequency'] ?? '') === 'frequent' ? 'Encrypted backups several times a day, stored off the server' : 'Encrypted daily backups, stored off the server';
        $p[] = ($s['egress_mode'] ?? 'off') === 'enforce' ? 'Outbound lock: the site can only talk to the services it needs' : null;
        $p[] = (int) ($s['code_lock'] ?? 0) ? "Code lock: the site's code can't be changed by the site itself" : null;
        $p[] = (int) ($s['php_lock'] ?? 0) ? 'Only the site\'s own entry points can run PHP' : null;
        $p[] = ($s['checkout_csp_mode'] ?? 'off') !== 'off' ? 'Checkout page monitoring for card-skimming scripts' : null;
        $p[] = 'Servers patched with security updates and watched around the clock';
        return array_values(array_filter($p));
    }

    /**
     * The headline sentences.
     * @param array<string, mixed> $t
     * @return list<string>
     */
    public static function highlights(array $t): array
    {
        $n = static fn (int|float $v): string => number_format((float) $v);
        $h = [];
        $stopped = (int) $t['edge_blocked'] + (int) $t['edge_challenged'] + (int) $t['waf_blocked'];
        if ($stopped > 0) {
            $h[] = "{$n($stopped)} malicious or suspicious requests were stopped before they could reach your " . ((int) $t['sites'] === 1 ? 'site' : 'sites') . '.';
        }
        if ((int) $t['attack_mode'] > 0) {
            $h[] = (int) $t['attack_mode'] === 1 ? 'One attack was detected and held off automatically.' : "{$n($t['attack_mode'])} attacks were detected and held off automatically.";
        }
        if ((int) $t['requests'] > 0) {
            $h[] = "{$n($t['requests'])} requests served" . ($t['p50_ms'] !== null ? ", typically in {$n($t['p50_ms'])} ms" : '') . '.';
        }
        if ((int) $t['backups'] > 0) {
            $h[] = "{$n($t['backups'])} encrypted backups taken" . ((int) $t['backups_failed'] === 0 ? ', every one successful' : '') . '.'
                . ((int) $t['restore_tests'] > 0 ? " {$n($t['restore_tests'])} restored to a test copy to prove they work." : '');
        }
        if ((int) $t['packages'] > 0) {
            $h[] = "{$n($t['packages'])} security and software updates installed on the servers running your sites.";
        }
        return $h;
    }

    // ------------------------------------------------------------ storing and sending

    /** Make (or remake) a customer's report for a month. Returns its id. */
    public function generate(int $accountId, string $period, bool $force = false): int
    {
        $existing = $this->db->first('SELECT id FROM value_reports WHERE account_id = ? AND period = ?', [$accountId, $period]);
        if ($existing !== null && !$force) {
            return (int) $existing['id'];
        }
        $data = json_encode($this->build($accountId, $period), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($existing !== null) {
            $this->db->update('value_reports', ['data' => $data, 'created_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$existing['id']]);
            return (int) $existing['id'];
        }
        return $this->db->insert('value_reports', ['account_id' => $accountId, 'period' => $period, 'data' => $data, 'created_at' => gmdate('Y-m-d H:i:s')]);
    }

    /** @return array<string, mixed>|null the report row with its data decoded */
    public function find(int $accountId, string $period): ?array
    {
        $row = $this->db->first('SELECT * FROM value_reports WHERE account_id = ? AND period = ?', [$accountId, $period]);
        if ($row !== null) {
            $row['data'] = json_decode((string) $row['data'], true) ?: [];
        }
        return $row;
    }

    /** @return list<string> who gets a customer's report by email */
    public function recipients(int $accountId): array
    {
        return array_column($this->db->all(
            "SELECT email FROM users WHERE (id = ? OR account_id = ?) AND is_active = 1 AND report_emails = 1 AND role IN ('customer','member') ORDER BY id",
            [$accountId, $accountId],
        ), 'email');
    }

    /** Email a report to the customer's team. Returns how many it went to (0 if nobody wants it). */
    public function send(int $reportId, ?array $to = null): int
    {
        $row = $this->db->first('SELECT * FROM value_reports WHERE id = ?', [$reportId]) ?? throw new \RuntimeException("No report #{$reportId}");
        $to ??= $this->recipients((int) $row['account_id']);
        if ($to === []) {
            return 0;
        }
        $data = json_decode((string) $row['data'], true) ?: [];
        [$subject, $text, $html] = self::email($data, self::panelUrl() . "/reports/{$row['period']}");
        try {
            GhostParse::fromConfig($this->mailTransport)->send(
                (string) Config::get('reports.from', '') ?: (string) Config::get('alerts.from'),
                (string) Config::get('app.name', 'ManageHost'),
                array_slice($to, 0, 50), $subject, $text, $html,
                "report-{$row['account_id']}-{$row['period']}-" . substr(sha1(implode(',', $to) . $row['created_at']), 0, 12),
            );
        } catch (MailException $e) {
            $this->db->update('value_reports', ['email_error' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$reportId]);
            throw $e;
        }
        $this->db->update('value_reports', ['emailed_at' => gmdate('Y-m-d H:i:s'), 'email_error' => null], 'id = ?', [$reportId]);
        return count($to);
    }

    /**
     * On the 1st (from reports.send_hour UTC): make last month's report for
     * every customer with sites, and email it. A few at a time; the next run
     * carries on.
     * @return list<string> what happened, for the log
     */
    public function monthly(?int $now = null): array
    {
        $now ??= time();
        if (!self::enabled() || (int) gmdate('G', $now) < (int) Config::get('reports.send_hour', 7) || (int) gmdate('j', $now) > 3) {
            return []; // the 1st, or the next two days if the server was down
        }
        $period = self::previousPeriod($now);
        [, $end] = self::bounds($period);
        $log = [];
        $accounts = $this->db->all(
            "SELECT u.id, COALESCE(NULLIF(u.company, ''), u.name) AS name FROM users u
              WHERE u.role = 'customer' AND u.is_active = 1
                AND EXISTS (SELECT 1 FROM sites s WHERE s.user_id = u.id AND s.created_at < ? AND s.status IN ('active','suspended'))
                AND NOT EXISTS (SELECT 1 FROM value_reports r WHERE r.account_id = u.id AND r.period = ? AND (r.emailed_at IS NOT NULL OR r.email_error IS NOT NULL))
              ORDER BY u.id LIMIT 10",
            [gmdate('Y-m-d H:i:s', $end), $period],
        );
        $mail = GhostParse::configured() && (bool) Config::get('reports.email', true);
        foreach ($accounts as $a) {
            $id = $this->generate((int) $a['id'], $period);
            if (!$mail) {
                $this->db->update('value_reports', ['email_error' => 'Email is not set up (GhostParse) or report emails are off'], 'id = ?', [$id]);
                $log[] = "{$a['name']}: {$period} report made (not emailed)";
                continue;
            }
            try {
                $sent = $this->send($id);
                if ($sent === 0) {
                    $this->db->update('value_reports', ['email_error' => 'Nobody on the account wants the report by email'], 'id = ?', [$id]);
                }
                $log[] = "{$a['name']}: {$period} report made, emailed to {$sent}";
            } catch (MailException $e) {
                $log[] = "{$a['name']}: {$period} report made; email failed: {$e->getMessage()}";
            }
        }
        return $log;
    }

    private static function panelUrl(): string
    {
        // Sent to customers, so their own address when there is one.
        $domain = \ManageHost\Security\CustomerHost::host() ?: (string) Config::get('app.panel_domain', '');
        return $domain !== '' ? "https://{$domain}" : '';
    }

    // ------------------------------------------------------------ the email

    /**
     * Subject, plain text and HTML (inline styles: email clients ignore stylesheets).
     * @param array<string, mixed> $r
     * @return array{string, string, string}
     */
    public static function email(array $r, string $url): array
    {
        $brand = (string) Config::get('app.name', 'ManageHost');
        $t = $r['totals'];
        $n = static fn (int|float|null $v): string => $v === null ? '—' : number_format((float) $v);
        $h = static fn (string $s): string => htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
        $subject = "Your sites in {$r['label']}: " . ($t['edge_blocked'] + $t['edge_challenged'] + $t['waf_blocked'] > 0
            ? $n($t['edge_blocked'] + $t['edge_challenged'] + $t['waf_blocked']) . ' threats stopped'
            : 'monthly report');

        $tiles = [
            ['Threats stopped', $n($t['edge_blocked'] + $t['edge_challenged'] + $t['waf_blocked']), 'before reaching your sites'],
            ['Requests served', $n($t['requests']), $t['p50_ms'] !== null ? "typically in {$n($t['p50_ms'])} ms" : 'across your sites'],
            ['Backups', $n($t['backups']), $t['backups_failed'] ? "{$n($t['backups_failed'])} needed a retry" : 'encrypted, off-server'],
            (int) $t['packages'] > 0 ? ['Updates installed', $n($t['packages']), 'on the servers'] : ['Sites protected', $n($t['sites']), 'around the clock'],
        ];

        $text = "{$r['account']['name']}: your sites in {$r['label']}\n\n";
        foreach ($r['highlights'] as $line) {
            $text .= "- {$line}\n";
        }
        $text .= "\n";
        foreach ($r['sites'] as $s) {
            $text .= $s['domain'] . ($s['staging'] ? ' (staging)' : '') . "\n";
            foreach (self::siteLines($s) as $line) {
                $text .= "  - {$line}\n";
            }
            $text .= "\n";
        }
        $text .= ($url !== '' ? "The full report: {$url}\n" : '') . "Sent by {$brand}. You can forward this email to anyone it concerns.\n";

        $cell = 'padding:14px 16px;border:1px solid #e6e8ef;border-radius:10px;background:#ffffff;vertical-align:top';
        $html = '<!doctype html><html><body style="margin:0;background:#f4f5f9;font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,Helvetica,Arial,sans-serif;color:#1b1f2a">'
            . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f9"><tr><td align="center" style="padding:24px 12px">'
            . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px">'
            . '<tr><td style="padding:0 4px 16px"><div style="font-size:13px;color:#6b7180">' . $h($brand) . ' · monthly report</div>'
            . '<h1 style="margin:6px 0 4px;font-size:22px">Your sites in ' . $h($r['label']) . '</h1>'
            . '<div style="font-size:14px;color:#6b7180">' . $h($r['account']['name']) . '</div></td></tr>'
            . '<tr><td><table role="presentation" width="100%" cellpadding="0" cellspacing="8" style="border-collapse:separate"><tr>';
        foreach ($tiles as $i => [$label, $value, $sub]) {
            $html .= '<td width="50%" style="' . $cell . '"><div style="font-size:12px;color:#6b7180">' . $h($label) . '</div><div style="font-size:24px;font-weight:700;margin:2px 0">' . $h($value) . '</div><div style="font-size:12px;color:#6b7180">' . $h($sub) . '</div></td>';
            if ($i === 1) {
                $html .= '</tr><tr>';
            }
        }
        $html .= '</tr></table></td></tr>';
        if ($r['highlights'] !== []) {
            $html .= '<tr><td style="padding:8px 4px"><div style="' . $cell . '"><div style="font-weight:600;margin-bottom:6px">This month</div><ul style="margin:0;padding-left:18px;font-size:14px;line-height:1.6">';
            foreach ($r['highlights'] as $line) {
                $html .= '<li>' . $h($line) . '</li>';
            }
            $html .= '</ul></div></td></tr>';
        }
        foreach ($r['sites'] as $s) {
            $html .= '<tr><td style="padding:8px 4px"><div style="' . $cell . '"><div style="font-weight:600;font-size:16px">' . $h($s['domain']) . ($s['staging'] ? ' <span style="font-size:12px;color:#6b7180;font-weight:400">staging</span>' : '') . '</div>'
                . '<ul style="margin:6px 0 0;padding-left:18px;font-size:14px;line-height:1.6">';
            foreach (self::siteLines($s) as $line) {
                $html .= '<li>' . $h($line) . '</li>';
            }
            $html .= '</ul></div></td></tr>';
        }
        $html .= '<tr><td style="padding:16px 4px;font-size:12px;color:#6b7180">'
            . ($url !== '' ? '<a href="' . $h($url) . '" style="color:#4f46e5">Open the full report</a> (print or save it as PDF from there). ' : '')
            . 'Sent by ' . $h($brand) . '. You can forward this email to anyone it concerns.</td></tr>'
            . '</table></td></tr></table></body></html>';
        return [$subject, $text, $html];
    }

    /** @return array{occurrences: int, new: int, resolved: int}|null fatal errors and errors in the month (null before error tracking) */
    private function errors(int $siteId, string $from, string $to): ?array
    {
        try {
            return (new \ManageHost\Apm\Errors($this->db))->period($siteId, $from, $to);
        } catch (\PDOException) {
            return null;
        }
    }

    /** @return array{fixed: int, open: int, checked: int}|null vulnerabilities fixed in the month, open critical/high now, packages watched */
    private function packages(int $siteId, string $from, string $to): ?array
    {
        try {
            $checked = (int) $this->db->scalar('SELECT COUNT(*) FROM site_packages WHERE site_id = ?', [$siteId]);
            if ($checked === 0) {
                return null;
            }
            return [
                'fixed' => (int) $this->db->scalar('SELECT COUNT(*) FROM site_vulns_fixed WHERE site_id = ? AND fixed_at >= ? AND fixed_at < ?', [$siteId, $from, $to]),
                'open' => (int) $this->db->scalar("SELECT COUNT(*) FROM site_vulns WHERE site_id = ? AND dev = 0 AND severity IN ('critical','high')", [$siteId]),
                'checked' => $checked,
            ];
        } catch (\PDOException) {
            return null;
        }
    }

    /**
     * A site's figures in sentences (the email and the page).
     * @param array<string, mixed> $s
     * @return list<string>
     */
    public static function siteLines(array $s): array
    {
        $n = static fn (int|float $v): string => number_format((float) $v);
        $lines = [];
        if ($s['requests'] > 0) {
            $lines[] = "{$n($s['requests'])} requests served" . ($s['p50_ms'] !== null ? ", typically in {$n($s['p50_ms'])} ms" : '')
                . ($s['error_rate'] !== null ? ($s['error_rate'] < 0.1 ? ', with almost no server errors' : ", {$s['error_rate']}% server errors") : '') . '.';
        }
        if ($s['edge'] !== null && $s['edge']['blocked'] + $s['edge']['challenged'] > 0) {
            // Reports from before the split hold only the totals, all Cloudflare's.
            $by = isset($s['edge']['wildye'])
                ? ['The WILDYE Firewall' => $s['edge']['wildye'], 'Cloudflare' => $s['edge']['cloudflare']]
                : ['Cloudflare' => ['blocked' => $s['edge']['blocked'], 'challenged' => $s['edge']['challenged']]];
            $shared = $s['edge_shared'] ? " (all of {$s['edge_shared']})" : '';
            foreach ($by as $who => $e) {
                if ($e['blocked'] + $e['challenged'] === 0) {
                    continue;
                }
                $lines[] = $who === 'Cloudflare' && isset($s['edge']['wildye']) && $s['edge']['wildye']['blocked'] + $s['edge']['wildye']['challenged'] > 0
                    ? "Cloudflare, standing in, stopped {$n($e['blocked'])} requests and challenged {$n($e['challenged'])} more{$shared}."
                    : "{$who} stopped {$n($e['blocked'])} requests and challenged {$n($e['challenged'])} more{$shared}.";
            }
        }
        if ($s['edge'] !== null && $s['edge']['attack_mode'] > 0) {
            $lines[] = 'Under attack ' . ($s['edge']['attack_mode'] === 1 ? 'once' : "{$s['edge']['attack_mode']} times") . ': extra protection switched on automatically until it passed.';
        }
        if ($s['waf_blocked'] > 0) {
            $lines[] = "The web application firewall blocked {$n($s['waf_blocked'])} attack requests.";
        }
        if ($s['probes'] > 0) {
            $lines[] = "{$n($s['probes'])} " . ($s['probes'] === 1 ? 'address was' : 'addresses were') . ' caught scanning for weaknesses and dealt with.';
        }
        if ($s['backups'] > 0) {
            $lines[] = "{$n($s['backups'])} encrypted backups" . ($s['last_backup'] ? ', the latest on ' . gmdate('j M', (int) strtotime($s['last_backup'] . ' UTC')) : '')
                . ($s['restore_tests'] > 0 ? "; {$n($s['restore_tests'])} restored to a test copy to prove they work" : '') . '.';
        }
        if ($s['deploys'] > 0) {
            $lines[] = "{$n($s['deploys'])} " . ($s['deploys'] === 1 ? 'release' : 'releases') . ' deployed with no downtime.';
        }
        $errors = $s['errors'] ?? null;
        if (is_array($errors) && ($errors['occurrences'] > 0 || $errors['resolved'] > 0)) {
            $lines[] = 'Error tracking recorded ' . $n($errors['occurrences']) . ' application ' . ($errors['occurrences'] === 1 ? 'error' : 'errors')
                . ($errors['new'] > 0 ? ', from ' . $n($errors['new']) . ' new ' . ($errors['new'] === 1 ? 'problem' : 'problems') : '')
                . ($errors['resolved'] > 0 ? '; ' . $n($errors['resolved']) . ' ' . ($errors['resolved'] === 1 ? 'problem was' : 'problems were') . ' fixed' : '') . '.';
        }
        $packages = $s['packages'] ?? null;
        if (is_array($packages)) {
            $lines[] = $n($packages['checked']) . ' software packages checked daily for known vulnerabilities'
                . ($packages['fixed'] > 0 ? '; ' . $n($packages['fixed']) . ' ' . ($packages['fixed'] === 1 ? 'was' : 'were') . ' fixed' : '')
                . ($packages['open'] > 0 ? '; ' . $n($packages['open']) . ' serious ' . ($packages['open'] === 1 ? 'one needs' : 'ones need') . ' an update' : '') . '.';
        }
        if ($s['wordpress'] !== null) {
            $lines[] = 'WordPress ' . ($s['wordpress']['version'] ?: '') . ($s['wordpress']['integrity'] === 'ok' ? ': core files checked against wordpress.org and unchanged' : ': files checked against wordpress.org')
                . ($s['wordpress']['update'] ? "; version {$s['wordpress']['update']} is available" : '') . '.';
        }
        if ($s['checkout_checks'] > 0) {
            $lines[] = "The checkout page was checked for card-skimming scripts {$n($s['checkout_checks'])} times.";
        }
        if ($lines === []) {
            $lines[] = 'Protected and backed up all month; nothing needed attention.';
        }
        return $lines;
    }
}
