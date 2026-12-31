<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * The security checkup: the platform's hygiene, worked out from what the
 * panel already knows (accounts, backups, sites, and what each server
 * reports). Each check is ok, warn (worth fixing), fail (fix now) or info.
 */
final class Checkup
{
    /** When each PHP version stops getting security fixes (php.net/supported-versions). */
    public const PHP_SECURITY_END = [
        '8.1' => '2025-12-31', '8.2' => '2026-12-31', '8.3' => '2027-12-31',
        '8.4' => '2028-12-31', '8.5' => '2029-12-31', '8.6' => '2030-12-31',
    ];
    private const STALE_ADMIN_DAYS = 90;
    private const SESSION_IDLE_MAX = 1800;

    public function __construct(private readonly Database $db, private readonly ?int $now = null)
    {
    }

    /**
     * @return array{sections: list<array{title: string, checks: list<array{key: string, status: string, title: string, detail: string, items: list<string>, link: ?string}>}>, counts: array{fail: int, warn: int, ok: int, info: int}}
     */
    public function run(): array
    {
        $sections = [
            ['title' => 'People and sign-in', 'checks' => $this->accounts()],
            ['title' => 'Backups', 'checks' => $this->backups()],
            ['title' => 'Sites', 'checks' => $this->sites()],
            ['title' => 'Servers', 'checks' => $this->servers()],
        ];
        $counts = ['fail' => 0, 'warn' => 0, 'ok' => 0, 'info' => 0];
        foreach ($sections as $s) {
            foreach ($s['checks'] as $c) {
                $counts[$c['status']]++;
            }
        }
        return ['sections' => $sections, 'counts' => $counts];
    }

    // ------------------------------------------------------------ people

    /** @return list<array<string, mixed>> */
    private function accounts(): array
    {
        $admins = $this->db->all(
            "SELECT u.id, u.email, u.last_login_at, u.totp_secret IS NOT NULL AS totp, (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkeys
               FROM users u WHERE u.role = 'admin' AND u.is_active = 1 ORDER BY u.email",
        );
        $checks = [];
        $none = array_filter($admins, static fn ($a) => !$a['totp'] && (int) $a['passkeys'] === 0);
        $checks[] = $none
            ? self::check('admin_2fa', 'fail', 'Administrators without two-factor', 'They will be made to set one up at their next sign-in, but until then a stolen password is enough. Reset their password or deactivate accounts that aren\'t used.', array_column($none, 'email'), '/users')
            : self::check('admin_2fa', 'ok', 'Every administrator has two-factor', 'Each has a passkey or an authenticator app.');

        $single = array_filter($admins, static fn ($a) => ((int) $a['totp'] + (int) $a['passkeys']) === 1);
        $checks[] = $single
            ? self::check('admin_backup_factor', 'warn', 'Administrators with only one second factor', 'Losing that one device locks them out. Suggest a second passkey (laptop and phone).', array_column($single, 'email'), '/account#security')
            : self::check('admin_backup_factor', 'ok', 'Administrators have a spare second factor', 'Nobody depends on a single device.');

        $cutoff = ($this->now ?? time()) - self::STALE_ADMIN_DAYS * 86400;
        $stale = array_filter($admins, static fn ($a) => $a['last_login_at'] === null || strtotime($a['last_login_at'] . ' UTC') < $cutoff);
        $checks[] = $stale
            ? self::check('stale_admins', 'warn', 'Administrator accounts not used for ' . self::STALE_ADMIN_DAYS . ' days', 'Unused accounts are easy to take over without anyone noticing. Deactivate the ones nobody needs.', array_column($stale, 'email'), '/users')
            : self::check('stale_admins', 'ok', 'No unused administrator accounts', 'Every administrator has signed in within ' . self::STALE_ADMIN_DAYS . ' days.');

        $customers = array_column($this->db->all("SELECT email FROM users WHERE role IN ('customer','member') AND is_active = 1 AND portal_access = 1 ORDER BY email"), 'email');
        $checks[] = $customers
            ? self::check('customer_logins', 'warn', 'Customers who can sign in', 'Customer sign-in is switched on for these accounts. Switch it off unless they really need it.', $customers, '/customers')
            : self::check('customer_logins', 'ok', 'Only your team can sign in', 'No customer has a panel login.');

        $checks[] = CloudflareAccess::enabled()
            ? self::check('panel_gate', 'ok', 'The panel is behind Cloudflare Access', 'Only people Access signs in (' . CloudflareAccess::team() . ') reach it' . (PanelGate::enabled() ? ', from your addresses' : '') . '; everyone else gets a bare 404.')
            : (PanelGate::enabled()
            ? self::check('panel_gate', 'ok', 'Only your addresses can reach the panel', 'Everyone else gets a bare 404, sign-in page included (panel.allowed_ips: ' . implode(', ', PanelGate::allowed()) . ').')
            : self::check('panel_gate', 'warn', 'Anyone can reach the panel\'s sign-in page', 'Attack tools probe sign-in pages. Limit the panel to your team\'s addresses (panel.allowed_ips in /etc/managehost/config.php), or put it behind Cloudflare Access. Webhooks and new servers enrolling still get through.'));
        $idle = (int) Config::get('app.session_lifetime', 7200);
        $checks[] = $idle > self::SESSION_IDLE_MAX
            ? self::check('session_idle', 'warn', 'Idle sessions last ' . self::minutes($idle), 'An unattended browser stays signed in that long. 30 minutes or less is safer (15 for PCI): set app.session_lifetime in /etc/managehost/config.php.')
            : self::check('session_idle', 'ok', 'Idle sessions end after ' . self::minutes($idle), 'An unattended browser is signed out quickly.');
        return $checks;
    }

    private function vulnScans(): array
    {
        $last = $this->db->first("SELECT * FROM vuln_scans WHERE status = 'done' ORDER BY id DESC LIMIT 1");
        if ($last === null || strtotime($last['finished_at'] . ' UTC') < time() - 90 * 86400) {
            return self::check('vuln_scan', 'fail', $last === null ? 'No vulnerability scan has been run' : 'No vulnerability scan for over three months', 'PCI DSS 11.3.1 asks for an internal scan at least every three months. Start one below (Vulnerability scans → Scan now).', [], '/security#scans');
        }
        if ((int) $last['critical'] + (int) $last['high'] > 0) {
            $top = $this->db->all("SELECT f.ref, f.title, s.name FROM vuln_findings f JOIN servers s ON s.id = f.server_id WHERE f.scan_id = ? AND f.severity IN ('critical','high') ORDER BY FIELD(f.severity, 'critical','high'), f.cvss DESC LIMIT 10", [$last['id']]);
            return self::check('vuln_scan', 'fail', "The last vulnerability scan found {$last['critical']} critical and {$last['high']} high", 'Fix them (most are security updates), then scan again until it is clean.', array_map(static fn ($f) => "{$f['name']}: {$f['ref']} {$f['title']}", $top), "/security/scans/{$last['id']}");
        }
        return self::check('vuln_scan', 'ok', 'The last vulnerability scan found nothing critical or high', 'Finished ' . gmdate('j M Y', (int) strtotime($last['finished_at'] . ' UTC')) . '.', [], "/security/scans/{$last['id']}");
    }

    private function dbCertificate(): array
    {
        $pem = @file_get_contents(\ManageHost\Nodes\DbTls::dir() . '/server-cert.pem');
        $cert = is_string($pem) ? @openssl_x509_parse($pem) : false;
        if (!is_array($cert)) {
            return self::check('db_certificate', 'warn', 'The database has no certificate from the platform CA', 'Nodes can\'t verify who they\'re talking to. Run on the control server: mh db-tls setup', [], '/servers');
        }
        $days = (int) floor(((int) $cert['validTo_time_t'] - time()) / 86400);
        return $days < 60
            ? self::check('db_certificate', $days < 14 ? 'fail' : 'warn', 'The database certificate expires in ' . max(0, $days) . ' days', 'Renewal runs with each update; to renew now run: mh db-tls setup --renew', [], '/servers')
            : self::check('db_certificate', 'ok', 'The database certificate is current', 'Expires ' . gmdate('j M Y', (int) $cert['validTo_time_t']) . '.', [], '/servers');
    }

    // ------------------------------------------------------------ backups

    /** @return list<array<string, mixed>> */
    private function backups(): array
    {
        if (!Config::get('backups.enabled', false)) {
            return [self::check('backups_enabled', 'fail', 'Off-site backups are off', 'Nothing is copied off the servers. Turn on encrypted backups to S3-compatible storage (docs/OPERATIONS.md, Backups).', [], '/backups')];
        }
        $checks = [self::check('backups_enabled', 'ok', 'Off-site backups are on', 'Encrypted backups go to S3-compatible storage.', [], '/backups')];

        $missing = array_column($this->db->all(
            "SELECT s.domain FROM sites s WHERE s.status = 'active' AND s.environment <> 'restore_test'
                AND NOT EXISTS (SELECT 1 FROM backups b WHERE b.site_id = s.id AND b.kind = 'site' AND b.status = 'done' AND b.finished_at > UTC_TIMESTAMP() - INTERVAL 26 HOUR)
              ORDER BY s.domain",
        ), 'domain');
        $checks[] = $missing
            ? self::check('site_backups_recent', 'fail', 'Sites without a backup in the last day', 'The nightly backup didn\'t finish for these. Check the Backups page for the error.', $missing, '/backups')
            : self::check('site_backups_recent', 'ok', 'Every site was backed up in the last day', '');

        $failed = (int) $this->db->scalar("SELECT COUNT(*) FROM backups WHERE status = 'failed' AND started_at > UTC_TIMESTAMP() - INTERVAL 1 DAY");
        $checks[] = $failed
            ? self::check('backup_failures', 'warn', "{$failed} backup(s) failed in the last day", 'A later run may have succeeded; the Backups page shows why each one failed.', [], '/backups')
            : self::check('backup_failures', 'ok', 'No failed backups in the last day', '');

        $plain = array_column($this->db->all("SELECT DISTINCT label FROM backups WHERE status = 'done' AND encrypted = 0 AND finished_at > UTC_TIMESTAMP() - INTERVAL 7 DAY ORDER BY label"), 'label');
        $checks[] = $plain
            ? self::check('backups_encrypted', 'fail', 'Unencrypted backups', 'These were uploaded without encryption, so the storage provider can read them. Set backups.encryption_key in /etc/managehost/secrets.php on every server (mh backup key).', $plain, '/backups')
            : self::check('backups_encrypted', 'ok', 'Backups are encrypted before upload', 'The storage provider only ever sees ciphertext.');

        // Per-customer keys: a site backup made with the platform key can be read by any server holding it.
        $shared = array_column($this->db->all(
            "SELECT DISTINCT label FROM backups WHERE kind = 'site' AND status = 'done' AND encrypted = 1 AND key_id IS NULL AND finished_at > UTC_TIMESTAMP() - INTERVAL 2 DAY ORDER BY label",
        ), 'label');
        $checks[] = $shared
            ? self::check('backup_keys', 'warn', 'Site backups still made with the platform key', 'Each account\'s backups should use its own key. These servers haven\'t received their accounts\' keys yet: check the control worker is running (mh backup keys sync).', $shared, '/backups')
            : self::check('backup_keys', 'ok', 'Each account\'s backups use its own key', 'A server only holds the keys of the accounts whose sites it hosts.');

        // A copy nobody on the platform can delete: the control server holds the main bucket's credentials.
        if (!\ManageHost\Backup\Offsite::enabled()) {
            $checks[] = self::check('backups_offsite', 'warn', 'No locked copy of the backups', 'Whoever takes the control server can delete every backup. Add a second bucket with S3 Object Lock at another provider (docs/OPERATIONS.md, Locked copy at a second provider).', [], '/backups');
        } else {
            $late = \ManageHost\Backup\Offsite::late($this->db);
            $checks[] = $late
                ? self::check('backups_offsite', 'fail', 'Backups missing from the locked copy', 'These finished more than ' . \ManageHost\Backup\Offsite::LATE_HOURS . ' hours ago and aren\'t at the second provider yet: run mh backup offsite status on the control server.', array_map(static fn ($b) => "#{$b['id']} {$b['label']}", $late), '/backups')
                : self::check('backups_offsite', 'ok', 'Backups are copied, locked, to a second provider', 'Nobody can delete them for ' . \ManageHost\Backup\Offsite::retainDays() . ' days, not even from the control server.');
        }

        // A backup is only as good as a restore: has each live site been test-restored lately?
        $untested = array_column($this->db->all(
            "SELECT s.domain FROM sites s WHERE s.status = 'active' AND s.environment = 'production'
                AND NOT EXISTS (SELECT 1 FROM restore_tests t WHERE t.site_id = s.id AND t.verdict = 'works' AND t.verdict_at > UTC_TIMESTAMP() - INTERVAL 90 DAY)
              ORDER BY s.domain",
        ), 'domain');
        $checks[] = $untested
            ? self::check('restore_tested', 'warn', 'Sites without a working restore test in 90 days', 'Choose Test restore next to a backup on the site\'s page: it builds a private copy from the backup and leaves the live site alone.', $untested)
            : self::check('restore_tested', 'ok', 'Every site has passed a restore test in the last 90 days', '');
        return $checks;
    }

    // ------------------------------------------------------------ sites

    /** @return list<array<string, mixed>> */
    private function sites(): array
    {
        $sites = $this->db->all("SELECT id, domain, php_version, waf_mode, php_lock, code_lock, deploy_repo, egress_mode, probe_mode, ssh_password_set, source_maps FROM sites WHERE status IN ('active','suspended') ORDER BY domain");
        if ($sites === []) {
            return [self::check('sites_none', 'info', 'No sites yet', 'Site checks appear once there are sites.')];
        }
        $checks = [];
        $list = static fn (array $rows, ?callable $label = null) => array_map($label ?? static fn ($s) => $s['domain'], array_values($rows));

        $waf = array_filter($sites, static fn ($s) => $s['waf_mode'] !== 'block');
        $checks[] = $waf
            ? self::check('waf_block', 'warn', 'Sites where the firewall only watches', 'In detect mode the web application firewall logs attacks but lets them through. Once a site has run for a while without false alarms, switch it to block.', $list($waf, static fn ($s) => "{$s['domain']} ({$s['waf_mode']})"))
            : self::check('waf_block', 'ok', 'The firewall blocks attacks on every site', '');

        $lock = array_filter($sites, static fn ($s) => !(int) $s['php_lock']);
        $checks[] = $lock
            ? self::check('php_lock', 'warn', 'Sites that will run any PHP file', 'With the PHP lock on, a file planted through an upload or a vulnerable plugin can\'t run. Switch it on under each site\'s Security tab.', $list($lock))
            : self::check('php_lock', 'ok', 'Only deployed PHP files run', 'Every site has the PHP lock on.');

        $open = array_filter($sites, static fn ($s) => !empty($s['deploy_repo']) && !(int) $s['code_lock']);
        $checks[] = $open
            ? self::check('code_lock', 'info', 'Git sites that can change their own code', 'With the code lock on, each release is read-only to the site once built, so an exploit can\'t edit the app or hide a backdoor in it. Make sure the app only writes to its shared paths, then switch it on under the site\'s Security tab.', $list($open))
            : self::check('code_lock', 'ok', 'Deployed code is read-only', 'Every git site has the code lock on.');

        // Debug output gives away paths, queries, code and sometimes secrets (PCI DSS 6.2.4).
        $debug = $this->db->all(
            "SELECT s.domain, e.name, e.value FROM site_env e JOIN sites s ON s.id = e.site_id
              WHERE s.status IN ('active','suspended') AND COALESCE(s.environment, 'production') = 'production' AND e.is_secret = 0
                AND e.name IN ('APP_DEBUG','WP_DEBUG','WP_DEBUG_DISPLAY','DEBUG','DJANGO_DEBUG','SYMFONY_DEBUG')
                AND LOWER(TRIM(e.value)) IN ('true','1','on','yes') ORDER BY s.domain"
        );
        $maps = array_filter($sites, static fn ($s) => (int) ($s['source_maps'] ?? 0) === 1);
        $checks[] = $debug !== [] || $maps !== []
            ? self::check('debug_output', 'warn', 'Live sites giving away how they work', 'Debug output shows visitors file paths, SQL and code; source maps hand over the app\'s source and every API route. Attack tools collect both first. Turn debug off on live sites (Environment tab) and stop serving source maps (Security tab). PHP errors are never shown on live sites either way.', [...array_map(static fn ($r) => "{$r['domain']}: {$r['name']}={$r['value']}", $debug), ...array_map(static fn ($s) => "{$s['domain']}: serves source maps", $maps)])
            : self::check('debug_output', 'ok', 'Live sites don\'t show debug output or source maps', 'PHP errors go to the log, not to visitors.');

        $egress = array_filter($sites, static fn ($s) => $s['egress_mode'] !== 'enforce');
        $checks[] = $egress
            ? self::check('egress', 'info', 'Sites that can connect anywhere', 'An outbound allowlist stops stolen data or a planted script from reaching the attacker\'s servers. Observe first, then enforce.', $list($egress, static fn ($s) => "{$s['domain']} ({$s['egress_mode']})"))
            : self::check('egress', 'ok', 'Every site has an outbound allowlist', '');

        $sftp = array_filter($sites, static fn ($s) => (int) $s['ssh_password_set']);
        $checks[] = $sftp
            ? self::check('sftp_passwords', 'warn', 'Sites with an SFTP password', 'Passwords can be guessed or reused; SSH keys can\'t. Add a key and remove the password under each site\'s Access tab.', $list($sftp))
            : self::check('sftp_passwords', 'ok', 'SFTP uses keys only', 'No site accepts an SFTP password.');

        $now = $this->now ?? time();
        $php = [];
        $phpFail = false;
        foreach ($sites as $s) {
            $end = self::PHP_SECURITY_END[$s['php_version']] ?? null;
            if ($end !== null && strtotime("{$end} 23:59:59 UTC") < $now + 90 * 86400) {
                $over = strtotime("{$end} 23:59:59 UTC") < $now;
                $phpFail = $phpFail || $over;
                $php[] = "{$s['domain']} (PHP {$s['php_version']}, " . ($over ? 'no fixes since ' : 'fixes end ') . date('j M Y', (int) strtotime($end)) . ')';
            }
        }
        $checks[] = $php
            ? self::check('php_versions', $phpFail ? 'fail' : 'warn', 'Sites on a PHP version near or past its end of security fixes', 'Move them to a newer version, trying it on staging first.', $php)
            : self::check('php_versions', 'ok', 'Every site\'s PHP version gets security fixes', 'None ends within 90 days.');

        $wp = $this->db->all("SELECT s.domain, w.integrity, w.core_update, w.plugins FROM wordpress_sites w JOIN sites s ON s.id = w.site_id ORDER BY s.domain");
        if ($wp !== []) {
            $changed = array_filter($wp, static fn ($w) => $w['integrity'] === 'changed');
            $checks[] = $changed
                ? self::check('wp_integrity', 'fail', 'WordPress files that don\'t match WordPress.org', 'Someone or something changed core or plugin files. Look at what changed on the site\'s WordPress tab, then repair.', $list($changed))
                : self::check('wp_integrity', 'ok', 'WordPress files match WordPress.org', '');
            $updates = [];
            foreach ($wp as $w) {
                $n = count(array_filter((array) json_decode((string) $w['plugins'], true), static fn ($p) => is_array($p) && ($p['update'] ?? 'none') === 'available'));
                if ($w['core_update'] || $n) {
                    $updates[] = $w['domain'] . ' (' . implode(', ', array_filter([$w['core_update'] ? "WordPress {$w['core_update']}" : null, $n ? "{$n} plugin(s)" : null])) . ')';
                }
            }
            $checks[] = $updates
                ? self::check('wp_updates', 'warn', 'WordPress updates waiting', 'Most WordPress break-ins use a plugin with a known, already-fixed hole.', $updates)
                : self::check('wp_updates', 'ok', 'WordPress and plugins are up to date', '');
        }
        return $checks;
    }

    // ------------------------------------------------------------ servers

    /** @return list<array<string, mixed>> */
    private function servers(): array
    {
        $servers = $this->db->all("SELECT id, name, status, security_updates, reboot_required, auto_patch, updates_checked_at, host_checks, host_checked_at FROM servers WHERE status IN ('active','offline') ORDER BY id");
        $checks = [];
        $offline = array_filter($servers, static fn ($s) => $s['status'] === 'offline');
        $checks[] = $offline
            ? self::check('servers_offline', 'fail', 'Servers not reporting in', 'They haven\'t sent a heartbeat for over five minutes, so nothing below is current for them.', array_column($offline, 'name'), '/servers')
            : self::check('servers_offline', 'ok', 'Every server is reporting in', '', [], '/servers');
        $deadman = \ManageHost\Alerts\Deadman::state($this->db);
        $now = $this->now ?? time();
        $checks[] = match (true) {
            $deadman === null => self::check('deadman', 'warn', 'Nothing outside the platform notices if it stops', 'If the control server goes down, nobody is alerted. Set alerts.deadman_url to a check at healthchecks.io (or Better Stack, Cronitor) expecting a ping every minute (docs/ALERTS.md).', [], '/alerts'),
            strtotime($deadman['at'] . ' UTC') < $now - 300 => self::check('deadman', 'fail', 'The dead-man\'s switch has stopped pinging', 'Last ping ' . $deadman['at'] . ' UTC. Check managehost-heartbeat on the control server.', [], '/alerts'),
            !$deadman['ok'] => self::check('deadman', 'fail', 'The dead-man\'s switch is reporting a problem', '', array_map('strval', (array) $deadman['problems']), '/alerts'),
            default => self::check('deadman', 'ok', 'An outside check is told every minute that alerts work', '', [], '/alerts'),
        };
        $stuck = 0;
        try {
            $stuck = (int) $this->db->scalar("SELECT COUNT(*) FROM account_notices WHERE status = 'queued' AND created_at < ?", [gmdate('Y-m-d H:i:s', $now - 900)]);
        } catch (\PDOException) {
            // not migrated yet
        }
        $checks[] = match (true) {
            !AccountNotices::enabled() => self::check('account_notices', 'warn', 'People aren\'t told about sign-ins and changes to their account', 'security.account_notices is off: a new browser, a changed password or an export of a customer\'s data goes unnoticed by the person it concerns.', [], null),
            !\ManageHost\Mail\GhostParse::configured() => self::check('account_notices', 'warn', 'Emails about sign-ins and account changes can\'t be sent', 'Set mail.ghostparse.api_key and alerts.from (docs/ALERTS.md). Until then they only show on each person\'s Account page.', [], null),
            $stuck > 0 => self::check('account_notices', 'warn', "{$stuck} email" . ($stuck === 1 ? '' : 's') . ' about sign-ins or account changes waiting to send', 'GhostParse isn\'t accepting them; see the error on the Alerts page test.', [], '/alerts'),
            default => self::check('account_notices', 'ok', 'People are emailed about new sign-ins, security changes and exports of their data', '', [], null),
        };
        $checks[] = BreachedPasswords::enabled()
            ? self::check('breached_passwords', 'ok', 'Passwords found in known breaches are refused', '', [], null)
            : self::check('breached_passwords', 'warn', 'Passwords found in known breaches are accepted', 'security.breached_passwords is off.', [], null);
        try {
            $offline = $this->db->scalar("SELECT MAX(created_at) FROM audit_log WHERE action = 'backup.keys_offline'");
            $checks[] = $offline !== null && strtotime($offline . ' UTC') > $now - 365 * 86400
                ? self::check('keys_offline', 'ok', 'The backup keys are kept offline (confirmed ' . substr((string) $offline, 0, 10) . ')', '', [], null)
                : self::check('keys_offline', 'warn', 'Nobody has confirmed an offline copy of the backup keys this year', 'If the control server is lost, the backups can only be opened with the platform backup key (backups.encryption_key) and /etc/managehost/vault.key. Keep both somewhere off the platform (a password manager, printed in a safe), ideally rebuild the control server from them once, then run `mh backup keys confirm-offline "where they are"` (docs/OPERATIONS.md, Recovering after losing the control server).', [], null);
            if (DomainWatch::enabled()) {
                $dw = $this->db->first('SELECT COUNT(*) AS n, SUM(checked_at IS NOT NULL) AS checked, SUM(error IS NOT NULL) AS errors, SUM(ct_error IS NOT NULL) AS ct_errors, MAX(ct_error) AS ct_error FROM domain_watch');
                $checks[] = match (true) {
                    (int) ($dw['n'] ?? 0) === 0 || (int) $dw['checked'] === 0 => self::check('domain_watch', 'info', 'Domain registrations haven\'t been checked yet', 'They are checked daily from the control server (registration expiry, nameservers, registrar, and certificates issued for them).', [], null),
                    (int) $dw['ct_errors'] > 0 => self::check('domain_watch', 'warn', 'Certificates issued for customer domains aren\'t all being watched', (string) $dw['ct_error'] . '.', [], null),
                    default => self::check('domain_watch', 'ok', 'Domain expiry, nameserver and registrar changes, and certificates issued elsewhere are reported', (int) $dw['errors'] > 0 ? "{$dw['errors']} domain(s) have no registration data (some country registries don't publish it)." : '', [], null),
                };
            }
            $stale = array_column($this->db->all("SELECT name FROM servers WHERE status = 'active' AND (resources IS NULL OR JSON_UNQUOTE(JSON_EXTRACT(resources, '$.at')) < ?)", [gmdate('Y-m-d H:i:s', $now - 900)]), 'name');
            $checks[] = $stale === []
                ? self::check('resources', 'ok', 'Failed services, out-of-memory kills, inodes, open files and MySQL connections are watched on every server', '', [], null)
                : self::check('resources', 'warn', 'Some servers aren\'t reporting failed services or running-out resources', 'Run the updater on them: their heartbeat is older than this release.', array_map('strval', $stale), null);
        } catch (\PDOException) {
            // before the migration
        }
        $signers = dirname(Config::path() ?? '/etc/managehost/config.php') . '/release-signers';
        $signed = @is_file($signers) && preg_match('/^\s*[^#\s]/m', (string) @file_get_contents($signers)) === 1;
        $checks[] = $signed
            ? self::check('signed_releases', 'ok', 'Updates only install releases signed with your key', '', [], null)
            : self::check('signed_releases', 'warn', 'Updates install whatever the git host serves', 'Someone who takes over the git repository could push code that every server installs as root on its next update. Sign release tags with a key kept off the git host, and list it in /etc/managehost/release-signers on each server (docs/OPERATIONS.md, Signed releases).', [], null);
        if (CloudflareWatch::enabled()) {
            $cf = \ManageHost\Alerts\WatchState::get($this->db, 'cloudflare') ?? [];
            $checks[] = match (true) {
                !isset($cf['audit_at']) => self::check('cloudflare_watch', 'info', 'The Cloudflare account watch hasn\'t run yet', 'It runs every five minutes on the control server.', [], null),
                !empty($cf['audit_error']) => self::check('cloudflare_watch', 'warn', 'Changes in the Cloudflare account aren\'t being watched', (string) $cf['audit_error'] . '. Zone settings and DNS are still checked hourly.', [], null),
                default => self::check('cloudflare_watch', 'ok', 'Changes made in Cloudflare outside the panel are reported', '', [], null),
            };
        }

        $security = array_filter($servers, static fn ($s) => (int) $s['security_updates'] > 0);
        $checks[] = $security
            ? self::check('security_updates', 'warn', 'Security updates waiting', 'They\'re installed in each server\'s patch window, or now from its page.', array_map(static fn ($s) => "{$s['name']} ({$s['security_updates']})", array_values($security)), '/servers')
            : self::check('security_updates', 'ok', 'No security updates waiting', '', [], '/servers');

        $reboot = array_filter($servers, static fn ($s) => (int) $s['reboot_required']);
        $checks[] = $reboot
            ? self::check('reboot', 'warn', 'Servers waiting for a reboot', 'A kernel or library update only protects the server once it restarts.', array_column($reboot, 'name'), '/servers')
            : self::check('reboot', 'ok', 'No server is waiting for a reboot', '', [], '/servers');

        $manual = array_filter($servers, static fn ($s) => $s['auto_patch'] === 'off');
        $checks[] = $manual
            ? self::check('auto_patch', 'warn', 'Servers without automatic patching', 'Someone has to remember to install their security updates.', array_column($manual, 'name'), '/servers')
            : self::check('auto_patch', 'ok', 'Every server is patched automatically', '', [], '/servers');

        $host = [];
        foreach ($servers as $s) {
            $host[$s['name']] = $s['host_checks'] ? (array) json_decode((string) $s['host_checks'], true) : null;
        }
        $unknown = array_keys(array_filter($host, static fn ($h) => $h === null));
        $reported = array_filter($host, static fn ($h) => $h !== null);
        $hostCheck = static function (string $key, string $setting, string|array $bad, string $status, string $badTitle, string $detail, string $okTitle, ?string $detailKey = null) use ($reported, $unknown): array {
            $hits = [];
            foreach ($reported as $name => $h) {
                if (in_array($h[$setting] ?? 'unknown', (array) $bad, true)) {
                    $hits[] = $detailKey !== null && ($h[$detailKey] ?? '') !== '' ? "{$name}: {$h[$detailKey]}" : (string) $name;
                }
            }
            if ($hits) {
                return self::check($key, $status, $badTitle, $detail, $hits, '/servers');
            }
            return $reported === []
                ? self::check($key, 'info', $okTitle, 'Not reported yet: servers report this with their update check, every six hours.', $unknown, '/servers')
                : self::check($key, 'ok', $okTitle, $unknown ? 'Not reported yet by: ' . implode(', ', $unknown) . '.' : '', [], '/servers');
        };
        $checks[] = $hostCheck('firewall', 'firewall', 'no', 'fail', 'Servers with the firewall off', 'ufw is inactive, so every listening port is open to the internet. Run: ufw enable', 'The firewall is on everywhere');
        $checks[] = $hostCheck('firewall_default', 'firewall_default', 'no', 'fail', 'Servers whose firewall lets traffic in by default', 'Anything that starts listening is reachable at once. Run: ufw default deny incoming (add an allow rule for each port that should be open first).', 'The firewall denies incoming traffic by default');
        $checks[] = $hostCheck('firewall_ports', 'firewall_ports', 'unruled', 'info', 'Ports listening without a firewall rule', 'The default deny blocks them, but CIS asks for a rule for each open port so the intent is written down: add "ufw allow" (or "ufw deny") for each, or stop the service if nothing should listen there.', 'Every listening port has a firewall rule', 'firewall_ports_detail');
        $checks[] = $hostCheck('stray_files', 'stray_files', 'found', 'warn', 'Files anyone can write, or with no owner', 'Not changed automatically, as a site\'s files could be among them. Look at each: chmod o-w for files anyone can write; chown to the right user and group for files whose account was removed. List them on the server: find / -xdev \\( -type f -perm -0002 \\) -o -nouser -o -nogroup', 'No files writable by anyone or without an owner', 'stray_files_detail');
        $checks[] = $hostCheck('fail2ban', 'fail2ban', 'no', 'fail', 'Servers without fail2ban running', 'Brute-force and scanner bans aren\'t being made. Run: systemctl restart fail2ban', 'fail2ban is running everywhere');
        $checks[] = $hostCheck('ssh_password', 'ssh_password', 'yes', 'warn', 'Servers that accept SSH passwords for your team', 'Administrator and root SSH should use keys only. Add "PasswordAuthentication no" before the Match blocks in /etc/ssh/sshd_config (site SFTP accounts are set separately).', 'SSH for your team is keys only');
        $checks[] = $hostCheck('ssh_root', 'ssh_root', 'yes', 'warn', 'Servers that let root sign in with a password', 'Set "PermitRootLogin prohibit-password" (or "no") in /etc/ssh/sshd_config.', 'Root can\'t sign in with a password');
        $checks[] = $hostCheck('time_sync', 'time_sync', 'no', 'warn', 'Servers whose clock isn\'t synchronised', 'Log times, two-factor codes and certificates depend on the right time. Install chrony or turn on systemd-timesyncd.', 'Clocks are synchronised');
        $checks[] = $hostCheck('malware', 'malware', 'found', 'fail', 'Malware found in sites\' files', 'ClamAV matched these files. Nothing is deleted automatically: look at each one, clean the site (or restore a backup) and rotate its secrets. If one is a false positive: mh malware ignore <path>', 'No malware found in sites\' files', 'malware_detail');
        $checks[] = $hostCheck('malware_scan', 'malware', ['off', 'none', 'stale', 'error', 'skipped'], 'warn', 'Servers whose sites aren\'t being scanned for malware', 'The daily scan hasn\'t run, failed or was skipped. Check: mh malware status (ClamAV is added by update.sh).', 'Sites are scanned for malware every day', 'malware_detail');
        $checks[] = $hostCheck('av_signatures', 'av_signatures', ['stale', 'missing'], 'warn', 'Servers with out-of-date virus signatures', 'freshclam hasn\'t updated them for three days. Check: systemctl status clamav-freshclam', 'Virus signatures are current');
        $checks[] = $hostCheck('integrity', 'integrity', 'changed', 'warn', 'Files changed outside an update', 'AIDE found programs or configuration that changed since the baseline. If you made the change, accept it on that server: mh integrity accept --reason="…". If not, treat it as an incident.', 'No unexpected file changes', 'integrity_detail');
        $checks[] = $hostCheck('integrity_check', 'integrity', ['off', 'none', 'stale', 'error'], 'warn', 'Servers without file integrity monitoring', 'The daily check hasn\'t run or failed. Check: mh integrity status (AIDE is added by update.sh).', 'File integrity is checked every day', 'integrity_detail');
        $checks[] = $hostCheck('auditd', 'auditd', 'no', 'warn', 'Servers without the audit log running', 'auditd records sign-ins, commands run as root and changes to accounts and security settings. Run: systemctl enable --now auditd', 'auditd is recording everywhere');
        $checks[] = $hostCheck('ids', 'ids', 'no', 'warn', 'Servers without the network IDS running', 'Suricata watches each server\'s traffic for ManageHost\'s signatures (attack tools, miners, reverse shells). Run: systemctl restart suricata, and check suricata -T -c /etc/managehost/suricata.yaml (update.sh installs it).', 'The network IDS is running everywhere');
        $checks[] = $hostCheck('audit_rules', 'audit_rules', 'no', 'warn', 'Servers without ManageHost\'s audit rules', 'Run: augenrules --load (update.sh installs the rules).', 'Audit rules are loaded everywhere');
        $checks[] = $hostCheck('db_tls', 'db_tls', 'no', 'warn', 'Nodes that don\'t verify the control database\'s certificate', 'Their database connection is encrypted but not checked, so it could be intercepted. Run on the control server: mh db-tls setup', 'Nodes verify the control database\'s certificate');
        $checks[] = $hostCheck('backup_credentials', 'backup_credentials', 'yes', 'fail', 'Servers holding the backup storage credentials', 'With them, anyone with root on that server could delete every backup. Run on it: mh backup scrub-credentials (update.sh does this), then rotate the S3 access key and set the new one on the control server only.', 'Only the control server holds the backup storage credentials');
        $checks[] = $this->backupRefusals();
        $checks[] = $this->securityEvents();
        $checks[] = $this->compromised();
        $checks[] = $this->contained();
        $checks[] = $this->logShipping();
        $checks[] = $this->schemaAlways();
        $checks[] = $this->dbCertificate();
        $checks[] = $this->vulnScans();
        return $checks;
    }

    /** Databases whose app may drop tables at any time, where nothing needs it. */
    private function schemaAlways(): array
    {
        $presets = \ManageHost\Services\DatabaseService::SELF_MIGRATING;
        $in = implode(',', array_fill(0, count($presets), '?'));
        $rows = $this->db->all("SELECT d.name, s.domain FROM `databases` d JOIN sites s ON s.id = d.site_id WHERE d.schema_changes = 'always' AND (s.app_preset IS NULL OR s.app_preset NOT IN ({$in})) ORDER BY d.name", $presets);
        if ($rows === []) {
            return self::check('db_schema_always', 'ok', 'Apps can\'t drop their tables outside deploys', '', [], '/databases');
        }
        return self::check('db_schema_always', 'warn', 'Apps that can change their tables at any time', 'These databases\' users can create, alter and drop tables at any time, so one SQL injection could drop them. Unless the app changes its own tables, choose "Table changes during deploys only" on the Databases page.', array_map(static fn ($r) => "{$r['name']} ({$r['domain']})", $rows), '/databases');
    }

    /** Servers asking for backups they may not have: a sign one has been taken over. */
    private function backupRefusals(): array
    {
        $rows = $this->db->all("SELECT details, created_at FROM audit_log WHERE action = 'backup.grant_refused' AND created_at >= UTC_TIMESTAMP() - INTERVAL 7 DAY ORDER BY id DESC LIMIT 20");
        if ($rows === []) {
            return self::check('backup_refusals', 'ok', 'No server asked for backups it may not have', '', [], '/audit');
        }
        return self::check('backup_refusals', 'fail', 'Servers asked for backups they may not have', 'The control server refused these requests in the last 7 days. A server asking to read another account\'s backups, or to upload over an existing one, may have been taken over: check it.', array_map(static fn ($r) => "{$r['created_at']}: {$r['details']}", $rows), '/audit');
    }

    /** What the sentinels, canaries and host scans reported in the last 7 days. */
    private function securityEvents(): array
    {
        $rows = (new SecurityEvents($this->db))->recent(7);
        if ($rows === []) {
            return self::check('security_events', 'ok', 'No security events in the last 7 days', 'Nothing started a program from site PHP, ran a destructive command, used decoy credentials or brought attack tools.', [], '/security/events');
        }
        $critical = count(array_filter($rows, static fn ($r) => $r['severity'] === 'critical'));
        return self::check('security_events', $critical > 0 ? 'fail' : 'warn', $critical > 0 ? "{$critical} critical security event(s) in the last 7 days" : count($rows) . ' security warning(s) in the last 7 days', 'Each one is something that never happens in normal running. Look at the server and site named.', array_map(static fn ($r) => "{$r['occurred_at']} · " . ($r['server_name'] ?? "server #{$r['server_id']}") . " · {$r['summary']}", array_slice($rows, 0, 20)), '/security/events');
    }

    /** Sites whose decoy credentials were used, or whose PHP started a program. */
    private function compromised(): array
    {
        $rows = $this->db->all('SELECT id, domain, compromised_at, compromised_reason FROM sites WHERE compromised_at IS NOT NULL ORDER BY compromised_at DESC');
        if ($rows === []) {
            return self::check('sites_compromised', 'ok', 'No site is marked compromised', '');
        }
        return self::check('sites_compromised', 'fail', count($rows) . ' site(s) marked compromised', 'Find how they got in (web shell, stolen password, vulnerable plugin), rotate the site\'s secrets, then mark it clean on the site\'s page.', array_map(static fn ($r) => "{$r['domain']} since {$r['compromised_at']}: {$r['compromised_reason']}", $rows));
    }

    /** Frozen sites and isolated servers: contained, and waiting for someone to finish the job. */
    private function contained(): array
    {
        $rows = [
            ...array_map(static fn ($r) => "site {$r['domain']} frozen since {$r['frozen_at']}: {$r['frozen_reason']}", $this->db->all('SELECT domain, frozen_at, frozen_reason FROM sites WHERE frozen_at IS NOT NULL ORDER BY frozen_at')),
            ...array_map(static fn ($r) => "server {$r['name']} isolated since {$r['isolated_at']}: {$r['isolated_reason']}", $this->db->all('SELECT name, isolated_at, isolated_reason FROM servers WHERE isolated_at IS NOT NULL ORDER BY isolated_at')),
        ];
        return $rows === []
            ? self::check('contained', 'ok', 'Nothing is frozen or isolated', '')
            : self::check('contained', 'fail', count($rows) . ' site(s) or server(s) contained after a security event', 'Work through docs/INCIDENT-RESPONSE.md: find the way in, rebuild or clean, change secrets, then unfreeze or release on its page.', $rows);
    }

    /** Every server's logs leave it as they're written, and are kept off-site (PCI DSS 10.3.3, 10.5.1). */
    private function logShipping(): array
    {
        if (!LogShipper::enabled()) {
            return self::check('log_shipping', 'fail', 'Logs stay on each server', 'Someone who takes a server over can erase its logs. Set logs.ship to true in config.php.');
        }
        $now = time();
        $problems = [];
        foreach ($this->db->all("SELECT id, name FROM servers WHERE status = 'active' ORDER BY id") as $s) {
            $last = LogArchive::lastSeen($this->db, (int) $s['id']);
            if ($last === null || strtotime("{$last} UTC") < $now - 900) {
                $problems[] = "{$s['name']}: " . ($last === null ? 'has never sent its logs' : "nothing since {$last} UTC");
            }
        }
        if ($problems !== []) {
            return self::check('log_shipping', 'fail', 'Servers not sending their logs', 'Each server sends its logs to the control server within seconds (managehost-sentinel). Check `systemctl status managehost-sentinel` on these; update.sh installs it.', $problems, '/servers');
        }
        $failed = $this->db->all("SELECT server_id, error, created_at FROM log_archives WHERE status = 'failed' AND created_at >= UTC_TIMESTAMP() - INTERVAL 1 DAY ORDER BY id DESC LIMIT 5");
        if (!Config::get('backups.enabled', false) || $failed !== []) {
            return self::check('log_shipping', 'warn', 'Logs reach the control server but aren\'t archived off-site', $failed !== [] ? 'Packing them into the backup bucket failed (they are kept and tried again):' : 'Turn on off-site backups: the control server then archives every server\'s logs to the bucket each hour and keeps them for ' . LogArchive::retentionDays() . ' days.', array_map(static fn ($f) => "server #{$f['server_id']} at {$f['created_at']}: {$f['error']}", $failed), '/backups');
        }
        return self::check('log_shipping', 'ok', 'Logs leave every server as they\'re written', 'Each server sends its security and site logs to the control server within seconds, where it can\'t change or remove them; they are archived to the backup bucket hourly and kept for ' . LogArchive::retentionDays() . ' days.');
    }

    // ------------------------------------------------------------ helpers

    /** @param list<string> $items */
    private static function check(string $key, string $status, string $title, string $detail, array $items = [], ?string $link = null): array
    {
        return ['key' => $key, 'status' => $status, 'title' => $title, 'detail' => $detail, 'items' => array_values($items), 'link' => $link];
    }

    private static function minutes(int $seconds): string
    {
        return $seconds % 3600 === 0 ? ($seconds / 3600) . ' hour' . ($seconds === 3600 ? '' : 's') : round($seconds / 60) . ' minutes';
    }
}
