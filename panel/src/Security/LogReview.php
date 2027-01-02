<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Alerts\Alerts;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Mail\GhostParse;
use ManageHost\Mail\MailException;

/**
 * The daily log review (PCI DSS 10.4.1.1: automated review of the logs).
 *
 * Every line every server sends (LogShipper) is read once on the control
 * server, before LogArchive packs it away, and counted by what it is: SSH
 * sign-ins and failures, sudo, accounts added to admin groups, fail2ban bans,
 * panel sign-in failures, nginx critical errors, auditd keys, IDS alerts, PHP
 * fatal errors and each site's 5xx responses. Nothing leaves the platform.
 *
 * Some things can't wait for tomorrow's email and raise a security event at
 * once (emailed with the other alerts): an SSH sign-in from an address not
 * seen before, root signing in, an account added to an admin group, a
 * high-severity IDS alert.
 *
 * Once a day the previous day is compared with the week before it: new
 * things (first time seen), counts well above normal, audit keys that should
 * rarely fire, and servers whose system logs went quiet. The result is kept
 * (log_reviews), emailed to administrators and shown in the panel, where an
 * administrator marks it reviewed.
 */
final class LogReview
{
    /** For this long after the first tally, new things are learned, not reported as new. */
    public const LEARN_DAYS = 7;
    /** Days compared with. */
    public const BASELINE_DAYS = 7;
    public const KEEP_DAYS = 400;

    /** Rules whose subjects are remembered, so the first sighting stands out. */
    private const NEW_RULES = ['ssh.login', 'sudo', 'ids.alert', 'php.fatal', 'nginx.crit', 'account.new'];
    /**
     * Counted rules checked for spikes: the least worth mentioning, and what
     * the day must reach before it's compared with the week before.
     */
    private const SPIKE_MIN = [
        'ssh.failed' => 200, 'f2b.ban' => 50, 'panel.failed' => 20, 'nginx.crit' => 10,
        'http.5xx' => 100, 'php.fatal' => 20, 'audit' => 500, 'ids.alert' => 50,
    ];
    /** auditd keys that should hardly ever fire: any of them is mentioned. */
    private const RARE_AUDIT = [
        'mh-keys' => 'the vault or node keys were read or changed',
        'mh-audit-config' => 'the audit configuration changed',
        'mh-audit-tools' => 'auditctl or auditd was run by hand',
        'mh-modules' => 'kernel modules were loaded or removed',
        'mh-time' => 'the clock was changed',
        'mh-sshd' => 'the SSH server settings or root\'s SSH keys changed',
        'mh-audit-log' => 'the audit log files were touched',
    ];
    /**
     * The platform's own programs that set off a rare key in normal running,
     * by key: matched on the program's name, and only when no person is
     * logged in (auid unset), so anything done from an SSH session is still
     * reported, and so is any other program.
     */
    private const SERVICE_AUDIT = [
        'mh-keys' => '/^php(-fpm)?[\d.]*$/',                           // the panel, worker and agent reading the vault key
        'mh-time' => '/^(chronyd|systemd-timesyncd|systemd|hwclock)$/', // keeping the clock right
        'mh-modules' => '/^(modprobe|kmod|systemd-udevd|systemd-modules-load|systemd)$/', // the kernel loading what it needs
        'mh-sshd' => '/^(php[\d.]*|ssh|dpkg|ucf|ucfr)$/',        // admin logins, known_hosts, package updates
        'mh-audit-log' => '/^(auditd|logrotate)$/',                    // log rotation
        'mh-audit-config' => '/^(dpkg|ucf|ucfr|augenrules)$/',         // package updates
        'mh-audit-tools' => '/^(auditd)$/',                            // auditd starting
    ];
    /** Sources whose silence means logging broke, not that nothing happened. */
    private const ALWAYS_TALKING = ['auth', 'audit'];
    public const RULE_LABELS = [
        'ssh.login' => 'SSH sign-ins', 'ssh.failed' => 'Failed SSH sign-ins', 'sudo' => 'sudo', 'admin.group' => 'Added to an admin group',
        'account.new' => 'Linux accounts added', 'f2b.ban' => 'fail2ban bans', 'panel.failed' => 'Failed panel sign-ins',
        'nginx.crit' => 'nginx critical errors', 'audit' => 'Audit events', 'ids.alert' => 'Network IDS alerts',
        'php.fatal' => 'PHP fatal errors', 'http.5xx' => 'Server errors (5xx)', 'http.req' => 'Requests', 'lines' => 'Log lines',
    ];

    /** @var callable(int, ?int, string, string, string, ?string, string, ?string, int): bool */
    private $raise;
    /** @var callable|null */
    private $transport;
    /** @var array<string, array<string, int>>|null domain => site id, cached per run */
    private ?array $sites = null;

    /**
     * @param callable|null $raise record a security event (SecurityEvents::record's arguments); tests pass their own
     * @param callable|null $transport GhostParse transport (tests)
     */
    /** @var array<string, true>|null our servers' addresses, read once (Ids::ownAddresses) */
    private ?array $own = null;

    public function __construct(private readonly Database $db, ?callable $raise = null, ?callable $transport = null)
    {
        $this->raise = $raise ?? static fn (int $server, ?int $site, string $kind, string $severity, string $summary, ?string $detail, string $key, ?string $ip, int $now): bool
            => (new SecurityEvents($db))->record($server, $site, $kind, $severity, $summary, $detail, $key, $ip, $now);
        $this->transport = $transport;
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('logs.review', true) && (bool) Config::get('logs.ship', true);
    }

    // ---- reading the lines ----

    /** The last log chunk counted. LogArchive packs nothing past it. */
    public static function cursor(Database $db): int
    {
        return (int) (self::state($db)['cursor'] ?? 0);
    }

    /**
     * Count every chunk not counted yet. Returns lines read. Runs from the
     * backup broker (just before archiving) and the control worker; a lock
     * keeps them from counting the same chunk twice.
     */
    public function tally(?int $now = null, int $budgetSeconds = 20): int
    {
        $now ??= time();
        $lock = $this->lock();
        if ($lock === false) {
            return 0;
        }
        try {
            $state = self::state($this->db);
            $state['started'] ??= $now;
            $cursor = (int) ($state['cursor'] ?? 0);
            $lines = 0;
            $began = microtime(true);
            do {
                $rows = $this->db->all('SELECT id, server_id, source, gz, first_at, created_at FROM log_chunks WHERE id > ? ORDER BY id LIMIT 50', [$cursor]);
                $agg = [];
                foreach ($rows as $r) {
                    $text = @gzdecode((string) $r['gz']);
                    $day = substr((string) $r['created_at'], 0, 10);
                    if ($text !== false) {
                        $quiet = (string) $r['source'] === 'audit' ? self::readOnlyAudit($text) : [];
                        foreach (explode("\n", $text) as $line) {
                            if ($line === '') {
                                continue;
                            }
                            $lines++;
                            $this->add($agg, $day, (int) $r['server_id'], 'lines', (string) $r['source'], '');
                            foreach ($this->classify((string) $r['source'], $line, $quiet) as [$rule, $subject]) {
                                $this->add($agg, $day, (int) $r['server_id'], $rule, $subject, $line);
                            }
                        }
                    }
                    $cursor = (int) $r['id'];
                }
                $this->store($agg, $state, $now);
                $state['cursor'] = $cursor;
                self::saveState($this->db, $state, $now);
            } while (count($rows) === 50 && microtime(true) - $began < $budgetSeconds);
            return $lines;
        } finally {
            if (is_resource($lock)) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }

    /**
     * What a line is. A line can be more than one thing (a request is counted,
     * and counted again as a 5xx).
     * @param array<string, true> $quiet audit event ids to leave out (readOnlyAudit)
     * @return list<array{string, string}> rule, subject
     */
    /**
     * Audit events in a chunk that only read the audit settings: auditctl run
     * with nothing but -l (list rules), -s (status) or -v (version). Our own
     * server checks run auditctl -l, which the mh-audit-tools watch sees;
     * anything that changes the rules (-D, -e, -a, -w, -R…) is still reported.
     * An event whose EXECVE record is in another chunk is reported as before.
     * @return array<string, true> event id (e.g. 1798706979.371:549683) => true
     */
    public static function readOnlyAudit(string $text): array
    {
        $out = [];
        if (!str_contains($text, 'type=EXECVE')) {
            return $out;
        }
        foreach (explode("\n", $text) as $line) {
            if (!preg_match('/^type=EXECVE msg=audit\(([\d.:]+)\): argc=(\d+)((?: a\d+=\S+)*)\s*$/', $line, $m)) {
                continue;
            }
            preg_match_all('/ a(\d+)=("[^"]*"|\S+)/', $m[3], $args, PREG_SET_ORDER);
            if (count($args) !== (int) $m[2] || (int) $m[2] < 2) {
                continue;
            }
            $argv = array_map(static fn (array $a): string => trim($a[2], '"'), $args);
            if (basename($argv[0]) !== 'auditctl') {
                continue;
            }
            $rest = array_slice($argv, 1);
            if (array_diff($rest, ['-l', '-s', '-v']) === []) {
                $out[$m[1]] = true;
            }
        }
        return $out;
    }

    /** Whether a rare audit event is the platform's own running (SERVICE_AUDIT), not a person. */
    public static function serviceAudit(string $key, string $line): bool
    {
        if (!isset(self::SERVICE_AUDIT[$key]) || !preg_match('/ auid=(4294967295|unset) /', $line)) {
            return false;
        }
        if (str_starts_with($line, 'type=CONFIG_CHANGE')) {
            // Rules loaded by a service (boot, update): the auditctl run that did it is checked on its own.
            return $key === 'mh-audit-config' || $key === 'mh-audit-tools';
        }
        if (!preg_match('/ exe="([^"]+)"/', $line, $e)) {
            return false;
        }
        return preg_match(self::SERVICE_AUDIT[$key], basename($e[1])) === 1;
    }

    public function classify(string $source, string $line, array $quiet = []): array
    {
        $out = [];
        if ($source === 'auth') {
            if (preg_match('/sshd\[\d+\]: Accepted (\S+) for (\S+) from ([0-9a-fA-F.:]+)/', $line, $m)) {
                $out[] = ['ssh.login', "{$m[2]} from {$m[3]}"];
            } elseif (preg_match('/sshd\[\d+\]: (?:Failed \S+ for |Invalid user |Connection closed by authenticating user )/', $line)) {
                $out[] = ['ssh.failed', ''];
            } elseif (preg_match('/sudo(?:\[\d+\])?:\s+(\S+) : .*?COMMAND=(\S+)/', $line, $m)) {
                $out[] = ['sudo', "{$m[1]} ran " . basename($m[2])];
            }
            if (preg_match("/(?:useradd|usermod|gpasswd)\\[\\d+\\]: add '([\\w.-]+)' to (?:shadow )?group '(sudo|admin|wheel|root|adm)'/", $line, $m)
                || preg_match('/gpasswd\\[\\d+\\]: user ([\\w.-]+) added by \\S+ to group (sudo|admin|wheel|root|adm)\\b/', $line, $m)) {
                $out[] = ['admin.group', "{$m[1]} to {$m[2]}"];
            }
            if (preg_match('/useradd\[\d+\]: new user: name=([\w.-]+)/', $line, $m)) {
                $out[] = ['account.new', $m[1]];
            }
        } elseif ($source === 'fail2ban') {
            if (preg_match('/\[([\w.-]+)\]\s+Ban\s+\S+/', $line, $m)) {
                $out[] = ['f2b.ban', $m[1]];
            }
        } elseif ($source === 'panel-auth') {
            if (preg_match('/managehost-auth failure ip=\S+ kind=(\S+)/', $line, $m)) {
                $out[] = ['panel.failed', $m[1]];
            }
        } elseif ($source === 'nginx-error') {
            if (preg_match('/\[(emerg|alert|crit)\] \d+#\d+: (?:\*\d+ )?(.*?)(?:, client: |$)/', $line, $m)) {
                $out[] = ['nginx.crit', "{$m[1]}: " . self::shape($m[2])];
            }
        } elseif ($source === 'audit') {
            if (preg_match('/^type=SYSCALL .*key="(mh-[a-z-]+)"/', $line, $m) || preg_match('/^type=CONFIG_CHANGE .*key="(mh-[a-z-]+)"/', $line, $m)) {
                $quietRun = $m[1] === 'mh-audit-tools' && preg_match('/msg=audit\(([\d.:]+)\)/', $line, $id) && isset($quiet[$id[1]]);
                if (!$quietRun && !self::serviceAudit($m[1], $line)) {
                    $out[] = ['audit', $m[1]];
                }
            }
        } elseif ($source === 'ids') {
            if (str_contains($line, '"event_type":"alert"')) {
                $e = json_decode($line, true);
                // The vulnerability scan connecting to our own servers' ports isn't worth a line.
                if (is_array($e) && isset($e['alert']['signature']) && !Ids::toOwnServer($e, $this->own ??= Ids::ownAddresses($this->db))) {
                    $out[] = ['ids.alert', 'sev' . (int) ($e['alert']['severity'] ?? 3) . ': ' . mb_substr((string) $e['alert']['signature'], 0, 200)];
                }
            }
        } elseif (preg_match('/^site:(.+):(access|error)$/', $source, $s)) {
            if ($s[2] === 'access') {
                if (preg_match('/" (\d{3}) \d+ "/', $line, $m)) {
                    $out[] = ['http.req', $s[1]];
                    if ($m[1][0] === '5') {
                        $out[] = ['http.5xx', $s[1]];
                    }
                }
            } elseif (preg_match('/PHP (?:Fatal error|Parse error):\s+(?:Uncaught )?(.*?)(?: in \/| on line \d|$)/', $line, $m)) {
                $out[] = ['php.fatal', "{$s[1]}: " . self::shape($m[1])];
            }
        }
        return $out;
    }

    /** A message with its changing parts (numbers, ids, quoted values) taken out, so repeats group. */
    public static function shape(string $message): string
    {
        $m = (string) preg_replace('/\b[0-9a-f]{8,}\b/i', '…', $message);
        $m = (string) preg_replace('/\d+(\.\d+)*/', '#', $m);
        $m = (string) preg_replace('/"[^"]{20,}"/', '"…"', $m);
        return mb_substr(trim($m), 0, 160);
    }

    /** @param array<string, array<string, mixed>> $agg */
    private function add(array &$agg, string $day, int $server, string $rule, string $subject, string $line): void
    {
        $k = "{$day}|{$server}|{$rule}|{$subject}";
        if (!isset($agg[$k])) {
            $agg[$k] = ['day' => $day, 'server' => $server, 'rule' => $rule, 'subject' => $subject, 'n' => 0, 'sample' => $rule === 'lines' ? null : mb_substr($line, 0, 500)];
        }
        $agg[$k]['n']++;
    }

    /**
     * @param array<string, array<string, mixed>> $agg
     * @param array<string, mixed> $state
     */
    private function store(array $agg, array $state, int $now): void
    {
        $at = gmdate('Y-m-d H:i:s', $now);
        $learning = $now < (int) $state['started'] + self::LEARN_DAYS * 86400;
        foreach ($agg as $a) {
            $hash = sha1((string) $a['subject']);
            $row = $this->db->first('SELECT n FROM log_review_counts WHERE day = ? AND server_id = ? AND rule = ? AND subject_hash = ?', [$a['day'], $a['server'], $a['rule'], $hash]);
            if ($row) {
                $this->db->query('UPDATE log_review_counts SET n = n + ? WHERE day = ? AND server_id = ? AND rule = ? AND subject_hash = ?', [$a['n'], $a['day'], $a['server'], $a['rule'], $hash]);
            } else {
                $this->db->insert('log_review_counts', ['day' => $a['day'], 'server_id' => $a['server'], 'rule' => $a['rule'], 'subject_hash' => $hash, 'subject' => mb_substr((string) $a['subject'], 0, 255), 'n' => $a['n'], 'sample' => $a['sample']]);
            }
            if (in_array($a['rule'], self::NEW_RULES, true)) {
                $seen = $this->db->first('SELECT first_at FROM log_review_seen WHERE rule = ? AND server_id = ? AND subject_hash = ?', [$a['rule'], $a['server'], $hash]);
                if ($seen) {
                    $this->db->query('UPDATE log_review_seen SET last_at = ? WHERE rule = ? AND server_id = ? AND subject_hash = ?', [$at, $a['rule'], $a['server'], $hash]);
                    if ($a['rule'] === 'ids.alert') {
                        $this->raiseNow($a, $now, $learning); // severity 1 is raised every day it happens
                    }
                    continue;
                }
                $this->db->insert('log_review_seen', ['rule' => $a['rule'], 'server_id' => $a['server'], 'subject_hash' => $hash, 'subject' => mb_substr((string) $a['subject'], 0, 255), 'first_at' => $at, 'last_at' => $at, 'learned' => $learning ? 1 : 0]);
                $this->raiseNow($a, $now, $learning, true);
            } elseif ($a['rule'] === 'admin.group') {
                $this->raiseNow($a, $now, false, true);
            }
        }
    }

    /** What can't wait for tomorrow's review. @param array<string, mixed> $a */
    private function raiseNow(array $a, int $now, bool $learning, bool $first = false): void
    {
        $subject = (string) $a['subject'];
        $server = (int) $a['server'];
        $day = (string) $a['day'];
        $hash = substr(sha1($subject), 0, 16);
        $sample = (string) ($a['sample'] ?? '');
        if ($a['rule'] === 'admin.group') {
            ($this->raise)($server, null, 'log_review', 'critical', "Linux account added to an admin group: {$subject}", "Seen in the server's auth log. If nobody here did this, treat the server as compromised (docs/INCIDENTS.md).\n\n{$sample}", "log:admin.group:{$day}:{$hash}", null, $now);
        } elseif ($a['rule'] === 'ssh.login' && $first) {
            [$user] = explode(' from ', $subject . ' from ');
            if ($user === 'root') {
                ($this->raise)($server, null, 'log_review', 'critical', "root signed in over SSH: {$subject}", "Root shouldn't sign in directly. Check who this was.\n\n{$sample}", "log:ssh.root:{$hash}", self::ipOf($subject), $now);
            } elseif (!$learning) {
                ($this->raise)($server, null, 'log_review', 'warning', "SSH sign-in from an address not seen before: {$subject}", "The first time this account has signed in from this address. If it wasn't one of you, change the account's keys and check the server.\n\n{$sample}", "log:ssh.new:{$hash}", self::ipOf($subject), $now);
            }
        } elseif ($a['rule'] === 'ids.alert' && str_starts_with($subject, 'sev1:')) {
            ($this->raise)($server, null, 'log_review', 'critical', 'Network IDS: ' . mb_substr(substr($subject, 6), 0, 200), "A high-severity alert from Suricata on this server.\n\n{$sample}", "log:ids:{$day}:{$hash}", null, $now);
        }
    }

    private static function ipOf(string $subject): ?string
    {
        $ip = substr((string) strrchr($subject, ' '), 1);
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null;
    }

    /** @return resource|false|true true when locking isn't possible here (tests) */
    private function lock(): mixed
    {
        $dir = rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/');
        if (!is_dir($dir) || !is_writable($dir)) {
            $dir = sys_get_temp_dir();
        }
        $fh = @fopen("{$dir}/log-review.lock", 'c');
        if ($fh === false) {
            return true;
        }
        if (!flock($fh, LOCK_EX | LOCK_NB)) {
            fclose($fh);
            return false;
        }
        return $fh;
    }

    // ---- the daily review ----

    /** The day to review now, if one is due: yesterday (UTC), from logs.review_hour local time. */
    public function due(int $now): ?string
    {
        $tz = new \DateTimeZone((string) Config::get('app.timezone', 'UTC') ?: 'UTC');
        $local = (new \DateTimeImmutable('@' . $now))->setTimezone($tz);
        if ((int) $local->format('G') < (int) Config::get('logs.review_hour', 7)) {
            return null;
        }
        $day = gmdate('Y-m-d', $now - 86400);
        if (self::state($this->db)['started'] ?? null) {
            $started = gmdate('Y-m-d', (int) self::state($this->db)['started']);
            if ($day < $started) {
                return null; // nothing counted for that day
            }
        } else {
            return null;
        }
        return $this->db->scalar('SELECT 1 FROM log_reviews WHERE day = ?', [$day]) ? null : $day;
    }

    /** Review what's due and email it. Returns the review id, or null. */
    public function run(?int $now = null): ?int
    {
        $now ??= time();
        $day = $this->due($now);
        if ($day === null) {
            return null;
        }
        $this->tally($now); // whatever arrived since the last minute's tally
        $id = $this->review($day, $now);
        $this->email($id, $now);
        $this->prune($now);
        return $id;
    }

    /** Review one day (Y-m-d, UTC) and keep the result. Returns its id. */
    public function review(string $day, ?int $now = null): int
    {
        $now ??= time();
        $state = self::state($this->db);
        $learnUntil = (int) ($state['started'] ?? $now) + self::LEARN_DAYS * 86400;
        $from = gmdate('Y-m-d', strtotime("{$day} UTC") - self::BASELINE_DAYS * 86400);
        $servers = [];
        foreach ($this->db->all('SELECT id, name FROM servers') as $s) {
            $servers[(int) $s['id']] = (string) $s['name'];
        }
        $name = static fn (int $id): string => $servers[$id] ?? "server #{$id}";

        $today = $this->db->all('SELECT server_id, rule, subject, n, sample FROM log_review_counts WHERE day = ?', [$day]);
        // The week before: totals per server/rule/subject and the days each server sent anything.
        $base = [];
        $baseDays = [];
        foreach ($this->db->all('SELECT day, server_id, rule, subject, n FROM log_review_counts WHERE day >= ? AND day < ?', [$from, $day]) as $r) {
            $k = "{$r['server_id']}|{$r['rule']}|{$r['subject']}";
            $base[$k] = ($base[$k] ?? 0) + (int) $r['n'];
            if ($r['rule'] === 'lines') {
                $baseDays[(int) $r['server_id']][(string) $r['day']] = true;
                $base["days|{$r['server_id']}|{$r['subject']}"][(string) $r['day']] = true;
            }
        }

        $findings = [];
        $add = static function (string $severity, string $title, string $detail, int $server, string $rule, int $count = 0, string $sample = '') use (&$findings, $name): void {
            $findings[] = ['severity' => $severity, 'title' => $title, 'detail' => $detail, 'server' => $name($server), 'server_id' => $server, 'rule' => $rule, 'count' => $count, 'sample' => mb_substr($sample, 0, 500)];
        };

        $totals = ['lines' => 0, 'servers' => [], 'rules' => []];
        $logins = [];
        $siteUsers = array_flip(array_map('strval', array_column($this->db->all('SELECT system_user FROM sites'), 'system_user')));
        foreach ($today as $r) {
            $server = (int) $r['server_id'];
            $rule = (string) $r['rule'];
            $n = (int) $r['n'];
            $subject = (string) $r['subject'];
            if ($rule === 'lines') {
                $totals['lines'] += $n;
                $totals['servers'][$name($server)] = ($totals['servers'][$name($server)] ?? 0) + $n;
                continue;
            }
            $totals['rules'][$rule] = ($totals['rules'][$rule] ?? 0) + $n;
            if ($rule === 'ssh.login') {
                $logins[] = ['server' => $name($server), 'who' => $subject, 'n' => $n];
            }
            if ($rule === 'admin.group') {
                $add('alert', "Account added to an admin group on {$name($server)}: {$subject}", 'Raised as an alert when it happened. Check it was one of you.', $server, $rule, $n, (string) $r['sample']);
            }
            if ($rule === 'account.new' && !isset($siteUsers[$subject])) {
                $add('warning', "Linux account added on {$name($server)}: {$subject}", "It isn't a site's account. Check who added it and why.", $server, $rule, $n, (string) $r['sample']);
            }
            if ($rule === 'audit' && isset(self::RARE_AUDIT[$subject])) {
                $add('warning', ucfirst(self::RARE_AUDIT[$subject]) . " on {$name($server)}", "auditd key {$subject}, {$n} time" . ($n === 1 ? '' : 's') . ". Updates can do this; otherwise find out who did (ausearch -k {$subject}).", $server, $rule, $n, (string) $r['sample']);
            }
        }

        // First sightings on the day.
        foreach ($this->db->all('SELECT rule, server_id, subject, first_at, learned FROM log_review_seen WHERE first_at >= ? AND first_at < ?', [$day . ' 00:00:00', gmdate('Y-m-d', strtotime("{$day} UTC") + 86400) . ' 00:00:00']) as $s) {
            $server = (int) $s['server_id'];
            $subject = (string) $s['subject'];
            $learned = (int) $s['learned'] === 1;
            $sample = (string) ($this->db->scalar('SELECT sample FROM log_review_counts WHERE day = ? AND server_id = ? AND rule = ? AND subject_hash = ?', [$day, $server, $s['rule'], sha1($subject)]) ?? '');
            if ($s['rule'] === 'ssh.login' && !$learned) {
                $add(str_starts_with($subject, 'root ') ? 'alert' : 'warning', "SSH sign-in from a new address on {$name($server)}: {$subject}", 'First time this account signed in from this address. Raised as an alert when it happened.', $server, 'ssh.login', 0, $sample);
            } elseif ($s['rule'] === 'sudo' && !$learned) {
                $add('warning', "New sudo use on {$name($server)}: {$subject}", 'Not seen before on this server.', $server, 'sudo', 0, $sample);
            } elseif ($s['rule'] === 'ids.alert' && !$learned) {
                $add(str_starts_with($subject, 'sev1:') ? 'alert' : 'warning', "New network IDS alert on {$name($server)}", substr($subject, 6), $server, 'ids.alert', 0, $sample);
            } elseif ($s['rule'] === 'nginx.crit' && !$learned) {
                $add('warning', "New nginx error on {$name($server)}", $subject, $server, 'nginx.crit', 0, $sample);
            } elseif ($s['rule'] === 'php.fatal' && !$learned) {
                [$site, $msg] = explode(': ', $subject . ': ', 2);
                $add('info', "New PHP fatal error on {$site}", rtrim($msg, ': '), $server, 'php.fatal', 0, $sample);
            }
        }

        // Well above the week before.
        $sums = [];
        foreach ($today as $r) {
            $rule = (string) $r['rule'];
            if (!isset(self::SPIKE_MIN[$rule])) {
                continue;
            }
            // Per site for web rules, per server for the rest.
            $group = in_array($rule, ['http.5xx', 'php.fatal'], true) ? explode(': ', (string) $r['subject'])[0] : '';
            $k = "{$r['server_id']}|{$rule}|{$group}";
            $sums[$k] = ['server' => (int) $r['server_id'], 'rule' => $rule, 'group' => $group, 'n' => ($sums[$k]['n'] ?? 0) + (int) $r['n'], 'sample' => (string) $r['sample']];
        }
        foreach ($sums as $s) {
            $days = count($baseDays[$s['server']] ?? []);
            if ($days < 3) {
                continue; // not enough to compare with yet
            }
            $before = 0;
            foreach ($base as $k => $v) {
                $prefix = "{$s['server']}|{$s['rule']}|";
                $subj = substr($k, strlen($prefix));
                if (is_int($v) && str_starts_with($k, $prefix) && ($s['group'] === '' || $subj === $s['group'] || str_starts_with($subj, $s['group'] . ': '))) {
                    $before += $v;
                }
            }
            $avg = $before / $days;
            if ($s['n'] >= self::SPIKE_MIN[$s['rule']] && $s['n'] >= 3 * max(1.0, $avg)) {
                $where = $s['group'] !== '' ? $s['group'] : $name($s['server']);
                $label = self::RULE_LABELS[$s['rule']];
                $add('warning', "{$label} on {$where}: " . number_format($s['n']) . ' (usually about ' . number_format((int) round($avg)) . ')', self::spikeAdvice($s['rule']), $s['server'], $s['rule'], $s['n'], $s['sample']);
            }
        }

        // System logs that stopped arriving from a server that still sends others.
        foreach ($baseDays as $server => $days) {
            if (!isset($totals['servers'][$name($server)])) {
                $add('warning', "No logs at all from {$name($server)}", 'It sent logs on ' . count($days) . ' of the ' . self::BASELINE_DAYS . ' days before. Check the server and its log shipping (mh logs).', $server, 'lines');
                continue;
            }
            foreach (self::ALWAYS_TALKING as $source) {
                $had = count($base["days|{$server}|{$source}"] ?? []);
                $todayN = 0;
                foreach ($today as $r) {
                    if ((int) $r['server_id'] === $server && $r['rule'] === 'lines' && $r['subject'] === $source) {
                        $todayN = (int) $r['n'];
                    }
                }
                if ($had >= 5 && $todayN === 0) {
                    $add('warning', "The {$source} log went quiet on {$name($server)}", "It had lines on {$had} of the " . self::BASELINE_DAYS . ' days before and none on this day. Check that ' . ($source === 'audit' ? 'auditd' : 'rsyslog') . ' is running.', $server, 'lines');
                }
            }
        }

        // The CIS baseline (docs/CIS-PLAN.md §2): a scan that day where rules
        // started failing, as with an AIDE change.
        try {
            foreach ($this->db->all(
                "SELECT h.server_id, h.scan_id, h.new_failures, h.score FROM cis_scan_hosts h
                  WHERE h.status = 'done' AND h.finished_at >= ? AND h.finished_at < ? AND h.new_failures > 0",
                [$day . ' 00:00:00', gmdate('Y-m-d', strtotime("{$day} UTC") + 86400) . ' 00:00:00'],
            ) as $c) {
                $server = (int) $c['server_id'];
                $add('warning', "CIS benchmark: {$c['new_failures']} rule(s) started failing on {$name($server)}", "Score now {$c['score']}%. See CIS scan #{$c['scan_id']} on the Security page.", $server, 'cis', (int) $c['new_failures']);
            }
        } catch (\PDOException) {
            // not migrated yet
        }

        $order = ['alert' => 0, 'warning' => 1, 'info' => 2];
        usort($findings, static fn ($a, $b) => [$order[$a['severity']], $a['title']] <=> [$order[$b['severity']], $b['title']]);
        $context = $this->context($day);
        $attention = count(array_filter($findings, static fn ($f) => $f['severity'] !== 'info'));
        arsort($totals['servers']);
        $row = [
            'day' => $day,
            'verdict' => $attention > 0 ? 'attention' : 'clear',
            'findings' => json_encode($findings, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'totals' => json_encode($totals + ['logins' => $logins, 'context' => $context, 'learning' => $now < $learnUntil], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            'line_count' => $totals['lines'],
            'attention' => $attention,
            'created_at' => gmdate('Y-m-d H:i:s', $now),
        ];
        $existing = $this->db->scalar('SELECT id FROM log_reviews WHERE day = ?', [$day]);
        if ($existing) {
            $this->db->update('log_reviews', $row, 'id = ?', [$existing]);
            return (int) $existing;
        }
        return $this->db->insert('log_reviews', $row);
    }

    private static function spikeAdvice(string $rule): string
    {
        return match ($rule) {
            'ssh.failed' => 'Someone is guessing SSH passwords. fail2ban bans them; check the server allows keys only.',
            'f2b.ban' => 'More addresses banned than usual: a wider attack. The Firewall page shows who.',
            'panel.failed' => 'Many failed panel sign-ins. Check the Audit log for which accounts were tried.',
            'nginx.crit' => 'nginx is having trouble (often a full disk, a missing certificate or PHP not answering).',
            'http.5xx' => 'The site returned many server errors. Its Errors page usually says why.',
            'php.fatal' => 'Many PHP fatal errors: often a deploy or a full disk. The site\'s Errors page groups them.',
            'audit' => 'Much more audit activity than usual. Check what ran: ausearch -ts yesterday.',
            'ids.alert' => 'Suricata matched many more attacks than usual. The Security events page lists high-severity ones.',
            default => '',
        };
    }

    /** What else the platform recorded on the day, for the summary. @return array<string, int> */
    private function context(string $day): array
    {
        $from = $day . ' 00:00:00';
        $to = gmdate('Y-m-d', strtotime("{$day} UTC") + 86400) . ' 00:00:00';
        $out = [];
        foreach ([
            'security_events' => ['SELECT COUNT(*) FROM security_events WHERE occurred_at >= ? AND occurred_at < ?', [$from, $to]],
            'alerts' => ['SELECT COUNT(*) FROM alerts WHERE opened_at >= ? AND opened_at < ?', [$from, $to]],
            'waf_blocked' => ["SELECT COUNT(*) FROM waf_events WHERE action = 'blocked' AND occurred_at >= ? AND occurred_at < ?", [$from, $to]],
        ] as $k => [$sql, $p]) {
            try {
                $out[$k] = (int) $this->db->scalar($sql, $p);
            } catch (\PDOException) {
                // not migrated, or not on this database
            }
        }
        return $out;
    }

    /** Email a review to the administrators who get alerts. */
    public function email(int $id, ?int $now = null): bool
    {
        $now ??= time();
        $mode = (string) Config::get('logs.review_email', 'always');
        $r = $this->db->first('SELECT * FROM log_reviews WHERE id = ?', [$id]);
        if (!$r || $mode === 'off' || ($mode === 'attention' && $r['verdict'] === 'clear') || !GhostParse::configured()) {
            return false;
        }
        $to = (new Alerts($this->db, $this->transport))->recipients();
        if ($to === []) {
            return false;
        }
        [$subject, $text, $html] = self::message($r);
        try {
            GhostParse::fromConfig($this->transport)->send((string) Config::get('alerts.from'), (string) Config::get('alerts.from_name', 'ManageHost alerts'), array_slice($to, 0, 50), $subject, $text, $html, 'log-review-' . $r['day']);
        } catch (MailException $e) {
            fwrite(STDERR, "log review: {$e->getMessage()}\n");
            return false;
        }
        $this->db->update('log_reviews', ['emailed_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$id]);
        return true;
    }

    /**
     * Subject, plain text and HTML of a review's email.
     * @param array<string, mixed> $r
     * @return array{string, string, string}
     */
    public static function message(array $r): array
    {
        $findings = json_decode((string) $r['findings'], true) ?: [];
        $totals = json_decode((string) $r['totals'], true) ?: [];
        $date = gmdate('D j M', strtotime($r['day'] . ' UTC'));
        $n = (int) $r['attention'];
        $subject = "Log review for {$date}: " . ($n === 0 ? 'nothing unusual' : ($n === 1 ? '1 thing to look at' : "{$n} things to look at"));
        $domain = (string) Config::get('app.panel_domain', '');
        $link = $domain !== '' ? "https://{$domain}/security/logs/{$r['id']}" : '';
        $lines = number_format((int) $r['line_count']) . ' log lines from ' . count($totals['servers'] ?? []) . ' server' . (count($totals['servers'] ?? []) === 1 ? '' : 's');

        $text = "{$subject}\n\nReviewed {$lines}.\n";
        if (!empty($totals['learning'])) {
            $text .= "Still learning what's normal (the first " . self::LEARN_DAYS . " days): new things are noted but not flagged yet.\n";
        }
        $text .= "\n";
        foreach ($findings as $f) {
            $text .= '- [' . strtoupper((string) $f['severity']) . "] {$f['title']}\n  {$f['detail']}\n";
        }
        if (($totals['logins'] ?? []) !== []) {
            $text .= "\nSSH sign-ins:\n";
            foreach ($totals['logins'] as $l) {
                $text .= "- {$l['server']}: {$l['who']} ({$l['n']})\n";
            }
        }
        $text .= "\nCounts:\n";
        foreach (($totals['rules'] ?? []) as $rule => $count) {
            if ($rule !== 'http.req') {
                $text .= '- ' . (self::RULE_LABELS[$rule] ?? $rule) . ': ' . number_format((int) $count) . "\n";
            }
        }
        if ($link !== '') {
            $text .= "\nOpen it, and mark it reviewed: {$link}\n";
        }

        $esc = static fn ($s): string => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        $colour = ['alert' => '#c62828', 'warning' => '#a15c00', 'info' => '#5b6470'];
        $html = '<div style="font:15px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#1d2125;max-width:640px">'
            . '<h2 style="margin:0 0 4px;font-size:20px">' . $esc($subject) . '</h2>'
            . '<p style="margin:0 0 16px;color:#5b6470">Reviewed ' . $esc($lines) . '.' . (!empty($totals['learning']) ? ' Still learning what\'s normal: new things are noted but not flagged yet.' : '') . '</p>';
        if ($findings === []) {
            $html .= '<p style="padding:12px 14px;border-radius:10px;background:#eef7ea;color:#2c6b1f">Nothing unusual.</p>';
        }
        foreach ($findings as $f) {
            $html .= '<div style="padding:10px 14px;margin:0 0 8px;border-left:3px solid ' . $colour[$f['severity']] . ';background:#f6f7f8;border-radius:6px">'
                . '<strong>' . $esc($f['title']) . '</strong><br><span style="color:#5b6470">' . $esc($f['detail']) . '</span></div>';
        }
        if (($totals['logins'] ?? []) !== []) {
            $html .= '<h3 style="font-size:15px;margin:18px 0 6px">SSH sign-ins</h3><ul style="margin:0;padding-left:18px">';
            foreach ($totals['logins'] as $l) {
                $html .= '<li>' . $esc($l['server']) . ': ' . $esc($l['who']) . ' (' . (int) $l['n'] . ')</li>';
            }
            $html .= '</ul>';
        }
        if ($link !== '') {
            $html .= '<p style="margin-top:20px"><a href="' . $esc($link) . '" style="display:inline-block;padding:10px 16px;border-radius:10px;background:#2c7a1f;color:#fff;text-decoration:none">Open and mark reviewed</a></p>';
        }
        $html .= '</div>';
        return [$subject, $text, $html];
    }

    /** Mark a review as looked at, by whom and with what note. */
    public function acknowledge(int $id, int $userId, string $note, ?int $now = null): void
    {
        $this->db->update('log_reviews', ['reviewed_by' => $userId, 'reviewed_at' => gmdate('Y-m-d H:i:s', $now ?? time()), 'note' => mb_substr(trim($note), 0, 2000)], 'id = ? AND reviewed_at IS NULL', [$id]);
    }

    public function prune(?int $now = null): void
    {
        $cutoff = gmdate('Y-m-d', ($now ?? time()) - self::KEEP_DAYS * 86400);
        $this->db->query('DELETE FROM log_review_counts WHERE day < ?', [$cutoff]);
        $this->db->query('DELETE FROM log_review_seen WHERE last_at < ?', [$cutoff . ' 00:00:00']);
    }

    // ---- state (platform_watch, written portably so tests can use SQLite) ----

    /** @return array<string, mixed> */
    private static function state(Database $db): array
    {
        try {
            $v = $db->scalar("SELECT value FROM platform_watch WHERE name = 'log_review'");
        } catch (\PDOException) {
            return [];
        }
        $d = $v !== null ? json_decode((string) $v, true) : null;
        return is_array($d) ? $d : [];
    }

    /** @param array<string, mixed> $state */
    private static function saveState(Database $db, array $state, int $now): void
    {
        $value = json_encode($state, JSON_UNESCAPED_SLASHES);
        $at = gmdate('Y-m-d H:i:s', $now);
        if ($db->query("UPDATE platform_watch SET value = ?, updated_at = ? WHERE name = 'log_review'", [$value, $at])->rowCount() === 0
            && !$db->scalar("SELECT 1 FROM platform_watch WHERE name = 'log_review'")) {
            $db->insert('platform_watch', ['name' => 'log_review', 'value' => $value, 'updated_at' => $at]);
        }
    }
}
