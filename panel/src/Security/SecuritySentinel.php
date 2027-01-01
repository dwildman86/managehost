<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Database;
use ManageHost\Provisioning\NodeProvisioner;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\System;

/**
 * Runs on every server (managehost-sentinel.service, `mh sentinel`): follows
 * the audit log and reports, as they happen,
 *  - a program started by a site's PHP-FPM (a web shell at work: site PHP
 *    can't run commands, so anything it starts is an escape), and
 *  - destructive commands: formatting or overwriting disks, shredding,
 *    flushing the firewall, killing every process, rm -rf of sites or
 *    system folders (audit keys mh-site-exec, mh-destructive, mh-root-commands);
 * and watches the decoy MySQL users (Canaries) and plants decoy files.
 */
final class SecuritySentinel
{
    public const KEYS = ['mh-site-exec', 'mh-destructive', 'mh-root-commands'];

    /** @var array<string, array<string, mixed>> audit records waiting for the rest of their event */
    private array $pending = [];

    /** @var callable(int): ?array{exe: string, comm: string} */
    private $parentOf;

    /** @param (callable(int): ?array{exe: string, comm: string})|null $parentOf how a process's parent is looked up (tests fake it) */
    public function __construct(
        private readonly Database $db,
        private readonly int $serverId,
        private readonly ?string $stateFile = null,
        ?callable $parentOf = null,
    ) {
        $this->parentOf = $parentOf ?? static function (int $pid): ?array {
            $exe = @readlink("/proc/{$pid}/exe");
            $comm = @file_get_contents("/proc/{$pid}/comm");
            return $exe === false && $comm === false ? null : ['exe' => (string) $exe, 'comm' => trim((string) $comm)];
        };
    }

    // ------------------------------------------------------------- the audit log

    /**
     * Read what was added to the audit log since the last call and report what it shows.
     * @return int events recorded
     */
    public function follow(string $log = '/var/log/audit/audit.log', ?int $now = null): int
    {
        $state = $this->state();
        $st = @stat($log);
        if ($st === false) {
            return 0;
        }
        $offset = (int) ($state['offset'] ?? -1);
        if (($state['inode'] ?? null) !== $st['ino'] || $offset > $st['size']) {
            // Rotated (or first run): a new file is read from its start, the first file from its end.
            $offset = isset($state['inode']) ? 0 : (int) $st['size'];
        }
        $fh = @fopen($log, 'rb');
        if (!$fh) {
            return 0;
        }
        $recorded = 0;
        try {
            fseek($fh, $offset);
            $budget = 8 * 1024 * 1024;
            while ($budget > 0 && ($line = fgets($fh, 65536)) !== false) {
                if (!str_ends_with($line, "\n")) {
                    break; // a line still being written: read it next time
                }
                $budget -= strlen($line);
                $offset += strlen($line);
                foreach ($this->feed($line) as $event) {
                    $recorded += $this->report($event, $now) ? 1 : 0;
                }
            }
        } finally {
            fclose($fh);
        }
        $state['inode'] = $st['ino'];
        $state['offset'] = $offset;
        $this->saveState($state);
        return $recorded;
    }

    /**
     * One audit log line in; whole events out, once their last record (PROCTITLE or EOE) arrives.
     * @return list<array<string, mixed>>
     */
    public function feed(string $line): array
    {
        if (!preg_match('/^type=(\w+) msg=audit\((\d+)\.\d+:(\d+)\): ?(.*)$/', rtrim($line, "\n"), $m)) {
            return [];
        }
        [, $type, $time, $serial, $rest] = $m;
        $fields = self::fields($rest);
        $ev = &$this->pending[$serial];
        $ev ??= ['time' => (int) $time, 'serial' => $serial];
        switch ($type) {
            case 'SYSCALL':
                $ev['syscall'] = $fields;
                break;
            case 'EXECVE':
                $argc = (int) ($fields['argc'] ?? 0);
                for ($i = 0; $i < $argc && $i < 64; $i++) {
                    $ev['argv'][] = self::value($fields["a{$i}"] ?? '');
                }
                break;
            case 'CWD':
                $ev['cwd'] = self::value($fields['cwd'] ?? '');
                break;
        }
        unset($ev);
        if ($type !== 'PROCTITLE' && $type !== 'EOE') {
            if (count($this->pending) > 5000) {
                $this->pending = array_slice($this->pending, -1000, null, true);
            }
            return [];
        }
        $done = $this->pending[$serial];
        unset($this->pending[$serial]);
        $key = self::value((string) ($done['syscall']['key'] ?? ''));
        return isset($done['syscall'], $done['argv']) && in_array($key, self::KEYS, true) ? [$done + ['key' => $key]] : [];
    }

    /** @param array<string, mixed> $event */
    private function report(array $event, ?int $now): bool
    {
        $found = $this->classify($event);
        if ($found === null) {
            return false;
        }
        [$kind, $severity, $summary, $detail, $siteId] = $found;
        return (new SecurityEvents($this->db))->record($this->serverId, $siteId, $kind, $severity, $summary, $detail, "audit:{$event['time']}:{$event['serial']}", null, $now ?? (int) $event['time'], self::person($event));
    }

    /**
     * Who signed in to start this (auditd's login uid survives sudo and su), or
     * null when nobody did: a service, a cron job, or something that got in
     * without signing in. Automatic isolation only counts the latter.
     * @param array<string, mixed> $event
     */
    public static function person(array $event): ?string
    {
        $auid = (int) (((array) ($event['syscall'] ?? []))['auid'] ?? 4294967295);
        if ($auid === 4294967295 || $auid === -1) {
            return null;
        }
        return mb_substr(function_exists('posix_getpwuid') ? (posix_getpwuid($auid)['name'] ?? "uid {$auid}") : "uid {$auid}", 0, 64);
    }

    /**
     * What an audit event means, if anything (pure apart from the parent lookup; unit-tested).
     * @param array<string, mixed> $event
     * @return array{string, string, string, string, ?int}|null kind, severity, summary, detail, site
     */
    public function classify(array $event): ?array
    {
        $sys = (array) ($event['syscall'] ?? []);
        $argv = array_map('strval', (array) ($event['argv'] ?? []));
        if ($argv === []) {
            return null;
        }
        $uid = (int) ($sys['uid'] ?? -1);
        $exe = self::value((string) ($sys['exe'] ?? ''));
        $command = self::show($argv);
        $siteId = self::siteOf($uid);
        $site = $siteId !== null ? $this->db->scalar('SELECT domain FROM sites WHERE id = ?', [$siteId]) : null;
        $who = $site ? "{$site}'s user" : ($uid === 0 ? 'root' : "user {$uid}");
        $person = self::person($event);
        $by = $who . ($person !== null ? " (signed in as {$person})" : '');

        $rmCovered = in_array($event['key'] ?? '', ['mh-site-exec', 'mh-root-commands'], true);
        if (($what = self::destructive($argv, (string) ($event['cwd'] ?? '/'), $rmCovered)) !== null) {
            return ['destructive', 'critical', "Destructive command on this server: {$what}", "{$by} ran: {$command}", $siteId];
        }
        if (($event['key'] ?? '') === 'mh-site-exec' && $siteId !== null) {
            $parent = ($this->parentOf)((int) ($sys['ppid'] ?? 0));
            if ($parent !== null && preg_match('/^php-fpm/', basename($parent['exe'] ?: $parent['comm'])) && !self::sendmail($argv, $exe)) {
                return ['site_shell', 'critical', 'PHP for ' . ($site ?: "site #{$siteId}") . ' started a program', "Site PHP can't run commands, so this is someone getting round it (a web shell or an exploit): {$command} ({$exe})", $siteId];
            }
        }
        return null;
    }

    /**
     * Is this command destructive? A short description, or null (pure; unit-tested).
     * @param list<string> $argv
     * @param bool $rmCovered whether rm is judged too (site users and people signed in as root)
     */
    public static function destructive(array $argv, string $cwd = '/', bool $rmCovered = true): ?string
    {
        $prog = basename($argv[0] ?? '');
        $args = array_slice($argv, 1);
        if ($prog === 'mkfs' || str_starts_with($prog, 'mkfs.') || $prog === 'wipefs' || $prog === 'mke2fs') {
            return 'formatting a disk';
        }
        if ($prog === 'shred') {
            return 'shredding files';
        }
        if ($prog === 'dd') {
            foreach ($args as $a) {
                if (preg_match('#^of=/dev/(?!null$|zero$|stdout$|stderr$|fd/)#', $a)) {
                    return 'writing over a disk';
                }
            }
        }
        if (preg_match('/^(ip6?tables|ip6?tables-(nft|legacy)|xtables-(nft|legacy)-multi)$/', $prog)) {
            foreach ($args as $i => $a) {
                if ($a === '-F' || $a === '--flush' || preg_match('/^-[a-zA-Z]*F$/', $a)) {
                    $chain = $args[$i + 1] ?? null;
                    if ($chain === null || str_starts_with($chain, '-') || in_array($chain, ['INPUT', 'OUTPUT', 'FORWARD'], true)) {
                        return 'flushing the firewall';
                    }
                }
            }
        }
        if ($prog === 'nft' && preg_match('/\bflush\s+ruleset\b/', implode(' ', $args))) {
            return 'flushing the firewall';
        }
        if ($prog === 'kill' && in_array('-1', $args, true) && array_intersect($args, ['-9', '-KILL', '-SIGKILL', 'KILL', 'SIGKILL']) !== []) {
            return 'killing every process';
        }
        if ($prog === 'rm' && $rmCovered) {
            $recursive = $force = false;
            $paths = [];
            $options = true;
            foreach ($args as $a) {
                if ($options && $a === '--') {
                    $options = false;
                } elseif ($options && str_starts_with($a, '--')) {
                    $recursive = $recursive || $a === '--recursive';
                    $force = $force || $a === '--force';
                } elseif ($options && str_starts_with($a, '-') && $a !== '-') {
                    $recursive = $recursive || strpbrk($a, 'rR') !== false;
                    $force = $force || str_contains($a, 'f');
                } else {
                    $paths[] = $a;
                }
            }
            if ($recursive) {
                foreach ($paths as $p) {
                    $abs = self::normalise(str_starts_with($p, '/') ? $p : rtrim($cwd, '/') . '/' . $p);
                    if (self::precious($abs)) {
                        return "deleting {$abs}" . ($force ? '' : ' (without -f)');
                    }
                }
            }
        }
        return null;
    }

    /** Folders whose recursive removal is never routine: the system's, and a site's whole home, public or shared files. */
    public static function precious(string $path): bool
    {
        $path = rtrim($path, '/') ?: '/';
        if (in_array($path, ['/', '/*', '/etc', '/usr', '/var', '/var/lib', '/var/lib/mysql', '/var/log', '/home', '/root', '/boot', '/srv', '/opt', '/bin', '/sbin', '/lib', '/etc/managehost'], true)) {
            return true;
        }
        $sites = rtrim(Paths::sitesRoot(), '/');
        if ($path === $sites || $path === "{$sites}/*") {
            return true;
        }
        if (str_starts_with($path, "{$sites}/")) {
            $parts = explode('/', substr($path, strlen($sites) + 1));
            // <home>, <home>/*, <home>/public, <home>/shared, <home>/releases
            return count($parts) === 1 || (count($parts) === 2 && in_array($parts[1], ['*', 'public', 'shared', 'releases', 'network'], true));
        }
        return false;
    }

    /** mail() runs the configured sendmail through /bin/sh: the one program site PHP may start. @param list<string> $argv */
    public static function sendmail(array $argv, string $exe): bool
    {
        if (str_ends_with($exe, '/sendmail') || basename($argv[0] ?? '') === 'sendmail') {
            return true;
        }
        return in_array(basename($argv[0] ?? ''), ['sh', 'dash', 'bash'], true) && ($argv[1] ?? '') === '-c' && count($argv) === 3
            && (bool) preg_match('#^/usr/(s?bin|lib)/sendmail( -[a-zA-Z]+( [^;&|`$<>]*)?)*$#', (string) $argv[2]);
    }

    private static function siteOf(int $uid): ?int
    {
        $base = (int) \ManageHost\Core\Config::get('sites.uid_base', 100000);
        return $uid > $base && $uid < $base + 100000 ? $uid - $base : null;
    }

    // ------------------------------------------------------------- canaries

    /** @return int events recorded */
    public function watchCanaries(\PDO $mysql, ?int $now = null): int
    {
        $state = $this->state();
        $seen = (array) ($state['canary_logins'] ?? []);
        $first = !isset($state['canary_logins']);
        $hits = Canaries::dbLogins($mysql, $seen);
        $state['canary_logins'] = $seen;
        $this->saveState($state);
        if ($first) {
            return 0; // a baseline: counts from before the sentinel started aren't news
        }
        $n = 0;
        $now ??= time();
        foreach ($hits as $h) {
            $domain = $this->db->scalar('SELECT domain FROM sites WHERE id = ?', [$h['site_id']]) ?: "site #{$h['site_id']}";
            $n += (new SecurityEvents($this->db))->record(
                $this->serverId, $h['site_id'], 'canary_db', 'critical',
                "Decoy credentials from {$domain} were used: a database sign-in",
                "Someone signed in to MySQL as {$h['user']} from {$h['host']} ({$h['connections']} time(s)). That password exists only in {$domain}'s " . Canaries::FILE . ': someone read the site\'s files from this server. Look for a web shell, and rotate the site\'s real secrets.',
                "canary:db:{$h['user']}@{$h['host']}:" . intdiv($now, 60), null, $now,
            ) ? 1 : 0;
        }
        return $n;
    }

    // ------------------------------------------------------------- helpers

    /** @return array<string, string> */
    public static function fields(string $rest): array
    {
        preg_match_all('/(\w+)=("(?:[^"\\\\]|\\\\.)*"|\'[^\']*\'|\S+)/', $rest, $m, PREG_SET_ORDER);
        $out = [];
        foreach ($m as [, $k, $v]) {
            $out[$k] = $v;
        }
        return $out;
    }

    /** An audit value: "quoted", or hex-encoded when it held spaces or odd characters. */
    public static function value(string $v): string
    {
        if (strlen($v) >= 2 && $v[0] === '"' && str_ends_with($v, '"')) {
            return substr($v, 1, -1);
        }
        if ($v !== '' && strlen($v) % 2 === 0 && ctype_xdigit($v)) {
            return (string) hex2bin($v);
        }
        return $v === '(null)' ? '' : $v;
    }

    /** @param list<string> $argv */
    private static function show(array $argv): string
    {
        $s = implode(' ', array_map(static fn ($a) => preg_match('/^[\w.\/:=@,+%-]+$/', $a) ? $a : escapeshellarg($a), $argv));
        return mb_substr(preg_replace('/[^\P{C}\t]/u', '?', $s) ?? $s, 0, 1000);
    }

    private static function normalise(string $path): string
    {
        $out = [];
        foreach (explode('/', $path) as $part) {
            if ($part === '' || $part === '.') {
                continue;
            }
            if ($part === '..') {
                array_pop($out);
            } else {
                $out[] = $part;
            }
        }
        return '/' . implode('/', $out);
    }

    // ------------------------------------------------------------- the network IDS

    /**
     * Read Suricata's new alerts (Ids::EVE) and report each as a security event.
     * @return int events recorded
     */
    public function followIds(string $file = Ids::EVE): int
    {
        $state = $this->state();
        $ids = (array) ($state['ids'] ?? []);
        $st = @stat($file);
        if ($st === false) {
            return 0;
        }
        $offset = (int) ($ids['offset'] ?? -1);
        if (($ids['inode'] ?? null) !== $st['ino'] || $offset > $st['size']) {
            $offset = isset($ids['inode']) ? 0 : (int) $st['size'];
        }
        $fh = @fopen($file, 'rb');
        if (!$fh) {
            return 0;
        }
        $recorded = 0;
        $events = new SecurityEvents($this->db);
        $own = Ids::ownAddresses($this->db);
        try {
            fseek($fh, $offset);
            $budget = 4 * 1024 * 1024;
            while ($budget > 0 && ($line = fgets($fh, 262144)) !== false) {
                if (!str_ends_with($line, "\n")) {
                    break;
                }
                $budget -= strlen($line);
                $offset += strlen($line);
                $eve = json_decode($line, true);
                $found = is_array($eve) ? Ids::classify($eve, $own) : null;
                if ($found === null) {
                    continue;
                }
                [$kind, $severity, $summary, $detail, $key, $ip] = $found;
                $at = strtotime((string) ($eve['timestamp'] ?? '')) ?: time();
                $recorded += $events->record($this->serverId, null, $kind, $severity, $summary, $detail, $key, $ip, $at) ? 1 : 0;
            }
        } finally {
            fclose($fh);
        }
        $state = $this->state(); // follow() may have saved since
        $state['ids'] = ['inode' => $st['ino'], 'offset' => $offset];
        $this->saveState($state);
        return $recorded;
    }

    private function statePath(): string
    {
        return $this->stateFile ?? '/var/lib/managehost/sentinel-state.json';
    }

    /** @return array<string, mixed> */
    private function state(): array
    {
        $s = json_decode((string) @file_get_contents($this->statePath()), true);
        return is_array($s) ? $s : [];
    }

    /** @param array<string, mixed> $state */
    private function saveState(array $state): void
    {
        @mkdir(dirname($this->statePath()), 0700, true);
        $tmp = $this->statePath() . '.tmp';
        file_put_contents($tmp, json_encode($state));
        @chmod($tmp, 0600);
        rename($tmp, $this->statePath());
    }
}
