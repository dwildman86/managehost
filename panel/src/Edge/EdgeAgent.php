<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\Health;
use ManageHost\Provisioning\Patching;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\Resources;
use ManageHost\Provisioning\System;
use ManageHost\Security\LogShipper;
use ManageHost\Security\ServerLogins;
use ManageHost\Services\JobQueue;

/**
 * ManageHost on a WILDYE edge server (wildye-firewall).
 *
 * One root service (managehost-edge-agent, `mh edge-agent`) beside the edge program. It:
 *  - reports health every few seconds (load, CPU, memory, disk; failed units once a minute);
 *  - checks the edge each minute: the wildye-firewall and nftables services, the update
 *    watcher, the kernel rules, and that security updates install by themselves (and turns
 *    them back on if they were off: older edges were set up without them);
 *  - sends its logs to the control server (the edge's journal, auth, unattended upgrades);
 *  - runs only the jobs that make sense here: OS updates (never with a reboot: an edge is
 *    restarted from the Edge page, out of DNS, one at a time), administrators' logins,
 *    and restarts of the edge program.
 *
 * It never writes the edge's config, keys or firewall rules: those stay with the edge
 * program and ManageHost's signed config. Sites can't be placed on an edge server.
 */
final class EdgeAgent
{
    public const SERVICES = ['wildye-firewall', 'nftables', 'wildye-firewall-update.path', 'unattended-upgrades', 'apt-daily-upgrade.timer', 'chrony', 'auditd'];
    /** Visitors aren't served without these. */
    public const CORE = ['wildye-firewall', 'nftables'];
    /** Jobs an edge server runs; anything else is refused. */
    public const JOBS = ['server.patch', 'server.patch_check', 'server.logins', 'node.db_tls', 'edge.restart', 'edge.check', 'cisscan.host'];
    public const AUTO_UPGRADES = '/etc/apt/apt.conf.d/20auto-upgrades';
    public const AUTO_UPGRADES_TEXT = "// Written by ManageHost: security fixes install by themselves each day (no automatic reboots).\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
    private const JOURNAL_MAX = 64 * 1048576;

    /** @var callable(list<string>): array{0: int, 1: string} */
    private $exec;
    private int $lastBeat = 0;
    /** Heartbeats failed in a row: after a few the agent exits and systemd starts it again with a new database connection. */
    public int $beatFailures = 0;
    public const BEAT_FAILURES_BEFORE_RESTART = 6;
    private int $lastCheck = 0;
    private int $lastResources = 0;
    private ?array $resources = null;

    /** @param (callable(list<string>): array{0: int, 1: string})|null $exec a command => [exit code, output] (tests) */
    public function __construct(
        private readonly Database $db,
        private readonly System $system,
        private readonly int $serverId,
        ?callable $exec = null,
        private readonly ?string $stateDir = null,
        private readonly string $aptConfDir = '/etc/apt/apt.conf.d',
        private readonly string $upgradesLog = '/var/log/unattended-upgrades/unattended-upgrades.log',
    ) {
        $this->exec = $exec ?? self::sh(...);
    }

    public static function isEdgeServer(): bool
    {
        return Config::get('node.kind', 'web') === 'edge';
    }

    // ------------------------------------------------------------------ loop

    public function run(): void
    {
        $stop = false;
        if (function_exists('pcntl_async_signals')) {
            pcntl_async_signals(true);
            pcntl_signal(SIGTERM, static function () use (&$stop) { $stop = true; });
            pcntl_signal(SIGINT, static function () use (&$stop) { $stop = true; });
        }
        $queue = new JobQueue($this->db);
        $queue->recoverStale(30, $this->serverId, false);
        $shipper = LogShipper::enabled() ? new LogShipper($this->db, $this->serverId, false, $this->dir() . '/log-shipper.json', $this->logSources(...)) : null;
        $lastShip = 0;
        while (!$stop) {
            Config::reloadIfChanged();
            $now = time();
            $this->tick($now);
            if ($this->beatFailures >= self::BEAT_FAILURES_BEFORE_RESTART) {
                // A connection lost when control's database restarted is never usable again:
                // exit, and systemd (Restart=always) starts the agent with a new one.
                fwrite(STDERR, "heartbeat failed {$this->beatFailures} times in a row: restarting\n");
                exit(1);
            }
            if ($shipper !== null && $now - $lastShip >= 10) {
                $lastShip = $now;
                try {
                    $this->captureJournal();
                    $shipper->ship($now);
                } catch (\Throwable $e) {
                    fwrite(STDERR, "logs: {$e->getMessage()}\n");
                }
            }
            $job = null;
            try {
                $job = $queue->claim($this->serverId, false, true);
            } catch (\Throwable $e) {
                fwrite(STDERR, "jobs: {$e->getMessage()}\n");
            }
            if ($job !== null) {
                $this->process($queue, $job);
                continue;
            }
            sleep(2);
        }
    }

    /** Heartbeat every 5 seconds, the edge check every minute. */
    public function tick(int $now): void
    {
        if ($now - $this->lastBeat >= 5) {
            $this->lastBeat = $now;
            try {
                $this->beat($now);
                $this->beatFailures = 0;
            } catch (\Throwable $e) {
                $this->beatFailures++;
                fwrite(STDERR, "heartbeat: {$e->getMessage()}\n");
            }
        }
        if ($now - $this->lastCheck >= 60) {
            $this->lastCheck = $now;
            try {
                $this->db->update('servers', ['edge_status' => json_encode($this->check($now), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), 'edge_status_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$this->serverId]);
            } catch (\Throwable $e) {
                fwrite(STDERR, "edge check: {$e->getMessage()}\n");
            }
        }
    }

    public function beat(int $now): void
    {
        $stats = Health::snapshot();
        if ($now - $this->lastResources >= 60) {
            $this->lastResources = $now;
            try {
                $this->resources ??= is_array($prev = json_decode((string) $this->db->scalar('SELECT resources FROM servers WHERE id = ?', [$this->serverId]), true)) ? $prev : null;
                $this->resources = Resources::collect($this->system, null, $this->resources, $now);
                $this->db->update('servers', ['resources' => json_encode($this->resources, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)], 'id = ?', [$this->serverId]);
            } catch (\Throwable $e) {
                fwrite(STDERR, "resources: {$e->getMessage()}\n");
            }
        }
        $this->db->update('servers', $stats + [
            'status' => 'active',
            'agent_version' => MH_VERSION,
            'last_seen_at' => gmdate('Y-m-d H:i:s', $now),
        ], 'id = ? AND status <> ?', [$this->serverId, 'retired']);
        $this->db->query(
            'INSERT INTO server_metrics (server_id, minute, load1, cpu_pct, mem_used_mb, disk_used_gb) VALUES (?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE load1 = VALUES(load1), cpu_pct = COALESCE(VALUES(cpu_pct), cpu_pct), mem_used_mb = VALUES(mem_used_mb), disk_used_gb = VALUES(disk_used_gb)',
            [$this->serverId, gmdate('Y-m-d H:i:00', $now), $stats['load1'], Health::cpuPercent(), $stats['mem_used_mb'], $stats['disk_used_gb']],
        );
        Health::recordNetwork($this->db, $this->serverId, $now);
    }

    // ----------------------------------------------------------------- check

    /** @return array<string, mixed> */
    public function check(int $now): array
    {
        [, $version] = ($this->exec)(['wfw', 'version']);
        [$rulesCode, $rules] = ($this->exec)(['nft', 'list', 'table', 'inet', 'wfw']);
        return [
            'at' => gmdate('Y-m-d H:i:s', $now),
            'version' => trim($version) !== '' ? mb_substr(trim(strtok($version, "\n") ?: ''), 0, 80) : null,
            'services' => $this->services(),
            'rules' => $rulesCode === 0 && str_contains($rules, 'chain input'),
            'auto_updates' => $this->autoUpdates(),
        ];
    }

    /** @return array<string, string> unit => state */
    public function services(): array
    {
        $out = [];
        foreach (self::SERVICES as $unit) {
            $name = str_contains($unit, '.') ? $unit : "{$unit}.service";
            [, $text] = ($this->exec)(['systemctl', 'show', $name, '-p', 'LoadState', '-p', 'ActiveState']);
            $p = self::props($text);
            if (($p['LoadState'] ?? '') !== 'loaded') {
                continue;
            }
            $out[$unit] = $p['ActiveState'] ?? 'unknown';
        }
        return $out;
    }

    /**
     * Security updates by themselves: unattended-upgrades installed and turned on. Turned
     * back on when found off (edges set up before December 2026 never had it).
     * @return array{on: bool, fixed: bool, last_run: ?string}
     */
    public function autoUpdates(): array
    {
        $fixed = false;
        $on = $this->autoUpdatesOn();
        if (!$on) {
            [$code] = ($this->exec)(['dpkg-query', '-W', '-f=${Status}', 'unattended-upgrades']);
            if ($code !== 0) {
                ($this->exec)(['apt-get', 'install', '-y', '-q', 'unattended-upgrades']);
            }
            if (@file_put_contents($this->aptConfDir . '/20auto-upgrades', self::AUTO_UPGRADES_TEXT) !== false) {
                @chmod($this->aptConfDir . '/20auto-upgrades', 0644);
                ($this->exec)(['systemctl', 'enable', '--now', 'apt-daily.timer', 'apt-daily-upgrade.timer']);
                $fixed = $on = $this->autoUpdatesOn();
            }
        }
        $last = @filemtime($this->upgradesLog);
        return ['on' => $on, 'fixed' => $fixed, 'last_run' => $last ? gmdate('Y-m-d H:i:s', $last) : null];
    }

    /** Both APT::Periodic settings set to a non-zero value in some file of apt.conf.d. */
    private function autoUpdatesOn(): bool
    {
        $values = [];
        foreach (glob($this->aptConfDir . '/*') ?: [] as $file) {
            foreach (explode("\n", (string) @file_get_contents($file)) as $line) {
                if (preg_match('/^\s*APT::Periodic::(Update-Package-Lists|Unattended-Upgrade)\s+"?(\w+)"?\s*;/', $line, $m)) {
                    $values[$m[1]] = $m[2]; // later files win, as in apt
                }
            }
        }
        $on = static fn (?string $v): bool => $v !== null && $v !== '0' && strtolower($v) !== 'false';
        return $on($values['Update-Package-Lists'] ?? null) && $on($values['Unattended-Upgrade'] ?? null);
    }

    /**
     * What needs a person, from the last check.
     * @param array<string, mixed> $st
     * @return list<array{key: string, severity: string, subject: string, detail: string}>
     */
    public static function problems(array $st, string $name, int $now): array
    {
        $out = [];
        $services = (array) ($st['services'] ?? []);
        foreach (self::CORE as $unit) {
            if (isset($services[$unit]) && $services[$unit] !== 'active') {
                $out[] = ['key' => "edge.service:{$unit}", 'severity' => 'critical', 'subject' => "{$unit} is {$services[$unit]} on edge {$name}",
                    'detail' => $unit === 'wildye-firewall' ? 'Visitors sent to this edge get no answer. ManageHost takes an edge that stops answering out of DNS by itself; restart it from the Edge page or with: systemctl restart wildye-firewall' : 'The kernel rules (bans, connection limits) are not loaded. Check: systemctl status nftables'];
            }
        }
        if (($st['rules'] ?? true) === false) {
            $out[] = ['key' => 'edge.rules', 'severity' => 'warning', 'subject' => "The firewall rules aren't loaded on edge {$name}", 'detail' => 'nft list table inet wfw found nothing. Run: nft -f /etc/nftables.conf'];
        }
        $auto = (array) ($st['auto_updates'] ?? []);
        if (($auto['on'] ?? true) === false) {
            $out[] = ['key' => 'edge.auto_updates', 'severity' => 'warning', 'subject' => "Security updates don't install by themselves on edge {$name}", 'detail' => 'The agent tried to turn them on and could not. Check /etc/apt/apt.conf.d/20auto-upgrades and that unattended-upgrades is installed.'];
        } elseif (!empty($auto['last_run']) && strtotime($auto['last_run'] . ' UTC') < $now - 3 * 86400) {
            $out[] = ['key' => 'edge.auto_updates', 'severity' => 'warning', 'subject' => "Security updates haven't run on edge {$name} for 3 days", 'detail' => 'Last run ' . $auto['last_run'] . ' UTC. See /var/log/unattended-upgrades/ on it.'];
        }
        return $out;
    }

    // ------------------------------------------------------------------ jobs

    /** @param array<string, mixed> $job */
    public function process(JobQueue $queue, array $job): void
    {
        $id = (int) $job['id'];
        $this->system->setLogger(static fn (string $line) => $queue->log($id, $line));
        try {
            $type = (string) $job['type'];
            if (!in_array($type, self::JOBS, true)) {
                throw new ProvisioningException("{$type} can't run on an edge server");
            }
            $p = (array) $job['payload'];
            match ($type) {
                // Never a reboot from here: visitors on this edge would be cut off. The Edge page restarts
                // edges one at a time, out of DNS first; the server page shows when one is needed.
                'server.patch' => (new Patching($this->db, $queue, $this->system))->apply((int) $p['patch_run_id'], (string) $p['mode'], false),
                'server.patch_check' => (new Patching($this->db, $queue, $this->system))->check(),
                'server.logins' => ServerLogins::apply($this->system, (array) ($p['users'] ?? [])),
                // mh db-tls setup: check the control database's certificate from here, and turn verification on only if it works.
                'node.db_tls' => $queue->setOutput($id, \ManageHost\Nodes\DbTls::enableOnNode($this->system, (string) $p['ca'], getenv('MH_CONFIG') ?: '/etc/managehost/config.php')),
                'edge.restart' => $this->system->run(['systemctl', 'restart', 'wildye-firewall']),
                'edge.check' => $this->lastCheck = 0,
                // Phase F of the CIS plan: measured in its own process, with heartbeats sent meanwhile. Changes nothing.
                'cisscan.host' => $queue->setOutput($id, (new \ManageHost\Security\CisScan($this->db, $this->system))->hostInBackground((int) $p['scan_id'], $this->serverId, fn () => $this->tick(time()))),
            };
            $queue->complete($id);
        } catch (\Throwable $e) {
            $queue->fail($id, $e->getMessage(), false);
        } finally {
            $this->system->setLogger(static function (string $line): void {
                fwrite(STDOUT, $line . "\n");
            });
        }
    }

    // ------------------------------------------------------------------ logs

    /** @return array<string, string> source => file */
    public function logSources(): array
    {
        return array_filter([
            'edge' => $this->dir() . '/edge.log',
            'auth' => '/var/log/auth.log',
            'unattended-upgrades' => $this->upgradesLog,
            'audit' => '/var/log/audit/audit.log',
        ], static fn (string $f): bool => is_file($f));
    }

    /** The edge program logs to the journal: copy what's new into a file the shipper reads. */
    public function captureJournal(): void
    {
        $cursorFile = $this->dir() . '/journal.cursor';
        $cursor = trim((string) @file_get_contents($cursorFile));
        $cmd = ['journalctl', '-u', 'wildye-firewall', '-u', 'wildye-firewall-update', '-o', 'short-iso', '--no-pager', '--show-cursor', '-q'];
        $cmd = [...$cmd, ...($cursor !== '' ? ['--after-cursor', $cursor, '-n', '20000'] : ['-n', '0'])];
        [$code, $out] = ($this->exec)($cmd);
        if ($code !== 0) {
            return;
        }
        if (preg_match('/^-- cursor: (\S+)\s*$/m', $out, $m)) {
            file_put_contents($cursorFile, $m[1]);
            $out = (string) preg_replace('/^-- cursor: \S+\s*$/m', '', $out);
        }
        $out = trim($out);
        if ($out === '') {
            return;
        }
        $log = $this->dir() . '/edge.log';
        if (@filesize($log) > self::JOURNAL_MAX) {
            file_put_contents($log, '');
        }
        file_put_contents($log, $out . "\n", FILE_APPEND);
        @chmod($log, 0600);
    }

    // --------------------------------------------------------------- helpers

    private function dir(): string
    {
        $dir = $this->stateDir ?? '/var/lib/managehost/edge-agent';
        if (!is_dir($dir)) {
            mkdir($dir, 0700, true);
        }
        return $dir;
    }

    /** @return array<string, string> */
    public static function props(string $text): array
    {
        $out = [];
        foreach (explode("\n", $text) as $line) {
            if (preg_match('/^(\w+)=(.*)$/', trim($line), $m)) {
                $out[$m[1]] = $m[2];
            }
        }
        return $out;
    }

    /** @param list<string> $cmd @return array{0: int, 1: string} */
    private static function sh(array $cmd): array
    {
        $p = @proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, null, ['PATH' => '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG' => 'C', 'DEBIAN_FRONTEND' => 'noninteractive']);
        if (!is_resource($p)) {
            return [127, ''];
        }
        $out = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        return [proc_close($p), $out];
    }
}
