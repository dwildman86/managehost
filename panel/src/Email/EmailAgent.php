<?php
declare(strict_types=1);

namespace ManageHost\Email;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\Health;
use ManageHost\Provisioning\Patching;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\Resources;
use ManageHost\Provisioning\System;
use ManageHost\Security\LogShipper;
use ManageHost\Services\JobQueue;

/**
 * ManageHost on an API email server (GhostParse).
 *
 * One root service (managehost-email-agent, `mh email-agent`) that:
 *  - reports health every few seconds (load, CPU, memory, disk; failed units once a minute);
 *  - checks the mail stack each minute: GhostParse's own /health, its services, MySQL, Nginx's
 *    configuration, the firewall and fail2ban, Postfix's queue and the installed release;
 *  - sends its logs to the control server as they are written (LogShipper), including
 *    GhostParse's journal;
 *  - runs only the jobs that make sense here: OS updates, GhostParse release installs (with an
 *    automatic roll back if the app doesn't come back healthy), restarts of its services and
 *    an Nginx reload.
 *
 * It never changes GhostParse's Nginx sites, MySQL data or firewall rules: those stay as
 * GhostParse's installer set them. Sites can't be placed on an email server.
 */
final class EmailAgent
{
    /** The units looked at; ones not installed here are left out. */
    public const SERVICES = ['emailparser', 'nginx', 'mysql', 'postfix', 'fail2ban', 'ufw', 'rspamd', 'clamav-daemon', 'clamav-freshclam', 'ghostparse-turn', 'ghostparse-sfu', 'ghostparse-voice', 'chrony', 'auditd'];
    /** Mail stops without these. */
    public const CORE = ['emailparser', 'nginx', 'mysql', 'postfix'];
    /** What the panel may restart. */
    public const RESTARTABLE = ['emailparser', 'nginx', 'postfix', 'rspamd', 'clamav-daemon', 'fail2ban', 'ghostparse-turn', 'ghostparse-sfu', 'ghostparse-voice'];
    /** Jobs an email server runs; anything else is refused. */
    public const JOBS = ['server.patch', 'server.patch_check', 'server.logins', 'node.db_tls', 'email.update', 'email.restart', 'email.nginx_reload', 'email.check', 'cisscan.host'];
    public const QUEUE_WARN = 100;
    private const JOURNAL_MAX = 64 * 1048576;

    /** @var callable(list<string>): array{0: int, 1: string} */
    private $exec;
    /** @var callable(string): array{0: int, 1: string} */
    private $http;
    private int $lastBeat = 0;
    /** Heartbeats failed in a row: after a few the agent exits and systemd starts it again with a new database connection. */
    public int $beatFailures = 0;
    public const BEAT_FAILURES_BEFORE_RESTART = 6;
    private int $lastCheck = 0;
    private int $lastResources = 0;
    private ?array $resources = null;
    /** Seconds GhostParse has to come back healthy after an install (tests shorten it). */
    public int $healthWait = 120;
    /** Where GhostParse's updater keeps the code each install replaced (deploy/apply-release.sh). */
    public string $backupDir = '/var/backups/emailparser/releases';

    /**
     * @param (callable(list<string>): array{0: int, 1: string})|null $exec a command => [exit code, output] (tests)
     * @param (callable(string): array{0: int, 1: string})|null $http a URL => [status, body] (tests)
     */
    public function __construct(
        private readonly Database $db,
        private readonly System $system,
        private readonly int $serverId,
        ?callable $exec = null,
        ?callable $http = null,
        private readonly ?string $stateDir = null,
    ) {
        $this->exec = $exec ?? self::sh(...);
        $this->http = $http ?? self::get(...);
    }

    public static function isEmailServer(): bool
    {
        return Config::get('node.kind', 'web') === 'email';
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

    /** Heartbeat every 5 seconds, the mail stack check every minute. */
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
                $this->db->update('servers', ['email_status' => json_encode($this->check($now), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), 'email_status_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$this->serverId]);
            } catch (\Throwable $e) {
                fwrite(STDERR, "mail check: {$e->getMessage()}\n");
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
        $appDir = $this->appDir();
        $env = $appDir !== null ? self::readEnv("{$appDir}/.env") : [];
        $port = (int) ($env['HTTP_PORT'] ?? 3000);
        $started = microtime(true);
        try {
            [$code, $body] = ($this->http)("http://127.0.0.1:{$port}/health");
            $health = ['ok' => $code === 200 && str_contains($body, 'true'), 'code' => $code, 'ms' => (int) round((microtime(true) - $started) * 1000)];
        } catch (\Throwable $e) {
            $health = ['ok' => false, 'code' => 0, 'error' => mb_substr($e->getMessage(), 0, 200)];
        }
        return [
            'at' => gmdate('Y-m-d H:i:s', $now),
            'app_dir' => $appDir,
            'release' => $appDir !== null ? self::release($appDir) : null,
            'health' => $health,
            'services' => $this->services(),
            'mysql' => $this->mysql(),
            'nginx' => $this->nginx(),
            'firewall' => $this->firewall(),
            'fail2ban' => $this->fail2ban(),
            'queue' => $this->mailQueue(),
        ];
    }

    /** @return array<string, string> unit => state (active, failed, inactive, activating…) */
    public function services(): array
    {
        $out = [];
        foreach (self::SERVICES as $unit) {
            [, $text] = ($this->exec)(['systemctl', 'show', "{$unit}.service", '-p', 'LoadState', '-p', 'ActiveState']);
            $props = self::props($text);
            if (($props['LoadState'] ?? 'not-found') === 'not-found') {
                continue;
            }
            $out[$unit] = (string) ($props['ActiveState'] ?? 'unknown');
        }
        return $out;
    }

    /** @return array<string, mixed>|null */
    public function mysql(): ?array
    {
        [$code, $text] = ($this->exec)(['mysqladmin', '--connect-timeout=3', 'status']);
        if ($code !== 0) {
            return ['ok' => false, 'error' => mb_substr(trim($text), 0, 300)];
        }
        $status = ['ok' => true];
        foreach (['Uptime' => 'uptime', 'Threads' => 'threads', 'Slow queries' => 'slow_queries', 'Queries per second avg' => 'qps'] as $k => $key) {
            if (preg_match('/' . preg_quote($k, '/') . ':\s+([0-9.]+)/', $text, $m)) {
                $status[$key] = $m[1] + 0;
            }
        }
        [$code, $size] = ($this->exec)(['mysql', '--connect-timeout=3', '-Nse', "SELECT ROUND(SUM(data_length + index_length) / 1048576) FROM information_schema.tables WHERE table_schema NOT IN ('mysql','sys','performance_schema','information_schema')"]);
        if ($code === 0 && is_numeric(trim($size))) {
            $status['size_mb'] = (int) trim($size);
        }
        return $status;
    }

    /** @return array<string, mixed> */
    public function nginx(): array
    {
        [$code, $text] = ($this->exec)(['nginx', '-t']);
        return ['config_ok' => $code === 0, 'detail' => $code === 0 ? null : mb_substr(trim($text), 0, 500)];
    }

    /** @return array<string, mixed> */
    public function firewall(): array
    {
        [$code, $text] = ($this->exec)(['ufw', 'status']);
        if ($code !== 0) {
            return ['active' => null, 'rules' => []];
        }
        $rules = [];
        foreach (explode("\n", $text) as $line) {
            $line = trim(preg_replace('/\s+/', ' ', $line) ?? '');
            if ($line !== '' && preg_match('/\b(ALLOW|DENY|REJECT|LIMIT)\b/', $line) && !str_starts_with($line, 'To ')) {
                $rules[] = $line;
            }
        }
        return ['active' => (bool) preg_match('/^Status:\s+active/m', $text), 'rules' => array_slice($rules, 0, 60)];
    }

    /** @return array<string, int>|null jail => addresses banned now */
    public function fail2ban(): ?array
    {
        [$code, $text] = ($this->exec)(['fail2ban-client', 'status']);
        if ($code !== 0 || !preg_match('/Jail list:\s*(.*)$/m', $text, $m)) {
            return null;
        }
        $out = [];
        foreach (array_slice(array_filter(array_map('trim', explode(',', $m[1]))), 0, 15) as $jail) {
            if (!preg_match('/^[\w.-]+$/', $jail)) {
                continue;
            }
            [, $j] = ($this->exec)(['fail2ban-client', 'status', $jail]);
            $out[$jail] = preg_match('/Currently banned:\s*(\d+)/', $j, $b) ? (int) $b[1] : 0;
        }
        return $out;
    }

    /** @return array{total: int, deferred: int}|null */
    public function mailQueue(): ?array
    {
        [$code, $text] = ($this->exec)(['postqueue', '-j']);
        if ($code !== 0) {
            return null;
        }
        $total = 0;
        $deferred = 0;
        foreach (explode("\n", trim($text)) as $line) {
            $m = json_decode($line, true);
            if (is_array($m)) {
                $total++;
                $deferred += ($m['queue_name'] ?? '') === 'deferred' ? 1 : 0;
            }
        }
        return ['total' => $total, 'deferred' => $deferred];
    }

    /** Where GhostParse is installed: config, the updater's record, or the service's working directory. */
    public function appDir(): ?string
    {
        $candidates = [(string) Config::get('email.app_dir', ''), trim((string) @file_get_contents('/usr/local/lib/ghostparse/app-dir'))];
        [, $wd] = ($this->exec)(['systemctl', 'show', 'emailparser.service', '-p', 'WorkingDirectory', '--value']);
        $candidates[] = trim($wd);
        foreach ($candidates as $dir) {
            if ($dir !== '' && $dir[0] === '/' && is_file("{$dir}/package.json")) {
                return rtrim($dir, '/');
            }
        }
        return null;
    }

    /** @return array<string, string> revision, built, version */
    public static function release(string $appDir): array
    {
        $out = [];
        foreach (explode("\n", (string) @file_get_contents("{$appDir}/RELEASE")) as $line) {
            if (preg_match('/^(revision|built)=(.{1,100})$/', trim($line), $m)) {
                $out[$m[1]] = $m[2];
            }
        }
        $pkg = json_decode((string) @file_get_contents("{$appDir}/package.json"), true);
        if (is_array($pkg) && is_string($pkg['version'] ?? null)) {
            $out['version'] = mb_substr($pkg['version'], 0, 40);
        }
        return $out;
    }

    public static function releaseLabel(?array $r): string
    {
        if (!$r) {
            return 'unknown';
        }
        return trim(($r['version'] ?? '') . (isset($r['revision']) ? ' · ' . $r['revision'] : '') . (isset($r['built']) ? ' · built ' . $r['built'] : '')) ?: 'unknown';
    }

    /**
     * What needs attention, for Alerts: [key, severity, subject, detail].
     * @param array<string, mixed> $st
     * @return list<array{0: string, 1: string, 2: string, 3: string}>
     */
    public static function problems(array $st, string $name, int $now): array
    {
        if (!isset($st['at']) || strtotime($st['at'] . ' UTC') < $now - 600) {
            return [];
        }
        $out = [];
        if (!($st['health']['ok'] ?? false)) {
            $out[] = ['email.health', 'critical', "GhostParse isn't answering on {$name}", 'Its /health check ' . (($st['health']['code'] ?? 0) ? 'returned HTTP ' . $st['health']['code'] : 'got no answer' . (isset($st['health']['error']) ? ": {$st['health']['error']}" : '')) . '. Inbound mail and the API may be down. Look at its logs in the panel, or restart it from the server page.'];
        }
        $down = [];
        foreach (self::CORE as $unit) {
            if (isset($st['services'][$unit]) && $st['services'][$unit] !== 'active') {
                $down[] = "{$unit} ({$st['services'][$unit]})";
            }
        }
        if ($down !== []) {
            $out[] = ['email.services', 'critical', 'Mail services stopped on ' . $name, implode(', ', $down) . ' not running.'];
        }
        if (isset($st['mysql']['ok']) && !$st['mysql']['ok']) {
            $out[] = ['email.mysql', 'critical', "MySQL isn't answering on {$name}", (string) ($st['mysql']['error'] ?? '')];
        }
        if (isset($st['nginx']['config_ok']) && !$st['nginx']['config_ok']) {
            $out[] = ['email.nginx', 'warning', "Nginx's configuration has an error on {$name}", 'It keeps serving the last good configuration, but a restart or reboot would take the API down. ' . (string) ($st['nginx']['detail'] ?? '')];
        }
        if (($st['firewall']['active'] ?? null) === false) {
            $out[] = ['email.firewall', 'critical', "The firewall is off on {$name}", 'ufw reports inactive: every port on the server is open.'];
        }
        if (isset($st['queue']['deferred']) && (int) $st['queue']['deferred'] >= self::QUEUE_WARN) {
            $out[] = ['email.queue', 'warning', "{$st['queue']['deferred']} messages waiting in {$name}'s mail queue", 'Postfix is retrying them: a receiving server may be refusing mail, or this server may be listed. Check the mail log in the panel.'];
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
                throw new ProvisioningException("{$type} can't run on an API email server");
            }
            $p = (array) $job['payload'];
            match ($type) {
                'server.patch' => (new Patching($this->db, $queue, $this->system))->apply((int) $p['patch_run_id'], (string) $p['mode'], (bool) ($p['reboot'] ?? false)),
                'server.patch_check' => (new Patching($this->db, $queue, $this->system))->check(),
                // Administrators' own Linux logins (Account page): their accounts and keys only; mail isn't touched.
                'server.logins' => \ManageHost\Security\ServerLogins::apply($this->system, (array) ($p['users'] ?? [])),
                // mh db-tls setup: check the control database's certificate from here, and turn verification on only if it works.
                'node.db_tls' => $queue->setOutput($id, \ManageHost\Nodes\DbTls::enableOnNode($this->system, (string) $p['ca'], getenv('MH_CONFIG') ?: '/etc/managehost/config.php')),
                'email.update' => $this->update((int) $p['run_id']),
                'email.restart' => $this->restart((string) ($p['service'] ?? '')),
                'email.nginx_reload' => $this->reloadNginx(),
                'email.check' => $this->lastCheck = 0,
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

    public function restart(string $service): void
    {
        if (!in_array($service, self::RESTARTABLE, true)) {
            throw new ProvisioningException("{$service} isn't one the panel restarts");
        }
        if ($service === 'nginx') {
            $this->testNginx();
        }
        $this->system->run(['systemctl', 'restart', "{$service}.service"]);
        $this->system->log("{$service} restarted");
        $this->lastCheck = 0;
    }

    public function reloadNginx(): void
    {
        $this->testNginx();
        $this->system->run(['systemctl', 'reload', 'nginx.service']);
        $this->system->log('nginx reloaded');
        $this->lastCheck = 0;
    }

    private function testNginx(): void
    {
        [$code, $text] = $this->system->run(['nginx', '-t'], false);
        if ($code !== 0) {
            throw new ProvisioningException("Nginx's configuration has an error, so it was left as it is: " . mb_substr(trim($text), 0, 1000));
        }
    }

    /**
     * Install a GhostParse release uploaded in the panel. The package is put together from its
     * pieces and checked against the checksum the control server recorded, then installed with
     * the update.sh inside it (never the one in the app's folder, which the app's user can
     * change). If GhostParse isn't healthy within two minutes, the code it replaced goes back.
     */
    public function update(int $runId): void
    {
        $run = $this->db->first('SELECT * FROM email_update_runs WHERE id = ? AND server_id = ?', [$runId, $this->serverId]) ?? throw new ProvisioningException("No release install #{$runId} for this server");
        if (!in_array($run['status'], ['queued', 'running'], true)) {
            throw new ProvisioningException("Release install #{$runId} is already {$run['status']}");
        }
        $release = $this->db->first('SELECT * FROM email_releases WHERE id = ?', [$run['release_id']]) ?? throw new ProvisioningException('The release is gone');
        $appDir = $this->appDir() ?? throw new ProvisioningException("GhostParse's folder wasn't found (set email.app_dir in this server's config)");
        $from = self::releaseLabel(self::release($appDir));
        $this->db->update('email_update_runs', ['status' => 'running', 'from_version' => $from, 'started_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$runId]);
        $log = [];
        $say = function (string $line) use (&$log, $runId): void {
            $log[] = $line;
            $this->system->log($line);
            $this->db->update('email_update_runs', ['output' => mb_substr(implode("\n", $log), -60000)], 'id = ?', [$runId]);
        };
        $work = $this->dir() . '/release-' . $runId;
        $this->system->run(['rm', '-rf', $work]);
        mkdir($work, 0700, true);
        try {
            $name = (string) $release['name'];
            if (!preg_match('/^ghostparse-[A-Za-z0-9._+-]+\.tar\.gz$/', $name)) {
                throw new ProvisioningException("Unexpected package name: {$name}");
            }
            $file = "{$work}/{$name}";
            $fh = fopen($file, 'wb');
            $n = 0;
            foreach ($this->db->all('SELECT n, data FROM email_release_chunks WHERE release_id = ? ORDER BY n', [$release['id']]) as $c) {
                if ((int) $c['n'] !== $n++) {
                    throw new ProvisioningException('A piece of the package is missing');
                }
                fwrite($fh, (string) $c['data']);
            }
            fclose($fh);
            if (filesize($file) !== (int) $release['size_bytes'] || !hash_equals((string) $release['sha256'], hash_file('sha256', $file))) {
                throw new ProvisioningException("The package doesn't match the checksum recorded when it was uploaded");
            }
            file_put_contents("{$file}.sha256", "{$release['sha256']}  {$name}\n");
            $say("Package checked: {$name} (sha256 {$release['sha256']})");
            $x = "{$work}/x";
            mkdir($x, 0700);
            $this->system->run(['tar', '-xzf', $file, '-C', $x, '--no-same-owner']);
            $script = glob("{$x}/*/deploy/update.sh")[0] ?? throw new ProvisioningException("The package has no deploy/update.sh: it isn't a GhostParse release");
            $before = glob($this->backupDir . '/before-*.tar.gz') ?: [];
            $say("Installing over {$from}…");
            [$code, $out] = $this->system->run(['sh', $script, $file], false, null, ['GHOSTPARSE_APP_DIR' => $appDir, 'GHOSTPARSE_BACKUPS' => $this->backupDir]);
            $say(mb_substr(trim($out), -20000));
            if ($code !== 0) {
                throw new ProvisioningException("update.sh exited with code {$code}");
            }
            if ($this->waitHealthy($this->healthWait)) {
                $to = self::releaseLabel(self::release($appDir));
                $say("GhostParse is healthy on {$to}.");
                $this->db->update('email_update_runs', ['status' => 'done', 'to_version' => $to, 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$runId]);
                $this->lastCheck = 0;
                return;
            }
            // Not healthy: put back the code this install replaced.
            $made = array_values(array_diff(glob($this->backupDir . '/before-*.tar.gz') ?: [], $before));
            $backup = $made[0] ?? null;
            if ($backup === null) {
                throw new ProvisioningException('GhostParse is not healthy after the install, and no backup of the previous code was found to roll back to');
            }
            $say("GhostParse isn't healthy after two minutes: rolling back to {$from}…");
            [$code, $out] = $this->system->run(['sh', $script, $backup], false, null, ['GHOSTPARSE_APP_DIR' => $appDir, 'GHOSTPARSE_BACKUPS' => $this->backupDir]);
            $say(mb_substr(trim($out), -10000));
            $ok = $code === 0 && $this->waitHealthy($this->healthWait);
            $say($ok ? 'Rolled back: GhostParse is healthy again.' : 'The roll back did not bring GhostParse back: look at its logs now.');
            $this->db->update('email_update_runs', ['status' => 'rolled_back', 'to_version' => self::releaseLabel(self::release($appDir)), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$runId]);
            throw new ProvisioningException($ok ? 'The release was rolled back: GhostParse was not healthy with it' : 'The release failed and the roll back did not recover GhostParse');
        } catch (\Throwable $e) {
            if ($this->db->scalar('SELECT status FROM email_update_runs WHERE id = ?', [$runId]) === 'running') {
                $say('Failed: ' . $e->getMessage());
                $this->db->update('email_update_runs', ['status' => 'failed', 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$runId]);
            }
            throw $e;
        } finally {
            $this->system->run(['rm', '-rf', $work], false);
            $this->lastCheck = 0;
        }
    }

    private function waitHealthy(int $seconds): bool
    {
        $appDir = $this->appDir();
        $port = (int) (($appDir !== null ? self::readEnv("{$appDir}/.env") : [])['HTTP_PORT'] ?? 3000);
        $until = time() + $seconds;
        do {
            sleep(min(3, max(1, $seconds)));
            try {
                [$code, $body] = ($this->http)("http://127.0.0.1:{$port}/health");
                if ($code === 200 && str_contains($body, 'true')) {
                    return true;
                }
            } catch (\Throwable) {
                // still starting
            }
        } while (time() < $until);
        return false;
    }

    // ------------------------------------------------------------------ logs

    /** @return array<string, string> source => file */
    public function logSources(): array
    {
        return array_filter([
            'ghostparse' => $this->dir() . '/ghostparse.log',
            'mail' => '/var/log/mail.log',
            'nginx-access' => '/var/log/nginx/access.log',
            'nginx-error' => '/var/log/nginx/error.log',
            'mysql-error' => '/var/log/mysql/error.log',
            'auth' => '/var/log/auth.log',
            'fail2ban' => '/var/log/fail2ban.log',
            'ufw' => '/var/log/ufw.log',
            'rspamd' => '/var/log/rspamd/rspamd.log',
            'clamav' => '/var/log/clamav/clamav.log',
            'audit' => '/var/log/audit/audit.log',
        ], static fn (string $f): bool => is_file($f));
    }

    /** GhostParse logs to the journal: copy what's new into a file the shipper reads. */
    public function captureJournal(): void
    {
        $cursorFile = $this->dir() . '/journal.cursor';
        $cursor = trim((string) @file_get_contents($cursorFile));
        $cmd = ['journalctl', '-u', 'emailparser', '-u', 'ghostparse-update', '-u', 'ghostparse-turn', '-u', 'ghostparse-sfu', '-u', 'ghostparse-voice', '-o', 'short-iso', '--no-pager', '--show-cursor', '-q'];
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
        $log = $this->dir() . '/ghostparse.log';
        if (@filesize($log) > self::JOURNAL_MAX) {
            file_put_contents($log, ''); // the shipper sees the truncation and starts again from the top
        }
        file_put_contents($log, $out . "\n", FILE_APPEND);
        @chmod($log, 0600);
    }

    // --------------------------------------------------------------- helpers

    private function dir(): string
    {
        $dir = $this->stateDir ?? '/var/lib/managehost/email-agent';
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

    /** Only the plain settings the agent needs (the port): secrets in it are never copied anywhere. @return array<string, string> */
    public static function readEnv(string $file): array
    {
        $out = [];
        foreach (explode("\n", (string) @file_get_contents($file)) as $line) {
            if (preg_match('/^(HTTP_PORT)=\s*"?(\d{2,5})"?\s*$/', trim($line), $m)) {
                $out[$m[1]] = $m[2];
            }
        }
        return $out;
    }

    /** Run a check quietly (not into any job's log). @param list<string> $cmd @return array{0: int, 1: string} */
    private static function sh(array $cmd): array
    {
        $p = @proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, null, ['PATH' => '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG' => 'C']);
        if (!is_resource($p)) {
            return [127, ''];
        }
        $out = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        return [proc_close($p), $out];
    }

    /** @return array{0: int, 1: string} */
    private static function get(string $url): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5, CURLOPT_CONNECTTIMEOUT => 3]);
        $body = curl_exec($ch);
        if ($body === false) {
            throw new \RuntimeException(curl_error($ch));
        }
        return [(int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), (string) $body];
    }
}
