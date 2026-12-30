<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;

/**
 * Long-running application services for a site on this server:
 *
 *  - queue workers, kept running by Supervisor (restarted if they crash,
 *    restarted gracefully after every release or environment change);
 *  - a private Redis instance (also under Supervisor, running as the site
 *    user, password-protected, memory-capped);
 *  - the scheduler: a cron entry running the app's scheduler every minute.
 *
 * The control plane decides what runs where (see Applications::plan): workers
 * run on every server, the scheduler and Redis on one server only, so
 * scheduled tasks never run twice and every server shares one queue.
 */
final class AppServices
{
    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    /**
     * @param array{scheduler?: bool, redis?: ?array{port: int, bind: list<string>, password: string, maxmemory_mb: int, allow_from?: list<string>}} $plan
     */
    public function sync(int $siteId, array $plan = []): void
    {
        $site = (new NodeProvisioner($this->db, $this->system))->load($siteId);
        $user = (string) $site['system_user'];
        $workers = $this->db->all('SELECT * FROM site_workers WHERE site_id = ? ORDER BY id', [$siteId]);
        if (NodeProvisioner::closed($site)) {
            $workers = []; // a suspended site runs no code
            $plan['scheduler'] = false;
        }
        $redis = $plan['redis'] ?? null;
        $proxy = $plan['redis_proxy'] ?? null;
        $password = null;
        if ($redis !== null) {
            $password = Sealer::fromNode((string) $redis['password']);
            $redis['password'] = $password;
        }

        $restart = $this->writeRedis($site, $redis);
        $this->writeSupervisor($site, $workers, $redis !== null);
        if ($redis !== null) {
            $this->applyRole($site, $redis, $restart);
        }
        $this->writeCron($site, !empty($plan['scheduler']) ? (string) $site['scheduler_command'] : '');
        $this->firewallRedis($user, $redis);
        if ($proxy !== null && $password !== null) {
            (new DbProxy($this->system))->applyRedis($siteId, ['site_id' => $siteId, 'password' => $password, 'servers' => $proxy['servers']]);
        } else {
            (new DbProxy($this->system))->applyRedis($siteId, null);
        }
        $this->system->log(sprintf(
            'app services: %d worker program(s), scheduler %s, redis %s',
            count($workers),
            !empty($plan['scheduler']) && $site['scheduler_command'] ? 'on' : 'off',
            $redis ? (($redis['role'] ?? 'primary') === 'replica' ? 'replica of ' . $redis['replica_of']['host'] . ':' . $redis['replica_of']['port'] : 'primary') . ' :' . $redis['port'] : 'off',
        ));
    }

    /** A frozen site: its workers, Redis program and scheduler stop (their files stay; site.app_sync brings them back). */
    public function stopAll(int $siteId): void
    {
        $site = (new NodeProvisioner($this->db, $this->system))->load($siteId);
        $this->writeSupervisor($site, [], false);
        $this->writeCron($site, '');
    }

    /** Gracefully restart the site's queue workers (new release or new environment). */
    public function restartWorkers(int $siteId): void
    {
        $site = $this->db->first('SELECT system_user FROM sites WHERE id = ?', [$siteId]);
        if ($site === null || !\ManageHost\Core\Validator::systemUser((string) $site['system_user'])) {
            return;
        }
        $user = (string) $site['system_user'];
        $prefix = Paths::programPrefix($user);
        if (!is_file(Paths::supervisorConf($user)) || !str_contains((string) file_get_contents(Paths::supervisorConf($user)), "[group:{$prefix}-workers]")) {
            return;
        }
        $this->system->run(['supervisorctl', 'restart', "{$prefix}-workers:*"], false);
    }

    /** @param array<string, mixed> $site */
    public function remove(array $site): void
    {
        $user = (string) $site['system_user'];
        $this->writeCron($site, '');
        $this->firewallRedis($user, null);
        if (is_file(Paths::supervisorConf($user))) {
            $this->system->removeFile(Paths::supervisorConf($user));
            $this->supervisorUpdate();
        }
        if (is_file(Paths::redisConf($user))) {
            $this->system->removeFile(Paths::redisConf($user));
        }
        SiteLimits::removeSlice($this->system, $user);
    }

    /**
     * @param array<string, mixed> $site
     * @param list<array<string, mixed>> $workers
     */
    private function writeSupervisor(array $site, array $workers, bool $redis): void
    {
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        $path = Paths::supervisorConf($user);
        if ($workers === [] && !$redis) {
            if (is_file($path)) {
                $this->system->removeFile($path);
                $this->supervisorUpdate();
            }
            return;
        }
        $phpDir = Paths::phpBinDir((string) $site['php_version']);
        $this->system->ensureDir($phpDir, 0755, 'root', 'root');
        if (!is_link("{$phpDir}/php")) {
            @symlink("/usr/bin/php{$site['php_version']}", "{$phpDir}/php");
        }
        $directory = is_link("{$home}/current") ? "{$home}/current" : "{$home}/public";
        $env = sprintf('HOME="%s/tmp",PATH="%s:/usr/local/bin:/usr/bin:/bin",LANG="C.UTF-8"', $home, $phpDir);
        foreach (AppPresets::phpEnv($site, $home) + \ManageHost\Apm\Tracing::env($site) as $k => $v) {
            $env .= sprintf(',%s="%s"', $k, $v);
        }

        // With systemd, each process starts in the site's own slice (SiteLimits), dropping to the site's user there.
        $limits = SiteLimits::for($this->db, $site);
        SiteLimits::writeSlice($this->system, $site, $limits);
        $runAs = SiteLimits::runAs($user);
        $as = $runAs === null ? "user={$user}\n" : '';
        $prefix = $runAs === null ? '' : "{$runAs} ";
        $conf = "; Managed by ManageHost for {$site['domain']} – changes are overwritten.\n";
        if ($redis) {
            $conf .= "\n[program:" . Paths::programPrefix($user) . "-redis]\n"
                . "command={$prefix}/usr/bin/redis-server " . Paths::redisConf($user) . "\n"
                . "{$as}directory={$home}/tmp\npriority=100\nautostart=true\nautorestart=true\nstartsecs=2\nstopwaitsecs=30\n"
                . "stdout_logfile={$home}/logs/redis.log\nredirect_stderr=true\nstdout_logfile_maxbytes=5MB\nstdout_logfile_backups=2\n";
        }
        $programs = [];
        foreach ($workers as $w) {
            $name = (string) $w['name'];
            if (!preg_match('/^[a-z0-9][a-z0-9-]{0,39}$/', $name)) {
                throw new ProvisioningException("Invalid worker name {$name}");
            }
            $program = Paths::programPrefix($user) . "-w-{$name}";
            $programs[] = $program;
            $conf .= "\n[program:{$program}]\n"
                . "command={$prefix}" . '/bin/bash -c "exec ' . self::supervisorQuote(self::validCommand((string) $w['command'])) . "\"\n"
                . "process_name=%(program_name)s_%(process_num)02d\n"
                . 'numprocs=' . max(1, min(16, (int) $w['processes'])) . "\n"
                . "directory={$directory}\n{$as}environment={$env}\n"
                . "priority=200\nautostart=true\nautorestart=true\nstartsecs=1\nstartretries=10\nstopwaitsecs=60\nstopasgroup=true\nkillasgroup=true\n"
                . "stdout_logfile={$home}/logs/worker-{$name}.log\nredirect_stderr=true\nstdout_logfile_maxbytes=10MB\nstdout_logfile_backups=3\n";
        }
        if ($programs) {
            $conf .= "\n[group:" . Paths::programPrefix($user) . "-workers]\nprograms=" . implode(',', $programs) . "\n";
        }
        // Only supervisord (root) reads it: other sites can't see its variables (its tracing token).
        $this->system->writeFile($path, $conf, 0600, 'root', 'root');
        $this->supervisorUpdate();
    }

    /**
     * Write the instance's configuration. Returns true when the running
     * instance must restart to pick it up (anything but its replication role,
     * which is changed live without losing data).
     * @param ?array<string, mixed> $redis
     */
    private function writeRedis(array $site, ?array $redis): bool
    {
        $user = (string) $site['system_user'];
        $path = Paths::redisConf($user);
        if ($redis === null) {
            if (is_file($path)) {
                $this->system->removeFile($path);
            }
            return false;
        }
        $home = Paths::siteHome($user);
        $port = (int) $redis['port'];
        $binds = array_values(array_filter($redis['bind'], static fn ($ip) => filter_var($ip, FILTER_VALIDATE_IP) !== false));
        if ($port < 1024 || $port > 65535 || $binds === [] || !preg_match('/^[A-Za-z0-9]{32,128}$/', $redis['password'])) {
            throw new ProvisioningException('Invalid Redis settings');
        }
        $replica = ($redis['role'] ?? 'primary') === 'replica';
        if ($replica && (filter_var($redis['replica_of']['host'] ?? '', FILTER_VALIDATE_IP) === false || (int) ($redis['replica_of']['port'] ?? 0) < 1024)) {
            throw new ProvisioningException('Invalid Redis primary address');
        }
        $this->system->ensureDir("{$home}/tmp/redis", 0700, $user, $user);
        $token = self::adminCommand($redis['password']);
        $conf = "# Managed by ManageHost for {$site['domain']}\n"
            . 'bind ' . implode(' ', $binds) . "\nport {$port}\nprotected-mode yes\n"
            . "requirepass {$redis['password']}\n"
            . "masterauth {$redis['password']}\n"
            . 'maxmemory ' . max(16, min(65536, (int) $redis['maxmemory_mb'])) . "mb\n"
            . "maxmemory-policy noeviction\n"
            . "dir {$home}/tmp/redis\ndbfilename dump" . Paths::instanceSuffix() . ".rdb\nsave 300 10\nappendonly no\n"
            . "daemonize no\nlogfile \"\"\ntimeout 0\ntcp-keepalive 60\n"
            . "replica-read-only yes\nreplica-serve-stale-data yes\nrepl-diskless-sync yes\n"
            // Nothing outside the app needs these, and they are the classic ways to turn Redis into a file writer.
            // REPLICAOF is renamed to a secret only the platform uses, for live promotion and demotion.
            . "rename-command CONFIG \"\"\nrename-command DEBUG \"\"\nrename-command MODULE \"\"\n"
            . "rename-command SLAVEOF \"\"\nrename-command REPLICAOF {$token}\n";
        $roleLine = $replica ? "replicaof {$redis['replica_of']['host']} " . (int) $redis['replica_of']['port'] . "\n" : '';
        $old = is_file($path) ? (string) file_get_contents($path) : null;
        $this->system->ensureDir(dirname($path), 0755, 'root', 'root');
        $this->system->writeFile($path, $conf . $roleLine, 0640, 'root', $user);
        $strip = static fn (string $c): string => (string) preg_replace('/^replicaof .*\n/m', '', $c);
        return $old !== null && $strip($old) !== $conf;
    }

    /** The secret name REPLICAOF is renamed to (derived from the password, never stored). */
    public static function adminCommand(string $password): string
    {
        return 'MHREPL' . substr(hash_hmac('sha256', 'managehost-redis-replicaof', $password), 0, 32);
    }

    /**
     * Bring the running instance to its role without a restart (REPLICAOF is
     * live and keeps data); restart only when other settings changed.
     * @param array<string, mixed> $redis
     */
    private function applyRole(array $site, array $redis, bool $restart): void
    {
        $program = Paths::programPrefix((string) $site['system_user']) . '-redis';
        [, $status] = $this->system->run(['supervisorctl', 'status', $program], false);
        if (!str_contains($status, 'RUNNING')) {
            return; // starting now, from the file
        }
        if ($restart) {
            $this->system->run(['supervisorctl', 'restart', $program], false);
            return;
        }
        $replica = ($redis['role'] ?? 'primary') === 'replica';
        $args = $replica ? [(string) $redis['replica_of']['host'], (string) (int) $redis['replica_of']['port']] : ['NO', 'ONE'];
        [$code, $out] = $this->system->run(
            ['redis-cli', '-h', '127.0.0.1', '-p', (string) (int) $redis['port'], '--no-auth-warning', self::adminCommand((string) $redis['password']), ...$args],
            false,
            null,
            ['REDISCLI_AUTH' => (string) $redis['password']], // never on the command line
        );
        if ($code !== 0 || !str_contains($out, 'OK')) {
            $this->system->log('could not change the Redis role live (' . trim($out) . '); restarting it');
            $this->system->run(['supervisorctl', 'restart', $program], false);
        }
    }

    /** @param array<string, mixed> $site */
    private function writeCron(array $site, string $command): void
    {
        $user = (string) $site['system_user'];
        $path = Paths::cronFile($user);
        if (trim($command) === '') {
            if (is_file($path)) {
                $this->system->removeFile($path);
            }
            return;
        }
        $home = Paths::siteHome($user);
        // Git sites run in the live release, even when the scheduler was set before the first deploy.
        $dir = is_link("{$home}/current") || !empty($site['deploy_repo']) ? "{$home}/current" : "{$home}/public";
        $phpDir = Paths::phpBinDir((string) $site['php_version']);
        $script = 'cd ' . escapeshellarg($dir) . ' && exec ' . self::validCommand($command);
        // cron treats % as a newline: escape it.
        $presetEnv = '';
        foreach (AppPresets::phpEnv($site, $home) + \ManageHost\Apm\Tracing::env($site) as $k => $v) {
            $presetEnv .= " {$k}={$v}";
        }
        $runAs = SiteLimits::runAs($user);
        if ($runAs === null) {
            $line = "* * * * * {$user} PATH={$phpDir}:/usr/local/bin:/usr/bin:/bin HOME={$home}/tmp{$presetEnv} /bin/bash -c "
                . str_replace('%', '\%', escapeshellarg($script)) . " >> {$home}/logs/scheduler.log 2>&1; echo \"$(date +\\%s) $?\" > {$home}/logs/scheduler.state\n";
        } else {
            // Started by root into the site's slice as the site's user. Its log and state are written by that
            // user's own shell, never by root (the site could point them anywhere with a symlink).
            SiteLimits::writeSlice($this->system, $site, SiteLimits::for($this->db, $site));
            $inner = '(' . $script . ') >> ' . escapeshellarg("{$home}/logs/scheduler.log") . ' 2>&1; echo "$(date +%s) $?" > ' . escapeshellarg("{$home}/logs/scheduler.state");
            $line = "* * * * * root PATH={$phpDir}:/usr/local/bin:/usr/bin:/bin HOME={$home}/tmp{$presetEnv} {$runAs} /bin/bash -c "
                . str_replace('%', '\%', escapeshellarg($inner)) . "\n";
        }
        $this->system->writeFile($path, "# Managed by ManageHost for {$site['domain']}\nSHELL=/bin/sh\n{$line}" . self::cloudCronLine($site, $home, $phpDir), 0600, 'root', 'root');
    }

    /**
     * Desk cloud: the platform's own minute (billing, backups, alerts) as desk-cloud's account, beside the site's
     * line (every organisation's Desk work, as the site). @param array<string, mixed> $site
     */
    public static function cloudCronLine(array $site, string $home, string $phpDir): string
    {
        $user = AppPresets::cloudUser($site);
        if ($user === null) {
            return '';
        }
        $dir = "{$home}/" . AppPresets::CLOUD_DIR;
        $env = '';
        foreach (AppPresets::cloudEnv($site, $home) as $k => $v) {
            $env .= " {$k}={$v}";
        }
        $script = 'cd ' . escapeshellarg($dir) . ' && exec php code/bin/desk-cloud ' . AppPresets::CLOUD_PLATFORM_SCHEDULER;
        return "* * * * * {$user} PATH={$phpDir}:/usr/local/bin:/usr/bin:/bin HOME={$dir}/.home TMPDIR={$dir}/.home/tmp{$env} /bin/bash -c "
            . str_replace('%', '\%', escapeshellarg($script)) . " >> {$home}/logs/desk-cloud.log 2>&1\n";
    }

    /** Rewrite a site's cron line where the scheduler runs (after an update changes its format). */
    public function refreshCron(int $siteId): bool
    {
        $site = (new NodeProvisioner($this->db, $this->system))->load($siteId);
        if (!is_file(Paths::cronFile((string) $site['system_user'])) || trim((string) $site['scheduler_command']) === '') {
            return false;
        }
        $this->writeCron($site, (string) $site['scheduler_command']);
        return true;
    }

    /** @param ?array{port: int, allow_from?: list<string>} $redis */
    private function firewallRedis(string $user, ?array $redis): void
    {
        if (!is_executable('/usr/sbin/ufw')) {
            return;
        }
        $comment = "managehost redis {$user}";
        [, $rules] = $this->system->run(['/usr/sbin/ufw', 'status', 'numbered'], false);
        // Remove our old rules (highest number first so numbering stays valid).
        preg_match_all('/^\[\s*(\d+)\].*# ' . preg_quote($comment, '/') . '$/m', $rules, $m);
        foreach (array_reverse($m[1]) as $num) {
            $this->system->run(['/usr/sbin/ufw', '--force', 'delete', $num], false);
        }
        foreach ($redis['allow_from'] ?? [] as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                $this->system->run(['/usr/sbin/ufw', 'allow', 'proto', 'tcp', 'from', $ip, 'to', 'any', 'port', (string) (int) $redis['port'], 'comment', $comment], false);
            }
        }
    }

    private function supervisorUpdate(): void
    {
        $this->system->run(['supervisorctl', 'reread'], false);
        $this->system->run(['supervisorctl', 'update'], false);
    }

    public static function validCommand(string $command): string
    {
        $command = trim($command);
        if ($command === '' || strlen($command) > 500 || preg_match('/[\x00-\x1f\x7f]/', $command)) {
            throw new ProvisioningException('Commands must be a single line of up to 500 characters');
        }
        return $command;
    }

    /** Quote for a double-quoted supervisor command (also escapes supervisor's %-expansion). */
    private static function supervisorQuote(string $command): string
    {
        return str_replace(['\\', '"', '%'], ['\\\\', '\\"', '%%'], $command);
    }
}
