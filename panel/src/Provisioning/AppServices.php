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
        if ($site['status'] === 'suspended') {
            $workers = []; // a suspended site runs no code
            $plan['scheduler'] = false;
        }
        $redis = $plan['redis'] ?? null;
        if ($redis !== null) {
            $redis['password'] = Sealer::fromNode((string) $redis['password']);
        }

        $this->writeRedis($site, $redis);
        $this->writeSupervisor($site, $workers, $redis !== null);
        $this->writeCron($site, !empty($plan['scheduler']) ? (string) $site['scheduler_command'] : '');
        $this->firewallRedis($user, $redis);
        $this->system->log(sprintf('app services: %d worker program(s), scheduler %s, redis %s', count($workers), !empty($plan['scheduler']) && $site['scheduler_command'] ? 'on' : 'off', $redis ? 'on :' . $redis['port'] : 'off'));
    }

    /** Gracefully restart the site's queue workers (new release or new environment). */
    public function restartWorkers(int $siteId): void
    {
        $site = $this->db->first('SELECT system_user FROM sites WHERE id = ?', [$siteId]);
        if ($site === null || !\ManageHost\Core\Validator::systemUser((string) $site['system_user'])) {
            return;
        }
        $user = (string) $site['system_user'];
        if (!is_file(Paths::supervisorConf($user)) || !str_contains((string) file_get_contents(Paths::supervisorConf($user)), "[group:{$user}-workers]")) {
            return;
        }
        $this->system->run(['supervisorctl', 'restart', "{$user}-workers:*"], false);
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

        $conf = "; Managed by ManageHost for {$site['domain']} – changes are overwritten.\n";
        if ($redis) {
            $conf .= "\n[program:{$user}-redis]\n"
                . 'command=/usr/bin/redis-server ' . Paths::redisConf($user) . "\n"
                . "user={$user}\ndirectory={$home}/tmp\npriority=100\nautostart=true\nautorestart=true\nstartsecs=2\nstopwaitsecs=30\n"
                . "stdout_logfile={$home}/logs/redis.log\nredirect_stderr=true\nstdout_logfile_maxbytes=5MB\nstdout_logfile_backups=2\n";
        }
        $programs = [];
        foreach ($workers as $w) {
            $name = (string) $w['name'];
            if (!preg_match('/^[a-z0-9][a-z0-9-]{0,39}$/', $name)) {
                throw new ProvisioningException("Invalid worker name {$name}");
            }
            $program = "{$user}-w-{$name}";
            $programs[] = $program;
            $conf .= "\n[program:{$program}]\n"
                . 'command=/bin/bash -c "exec ' . self::supervisorQuote(self::validCommand((string) $w['command'])) . "\"\n"
                . "process_name=%(program_name)s_%(process_num)02d\n"
                . 'numprocs=' . max(1, min(16, (int) $w['processes'])) . "\n"
                . "directory={$directory}\nuser={$user}\nenvironment={$env}\n"
                . "priority=200\nautostart=true\nautorestart=true\nstartsecs=1\nstartretries=10\nstopwaitsecs=60\nstopasgroup=true\nkillasgroup=true\n"
                . "stdout_logfile={$home}/logs/worker-{$name}.log\nredirect_stderr=true\nstdout_logfile_maxbytes=10MB\nstdout_logfile_backups=3\n";
        }
        if ($programs) {
            $conf .= "\n[group:{$user}-workers]\nprograms=" . implode(',', $programs) . "\n";
        }
        $this->system->writeFile($path, $conf, 0644, 'root', 'root');
        $this->supervisorUpdate();
    }

    /** @param ?array{port: int, bind: list<string>, password: string, maxmemory_mb: int} $redis */
    private function writeRedis(array $site, ?array $redis): void
    {
        $user = (string) $site['system_user'];
        $path = Paths::redisConf($user);
        if ($redis === null) {
            if (is_file($path)) {
                $this->system->removeFile($path);
            }
            return;
        }
        $home = Paths::siteHome($user);
        $port = (int) $redis['port'];
        $binds = array_values(array_filter($redis['bind'], static fn ($ip) => filter_var($ip, FILTER_VALIDATE_IP) !== false));
        if ($port < 1024 || $port > 65535 || $binds === [] || !preg_match('/^[A-Za-z0-9]{32,128}$/', $redis['password'])) {
            throw new ProvisioningException('Invalid Redis settings');
        }
        $this->system->ensureDir("{$home}/tmp/redis", 0700, $user, $user);
        $conf = "# Managed by ManageHost for {$site['domain']}\n"
            . 'bind ' . implode(' ', $binds) . "\nport {$port}\nprotected-mode yes\n"
            . "requirepass {$redis['password']}\n"
            . 'maxmemory ' . max(16, min(65536, (int) $redis['maxmemory_mb'])) . "mb\n"
            . "maxmemory-policy noeviction\n"
            . "dir {$home}/tmp/redis\ndbfilename dump.rdb\nsave 300 10\nappendonly no\n"
            . "daemonize no\nlogfile \"\"\ntimeout 0\ntcp-keepalive 60\n"
            // Nothing outside the app needs these, and they are the classic ways to turn Redis into a file writer.
            . "rename-command CONFIG \"\"\nrename-command DEBUG \"\"\nrename-command MODULE \"\"\nrename-command SLAVEOF \"\"\nrename-command REPLICAOF \"\"\n";
        $this->system->ensureDir(dirname($path), 0755, 'root', 'root');
        $this->system->writeFile($path, $conf, 0640, 'root', $user);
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
        $dir = is_link("{$home}/current") ? "{$home}/current" : "{$home}/public";
        $phpDir = Paths::phpBinDir((string) $site['php_version']);
        $script = 'cd ' . escapeshellarg($dir) . ' && exec ' . self::validCommand($command);
        // cron treats % as a newline: escape it.
        $line = "* * * * * {$user} PATH={$phpDir}:/usr/local/bin:/usr/bin:/bin HOME={$home}/tmp /bin/bash -c "
            . str_replace('%', '\%', escapeshellarg($script)) . " >> {$home}/logs/scheduler.log 2>&1\n";
        $this->system->writeFile($path, "# Managed by ManageHost for {$site['domain']}\nSHELL=/bin/sh\n{$line}", 0644, 'root', 'root');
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
