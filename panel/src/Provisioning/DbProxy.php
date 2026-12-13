<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/**
 * Stable local endpoints on every server: one small HAProxy (under
 * Supervisor) with a directory of configuration files:
 *
 *   00-global.cfg        shared settings
 *   10-databases.cfg     127.0.0.1:<13300 + cluster> → that database cluster's current primary
 *                        127.0.0.1:<23300 + server>  → a database server outside any cluster, for
 *                                                      sites served from several servers
 *   20-redis-<site>.cfg  127.0.0.1:<45000 + site>    → that site's Redis primary
 *
 * Applications keep the same host and port through switchovers and
 * failovers. Database endpoints are repointed by the control plane; Redis
 * endpoints health-check every instance and send traffic only to the one
 * reporting role:master (the control plane's choice listed first), so a
 * promotion takes effect within seconds. Connections to an instance that goes
 * down are closed at once so clients reconnect.
 */
final class DbProxy
{
    public const PORT_BASE = 13300;
    public const REDIS_PORT_BASE = 45000;
    public const SERVER_PORT_BASE = 23300;

    public function __construct(private readonly System $system)
    {
    }

    public static function port(int $clusterId): int
    {
        return self::PORT_BASE + $clusterId;
    }

    /** The local endpoint for a database server that isn't in a cluster. */
    public static function serverPort(int $serverId): int
    {
        return self::SERVER_PORT_BASE + $serverId;
    }

    public static function isServerPort(int $port): bool
    {
        return $port > self::SERVER_PORT_BASE && $port < self::SERVER_PORT_BASE + 10000;
    }

    public static function redisPort(int $siteId): int
    {
        return self::REDIS_PORT_BASE + $siteId;
    }

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.dbproxy', '/etc/managehost-dbproxy'), '/');
    }

    public static function supervisorPath(): string
    {
        return rtrim((string) Config::get('paths.supervisor', '/etc/supervisor/conf.d'), '/') . '/managehost-dbproxy.conf';
    }

    public static function renderGlobal(): string
    {
        return "# Managed by ManageHost – local endpoints. Changes are overwritten.\n"
            . "global\n    log stdout format raw local0 warning\n    maxconn 8192\n    hard-stop-after 30s\n    user haproxy\n    group haproxy\n\n"
            . "defaults\n    mode tcp\n    log global\n    timeout connect 3s\n    timeout client 8h\n    timeout server 8h\n    timeout check 2s\n";
    }

    /**
     * Frontends with a cluster_id follow that cluster's primary (health-checked, so a dead primary's
     * connections are closed at once). Frontends with a server_id lead to one database server
     * outside any cluster: there's nowhere else to go, so no checks, which would only add
     * half-open connections to MySQL's per-host error count.
     * @param list<array{cluster_id?: int, server_id?: int, name: string, host: string, port: int}> $frontends
     */
    public static function render(array $frontends): string
    {
        $cfg = "# Database clusters and servers\n";
        foreach ($frontends as $f) {
            if (!empty($f['server_id'])) {
                $sid = (int) $f['server_id'];
                $name = preg_replace('/[^a-z0-9-]/', '-', strtolower((string) $f['name']));
                $cfg .= "\n# database server {$name}\nlisten mh-dbs-{$sid}\n    bind 127.0.0.1:" . self::serverPort($sid) . "\n"
                    . '    server db ' . self::hostPort((string) $f['host'], (int) $f['port']) . "\n";
                continue;
            }
            $id = (int) ($f['cluster_id'] ?? 0);
            if ($id < 1) {
                throw new ProvisioningException('Invalid database endpoint');
            }
            $name = preg_replace('/[^a-z0-9-]/', '-', strtolower((string) $f['name']));
            $cfg .= "\n# cluster {$name}\nlisten mh-db-{$id}\n    bind 127.0.0.1:" . self::port($id) . "\n"
                . "    option tcp-check\n"
                . '    server primary ' . self::hostPort((string) $f['host'], (int) $f['port']) . " check inter 2s fall 2 rise 2 on-marked-down shutdown-sessions\n";
        }
        return $cfg;
    }

    /**
     * @param array{site_id: int, password: string, servers: list<array{host: string, port: int}>} $f servers: intended primary first
     */
    public static function renderRedis(array $f): string
    {
        $id = (int) $f['site_id'];
        if ($id < 1 || !preg_match('/^[A-Za-z0-9]{32,128}$/', (string) $f['password']) || $f['servers'] === []) {
            throw new ProvisioningException('Invalid Redis endpoint');
        }
        $cfg = "# Redis for site {$id}\nlisten mh-redis-{$id}\n    bind 127.0.0.1:" . self::redisPort($id) . "\n"
            . "    balance first\n"
            . "    option tcp-check\n"
            . "    tcp-check connect\n"
            . "    tcp-check send AUTH\\ {$f['password']}\\r\\n\n"
            . "    tcp-check expect string +OK\n"
            . "    tcp-check send INFO\\ replication\\r\\n\n"
            . "    tcp-check expect string role:master\n"
            . "    tcp-check send QUIT\\r\\n\n";
        foreach (array_values($f['servers']) as $i => $s) {
            $cfg .= "    server r{$i} " . self::hostPort((string) $s['host'], (int) $s['port']) . " check inter 1s fall 2 rise 2 on-marked-down shutdown-sessions\n";
        }
        return $cfg;
    }

    /** Database endpoints for this server (all clusters it needs). @param list<array{cluster_id: int, name: string, host: string, port: int}> $frontends */
    public function apply(array $frontends): void
    {
        $this->writePart('10-databases.cfg', $frontends === [] ? null : self::render($frontends));
        $this->system->log($frontends === [] ? 'database endpoints: none needed here' : 'database endpoints: ' . implode(', ', array_map(static fn ($f) => '127.0.0.1:' . (!empty($f['server_id']) ? self::serverPort((int) $f['server_id']) : self::port((int) $f['cluster_id'])) . ' → ' . $f['host'] . ':' . $f['port'], $frontends)));
    }

    /** Redis endpoint for one site on this server (null removes it). @param ?array{site_id: int, password: string, servers: list<array{host: string, port: int}>} $frontend */
    public function applyRedis(int $siteId, ?array $frontend): void
    {
        $this->writePart("20-redis-{$siteId}.cfg", $frontend === null ? null : self::renderRedis($frontend));
    }

    private function writePart(string $file, ?string $content): void
    {
        $dir = self::dir();
        $path = "{$dir}/{$file}";
        $old = is_file($path) ? (string) file_get_contents($path) : null;
        if ($old === $content) {
            return;
        }
        $this->system->ensureDir($dir, 0750, 'root', 'haproxy');
        if (is_file("{$dir}/haproxy.cfg")) {
            $this->system->removeFile("{$dir}/haproxy.cfg"); // single-file layout from 0.6
        }
        if (!is_file("{$dir}/00-global.cfg") || file_get_contents("{$dir}/00-global.cfg") !== self::renderGlobal()) {
            $this->system->writeFile("{$dir}/00-global.cfg", self::renderGlobal(), 0640, 'root', 'haproxy');
        }
        if ($content === null) {
            $this->system->removeFile($path);
        } else {
            // Redis parts hold a password: readable by root and haproxy only.
            $this->system->writeFile($path, $content, 0640, 'root', 'haproxy');
        }
        $remaining = array_diff(array_map('basename', glob("{$dir}/*.cfg") ?: []), ['00-global.cfg']);
        [$code, $out] = $remaining === [] ? [0, ''] : $this->system->run(['haproxy', '-c', '-f', $dir], false);
        if ($code !== 0) {
            if ($old === null) {
                $this->system->removeFile($path);
            } else {
                $this->system->writeFile($path, $old, 0640, 'root', 'haproxy');
            }
            throw new ProvisioningException('Endpoint configuration rejected: ' . trim($out));
        }
        $this->reload();
    }

    private function reload(): void
    {
        $dir = self::dir();
        $program = self::supervisorPath();
        $parts = array_diff(array_map('basename', glob("{$dir}/*.cfg") ?: []), ['00-global.cfg']);
        if ($parts === []) {
            if (is_file($program)) {
                $this->system->removeFile($program);
                $this->system->run(['supervisorctl', 'reread'], false);
                $this->system->run(['supervisorctl', 'update'], false);
            }
            return;
        }
        $programConf = "; Managed by ManageHost\n[program:managehost-dbproxy]\ncommand=/usr/sbin/haproxy -W -db -f {$dir}\n"
            . "autostart=true\nautorestart=true\nstartsecs=1\nstopsignal=USR1\nstopwaitsecs=10\npriority=50\n"
            . "stdout_logfile=/var/log/managehost/dbproxy.log\nredirect_stderr=true\nstdout_logfile_maxbytes=5MB\nstdout_logfile_backups=2\n";
        if (!is_file($program) || file_get_contents($program) !== $programConf) {
            $this->system->ensureDir('/var/log/managehost', 0750, null, null);
            $this->system->writeFile($program, $programConf, 0644, 'root', 'root');
            $this->system->run(['supervisorctl', 'reread'], false);
            $this->system->run(['supervisorctl', 'update'], false);
            return;
        }
        // Master-worker reload: new connections follow the new configuration straight away.
        [$rc] = $this->system->run(['supervisorctl', 'signal', 'USR2', 'managehost-dbproxy'], false);
        if ($rc !== 0) {
            $this->system->run(['supervisorctl', 'restart', 'managehost-dbproxy'], false);
        }
    }

    private static function hostPort(string $host, int $port): string
    {
        if (filter_var($host, FILTER_VALIDATE_IP) === false || $port < 1 || $port > 65535) {
            throw new ProvisioningException('Invalid endpoint address');
        }
        return (str_contains($host, ':') ? "[{$host}]" : $host) . ":{$port}";
    }
}
