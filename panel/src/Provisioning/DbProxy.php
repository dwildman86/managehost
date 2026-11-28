<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/**
 * The stable database endpoint on every server: a small HAProxy (under
 * Supervisor) listening on 127.0.0.1, one port per database cluster, always
 * forwarding to that cluster's current primary. Applications keep the same
 * DB_HOST/DB_PORT through switchovers and failovers; connections to a primary
 * that goes down are closed at once so the application reconnects to the new one.
 */
final class DbProxy
{
    public const PORT_BASE = 13300;

    public function __construct(private readonly System $system)
    {
    }

    public static function port(int $clusterId): int
    {
        return self::PORT_BASE + $clusterId;
    }

    public static function configPath(): string
    {
        return (string) Config::get('paths.dbproxy', '/etc/managehost-dbproxy/haproxy.cfg');
    }

    public static function supervisorPath(): string
    {
        return rtrim((string) Config::get('paths.supervisor', '/etc/supervisor/conf.d'), '/') . '/managehost-dbproxy.conf';
    }

    /**
     * @param list<array{cluster_id: int, name: string, host: string, port: int}> $frontends
     */
    public static function render(array $frontends): string
    {
        $cfg = "# Managed by ManageHost – database endpoints. Changes are overwritten.\n"
            . "global\n    log stdout format raw local0 warning\n    maxconn 8192\n    hard-stop-after 30s\n    user haproxy\n    group haproxy\n\n"
            . "defaults\n    mode tcp\n    log global\n    timeout connect 3s\n    timeout client 8h\n    timeout server 8h\n    timeout check 2s\n";
        foreach ($frontends as $f) {
            $id = (int) $f['cluster_id'];
            if (filter_var($f['host'], FILTER_VALIDATE_IP) === false || (int) $f['port'] < 1 || (int) $f['port'] > 65535 || $id < 1) {
                throw new ProvisioningException('Invalid database endpoint');
            }
            $name = preg_replace('/[^a-z0-9-]/', '-', strtolower((string) $f['name']));
            $host = str_contains($f['host'], ':') ? '[' . $f['host'] . ']' : $f['host'];
            $cfg .= "\n# cluster {$name}\nlisten mh-db-{$id}\n    bind 127.0.0.1:" . self::port($id) . "\n"
                . "    option tcp-check\n"
                . "    server primary {$host}:" . (int) $f['port'] . " check inter 2s fall 2 rise 2 on-marked-down shutdown-sessions\n";
        }
        return $cfg;
    }

    /** @param list<array{cluster_id: int, name: string, host: string, port: int}> $frontends */
    public function apply(array $frontends): void
    {
        $conf = self::configPath();
        $program = self::supervisorPath();
        if ($frontends === []) {
            if (is_file($program)) {
                $this->system->removeFile($program);
                $this->system->run(['supervisorctl', 'reread'], false);
                $this->system->run(['supervisorctl', 'update'], false);
            }
            if (is_file($conf)) {
                $this->system->removeFile($conf);
            }
            $this->system->log('database endpoints: none needed here');
            return;
        }
        $new = self::render($frontends);
        $this->system->ensureDir(dirname($conf), 0755, 'root', 'root');
        $tmp = $conf . '.new';
        $this->system->writeFile($tmp, $new, 0644, 'root', 'root');
        [$code, $out] = $this->system->run(['haproxy', '-c', '-q', '-f', $tmp], false);
        if ($code !== 0) {
            $this->system->removeFile($tmp);
            throw new ProvisioningException('Database proxy configuration rejected: ' . trim($out));
        }
        $changed = !is_file($conf) || file_get_contents($conf) !== $new;
        rename($tmp, $conf);
        $programConf = "; Managed by ManageHost\n[program:managehost-dbproxy]\ncommand=/usr/sbin/haproxy -W -db -f {$conf}\n"
            . "autostart=true\nautorestart=true\nstartsecs=1\nstopsignal=USR1\nstopwaitsecs=10\npriority=50\n"
            . "stdout_logfile=/var/log/managehost/dbproxy.log\nredirect_stderr=true\nstdout_logfile_maxbytes=5MB\nstdout_logfile_backups=2\n";
        if (!is_file($program) || file_get_contents($program) !== $programConf) {
            $this->system->ensureDir('/var/log/managehost', 0750, null, null);
            $this->system->writeFile($program, $programConf, 0644, 'root', 'root');
            $this->system->run(['supervisorctl', 'reread'], false);
            $this->system->run(['supervisorctl', 'update'], false);
        } elseif ($changed) {
            // Master-worker reload: new connections go to the new primary straight away.
            [$rc] = $this->system->run(['supervisorctl', 'signal', 'USR2', 'managehost-dbproxy'], false);
            if ($rc !== 0) {
                $this->system->run(['supervisorctl', 'restart', 'managehost-dbproxy'], false);
            }
        }
        $this->system->log('database endpoints: ' . implode(', ', array_map(static fn ($f) => '127.0.0.1:' . self::port((int) $f['cluster_id']) . ' → ' . $f['host'] . ':' . $f['port'], $frontends)));
    }
}
