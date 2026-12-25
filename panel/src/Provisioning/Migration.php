<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Services\Placements;

/**
 * Moving the whole platform (control server and the sites on it) to a new
 * server. installer/migrate.sh drives the move; these are the parts that need
 * the panel's database and Cloudflare: what will move, whether each site
 * answers the same on both servers, taking over the new addresses, and
 * pointing DNS at the new server.
 */
final class Migration
{
    public function __construct(private readonly Database $db)
    {
    }

    /**
     * What will move, and anything that stops this server being moved by itself.
     * @return array<string, mixed>
     */
    public function report(): array
    {
        $local = Placements::localServerId();
        $sites = $this->db->all(
            "SELECT s.id, s.domain, s.system_user, s.php_version, s.status, s.include_www
               FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ?
              WHERE s.status <> 'deleting' ORDER BY s.id",
            [$local],
        );
        $others = $this->db->all(
            "SELECT id, name, role, status FROM servers WHERE id <> ? AND status IN ('pending','active','offline')",
            [$local],
        );
        $elsewhere = (int) $this->db->scalar(
            'SELECT COUNT(DISTINCT site_id) FROM site_placements WHERE server_id <> ?',
            [$local],
        );
        $blockers = [];
        if ($others !== []) {
            $blockers[] = sprintf(
                'other servers are attached (%s): move or retire them first, or their sites and database access would break',
                implode(', ', array_map(static fn ($s) => "{$s['name']} ({$s['status']})", $others)),
            );
        }
        if ($elsewhere > 0) {
            $blockers[] = "{$elsewhere} site(s) are also placed on other servers";
        }
        $phpUsed = array_values(array_unique(array_map(static fn ($s) => (string) $s['php_version'], $sites)));
        sort($phpUsed);
        return [
            'panel_domain' => (string) Config::get('app.panel_domain', ''),
            'ipv4' => (string) Config::get('server.ipv4', ''),
            'ipv6' => (string) Config::get('server.ipv6', ''),
            'ssh_host' => (string) Config::get('server.ssh_host', ''),
            'server_id' => $local,
            'shared_storage_path' => (string) $this->db->scalar('SELECT shared_storage_path FROM servers WHERE id = ?', [$local]),
            'php_versions' => array_values(array_map('strval', (array) Config::get('php.versions', []))),
            'php_in_use' => $phpUsed,
            'sites_root' => Paths::sitesRoot(),
            'backups_enabled' => (bool) Config::get('backups.enabled', false),
            'sites' => array_map(static fn ($s) => [
                'id' => (int) $s['id'], 'domain' => (string) $s['domain'], 'user' => (string) $s['system_user'],
                'php' => (string) $s['php_version'], 'status' => (string) $s['status'],
            ], $sites),
            'blockers' => $blockers,
        ];
    }

    /**
     * Ask each site's PHP-FPM pool for its home page directly over FastCGI,
     * the way nginx would. (Requests over HTTPS need Cloudflare's client
     * certificate, so they can't be made from here.) Run on both servers and
     * compare: the same status on each means the site came across working.
     * @return list<array{domain: string, status: int|null, bytes: int, error: string|null}>
     */
    public function probe(float $timeout = 20.0): array
    {
        $results = [];
        $panel = (string) Config::get('app.panel_domain', '');
        if ($panel !== '' && is_file(MH_ROOT . '/public/index.php')) {
            $results[] = $this->probeOne($panel, '/run/php/managehost-panel.sock', MH_ROOT . '/public', 'index.php', $timeout);
        }
        foreach ($this->db->all(
            "SELECT s.* FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ?
              WHERE s.status = 'active' ORDER BY s.id",
            [Placements::localServerId()],
        ) as $site) {
            $root = NodeProvisioner::documentRoot($site);
            $real = realpath($root) ?: $root;
            $script = is_file("{$real}/index.php") ? 'index.php' : (is_file("{$real}/index.html") ? null : 'index.php');
            if ($script === null) {
                $results[] = ['domain' => (string) $site['domain'], 'status' => null, 'bytes' => 0, 'error' => 'static site (no index.php)'];
                continue;
            }
            $results[] = $this->probeOne((string) $site['domain'], Paths::fpmSocket((string) $site['system_user']), $real, $script, $timeout);
        }
        return $results;
    }

    /** @return array{domain: string, status: int|null, bytes: int, error: string|null} */
    private function probeOne(string $domain, string $socket, string $root, string $script, float $timeout): array
    {
        try {
            $out = self::fastcgi($socket, [
                'GATEWAY_INTERFACE' => 'CGI/1.1',
                'SERVER_SOFTWARE' => 'nginx',
                'REQUEST_METHOD' => 'GET',
                'REQUEST_URI' => '/',
                'QUERY_STRING' => '',
                'DOCUMENT_URI' => "/{$script}",
                'SCRIPT_NAME' => "/{$script}",
                'SCRIPT_FILENAME' => "{$root}/{$script}",
                'DOCUMENT_ROOT' => $root,
                'SERVER_PROTOCOL' => 'HTTP/1.1',
                'SERVER_NAME' => $domain,
                'SERVER_PORT' => '443',
                'SERVER_ADDR' => '127.0.0.1',
                'REMOTE_ADDR' => '127.0.0.1',
                'REMOTE_PORT' => '40000',
                'HTTPS' => 'on',
                'HTTP_HOST' => $domain,
                'HTTP_USER_AGENT' => 'ManageHost-migration-check',
                'HTTP_ACCEPT' => 'text/html',
            ], $timeout);
        } catch (\Throwable $e) {
            return ['domain' => $domain, 'status' => null, 'bytes' => 0, 'error' => $e->getMessage()];
        }
        [$head, $body] = array_pad(preg_split("/\r?\n\r?\n/", $out, 2) ?: [], 2, '');
        $status = 200;
        if (preg_match('/^Status:\s*(\d{3})/mi', $head, $m)) {
            $status = (int) $m[1];
        }
        return ['domain' => $domain, 'status' => $status, 'bytes' => strlen($body), 'error' => null];
    }

    /**
     * One FastCGI request over a Unix socket; returns the responder's output
     * (headers and body).
     * @param array<string, string> $params
     */
    public static function fastcgi(string $socket, array $params, float $timeout = 20.0): string
    {
        $sock = @stream_socket_client("unix://{$socket}", $errno, $error, $timeout);
        if ($sock === false) {
            throw new ProvisioningException("cannot connect to {$socket}: {$error}");
        }
        stream_set_timeout($sock, (int) ceil($timeout));
        $record = static fn (int $type, string $content): string => pack('CCnnCx', 1, $type, 1, strlen($content), 0) . $content;
        $pairs = '';
        foreach ($params as $k => $v) {
            foreach ([strlen($k), strlen($v)] as $len) {
                $pairs .= $len < 128 ? chr($len) : pack('N', $len | 0x80000000);
            }
            $pairs .= $k . $v;
        }
        $request = $record(1, pack('nCx5', 1, 0)); // BEGIN_REQUEST: responder, close when done
        foreach (str_split($pairs, 65535) as $chunk) {
            $request .= $record(4, $chunk);
        }
        $request .= $record(4, '') . $record(5, '');
        fwrite($sock, $request);
        $out = '';
        $deadline = microtime(true) + $timeout;
        while (microtime(true) < $deadline) {
            $header = self::readExactly($sock, 8);
            if ($header === null) {
                break;
            }
            $h = unpack('Cversion/Ctype/nid/nlength/Cpadding', $header);
            $content = $h['length'] > 0 ? (self::readExactly($sock, $h['length']) ?? '') : '';
            if ($h['padding'] > 0) {
                self::readExactly($sock, $h['padding']);
            }
            if ($h['type'] === 6) { // STDOUT
                $out .= $content;
            } elseif ($h['type'] === 3) { // END_REQUEST
                fclose($sock);
                return $out;
            }
        }
        fclose($sock);
        throw new ProvisioningException("no complete response from {$socket} within {$timeout}s");
    }

    /** @param resource $sock */
    private static function readExactly($sock, int $length): ?string
    {
        $data = '';
        while (strlen($data) < $length) {
            $chunk = fread($sock, $length - strlen($data));
            if ($chunk === false || $chunk === '') {
                if (feof($sock) || (stream_get_meta_data($sock)['timed_out'] ?? false)) {
                    return null;
                }
                continue;
            }
            $data .= $chunk;
        }
        return $data;
    }

    /**
     * Compare the probes from the old and new servers. A site is happy when
     * the new server answers with the same status as the old one, or works
     * where the old one gave an error.
     * @param list<array<string, mixed>> $old
     * @param list<array<string, mixed>> $new
     * @return list<array{domain: string, old: string, new: string, ok: bool}>
     */
    public static function compare(array $old, array $new): array
    {
        $byDomain = [];
        foreach ($new as $r) {
            $byDomain[(string) $r['domain']] = $r;
        }
        $describe = static fn (?array $r): string => $r === null ? 'missing'
            : ($r['status'] !== null ? (string) $r['status'] : ('no answer: ' . ($r['error'] ?? '?')));
        $rows = [];
        foreach ($old as $o) {
            $n = $byDomain[(string) $o['domain']] ?? null;
            $ok = $n !== null && (
                ($o['status'] === null && $n['status'] === null && str_starts_with((string) $o['error'], 'static site') && str_starts_with((string) $n['error'], 'static site'))
                || ($o['status'] !== null && $n['status'] === $o['status'])
                || ($o['status'] === null && $n['status'] !== null && $n['status'] < 500)
                || ($o['status'] !== null && $o['status'] >= 500 && $n['status'] !== null && $n['status'] < 500)
            );
            $rows[] = ['domain' => (string) $o['domain'], 'old' => $describe($o), 'new' => $describe($n), 'ok' => $ok];
        }
        return $rows;
    }

    /**
     * On the new server, after the move: record its addresses in the config
     * file and on this server's row, and list the PHP versions installed here.
     * Values equal to the old address are replaced (ssh_host too, when it was
     * the old address); anything else is kept.
     * @param list<string> $phpVersions
     * @return list<string> what changed
     */
    public function adopt(string $configPath, string $old4, string $new4, string $old6, string $new6, array $phpVersions): array
    {
        foreach ([$old4, $new4] as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                throw new ProvisioningException("not an IPv4 address: {$ip}");
            }
        }
        foreach ([$old6, $new6] as $ip) {
            if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                throw new ProvisioningException("not an IPv6 address: {$ip}");
            }
        }
        foreach ($phpVersions as $v) {
            if (!preg_match('/^\d\.\d$/', $v)) {
                throw new ProvisioningException("not a PHP version: {$v}");
            }
        }
        $text = (string) file_get_contents($configPath);
        [$text, $changes] = self::rewriteConfig($text, $old4, $new4, $old6, $new6, $phpVersions);
        if ($changes !== []) {
            $tmp = $configPath . '.new';
            file_put_contents($tmp, $text);
            $st = stat($configPath);
            chmod($tmp, $st['mode'] & 0777);
            @chown($tmp, $st['uid']);
            @chgrp($tmp, $st['gid']);
            // Only swap in a file PHP can load.
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($tmp) . ' 2>&1', $lint, $code);
            if ($code !== 0) {
                @unlink($tmp);
                throw new ProvisioningException('the rewritten config does not parse: ' . implode(' ', $lint));
            }
            rename($tmp, $configPath);
        }
        $this->db->update('servers', ['public_ipv4' => $new4, 'public_ipv6' => $new6 !== '' ? $new6 : null], 'id = ?', [Placements::localServerId()]);
        $changes[] = "server #" . Placements::localServerId() . " addresses: {$new4}" . ($new6 !== '' ? ", {$new6}" : '');
        return $changes;
    }

    /**
     * @param list<string> $phpVersions
     * @return array{0: string, 1: list<string>}
     */
    public static function rewriteConfig(string $text, string $old4, string $new4, string $old6, string $new6, array $phpVersions): array
    {
        $changes = [];
        $replace = static function (string $key, string $old, string $new) use (&$text, &$changes): void {
            if ($old === '' && $key !== 'ipv6') {
                return;
            }
            $pattern = "/('{$key}'\\s*=>\\s*)'" . preg_quote($old, '/') . "'/";
            $count = 0;
            $text = (string) preg_replace($pattern, '${1}' . "'" . addcslashes($new, "'\\") . "'", $text, 1, $count);
            if ($count > 0 && $old !== $new) {
                $changes[] = "config server.{$key}: " . ($old === '' ? '(empty)' : $old) . " → " . ($new === '' ? '(empty)' : $new);
            }
        };
        $replace('ipv4', $old4, $new4);
        $replace('ssh_host', $old4, $new4);
        if ($old6 !== '') {
            $replace('ipv6', $old6, $new6);
            $replace('ssh_host', $old6, $new6 !== '' ? $new6 : $new4);
        } elseif ($new6 !== '') {
            $replace('ipv6', '', $new6);
        }
        if ($phpVersions !== []) {
            $list = implode(', ', array_map(static fn ($v) => "'{$v}'", $phpVersions));
            $count = 0;
            $text = (string) preg_replace("/('versions'\\s*=>\\s*)\\[[^\\]]*\\]/", '${1}[' . $list . ']', $text, 1, $count);
            if ($count > 0) {
                $changes[] = 'config php.versions: ' . implode(', ', $phpVersions);
            }
        }
        return [$text, $changes];
    }

    /**
     * Point DNS at the new server: in every zone the panel manages (and the
     * panel's own zone), each A record holding the old IPv4 address gets the
     * new one, edited in place so record IDs, proxying and comments stay. The
     * same for AAAA records and IPv6; when the new server has no IPv6, AAAA
     * records for the old address are deleted (Cloudflare reaches the origin
     * over IPv4). Records pointing anywhere else are left alone.
     * @return list<string> what changed (or would, with $dryRun)
     */
    public function switchDns(Client $cf, string $old4, string $new4, string $old6, string $new6, bool $dryRun = false): array
    {
        // Each zone at the provider answering it (Cloudflare or Katapult, both during a move).
        $zones = [];
        $seen = [];
        foreach ($this->db->all('SELECT * FROM zones ORDER BY id') as $z) {
            $zones[] = [(string) $z['name'], \ManageHost\Dns\Dns::forZone($this->db, $cf, $z)];
            $seen[(string) $z['cf_zone_id']] = true;
        }
        $panel = Validator::domain((string) Config::get('app.panel_domain', ''));
        if ($panel !== null && ($pz = $cf->findZoneForHost($panel)) !== null && !isset($seen[(string) $pz['id']])) {
            $zones[] = [(string) $pz['name'], new \ManageHost\Dns\CloudflareDns($cf, (string) $pz['id'])];
        }
        $changes = [];
        foreach ($zones as [$zoneName, $dns]) {
            foreach ($dns->list(['type' => 'A', 'content' => $old4]) as $rec) {
                if ((string) $rec['content'] !== $old4) {
                    continue;
                }
                $changes[] = "{$zoneName}: A {$rec['name']} {$old4} → {$new4}";
                if (!$dryRun) {
                    $dns->update((string) $rec['id'], ['content' => $new4]);
                }
            }
            if ($old6 === '') {
                continue;
            }
            foreach ($dns->list(['type' => 'AAAA', 'content' => $old6]) as $rec) {
                if (strtolower((string) $rec['content']) !== strtolower($old6)) {
                    continue;
                }
                if ($new6 !== '') {
                    $changes[] = "{$zoneName}: AAAA {$rec['name']} {$old6} → {$new6}";
                    if (!$dryRun) {
                        $dns->update((string) $rec['id'], ['content' => $new6]);
                    }
                } else {
                    $changes[] = "{$zoneName}: AAAA {$rec['name']} {$old6} deleted (the new server has no IPv6)";
                    if (!$dryRun) {
                        $dns->delete((string) $rec['id']);
                    }
                }
            }
        }
        return $changes;
    }
}
