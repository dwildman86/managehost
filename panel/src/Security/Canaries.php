<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\System;

/**
 * Decoy credentials beside each site's files (shared/.env.backup). Nothing
 * legitimate reads or uses them, so any use means someone read the site's
 * files and is trying what they found:
 *  - db:    a MySQL user with no rights on the site's server (SecuritySentinel watches its logins);
 *  - http:  a "storage endpoint" and "admin URL" on the panel (/c/<token>);
 *  - panel: a panel sign-in that doesn't exist (the login page reports it).
 * The control server makes the values; each server plants the file and the
 * MySQL user for the sites it hosts.
 */
final class Canaries
{
    public const FILE = 'shared/.env.backup';

    public function __construct(private readonly Database $db)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('security.canaries', true);
    }

    public static function dbUser(int $siteId): string
    {
        return "svc_backup_{$siteId}";
    }

    /** Control server: give every site its three canaries. @return int sites given new ones */
    public function ensure(): int
    {
        $count = 0;
        foreach ($this->db->all("SELECT s.id, s.domain FROM sites s WHERE s.status <> 'deleting' AND NOT EXISTS (SELECT 1 FROM canaries c WHERE c.site_id = s.id)") as $site) {
            $now = gmdate('Y-m-d H:i:s');
            $domain = preg_replace('/[^a-z0-9.\-]/', '', strtolower((string) $site['domain'])) ?: 'example.com';
            foreach ([
                'db' => self::dbUser((int) $site['id']),
                'http' => bin2hex(random_bytes(12)),
                'panel' => 'ops-' . bin2hex(random_bytes(4)) . '@' . $domain,
            ] as $kind => $value) {
                $this->db->query('INSERT IGNORE INTO canaries (site_id, kind, value, created_at) VALUES (?, ?, ?, ?)', [$site['id'], $kind, $value, $now]);
            }
            $count++;
        }
        return $count;
    }

    /**
     * A server: plant the decoy file and MySQL user for each site it hosts that has none yet.
     * @return int files planted
     */
    public function plant(int $serverId, \PDO $mysql, System $system): int
    {
        $byId = [];
        foreach ($this->db->all('SELECT site_id, kind, value FROM canaries') as $c) {
            $byId[(int) $c['site_id']][$c['kind']] = (string) $c['value'];
        }
        $planted = 0;
        $here = $this->db->all('SELECT s.id, s.system_user FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ?', [$serverId]);
        // Decoy users of sites no longer on this server go with them.
        $keep = array_flip(array_map(static fn ($s) => self::dbUser((int) $s['id']), $here));
        foreach ($mysql->query("SELECT User, Host FROM mysql.user WHERE User LIKE 'svc\\_backup\\_%'")->fetchAll(\PDO::FETCH_NUM) as [$u, $h]) {
            if (!isset($keep[$u]) && preg_match('/^svc_backup_\d+$/', (string) $u) && preg_match('/^[\w.%:-]+$/', (string) $h)) {
                $mysql->exec("DROP USER IF EXISTS '{$u}'@'{$h}'");
            }
        }
        foreach ($here as $site) {
            $c = $byId[(int) $site['id']] ?? [];
            if (!isset($c['db'], $c['http'], $c['panel']) || !preg_match('/^[a-z][a-z0-9_-]{0,31}$/', (string) $site['system_user'])) {
                continue;
            }
            $home = Paths::siteHome((string) $site['system_user']);
            $file = "{$home}/" . self::FILE;
            if (!is_dir("{$home}/shared") || is_link($file) || is_file($file)) {
                continue;
            }
            if (!preg_match('/^svc_backup_\d+$/', $c['db'])) {
                continue;
            }
            $password = rtrim(strtr(base64_encode(random_bytes(18)), '+/', 'Aa'), '=');
            foreach (['localhost', '127.0.0.1'] as $host) {
                $mysql->exec("CREATE USER IF NOT EXISTS '{$c['db']}'@'{$host}' IDENTIFIED BY " . $mysql->quote($password) . ' WITH MAX_USER_CONNECTIONS 1');
                $mysql->exec("ALTER USER '{$c['db']}'@'{$host}' IDENTIFIED BY " . $mysql->quote($password));
            }
            $system->writeFile($file, self::content($c, (string) Config::get('app.panel_domain', 'localhost'), $password), 0640, (string) $site['system_user'], 'www-data');
            $planted++;
        }
        return $planted;
    }

    /**
     * The decoy file: looks like an old copy of the app's settings (pure; unit-tested).
     * @param array{db: string, http: string, panel: string} $c
     */
    public static function content(array $c, string $panelDomain, string $password): string
    {
        $base = 'https://' . $panelDomain . '/c/' . $c['http'];
        $key = 'AKIA' . strtoupper(substr(bin2hex(hash('sha256', $c['http'], true)), 0, 16));
        $secret = substr(base64_encode(hash('sha256', 'secret' . $c['http'], true)), 0, 40);
        return implode("\n", [
            '# Copy of .env taken before the server move. Keep until the migration is signed off.',
            'APP_ENV=production',
            'DB_CONNECTION=mysql',
            'DB_HOST=127.0.0.1',
            'DB_PORT=3306',
            "DB_DATABASE={$c['db']}",
            "DB_USERNAME={$c['db']}",
            "DB_PASSWORD={$password}",
            '',
            "AWS_ACCESS_KEY_ID={$key}",
            "AWS_SECRET_ACCESS_KEY={$secret}",
            'AWS_DEFAULT_REGION=eu-west-2',
            'AWS_BUCKET=backups-archive',
            "AWS_ENDPOINT={$base}",
            '',
            "ADMIN_URL={$base}/login",
            "ADMIN_EMAIL={$c['panel']}",
            'ADMIN_PASSWORD=' . substr(hash('sha256', 'admin' . $c['http']), 0, 20),
            '',
        ]);
    }

    /**
     * A server: has anyone signed in as a canary MySQL user since the last look?
     * @param array<string, int> $seen connections counted so far, per user@host (updated)
     * @return list<array{user: string, host: string, site_id: int, connections: int}>
     */
    public static function dbLogins(\PDO $mysql, array &$seen): array
    {
        $hits = [];
        try {
            $rows = $mysql->query("SELECT USER, HOST, TOTAL_CONNECTIONS FROM performance_schema.accounts WHERE USER LIKE 'svc\\_backup\\_%'")->fetchAll(\PDO::FETCH_NUM);
        } catch (\PDOException) {
            return [];
        }
        foreach ($rows as [$user, $host, $total]) {
            $id = "{$user}@{$host}";
            $total = (int) $total;
            if ($total > ($seen[$id] ?? 0) && preg_match('/^svc_backup_(\d+)$/', (string) $user, $m)) {
                $hits[] = ['user' => (string) $user, 'host' => (string) $host, 'site_id' => (int) $m[1], 'connections' => $total - ($seen[$id] ?? 0)];
            }
            $seen[$id] = $total;
        }
        return $hits;
    }

    /**
     * Control server: someone used a panel or HTTP canary. Recorded once a minute per address.
     * @return bool whether it was a canary
     */
    public function trip(string $kind, string $value, ?string $ip, string $what, ?int $now = null): bool
    {
        $now ??= time();
        $c = $this->db->first('SELECT c.*, s.domain FROM canaries c JOIN sites s ON s.id = c.site_id WHERE c.kind = ? AND c.value = ?', [$kind, $value]);
        if ($c === null) {
            return false;
        }
        $this->db->query('UPDATE canaries SET triggered_at = COALESCE(triggered_at, ?) WHERE id = ?', [gmdate('Y-m-d H:i:s', $now), $c['id']]);
        (new SecurityEvents($this->db))->record(
            \ManageHost\Services\Placements::localServerId(),
            (int) $c['site_id'],
            "canary_{$kind}",
            'critical',
            "Decoy credentials from {$c['domain']} were used: {$what}",
            "Someone read {$c['domain']}'s files (" . self::FILE . ") and tried what they found" . ($ip ? ", from {$ip}" : '') . '. Look for a web shell or a stolen password, and rotate the site\'s real secrets.',
            "canary:{$kind}:{$c['id']}:" . ($ip ?? '-') . ':' . intdiv($now, 60),
            $ip,
            $now,
        );
        return true;
    }
}
