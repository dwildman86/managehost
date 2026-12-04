<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Services\Placements;
use PDO;

/**
 * Bring a live GhostParse Desk from another server into a site that uses the
 * GhostParse Desk preset: its database dump, its settings file (which holds
 * the encryption key: without it nothing stored can be read) and its stored
 * files (storage/). Runs as root on the server that holds the site's database
 * and serves the site (a control server hosting its own sites).
 *
 *  - The dump goes into the site's ManageHost database. Dumps that switch to
 *    another database (USE / CREATE DATABASE) are refused.
 *  - The settings keep everything (key, GhostParse API key and signing secret,
 *    table prefix) except the database connection, which becomes the site's:
 *    its account gets a new password, written only into the settings file.
 *  - Files are copied into shared/storage by the site user (onto the network
 *    storage when the site keeps its shared paths there), never as root.
 *
 * Safe to run again for a final catch-up with --force: the dump replaces the
 * tables (mysqldump writes DROP TABLE IF EXISTS) and files are copied again.
 */
final class DeskImport
{
    /** Old one-click update backups: not worth copying. */
    private const SKIP_STORAGE = ['updates'];

    /** @var \Closure(string): void */
    private \Closure $out;

    public function __construct(
        private readonly Database $db,
        private readonly PDO $mysql,
        private readonly System $system,
        ?\Closure $out = null,
    ) {
        $this->out = $out ?? static fn (string $l) => null;
    }

    /**
     * @param array{config: string, dump?: string, storage?: string, database?: string, base_url?: string, force?: bool} $opt
     * @return list<string> what was done
     */
    public function run(array $site, array $opt): array
    {
        $done = [];
        if (AppPresets::of($site) !== AppPresets::DESK) {
            throw new ProvisioningException("{$site['domain']} doesn't use the GhostParse Desk preset: choose it on the site's Deployments tab first.");
        }
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        if (!is_link("{$home}/current")) {
            throw new ProvisioningException("{$site['domain']} hasn't been deployed yet: deploy the Desk repository first, so its shared folders exist.");
        }
        $local = Placements::localServerId();
        if (!in_array($local, (new Placements($this->db))->serverIds((int) $site['id']), true)) {
            throw new ProvisioningException("Run this on a server that serves {$site['domain']}.");
        }
        $database = $this->database($site, (string) ($opt['database'] ?? ''));
        if ((int) $database['server_id'] !== $local) {
            throw new ProvisioningException("The database {$database['name']} is on another server: run this there.");
        }
        $target = "{$home}/" . AppPresets::DESK_CONFIG;
        if ((is_file($target) || is_link($target)) && empty($opt['force'])) {
            throw new ProvisioningException("{$site['domain']} already has Desk settings ({$target}). Add --force to replace them (a final catch-up).");
        }

        $values = $this->readConfig((string) $opt['config'], $user, $home);
        $prefix = (string) ($values['db']['prefix'] ?? 'wm_');
        if (!preg_match('/^\w{0,20}$/', $prefix)) {
            throw new ProvisioningException('The settings have an unusable table prefix.');
        }

        if (($opt['dump'] ?? '') !== '') {
            $dump = (string) $opt['dump'];
            if ($problem = self::dumpProblem($dump)) {
                throw new ProvisioningException($problem);
            }
            $has = (int) $this->mysql->query('SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = ' . $this->mysql->quote((string) $database['name'])
                . ' AND table_name = ' . $this->mysql->quote($prefix . 'messages'))->fetchColumn();
            if ($has > 0 && empty($opt['force'])) {
                throw new ProvisioningException("{$database['name']} already has Desk's tables. Add --force to replace them with the dump.");
            }
            ($this->out)("importing the database dump into {$database['name']}…");
            $cat = str_ends_with($dump, '.gz') ? 'gzip -dc' : 'cat';
            // Dumps from servers with GTIDs turn binary logging off and set the GTID history: both would keep the
            // import from reaching database replicas here, so those lines are left out.
            // GTID_PURGED can run over two lines.
            $filter = "awk 'skip { if (/;[[:space:]]*\$/) skip = 0; next } /^SET @@SESSION\\.SQL_LOG_BIN/ { next } /^SET @@GLOBAL\\.GTID_PURGED/ { if (!/;[[:space:]]*\$/) skip = 1; next } { print }'";
            [$code, $out] = $this->system->run(['bash', '-o', 'pipefail', '-c', $cat . ' ' . escapeshellarg($dump) . " | {$filter} | mysql --default-character-set=utf8mb4 " . escapeshellarg((string) $database['name'])], false);
            if ($code !== 0) {
                throw new ProvisioningException('The dump did not import: ' . mb_substr(trim($out), 0, 1000));
            }
            $done[] = "database dump imported into {$database['name']}";
        }

        // The site's database account, with a new password only Desk's settings hold.
        $password = random_password(28);
        (new DatabaseProvisioner($this->db, $this->mysql, $this->system))->changePassword((int) $database['id'], $password);
        $host = (string) ($this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_HOST' AND managed = 1", [$site['id']]) ?: '127.0.0.1');
        $port = (int) ($this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_PORT' AND managed = 1", [$site['id']]) ?: 3306);
        $values = self::rewriteConfig($values, ['host' => $host, 'port' => $port, 'name' => (string) $database['name'], 'user' => (string) $database['db_user'], 'pass' => $password], (string) ($opt['base_url'] ?? ''));
        $this->writeAsSite($user, $home, $target, self::render($values));
        $done[] = 'settings written to ' . AppPresets::DESK_CONFIG . ' (same encryption key; database connection is the site\'s)';

        if (($opt['storage'] ?? '') !== '') {
            $done[] = $this->copyStorage($user, $home, rtrim((string) $opt['storage'], '/'));
        }
        return $done;
    }

    /** @param array<string, mixed> $site @return array<string, mixed> */
    private function database(array $site, string $name): array
    {
        $rows = $this->db->all("SELECT * FROM `databases` WHERE site_id = ? AND status = 'active'" . ($name !== '' ? ' AND name = ?' : '') . ' ORDER BY id', $name !== '' ? [$site['id'], $name] : [$site['id']]);
        if ($rows === []) {
            throw new ProvisioningException($name !== '' ? "{$name} isn't one of {$site['domain']}'s databases." : "{$site['domain']} has no database: create one for it in the panel first.");
        }
        if (count($rows) > 1) {
            throw new ProvisioningException("{$site['domain']} has several databases: choose one with --database=.");
        }
        return $rows[0];
    }

    /**
     * Read the old settings without running them as root: the site user's PHP
     * reads a copy. A config.php that only points at the real file is refused.
     * @return array<string, mixed>
     */
    private function readConfig(string $file, string $user, string $home): array
    {
        if (!is_file($file)) {
            throw new ProvisioningException("No settings file at {$file}");
        }
        $source = (string) file_get_contents($file, false, null, 0, 1_000_000);
        if (preg_match("/^return require '((?:[^'\\\\]|\\\\.)*)';/m", $source, $m)) {
            throw new ProvisioningException("{$file} only points at Desk's real settings file, " . stripcslashes($m[1]) . ' on the old server. Copy that file instead.');
        }
        $tmp = "{$home}/tmp/desk-import-" . bin2hex(random_bytes(6)) . '.php';
        $this->system->run(['install', '-m', '0600', '-o', $user, '-g', $user, $file, $tmp]);
        try {
            [$code, $json] = $this->system->run(['runuser', '-u', $user, '--', 'php', '-n', '-d', 'open_basedir=' . "{$home}/tmp/", '-r', 'echo json_encode(require $argv[1]);', $tmp], false);
        } finally {
            @unlink($tmp);
        }
        $values = $code === 0 ? json_decode(trim($json), true) : null;
        if (!is_array($values) || !is_string($values['key'] ?? null) || !is_array($values['db'] ?? null)) {
            throw new ProvisioningException("{$file} isn't a GhostParse Desk settings file (no encryption key or database settings).");
        }
        return $values;
    }

    /**
     * The old settings with the new database connection (and address).
     * @param array<string, mixed> $values
     * @param array{host: string, port: int, name: string, user: string, pass: string} $db
     * @return array<string, mixed>
     */
    public static function rewriteConfig(array $values, array $db, string $baseUrl = ''): array
    {
        $values['db'] = array_merge((array) ($values['db'] ?? []), $db);
        if ($baseUrl !== '') {
            if (!preg_match('#^https://[^\s/]+(/[^\s]*)?$#', $baseUrl)) {
                throw new ProvisioningException('--base-url must be an https:// address');
            }
            $values['base_url'] = rtrim($baseUrl, '/');
        }
        return $values;
    }

    /** Desk's settings file. @param array<string, mixed> $values */
    public static function render(array $values): string
    {
        return "<?php\n// GhostParse Desk settings, with the encryption key. Written by ManageHost (mh desk import). Back this file up.\nreturn "
            . var_export($values, true) . ";\n";
    }

    /** Why a dump can't go into the site's database as it is, or null. */
    public static function dumpProblem(string $file): ?string
    {
        if (!is_file($file)) {
            return "No dump at {$file}";
        }
        $h = str_ends_with($file, '.gz') ? @gzopen($file, 'rb') : @fopen($file, 'rb');
        if ($h === false) {
            return "Can't read {$file}";
        }
        $read = str_ends_with($file, '.gz') ? 'gzgets' : 'fgets';
        $close = str_ends_with($file, '.gz') ? 'gzclose' : 'fclose';
        $problem = null;
        $sawSql = false;
        while (($line = $read($h, 1_000_000)) !== false) {
            if (preg_match('/^\s*(USE\s+`?\w|CREATE\s+DATABASE)/i', $line)) {
                $problem = 'The dump switches to its own database (USE / CREATE DATABASE), so it would not land in the site\'s. Dump the one database without --databases (mysqldump --single-transaction DBNAME), or remove those lines.';
                break;
            }
            $sawSql = $sawSql || preg_match('/^\s*(CREATE TABLE|INSERT INTO|DROP TABLE)/i', $line) === 1;
        }
        $close($h);
        return $problem ?? ($sawSql ? null : "{$file} doesn't look like a MySQL dump (no CREATE TABLE or INSERT).");
    }

    /** Write a file in the site's home as the site user (root never follows the customer's links). */
    private function writeAsSite(string $user, string $home, string $target, string $content): void
    {
        $tmp = "{$home}/tmp/.desk-" . bin2hex(random_bytes(6));
        $old = umask(0077);
        try {
            file_put_contents($tmp, $content);
        } finally {
            umask($old);
        }
        chown($tmp, $user);
        try {
            $this->system->run(['runuser', '-u', $user, '--', 'bash', '-c', 'set -e; mkdir -p "$(dirname "$2")"; chmod 750 "$(dirname "$2")"; install -m 0640 "$1" "$2.new"; mv -f "$2.new" "$2"', 'desk', $tmp, $target]);
        } finally {
            @unlink($tmp);
        }
    }

    /** Copy Desk's storage/ into shared/storage: read by root, written by the site user. */
    private function copyStorage(string $user, string $home, string $source): string
    {
        if (!is_dir($source)) {
            throw new ProvisioningException("No storage folder at {$source}");
        }
        $excludes = implode(' ', array_map(static fn ($d) => '--exclude=' . escapeshellarg("./{$d}"), self::SKIP_STORAGE));
        ($this->out)('copying stored files (Files, imports)…');
        $cmd = 'tar -C ' . escapeshellarg($source) . " {$excludes} -cf - . | runuser -u " . escapeshellarg($user)
            . " -- sh -c 'umask 027; exec tar -C \"\$1\" -xf - --no-same-owner --no-same-permissions --keep-directory-symlink' sh " . escapeshellarg("{$home}/shared/storage");
        [$code, $out] = $this->system->run(['bash', '-o', 'pipefail', '-c', $cmd], false);
        if ($code !== 0) {
            throw new ProvisioningException('Copying the stored files failed: ' . mb_substr(trim($out), 0, 1000));
        }
        [, $size] = $this->system->run(['runuser', '-u', $user, '--', 'du', '-sh', '-L', "{$home}/shared/storage"], false);
        return 'stored files copied into shared/storage (' . trim(explode("\t", trim($size))[0] ?? '') . ')';
    }
}
