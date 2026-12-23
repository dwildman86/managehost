<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Database;
use ManageHost\Core\SshKey;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Provisioning\Git;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * GhostParse Desk cloud from the panel: desk-cloud's code (a repository of its own, with its own deploy key) and
 * its settings (config.php, admin.php, the platform key), put on every server serving the site, where only
 * desk-cloud's own account can read admin.php (DeskCloudNode).
 *
 * admin.php and the platform key are sealed to the control vault as soon as they're saved, like secret
 * environment variables: the panel can replace them but never shows them. The control server's worker opens them
 * and seals them again to each server's key (publish()).
 */
final class DeskCloudService
{
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /** @param array<string, mixed> $site */
    public static function applies(array $site): bool
    {
        return AppPresets::cloudUser($site) !== null;
    }

    /** config.php as it starts: the paths ManageHost chose, the rest to fill in. @param array<string, mixed> $site */
    public static function configTemplate(array $site): string
    {
        $home = Paths::siteHome((string) $site['system_user']);
        $dir = "{$home}/" . AppPresets::CLOUD_DIR;
        $domain = strtolower((string) $site['domain']);
        $billing = AppPresets::billingHost($site);
        return <<<PHP
<?php
// desk-cloud's config.php: read by Desk (as the site) and by desk-cloud. No secrets beyond the registry's
// read-only database user: those go in admin.php.
return [
    'base_domain' => '{$domain}',
    'key_file' => '{$dir}/platform.key',
    'storage_root' => '{$dir}/orgs',
    'webmail_dir' => '{$home}/current',
    'app_name' => 'GhostParse Desk',
    // The registry, read-only (GRANT SELECT ON desk_cloud.* TO …).
    'reader' => ['host' => '127.0.0.1', 'port' => 3306, 'name' => 'desk_cloud', 'user' => 'desk_cloud_ro', 'pass' => ''],
    'org_db' => ['host' => '127.0.0.1', 'port' => 3306, 'user_host' => 'localhost'],
    'ghostparse' => ['api_url' => 'https://api.ghostparse.com'],
    'billing' => ['url' => 'https://{$billing}/'],
    'console' => ['allow_ips' => ''],
];

PHP;
    }

    /**
     * The repository and branch. A new repository gets a new deploy key (shown, to add at the host, read-only).
     * @param array<string, mixed> $site
     */
    public function setCode(array $site, string $repo, string $branch): void
    {
        $repo = trim($repo);
        $branch = trim($branch) ?: 'main';
        if (!Git::validRepo($repo)) {
            throw new ValidationException(['repo' => 'Give the repository\'s SSH or HTTPS address, like git@github.com:you/desk-cloud.git.']);
        }
        if (!Git::validBranch($branch)) {
            throw new ValidationException(['branch' => 'That isn\'t a branch name.']);
        }
        $data = ['desk_cloud_repo' => $repo, 'desk_cloud_branch' => $branch];
        if ($repo !== ($site['desk_cloud_repo'] ?? null) || empty($site['desk_cloud_key_public'])) {
            $key = SshKey::generateEd25519('managehost-desk-cloud@' . $site['domain']);
            $data['desk_cloud_key_public'] = $key['public'];
            $data['desk_cloud_key_sealed'] = Sealer::toVault($key['private']);
            sodium_memzero($key['private']);
        }
        $this->db->update('sites', $data, 'id = ?', [$site['id']]);
    }

    /**
     * Save settings. admin.php is sealed at once (null: keep the one saved). The platform key is made the first
     * time, and never changed here: every organisation's secrets and backups are sealed with it.
     * @param array<string, mixed> $site
     */
    public function saveSettings(array $site, string $config, ?string $admin): void
    {
        $config = str_replace("\r\n", "\n", $config);
        $errors = [];
        if (!self::looksLikeSettings($config)) {
            $errors['config'] = 'config.php starts with <?php and returns an array.';
        }
        if ($admin !== null) {
            $admin = str_replace("\r\n", "\n", $admin);
            if (!self::looksLikeSettings($admin)) {
                $errors['admin'] = 'admin.php starts with <?php and returns an array.';
            }
        }
        if (strlen($config) > 65536 || strlen((string) $admin) > 65536) {
            $errors['config'] = 'Settings files are at most 64 KB.';
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        $data = ['desk_cloud_config' => $config, 'desk_cloud_settings_at' => gmdate('Y-m-d H:i:s')];
        if ($admin !== null) {
            $data['desk_cloud_admin_sealed'] = Sealer::toVault($admin);
        }
        if (empty($site['desk_cloud_platform_key_sealed'])) {
            $key = base64_encode(sodium_crypto_aead_xchacha20poly1305_ietf_keygen());
            $data['desk_cloud_platform_key_sealed'] = Sealer::toVault($key);
            sodium_memzero($key);
        }
        $this->db->update('sites', $data, 'id = ?', [$site['id']]);
    }

    /** The two extra registry accounts' names start with this: dc<site id> (dc20_ro, dc20_admin). @param array<string, mixed> $site */
    public static function accountPrefix(array $site): string
    {
        return 'dc' . (int) $site['id'];
    }

    /**
     * The registry's database accounts, made (or remade) on its database server: a new password for the app's own
     * user (read-write), plus the read-only user Desk resolves organisations with and the account that makes each
     * organisation's database. config.php's reader line is filled in; the rest is returned once, to paste into
     * admin.php.
     * @param array<string, mixed> $site
     * @return array{database: string, rw_user: string, rw_pass: string, reader: string, reader_pass: string, admin: string, admin_pass: string, host: string}
     */
    public function createAccounts(array $site, int $databaseId, int $actor): array
    {
        $database = $this->db->first("SELECT * FROM `databases` WHERE id = ? AND site_id = ? AND status = 'active'", [$databaseId, $site['id']]);
        if ($database === null) {
            throw new ValidationException(['database_id' => 'Choose an active database linked to this site.']);
        }
        $prefix = self::accountPrefix($site);
        $out = [
            'database' => (string) $database['name'],
            'rw_user' => (string) $database['db_user'], 'rw_pass' => random_password(28),
            'reader' => "{$prefix}_ro", 'reader_pass' => random_password(28),
            'admin' => "{$prefix}_admin", 'admin_pass' => random_password(28),
            'host' => '127.0.0.1',
        ];
        $server = (int) $database['server_id'];
        $siteServer = (new Placements($this->db))->primaryServerId((int) $site['id']);
        if ($siteServer !== $server) {
            // The registry is on another server: reach it over the private network where there is one.
            $out['host'] = (string) ($this->db->scalar("SELECT COALESCE(NULLIF(private_ip, ''), public_ipv4) FROM servers WHERE id = ?", [$server]) ?: '127.0.0.1');
        }
        $this->jobs->dispatch('database.password', ['database_id' => $databaseId, 'password' => $out['rw_pass']], $actor, null, $databaseId, $server);
        $this->jobs->dispatch('database.desk_cloud_accounts', ['database_id' => $databaseId, 'prefix' => $prefix,
            'reader_password' => $out['reader_pass'], 'admin_password' => $out['admin_pass']], $actor, (int) $site['id'], $databaseId, $server);
        $config = (string) ($site['desk_cloud_config'] ?? '') ?: self::configTemplate($site);
        $this->db->update('sites', ['desk_cloud_config' => self::withReader($config, $out)], 'id = ?', [$site['id']]);
        return $out;
    }

    /**
     * config.php with its reader line naming the registry and its read-only user (the line is left alone if it
     * has been rewritten beyond recognition).
     * @param array{database: string, reader: string, reader_pass: string, host: string} $a
     */
    public static function withReader(string $config, array $a): string
    {
        $line = "'reader' => ['host' => " . var_export($a['host'], true) . ", 'port' => 3306, 'name' => " . var_export($a['database'], true)
            . ", 'user' => " . var_export($a['reader'], true) . ", 'pass' => " . var_export($a['reader_pass'], true) . '],';
        $org = "'org_db' => ['host' => " . var_export($a['host'], true) . ',';
        $config = (string) preg_replace_callback("/'reader'\s*=>\s*\[[^\]\n]*\],/", static fn () => $line, $config, 1);
        return (string) preg_replace_callback("/'org_db'\s*=>\s*\[\s*'host'\s*=>\s*'[^'\n]*',/", static fn () => $org, $config, 1);
    }

    /** Send the code ('code') or the settings ('settings') to every server, from the control server's worker. */
    public function dispatch(array $site, string $what, ?int $actor): int
    {
        if (!in_array($what, ['code', 'settings'], true)) {
            throw new \InvalidArgumentException('code or settings');
        }
        if ($what === 'code' && empty($site['desk_cloud_repo'])) {
            throw new ValidationException(['repo' => 'Add desk-cloud\'s repository first.']);
        }
        if ($what === 'settings' && empty($site['desk_cloud_config'])) {
            throw new ValidationException(['config' => 'Save the settings first.']);
        }
        return $this->jobs->dispatch('site.desk_cloud_publish', ['site_id' => (int) $site['id'], 'what' => $what], $actor, (int) $site['id']);
    }

    /** Control plane: open what's sealed to the vault and seal it to each server. */
    public function publish(int $siteId, string $what, ?int $actor, System $system): void
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        if (!self::applies($site)) {
            throw new ProvisioningException('Not a GhostParse Desk cloud site');
        }
        $secrets = [];
        if ($what === 'code') {
            $secrets['key'] = $site['desk_cloud_key_sealed'] ? Sealer::fromVault((string) $site['desk_cloud_key_sealed']) : '';
        } else {
            $secrets['config'] = (string) $site['desk_cloud_config'];
            $secrets['admin'] = $site['desk_cloud_admin_sealed'] ? Sealer::fromVault((string) $site['desk_cloud_admin_sealed']) : '';
            $secrets['platform_key'] = $site['desk_cloud_platform_key_sealed'] ? Sealer::fromVault((string) $site['desk_cloud_platform_key_sealed']) : '';
        }
        $children = [];
        foreach ((new Placements($this->db))->forSite($siteId) as $p) {
            if (!$p['public_key']) {
                throw new ProvisioningException("Server {$p['server_name']} has no key yet");
            }
            $payload = ['site_id' => $siteId, 'what' => $what];
            if ($what === 'code') {
                $payload += ['repo' => (string) $site['desk_cloud_repo'], 'branch' => (string) $site['desk_cloud_branch'],
                    'key' => $secrets['key'] !== '' ? Sealer::seal($secrets['key'], (string) $p['public_key']) : ''];
            } else {
                $payload['files'] = Sealer::seal(json_encode(['config' => $secrets['config'], 'admin' => $secrets['admin'], 'key' => $secrets['platform_key']], JSON_THROW_ON_ERROR), (string) $p['public_key']);
            }
            $children[] = ['type' => 'site.desk_cloud', 'server_id' => (int) $p['server_id'], 'site_id' => $siteId, 'payload' => $payload];
        }
        foreach ($secrets as $k => $v) {
            if ($k !== 'config') {
                sodium_memzero($secrets[$k]);
            }
        }
        if ($children === []) {
            throw new ProvisioningException('The site is not placed on any server');
        }
        $this->jobs->fanOut($children, [], $actor);
        $system->log("desk-cloud {$what} sent to " . count($children) . ' server(s)');
    }

    private static function looksLikeSettings(string $php): bool
    {
        return str_starts_with(ltrim($php), '<?php') && preg_match('/\breturn\s*\[/', $php) === 1;
    }
}
