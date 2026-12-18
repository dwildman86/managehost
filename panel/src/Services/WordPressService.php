<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\WordPress;

/**
 * WordPress from the panel's side: turning a site into a WordPress site (preset, database, settings),
 * installing or adopting WordPress, and queuing plugin, theme, user and core changes. The work itself
 * runs on the site's first server as a site.wordpress job (WP-CLI as the site's user).
 */
final class WordPressService
{
    /** Set by ManageHost, not editable on the Environment tab. */
    public const MANAGED = ['DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST', 'DB_PREFIX', 'WP_HOME', 'WP_SITEURL', 'WP_ENV', 'MH_PANEL_URL',
        'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'];
    public const SALTS = ['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'];
    /** How often each WordPress site's files are checked against wordpress.org's checksums. */
    public const CHECK_EVERY_HOURS = 24;

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /**
     * What the panel knows about the site's WordPress (null before the first check).
     * @param array<string, mixed> $site
     * @return array<string, mixed>|null
     */
    public function state(array $site): ?array
    {
        $row = $this->db->first('SELECT * FROM wordpress_sites WHERE site_id = ?', [$site['id']]);
        if ($row === null) {
            return null;
        }
        foreach (['plugins', 'themes', 'users'] as $k) {
            $row[$k] = is_string($row[$k]) ? (json_decode($row[$k], true) ?: []) : [];
        }
        $row['problems'] = $row['integrity_detail'] ? explode("\n", (string) $row['integrity_detail']) : [];
        return $row;
    }

    /** Whether the panel installs and updates code for this site (not git: the repository does). @param array<string, mixed> $site */
    public static function managesCode(array $site): bool
    {
        return AppPresets::of($site) === AppPresets::WORDPRESS && empty($site['deploy_repo']);
    }

    /**
     * A new WordPress site in the empty public/ folder. Returns the administrator's password (shown once).
     * @param array<string, mixed> $site
     * @param array<string, mixed> $in title, admin_user, admin_email, locale, woocommerce
     */
    public function install(array $site, array $in, int $actor): string
    {
        $this->requireClassic($site, true);
        $title = trim((string) ($in['title'] ?? ''));
        $locale = (string) ($in['locale'] ?? 'en_GB');
        $errors = self::installErrors($in);
        if ($this->db->scalar("SELECT core_version FROM wordpress_sites WHERE site_id = ?", [$site['id']])) {
            $errors['title'] = 'WordPress is already installed on this site.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        return $this->dispatchInstall($site, $title, $locale, $in, $actor);
    }

    /**
     * What's wrong with an install form, before anything is created (the New site form checks it first).
     * @param array<string, mixed> $in @return array<string, string>
     */
    public static function installErrors(array $in): array
    {
        $title = trim((string) ($in['title'] ?? ''));
        $errors = [];
        if ($title === '' || mb_strlen($title) > 100 || preg_match('/[\x00-\x1f\x7f]/', $title)) {
            $errors['title'] = 'Give the site a name (up to 100 characters).';
        }
        foreach (['admin_user' => 'login', 'admin_email' => 'email'] as $field => $check) {
            try {
                WordPress::$check((string) ($in[$field] ?? ''));
            } catch (ProvisioningException $e) {
                $errors[$field] = $e->getMessage() . '.';
            }
        }
        if (in_array(strtolower(trim((string) ($in['admin_user'] ?? ''))), ['admin', 'administrator', 'root', 'wordpress'], true)) {
            $errors['admin_user'] = 'Choose a username that isn\'t easy to guess (not admin).';
        }
        if (!preg_match('/^[a-z]{2,3}(?:_[A-Z]{2})?$/', (string) ($in['locale'] ?? 'en_GB'))) {
            $errors['locale'] = 'A language code such as en_GB.';
        }
        return $errors;
    }

    /** @param array<string, mixed> $site @param array<string, mixed> $in */
    private function dispatchInstall(array $site, string $title, string $locale, array $in, int $actor): string
    {
        $db = $this->prepare($site, $actor, 'wp_');
        $password = random_password(24);
        $serverId = (new Placements($this->db))->primaryServerId((int) $site['id']);
        $this->record($site, 'installing');
        $this->dispatch($site, 'install', [
            'db_name' => $db,
            'title' => $title,
            'admin_user' => trim((string) $in['admin_user']),
            'admin_email' => trim((string) $in['admin_email']),
            'locale' => $locale,
            'woocommerce' => !empty($in['woocommerce']),
            'password' => $this->sealFor($serverId, $password),
        ], $actor, $serverId);
        return $password;
    }

    /**
     * WordPress that's already in public/, with its database imported into one of the site's databases.
     * That database gets a new password (the old one was in the site's wp-config.php), and the settings
     * move to the site's environment.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $in database_id, table_prefix, old_url
     */
    public function adopt(array $site, array $in, int $actor): void
    {
        $this->requireClassic($site);
        $errors = [];
        $database = $this->db->first("SELECT * FROM `databases` WHERE id = ? AND site_id = ? AND status = 'active'", [(int) ($in['database_id'] ?? 0), $site['id']]);
        if ($database === null) {
            $errors['database_id'] = 'Choose the site\'s database that holds the WordPress tables (import it first: Databases → Import).';
        }
        $prefix = trim((string) ($in['table_prefix'] ?? 'wp_')) ?: 'wp_';
        if (!preg_match('/^[A-Za-z0-9_]{1,32}$/', $prefix)) {
            $errors['table_prefix'] = 'Letters, digits and underscores, e.g. wp_.';
        }
        $old = rtrim(trim((string) ($in['old_url'] ?? '')), '/');
        if ($old !== '' && !preg_match('#^https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[A-Za-z0-9._~/-]*)?$#', $old)) {
            $errors['old_url'] = 'The old address, like https://www.example.com (or leave it empty).';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $password = (new DatabaseService($this->db, $this->jobs))->resetPassword($database, $actor);
        $this->settings($site, (string) $database['name'], (string) $database['db_user'], $password, $prefix, $actor);
        sodium_memzero($password);
        $this->enable($site, $actor);
        $this->record($site, 'adopting');
        $this->dispatch($site, 'adopt', ['db_name' => (string) $database['name'], 'table_prefix' => $prefix, 'old_url' => $old], $actor);
    }

    /**
     * Make the site a WordPress site and give it a database and settings, without installing anything
     * (sites whose WordPress comes from git). Returns the database's name.
     * @param array<string, mixed> $site
     */
    public function prepare(array $site, int $actor, string $prefix = 'wp_'): string
    {
        if (!in_array($site['status'], ['active', 'suspended', 'pending'], true)) {
            throw new ValidationException(['wordpress' => 'The site must finish provisioning first.']);
        }
        $existing = (string) ($this->db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_NAME' AND managed = 1", [$site['id']]) ?? '');
        if ($existing !== '' && $this->db->scalar('SELECT 1 FROM `databases` WHERE name = ? AND site_id = ?', [$existing, $site['id']])) {
            $this->enable($site, $actor);
            return $existing; // already prepared
        }
        $owner = $this->db->first('SELECT * FROM users WHERE id = ?', [$site['user_id']]) ?? throw new ValidationException(['wordpress' => 'The site has no owner.']);
        $suffix = null;
        foreach (['wp', 'wp2', 'wp3', 'wp4', 'wp5', 'wp6', 'wp7', 'wp8', 'wp9'] as $try) {
            if (!$this->db->scalar('SELECT 1 FROM `databases` WHERE name = ?', ['u' . $owner['id'] . '_' . $try])) {
                $suffix = $try;
                break;
            }
        }
        if ($suffix === null) {
            throw new ValidationException(['wordpress' => 'This account already has databases wp to wp9: remove one it no longer needs.']);
        }
        [, $name, $user, $password] = (new DatabaseService($this->db, $this->jobs))->create($owner, $suffix, (int) $site['id'], $actor);
        // WordPress and its plugins create and alter tables as they run: full rights (before the create job applies them).
        $this->db->update('databases', ['schema_changes' => 'always'], 'name = ?', [$name]);
        $this->settings($site, $name, $user, $password, $prefix, $actor);
        sodium_memzero($password);
        $this->enable($site, $actor);
        return $name;
    }

    /**
     * The settings WordPress reads (shared/.env), as platform-managed variables; the salts are new secrets.
     * @param array<string, mixed> $site
     */
    public function settings(array $site, string $dbName, string $dbUser, string $dbPassword, string $prefix, int $actor): void
    {
        $home = 'https://' . $site['domain'];
        $bedrock = AppPresets::of($site) === AppPresets::BEDROCK;
        $panel = (string) Config::get('app.panel_domain', '');
        $values = [
            'DB_NAME' => [$dbName, false],
            'DB_USER' => [$dbUser, false],
            'DB_PASSWORD' => [$dbPassword, true],
            'DB_HOST' => ['127.0.0.1', false],
            'DB_PREFIX' => [$prefix, false],
            'WP_HOME' => [$home, false],
            'WP_SITEURL' => [$bedrock ? "{$home}/wp" : $home, false],
            'WP_ENV' => [($site['environment'] ?? 'production') !== 'production' ? 'staging' : 'production', false],
        ];
        if ($panel !== '') {
            $values['MH_PANEL_URL'] = ["https://{$panel}/sites/{$site['id']}/wordpress", false];
        }
        foreach (self::SALTS as $salt) {
            if (!$this->db->scalar('SELECT 1 FROM site_env WHERE site_id = ? AND name = ?', [$site['id'], $salt])) {
                $values[$salt] = [bin2hex(random_bytes(32)), true];
            }
        }
        foreach ($values as $name => [$value, $secret]) {
            $this->setManaged((int) $site['id'], $name, $value, $secret);
        }
        if ($bedrock && !$this->db->scalar("SELECT 1 FROM site_env WHERE site_id = ? AND name = 'DISABLE_WP_CRON'", [$site['id']])) {
            $this->setManaged((int) $site['id'], 'DISABLE_WP_CRON', 'true', false);
        }
        (new EnvironmentService($this->db, $this->jobs))->publish($site, $actor);
    }

    /**
     * New salts (after a break-in, say): every WordPress session and cookie stops working,
     * so everyone signs in again. Only for sites whose settings ManageHost manages.
     * @param array<string, mixed> $site
     */
    public function newSalts(array $site, int $actor): void
    {
        if (!$this->db->scalar("SELECT 1 FROM site_env WHERE site_id = ? AND name = 'AUTH_KEY' AND managed = 1", [$site['id']])) {
            throw new ValidationException(['wordpress' => 'This site\'s salts aren\'t managed here: change them where its wp-config.php gets them.']);
        }
        foreach (self::SALTS as $salt) {
            $this->setManaged((int) $site['id'], $salt, bin2hex(random_bytes(32)), true);
        }
        (new EnvironmentService($this->db, $this->jobs))->publish($site, $actor);
    }

    /**
     * The WordPress preset on a site without git (git sites choose it on the Deployments tab): the vhost's
     * WordPress rules and the WAF's, WP-Cron from the scheduler, the PHP lock, WordPress.org in the outbound
     * allowlist when one is on.
     * @param array<string, mixed> $site
     */
    public function enable(array $site, int $actor): void
    {
        $preset = AppPresets::of($site);
        if ($preset !== null && !AppPresets::isWordPress($site)) {
            throw new ValidationException(['wordpress' => 'This site is set up for ' . AppPresets::LABELS[$preset] . ', not WordPress.']);
        }
        $changes = [];
        if ($preset === null) {
            if (!empty($site['deploy_repo'])) {
                throw new ValidationException(['wordpress' => 'This site deploys from git: choose WordPress or WordPress (Bedrock) on its Deployments tab.']);
            }
            $changes['app_preset'] = AppPresets::WORDPRESS;
        }
        if (empty($site['php_lock'])) {
            $changes['php_lock'] = 1; // only the PHP WordPress, its plugins and themes ship with runs; refreshed after each change
        }
        $services = array_filter(explode(',', (string) ($site['egress_services'] ?? '')));
        if (($site['egress_mode'] ?? 'off') !== 'off' && !in_array('wordpress', $services, true)) {
            $changes['egress_services'] = implode(',', [...$services, 'wordpress']);
        }
        if ($changes === [] && $preset !== null) {
            return;
        }
        $this->db->update('sites', $changes, 'id = ?', [$site['id']]);
        $fresh = $this->db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]) ?? $site;
        $p = AppPresets::of($fresh) ?? AppPresets::WORDPRESS;
        if (trim((string) ($fresh['scheduler_command'] ?? '')) === '') {
            (new AppConfigService($this->db, $this->jobs))->setScheduler($fresh, AppPresets::deploy($p)['scheduler'], $actor);
        }
        (new WafService($this->db, $this->jobs))->applyPreset($fresh, $p);
        // A site still being set up gets its vhost (with WordPress's rules) from its own setup.
        if ($fresh['status'] !== 'pending') {
            (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.vhost', ['php_refresh' => true], $actor);
        }
        if (isset($changes['egress_services']) && $fresh['status'] !== 'pending') {
            (new Placements($this->db))->fanOut($this->jobs, (int) $site['id'], 'site.egress', [], $actor);
        }
    }

    /**
     * A plugin, theme, user or core change, an integrity check or a refresh.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $params
     */
    public function action(array $site, string $op, array $params, ?int $actor): int
    {
        if (!AppPresets::isWordPress($site)) {
            throw new ValidationException(['wordpress' => 'Set the site up for WordPress first.']);
        }
        if (!in_array($op, ['plugin', 'theme', 'user', 'core', 'verify', 'refresh', 'reinstall'], true)) {
            throw new ValidationException(['wordpress' => 'Unknown action.']);
        }
        $action = (string) ($params['action'] ?? '');
        $clean = ['action' => $action];
        try {
            switch ($op) {
                case 'plugin':
                case 'theme':
                    $allowed = $op === 'plugin' ? ['install', 'update', 'delete', 'activate', 'deactivate'] : ['install', 'update', 'delete', 'activate'];
                    if (!in_array($action, $allowed, true)) {
                        throw new ProvisioningException('Unknown action');
                    }
                    if (in_array($action, ['install', 'update', 'delete'], true) && !self::managesCode($site)) {
                        throw new ProvisioningException('This site\'s code comes from its git repository: add or update ' . $op . 's there, then deploy');
                    }
                    $slug = (string) ($params['slug'] ?? '');
                    $clean['slug'] = $action === 'install' ? WordPress::package($slug) : ($action === 'update' && $slug === '--all' ? '--all' : WordPress::slug($slug));
                    $clean['activate'] = !empty($params['activate']);
                    break;
                case 'user':
                    if (!in_array($action, ['create', 'role', 'reset', 'delete'], true)) {
                        throw new ProvisioningException('Unknown action');
                    }
                    if ($action === 'create') {
                        $clean['login'] = WordPress::login((string) ($params['login'] ?? ''));
                        $clean['email'] = WordPress::email((string) ($params['email'] ?? ''));
                    } else {
                        $clean['id'] = max(0, (int) ($params['id'] ?? 0));
                        if ($clean['id'] < 1) {
                            throw new ProvisioningException('Choose a user');
                        }
                    }
                    if (in_array($action, ['create', 'role'], true)) {
                        $clean['role'] = (string) ($params['role'] ?? '');
                        if (!in_array($clean['role'], WordPress::ROLES, true)) {
                            throw new ProvisioningException('Choose a role from the list');
                        }
                    }
                    if ($action === 'delete') {
                        $clean['reassign'] = (int) ($params['reassign'] ?? 0);
                        if ($clean['reassign'] < 1 || $clean['reassign'] === $clean['id']) {
                            throw new ProvisioningException('Choose another user to give their posts to');
                        }
                    }
                    break;
                case 'core':
                    if (!in_array($action, ['update', 'update-db', 'reinstall'], true)) {
                        throw new ProvisioningException('Unknown action');
                    }
                    if ($action !== 'update-db' && !self::managesCode($site)) {
                        throw new ProvisioningException('This site\'s WordPress comes from its git repository: update it there, then deploy');
                    }
                    $clean['minor'] = !empty($params['minor']);
                    break;
                case 'reinstall':
                    // After a break-in: core, every plugin and every theme from WordPress.org, into empty folders.
                    if (!self::managesCode($site)) {
                        throw new ProvisioningException('This site\'s WordPress comes from its git repository: deploy a clean commit instead');
                    }
                    $clean = [];
                    break;
                default:
                    $clean = [];
            }
        } catch (ProvisioningException $e) {
            throw new ValidationException(['wordpress' => $e->getMessage() . '.']);
        }
        if ($this->busy($site)) {
            throw new ValidationException(['wordpress' => 'Another WordPress change is still running on this site: wait for it to finish.']);
        }
        return $this->dispatch($site, $op, $clean, $actor);
    }

    /** @param array<string, mixed> $site */
    public function busy(array $site): bool
    {
        return (bool) $this->db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'site.wordpress' AND status IN ('queued','running') LIMIT 1", [$site['id']]);
    }

    /** Recent WordPress jobs for the site. @param array<string, mixed> $site @return list<array<string, mixed>> */
    public function history(array $site, int $limit = 10): array
    {
        $rows = $this->db->all(
            "SELECT j.id, j.status, j.payload, j.created_at, j.finished_at, u.name AS user_name FROM jobs j LEFT JOIN users u ON u.id = j.created_by
              WHERE j.site_id = ? AND j.type = 'site.wordpress' ORDER BY j.id DESC LIMIT " . max(1, min(50, $limit)),
            [$site['id']],
        );
        foreach ($rows as &$row) {
            $payload = json_decode((string) $row['payload'], true) ?: [];
            $row['summary'] = self::describe((string) ($payload['op'] ?? ''), (array) ($payload['params'] ?? []));
            unset($row['payload']);
        }
        return $rows;
    }

    /** @param array<string, mixed> $params */
    public static function describe(string $op, array $params): string
    {
        $a = (string) ($params['action'] ?? '');
        $slug = (string) ($params['slug'] ?? '');
        return match ($op) {
            'install' => 'Install WordPress' . (!empty($params['woocommerce']) ? ' with WooCommerce' : ''),
            'adopt' => 'Adopt existing WordPress',
            'plugin', 'theme' => ucfirst($a) . " {$op} " . ($slug === '--all' ? '(all)' : $slug),
            'user' => match ($a) {
                'create' => 'Add user ' . ($params['login'] ?? '') . ' (' . ($params['role'] ?? '') . ')',
                'role' => 'Change role of user #' . ($params['id'] ?? '') . ' to ' . ($params['role'] ?? ''),
                'reset' => 'Send password reset to user #' . ($params['id'] ?? ''),
                default => 'Remove user #' . ($params['id'] ?? ''),
            },
            'core' => match ($a) { 'update-db' => 'Update the database', 'reinstall' => 'Reinstall WordPress\'s core files', default => 'Update WordPress' . (!empty($params['minor']) ? ' (minor)' : '') },
            'reinstall' => 'Reinstall WordPress, every plugin and every theme from WordPress.org',
            'verify' => 'Check files',
            'refresh' => 'Refresh',
            default => $op,
        };
    }

    /**
     * Control maintenance: queue an integrity check for each WordPress site not checked for a day, a few at a time.
     * @return int how many were queued
     */
    public static function scheduleChecks(Database $db, JobQueue $jobs, int $max = 5): int
    {
        $rows = $db->all(
            "SELECT s.* FROM sites s LEFT JOIN wordpress_sites w ON w.site_id = s.id
              WHERE s.app_preset IN ('wordpress','wordpress-bedrock') AND s.status = 'active'
                AND (s.deploy_repo IS NULL OR s.current_release IS NOT NULL)
                AND (w.checked_at IS NULL OR w.checked_at < UTC_TIMESTAMP() - INTERVAL " . self::CHECK_EVERY_HOURS . " HOUR)
                AND COALESCE(w.status, 'ready') = 'ready'
                AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.site_id = s.id AND j.type = 'site.wordpress' AND j.status IN ('queued','running'))
              ORDER BY w.checked_at IS NOT NULL, w.checked_at LIMIT " . max(1, $max),
        );
        $service = new self($db, $jobs);
        foreach ($rows as $site) {
            $service->dispatch($site, 'verify', [], null);
        }
        return count($rows);
    }

    // ------------------------------------------------------------ helpers

    /** @param array<string, mixed> $site @param array<string, mixed> $params */
    private function dispatch(array $site, string $op, array $params, ?int $actor, ?int $serverId = null): int
    {
        $serverId ??= (new Placements($this->db))->primaryServerId((int) $site['id']);
        $id = $this->jobs->dispatch('site.wordpress', ['site_id' => (int) $site['id'], 'op' => $op, 'params' => $params], $actor, (int) $site['id'], null, $serverId);
        if ($actor !== null) {
            $this->db->insert('audit_log', [
                'user_id' => $actor,
                'action' => 'site.wordpress',
                'details' => mb_substr("{$site['domain']}: " . self::describe($op, $params) . " · job #{$id}", 0, 1000),
                'ip' => $_SERVER['REMOTE_ADDR'] ?? 'cli',
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
        }
        return $id;
    }

    /** @param array<string, mixed> $site */
    private function requireClassic(array $site, bool $allowPending = false): void
    {
        if (!empty($site['deploy_repo'])) {
            throw new ValidationException(['wordpress' => 'This site deploys from git: its WordPress comes from the repository. Choose WordPress or WordPress (Bedrock) on its Deployments tab.']);
        }
        if (AppPresets::of($site) !== null && AppPresets::of($site) !== AppPresets::WORDPRESS) {
            throw new ValidationException(['wordpress' => 'This site is set up for ' . AppPresets::LABELS[AppPresets::of($site)] . '.']);
        }
        // A brand-new site (the New site form) can be given WordPress at once: its jobs queue behind the site's own.
        if ($site['status'] !== 'active' && !($allowPending && $site['status'] === 'pending')) {
            throw new ValidationException(['wordpress' => "The site is {$site['status']}."]);
        }
        if ($this->busy($site)) {
            throw new ValidationException(['wordpress' => 'Another WordPress change is still running on this site.']);
        }
    }

    /** @param array<string, mixed> $site */
    private function record(array $site, string $status): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->db->query(
            'INSERT INTO wordpress_sites (site_id, status, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE status = VALUES(status), last_error = NULL, updated_at = VALUES(updated_at)',
            [$site['id'], $status, $now],
        );
    }

    private function setManaged(int $siteId, string $name, string $value, bool $secret): void
    {
        $row = [
            'value' => $secret ? null : $value,
            'sealed' => $secret ? Sealer::toVault($value) : null,
            'is_secret' => $secret ? 1 : 0,
            'managed' => 1,
            'updated_at' => gmdate('Y-m-d H:i:s'),
        ];
        if ($this->db->scalar('SELECT 1 FROM site_env WHERE site_id = ? AND name = ?', [$siteId, $name])) {
            $this->db->update('site_env', $row, 'site_id = ? AND name = ?', [$siteId, $name]);
        } else {
            $this->db->insert('site_env', $row + ['site_id' => $siteId, 'name' => $name]);
        }
    }

    private function sealFor(int $serverId, string $secret): string
    {
        $key = (string) ($this->db->scalar('SELECT public_key FROM servers WHERE id = ?', [$serverId]) ?? '');
        if ($key === '') {
            throw new ValidationException(['wordpress' => 'The site\'s server has no key yet.']);
        }
        return Sealer::seal($secret, $key);
    }
}
