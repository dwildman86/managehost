<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * WordPress on the server: everything is done with WP-CLI as the site's own user, in the site's folder.
 *
 * Layouts (AppPresets):
 *  - classic, without git: WordPress in public/, its settings in a root-owned wp-config.php one folder up
 *    (outside the web root) that reads shared/.env. Plugins, themes and core are installed from the panel.
 *  - classic from git: the repository holds WordPress; each release gets a two-line wp-config.php that loads
 *    the same root-owned file. Code comes from the repository, so the panel doesn't install code there.
 *  - Bedrock from git: configured by shared/.env natively; code comes from composer.json.
 * Every layout gets the ManageHost must-use plugin (GhostParse mail, hardening).
 *
 * The panel reads the results from the wordpress_sites table: versions, plugins, themes, users and the last
 * integrity check (checksums from wordpress.org for core and plugins, and the must-use plugin's own hash).
 */
final class WordPress
{
    public const OPS = ['install', 'adopt', 'plugin', 'theme', 'user', 'core', 'verify', 'refresh', 'reinstall'];
    public const ROLES = ['administrator', 'editor', 'author', 'contributor', 'subscriber', 'shop_manager', 'customer'];
    public const MU_PLUGIN = 'managehost.php';
    public const TIMEOUT = 900;

    private SiteCommand $cli;
    /** @var array<string, mixed> */
    private array $site = [];

    public function __construct(
        private readonly Database $db,
        private readonly System $system,
        private readonly ?JobQueue $jobs = null,
    ) {
        $this->cli = new SiteCommand($system);
    }

    public static function resource(string $name): string
    {
        return MH_ROOT . '/resources/wordpress/' . basename($name);
    }

    /** The root-owned settings file of a classic site (one folder above public/ and the releases). */
    public static function configFile(string $home): string
    {
        return "{$home}/wp-config.php";
    }

    /** What a classic release's own wp-config.php contains: it loads the root-owned one. */
    public static function releaseStub(): string
    {
        return "<?php\n// Managed by ManageHost: WordPress's settings are in the site's environment, loaded by ../../wp-config.php.\nrequire dirname(__DIR__, 2) . '/wp-config.php';\n";
    }

    /**
     * Shell lines (run as the site user, in the site's home) that put the release's WordPress files in
     * place at build time: the must-use plugin, and for classic WordPress the small wp-config.php.
     * @param array<string, mixed> $site
     */
    public static function releaseScript(array $site, string $rel): string
    {
        $layout = AppPresets::wordpressLayout($site);
        if ($layout === null) {
            return '';
        }
        $webroot = $rel . (AppPresets::of($site) === AppPresets::BEDROCK ? '/web' : '');
        $mu = escapeshellarg("{$webroot}/{$layout['content']}/mu-plugins");
        $script = "mkdir -p {$mu}\n"
            . 'printf %s ' . escapeshellarg(base64_encode((string) file_get_contents(self::resource(self::MU_PLUGIN)))) . " | base64 -d > {$mu}/" . self::MU_PLUGIN . "\n";
        if (AppPresets::of($site) === AppPresets::WORDPRESS) {
            $stub = escapeshellarg("{$rel}/wp-config.php");
            $script .= "if [ ! -e {$stub} ]; then printf %s " . escapeshellarg(self::releaseStub()) . " > {$stub}; fi\n";
        }
        return $script;
    }

    /**
     * Node, every vhost write: the root-owned wp-config.php of a classic WordPress site (it holds no secrets:
     * it reads them from shared/.env when WordPress loads).
     * @param array<string, mixed> $site
     */
    public static function writeConfig(System $system, array $site): void
    {
        if (AppPresets::of($site) !== AppPresets::WORDPRESS) {
            return;
        }
        $user = (string) $site['system_user'];
        $group = posix_getgrnam($user);
        if ($group === false) {
            return; // the site isn't set up yet: its own setup writes this, with its group
        }
        $path = self::configFile(Paths::siteHome($user));
        $content = (string) file_get_contents(self::resource('wp-config.php'));
        if (is_link($path)) {
            $system->removeFile($path);
        }
        clearstatcache(true, $path);
        // Root's, readable by the site's group only: rewritten when the content, owner, group or mode is off.
        if (!is_file($path) || (string) file_get_contents($path) !== $content
            || fileowner($path) !== 0 || filegroup($path) !== $group['gid'] || (fileperms($path) & 0777) !== 0640) {
            $system->writeFile($path, $content, 0640, 'root', $user);
        }
    }

    /**
     * Node: carry out one operation, then record what the site has now.
     * @param array<string, mixed> $params
     */
    public function run(int $siteId, string $op, array $params): void
    {
        $this->site = (new NodeProvisioner($this->db, $this->system))->load($siteId);
        if (!AppPresets::isWordPress($this->site)) {
            throw new ProvisioningException('This site is not set up as a WordPress site');
        }
        if (!in_array($op, self::OPS, true)) {
            throw new ProvisioningException("Unknown WordPress operation {$op}");
        }
        self::writeConfig($this->system, $this->site);
        $codeChanged = false;
        try {
            $codeChanged = match ($op) {
                'install' => $this->install($params),
                'adopt' => $this->adopt($params),
                'plugin' => $this->plugin($params),
                'theme' => $this->theme($params),
                'user' => $this->user($params),
                'core' => $this->core($params),
                'reinstall' => $this->reinstallAll(),
                'verify', 'refresh' => false,
            };
            if ($this->panelManagesCode()) {
                $codeChanged = $this->ensureMuPlugin() || $codeChanged;
            }
            $this->inventory();
            if ($op !== 'refresh') {
                $this->verify();
            }
            $this->db->update('wordpress_sites', ['status' => 'ready', 'last_error' => null, 'updated_at' => gmdate('Y-m-d H:i:s')], 'site_id = ?', [$siteId]);
        } catch (DeferJob $e) {
            throw $e;
        } catch (\Throwable $e) {
            $this->record(['status' => in_array($op, ['install', 'adopt'], true) ? 'error' : 'ready', 'last_error' => mb_substr($e->getMessage(), 0, 2000)]);
            throw $e;
        } finally {
            if ($codeChanged && !empty($this->site['php_lock']) && $this->jobs !== null) {
                // New or removed PHP files: every server re-reads which ones may run.
                (new Placements($this->db))->fanOut($this->jobs, $siteId, 'site.vhost', ['php_refresh' => true], null);
                $this->system->log('PHP lock: refreshing the list of PHP files allowed to run, on every server');
            }
        }
    }

    // ------------------------------------------------------------ operations

    /** A new site: download WordPress into the empty public folder and install it. @param array<string, mixed> $p */
    private function install(array $p): bool
    {
        $this->requireClassicPanel('install WordPress');
        $this->waitForSettings((string) ($p['db_name'] ?? ''));
        $dir = $this->dir();
        $existing = array_values(array_diff(scandir($dir) ?: [], ['.', '..', 'index.html', 'index.php', '.well-known']));
        if (is_file("{$dir}/wp-load.php") || $existing !== []) {
            throw new ProvisioningException('public/ already has files in it (' . implode(', ', array_slice($existing, 0, 5)) . '). Use "Adopt existing WordPress" for a site that\'s already there, or empty the folder first.');
        }
        // ManageHost's placeholder page goes; WordPress brings its own index.php.
        $this->asSite('rm -f ' . escapeshellarg("{$dir}/index.html") . ' ' . escapeshellarg("{$dir}/index.php"));
        $locale = (string) ($p['locale'] ?? 'en_GB');
        $this->wp(['core', 'download', '--locale=' . (preg_match('/^[a-z]{2,3}(?:_[A-Z]{2})?$/', $locale) ? $locale : 'en_GB')]);
        // A database that already holds WordPress would keep its own administrator: "core install" skips it.
        if ($this->ok($this->wp(['core', 'is-installed'], false, false))) {
            throw new ProvisioningException('The site\'s database already has WordPress tables in it. Use "Adopt existing WordPress" for that site, or empty the database first.');
        }
        $password = Sealer::fromNode((string) $p['password']);
        try {
            $this->wp(['core', 'install', '--url=https://' . $this->site['domain'], '--title=' . (string) $p['title'],
                '--admin_user=' . (string) $p['admin_user'], '--admin_email=' . (string) $p['admin_email'], '--admin_password=' . $password, '--skip-email'], true, true, true);
        } finally {
            sodium_memzero($password);
        }
        $this->wp(['rewrite', 'structure', '/%postname%/']);
        $this->wp(['plugin', 'delete', 'hello'], false);
        if (!empty($p['woocommerce'])) {
            $this->wp(['plugin', 'install', 'woocommerce', '--activate']);
        }
        $this->system->log('WordPress is installed: sign in at https://' . $this->site['domain'] . '/wp-admin/');
        return true;
    }

    /**
     * WordPress that's already in public/ (copied over SFTP or by a migration) with its database imported:
     * its own wp-config.php leaves the web root, the settings come from the site's environment, and the
     * old address is replaced with this site's.
     * @param array<string, mixed> $p
     */
    private function adopt(array $p): bool
    {
        $this->requireClassicPanel('adopt WordPress');
        $this->waitForSettings((string) ($p['db_name'] ?? ''));
        $dir = $this->dir();
        if (!is_file("{$dir}/wp-load.php") || !is_dir("{$dir}/wp-includes")) {
            throw new ProvisioningException('There is no WordPress in public/ yet: copy the site\'s files there first (SFTP, or the file manager), with wp-config.php if you have it.');
        }
        $home = Paths::siteHome((string) $this->site['system_user']);
        $own = "{$dir}/wp-config.php";
        if (is_file($own) || is_link($own)) {
            $prefix = self::tablePrefix((string) @file_get_contents($own, false, null, 0, 262144));
            $want = (string) ($p['table_prefix'] ?? 'wp_');
            if ($prefix !== null && $prefix !== $want) {
                throw new ProvisioningException("This site's wp-config.php uses the table prefix {$prefix}, not {$want}. Adopt it again with the prefix {$prefix}.");
            }
            // Out of the web root, readable by the site only: it holds the old database password and salts.
            $kept = "{$home}/tmp/wp-config.original.php";
            $this->asSite('mv -f ' . escapeshellarg($own) . ' ' . escapeshellarg($kept) . ' && chmod 600 ' . escapeshellarg($kept));
            $this->system->log('moved the site\'s own wp-config.php out of the web root, to tmp/wp-config.original.php');
        }
        [$code, , $err] = $this->wp(['core', 'is-installed'], false);
        if ($code !== 0) {
            throw new ProvisioningException('WordPress can\'t find its tables in the site\'s database' . ($err !== '' ? ': ' . self::firstLine($err) : '') . '. Import the database (Databases → Import), check the table prefix, then adopt again.');
        }
        $new = 'https://' . $this->site['domain'];
        $olds = array_filter([rtrim((string) ($p['old_url'] ?? ''), '/')]);
        if ($olds === []) {
            // The addresses stored in the database: "option get home" would give WP_HOME, which is already the new one.
            [, $out] = $this->wp(['eval', 'global $wpdb; echo implode("\n", $wpdb->get_col("SELECT option_value FROM {$wpdb->options} WHERE option_name IN (\'home\', \'siteurl\')"));'], false);
            $olds = array_map(static fn ($u) => rtrim(trim($u), '/'), preg_split('/\R/', trim($out)) ?: []);
        }
        $replace = [];
        foreach ($olds as $old) {
            if ($old === '' || !preg_match('#^https?://[^\s/]+(?:/[^\s]*)?$#', $old)) {
                continue;
            }
            $replace[] = $old;
            $host = (string) parse_url($old, PHP_URL_HOST) . (parse_url($old, PHP_URL_PATH) ?? '');
            $replace[] = 'https://' . rtrim($host, '/');   // http:// sites often have https:// links too
            $replace[] = 'http://' . rtrim($host, '/');
        }
        // Longest first, so https://old.example/blog is replaced before https://old.example.
        // Never an address the new one contains (https://shop.example in https://shop.example.co.uk): it would replace the new links too.
        $replace = array_values(array_unique(array_filter($replace, static fn ($u) => !str_contains($new, $u))));
        usort($replace, static fn ($a, $b) => strlen($b) <=> strlen($a));
        foreach ($replace as $old) {
            $this->system->log("replacing {$old} with {$new} in the database");
            $this->wp(['search-replace', $old, $new, '--all-tables-with-prefix', '--skip-columns=guid', '--report-changed-only']);
        }
        $this->wp(['rewrite', 'flush'], false);
        $this->wp(['cache', 'flush'], false);
        // Plugins that only send mail over SMTP, or that try to update code from wp-admin, are left alone: listed for review.
        $this->system->log('adopted: settings now come from the site\'s environment; sign in at ' . $new . '/wp-admin/');
        return true;
    }

    /** @param array<string, mixed> $p */
    private function plugin(array $p): bool
    {
        $action = (string) ($p['action'] ?? '');
        $slug = (string) ($p['slug'] ?? '');
        if (in_array($action, ['install', 'update', 'delete'], true)) {
            $this->requireClassicPanel('install or update plugins');
        }
        return match ($action) {
            'install' => $this->installClean('plugin', $slug, !empty($p['activate'])),
            'update' => $this->ok($this->wp($slug === '--all' ? ['plugin', 'update', '--all'] : ['plugin', 'update', self::slug($slug)])),
            'delete' => $this->ok($this->wp(['plugin', 'uninstall', self::slug($slug), '--deactivate'])),  // as deleting in wp-admin: its uninstall routine runs
            'activate' => $this->noCode($this->wp(['plugin', 'activate', self::slug($slug)])),
            'deactivate' => $this->noCode($this->wp(['plugin', 'deactivate', self::slug($slug)])),
            default => throw new ProvisioningException("Unknown plugin action {$action}"),
        };
    }

    /**
     * Install a plugin or theme, or reinstall one that's there: into an empty folder, so files someone added to the
     * old copy (a web shell) don't survive. The old folder is kept aside until the new copy is in, and put back if
     * the install fails.
     */
    private function installClean(string $kind, string $slug, bool $activate): bool
    {
        $package = self::package($slug);
        $folder = $kind === 'plugin' ? 'plugins' : 'themes';
        $existing = preg_match('/^[a-z0-9][a-z0-9-]*$/', $package) ? $this->dir() . "/wp-content/{$folder}/{$package}" : null;
        $aside = null;
        if ($existing !== null && is_dir($existing) && !is_link($existing)) {
            $aside = $this->dir() . "/wp-content/upgrade/mh-reinstall-{$package}-" . bin2hex(random_bytes(4));
            $this->asSite('mkdir -p ' . escapeshellarg(dirname($aside)) . ' && mv ' . escapeshellarg($existing) . ' ' . escapeshellarg($aside));
            $this->system->log("reinstalling {$package}: the old copy is set aside until the new one is in");
        }
        try {
            $this->wp([$kind, 'install', $package, ...($activate ? ['--activate'] : []), '--force']);
        } catch (ProvisioningException $e) {
            if ($aside !== null) {
                $this->asSite('rm -rf ' . escapeshellarg((string) $existing) . ' && mv ' . escapeshellarg($aside) . ' ' . escapeshellarg((string) $existing));
            }
            throw $e;
        }
        if ($aside !== null) {
            $this->asSite('rm -rf ' . escapeshellarg($aside));
        }
        return true;
    }

    /**
     * After a break-in (incident runbook, step 5): clean copies of WordPress core, then of every plugin and theme
     * from WordPress.org, each into an empty folder so nothing planted inside survives. Those WordPress.org doesn't
     * have (premium, custom) are left as they are and listed: reinstall them from their vendor.
     */
    private function reinstallAll(): bool
    {
        $this->requireClassicPanel('reinstall WordPress');
        $this->core(['action' => 'reinstall']);
        $kept = [];
        foreach (['plugin', 'theme'] as $kind) {
            [, $out] = $this->wp([$kind, 'list', '--field=name'], false, false);
            foreach (array_filter(array_map('trim', explode("\n", $out))) as $name) {
                if (!preg_match('/^[a-z0-9][a-z0-9_-]*$/', $name)) {
                    continue;
                }
                [, $status] = $this->wp([$kind, 'get', $name, '--field=status'], false, false);
                if (in_array(trim($status), ['must-use', 'dropin'], true)) {
                    continue; // not installable packages (ManageHost's own must-use plugin is checked separately)
                }
                try {
                    $this->installClean($kind, $name, false);
                    if ($kind === 'plugin' && in_array(trim($status), ['active', 'active-network'], true)) {
                        $this->wp(['plugin', 'activate', $name], false, false); // reinstalling never changes what's switched on
                    }
                } catch (ProvisioningException) {
                    $kept[] = "{$kind} {$name}";
                }
            }
        }
        $this->system->log($kept === [] ? 'every plugin and theme reinstalled from WordPress.org'
            : 'not on WordPress.org, left as they are (reinstall these from their vendor): ' . implode(', ', $kept));
        return true;
    }

    /** @param array<string, mixed> $p */
    private function theme(array $p): bool
    {
        $action = (string) ($p['action'] ?? '');
        $slug = (string) ($p['slug'] ?? '');
        if (in_array($action, ['install', 'update', 'delete'], true)) {
            $this->requireClassicPanel('install or update themes');
        }
        return match ($action) {
            'install' => $this->installClean('theme', $slug, !empty($p['activate'])),
            'update' => $this->ok($this->wp($slug === '--all' ? ['theme', 'update', '--all'] : ['theme', 'update', self::slug($slug)])),
            'delete' => $this->ok($this->wp(['theme', 'delete', self::slug($slug)])),
            'activate' => $this->noCode($this->wp(['theme', 'activate', self::slug($slug)])),
            default => throw new ProvisioningException("Unknown theme action {$action}"),
        };
    }

    /** People who sign in to WordPress. Passwords are never set or shown here: WordPress emails a link. @param array<string, mixed> $p */
    private function user(array $p): bool
    {
        $action = (string) ($p['action'] ?? '');
        $id = (int) ($p['id'] ?? 0);
        $role = (string) ($p['role'] ?? '');
        if (in_array($action, ['create', 'role'], true) && !in_array($role, self::ROLES, true)) {
            throw new ProvisioningException('Choose a role from the list');
        }
        match ($action) {
            'create' => $this->wp(['user', 'create', self::login((string) $p['login']), self::email((string) $p['email']), '--role=' . $role, '--send-email']),
            'role' => $this->wp(['user', 'set-role', (string) self::id($id), $role]),
            'reset' => $this->wp(['user', 'reset-password', (string) self::id($id)]),
            'delete' => $this->wp(['user', 'delete', (string) self::id($id), '--reassign=' . self::id((int) ($p['reassign'] ?? 0)), '--yes']),
            default => throw new ProvisioningException("Unknown user action {$action}"),
        };
        return false;
    }

    /** @param array<string, mixed> $p */
    private function core(array $p): bool
    {
        $this->requireClassicPanel('update WordPress');
        $action = (string) ($p['action'] ?? 'update');
        if ($action === 'update') {
            $this->wp(['core', 'update', ...(!empty($p['minor']) ? ['--minor'] : [])]);
            $this->wp(['core', 'update-db']);
            return true;
        }
        if ($action === 'update-db') {
            $this->wp(['core', 'update-db']);
            return false;
        }
        if ($action === 'reinstall') {
            // Clean copies of this version's core files over any that were changed (wp-content is left alone).
            [, $version] = $this->wp(['core', 'version'], false, false);
            [, $locale] = $this->wp(['option', 'get', 'WPLANG'], false, false);
            $version = self::version($version) ?? throw new ProvisioningException('Couldn\'t read the WordPress version');
            $locale = preg_match('/^[a-z]{2,3}(?:_[A-Z]{2})?(?:_[a-z]+)?$/', trim($locale)) ? trim($locale) : 'en_US';
            $this->wp(['core', 'download', "--version={$version}", "--locale={$locale}", '--skip-content', '--force']);
            return true;
        }
        throw new ProvisioningException("Unknown core action {$action}");
    }

    // ------------------------------------------------------------ state

    /** Versions, plugins, themes and users, for the panel. */
    public function inventory(): void
    {
        [, $version] = $this->wp(['core', 'version'], false);
        [, $updates] = $this->wp(['core', 'check-update', '--format=json'], false);
        // A plugin's one-time setup on its first load after activation (WooCommerce's) can swallow WP-CLI's output: ask again.
        for ($try = 0; $try < 2; $try++) {
            [$pc, $plugins, $pe] = $this->wp(['plugin', 'list', '--format=json', '--fields=name,title,status,version,update,update_version'], false);
            if (self::json($plugins) !== null) {
                break;
            }
            $this->system->log("couldn't read the plugin list (exit {$pc})" . (trim($plugins . $pe) !== '' ? ': ' . mb_substr(trim($plugins . "\n" . $pe), 0, 1000) : ''));
        }
        [, $themes] = $this->wp(['theme', 'list', '--format=json', '--fields=name,title,status,version,update,update_version'], false);
        [, $users] = $this->wp(['user', 'list', '--format=json', '--fields=ID,user_login,user_email,display_name,roles,user_registered'], false);
        [, $home] = $this->wp(['option', 'get', 'home'], false);
        $update = self::json($updates);
        $this->record([
            'core_version' => self::version($version),
            'core_update' => is_array($update) && isset($update[0]['version']) ? self::version((string) $update[0]['version']) : null,
            'site_url' => mb_substr(trim($home), 0, 255) ?: null,
            'plugins' => self::encodeList(self::json($plugins), ['name', 'title', 'status', 'version', 'update', 'update_version']),
            'themes' => self::encodeList(self::json($themes), ['name', 'title', 'status', 'version', 'update', 'update_version']),
            'users' => self::encodeList(self::json($users), ['ID', 'user_login', 'user_email', 'display_name', 'roles', 'user_registered']),
            'inventory_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /**
     * Integrity: core and wordpress.org plugins against their published checksums, the must-use plugin
     * against ManageHost's copy, and no wp-config.php left in the web root.
     */
    public function verify(): void
    {
        $problems = [];
        [, $out, $err] = $this->wp(['core', 'verify-checksums', '--include-root'], false);
        foreach (self::coreProblems($out . "\n" . $err) as $line) {
            $problems[] = "WordPress core: {$line}";
        }
        [$code, $out] = $this->wp(['plugin', 'verify-checksums', '--all', '--format=json'], false);
        foreach ((array) self::json($out) as $row) {
            if (!is_array($row) || !isset($row['plugin_name'])) {
                continue;
            }
            $message = (string) ($row['message'] ?? '');
            // Plugins not on wordpress.org (premium, custom) have no published checksums: not a problem in itself.
            if (str_contains($message, 'Could not retrieve the checksums') || str_contains($message, 'could not be found')) {
                continue;
            }
            $problems[] = "plugin {$row['plugin_name']}: " . mb_substr((string) ($row['file'] ?? ''), 0, 200) . " {$message}";
        }
        $mu = $this->muPath();
        if ($mu !== null && (!is_file($mu) || hash_file('sha256', $mu) !== hash_file('sha256', self::resource(self::MU_PLUGIN)))) {
            $problems[] = 'the ManageHost must-use plugin is missing or was changed';
        }
        if (AppPresets::of($this->site) === AppPresets::WORDPRESS && empty($this->site['deploy_repo']) && is_file($this->dir() . '/wp-config.php')) {
            $problems[] = 'public/wp-config.php is back in the web root: WordPress reads it instead of the site\'s environment';
        }
        $problems = array_slice(array_values(array_unique($problems)), 0, 50);
        $this->record([
            'integrity' => $problems === [] ? 'ok' : 'changed',
            'integrity_detail' => $problems === [] ? null : mb_substr(implode("\n", $problems), 0, 60000),
            'checked_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->system->log($problems === [] ? 'integrity: every checked file matches' : 'integrity: ' . count($problems) . " problem(s)\n  " . implode("\n  ", array_slice($problems, 0, 20)));
    }

    // ------------------------------------------------------------ helpers

    /** Run WP-CLI. Fails on a non-zero exit when $check. @param list<string> $args @return array{int, string, string} */
    private function wp(array $args, bool $check = true, bool $show = true, bool $secret = false): array
    {
        $label = $secret ? 'wp ' . implode(' ', array_map(static fn ($a) => str_starts_with($a, '--admin_password=') ? '--admin_password=…' : $a, $args)) : 'wp ' . implode(' ', $args);
        if ($show) {
            $this->system->log('$ ' . mb_substr($label, 0, 300));
        }
        [$code, $out, $err] = $this->cli->capture($this->site, ['wp', ...$args, '--no-color'], $this->dir(), self::TIMEOUT);
        $err = self::stripNoise($err);
        if ($show && !str_contains(implode(' ', $args), '--format=json')) {
            $text = trim($out . ($err !== '' ? "\n" . $err : ''));
            if ($text !== '') {
                $this->system->log(mb_substr($text, -4000));
            }
        }
        if ($check && $code !== 0) {
            throw new ProvisioningException(($code === 124 ? 'WP-CLI ran out of time' : 'WP-CLI failed') . ': ' . self::firstLine($err !== '' ? $err : $out));
        }
        return [$code, $out, $err];
    }

    /** @param array{int, string, string} $result */
    private function ok(array $result): bool
    {
        return $result[0] === 0;
    }

    /** Done, and no files changed (activating, switching theme). @param array{int, string, string} $result */
    private function noCode(array $result): bool
    {
        return false;
    }

    /** Where WP-CLI runs: public/ (classic without git) or the live release. */
    private function dir(): string
    {
        $home = Paths::siteHome((string) $this->site['system_user']);
        return !empty($this->site['deploy_repo']) ? "{$home}/current" : "{$home}/public";
    }

    /** Code changes from the panel only where nothing else owns the code (git: the repository does). */
    private function panelManagesCode(): bool
    {
        return AppPresets::of($this->site) === AppPresets::WORDPRESS && empty($this->site['deploy_repo']);
    }

    private function requireClassicPanel(string $what): void
    {
        if (!$this->panelManagesCode()) {
            throw new ProvisioningException("This site's code comes from its git repository: {$what} there (Bedrock: composer.json), then deploy.");
        }
    }

    private function muPath(): ?string
    {
        if (!empty($this->site['deploy_repo'])) {
            $layout = AppPresets::wordpressLayout($this->site);
            return $layout === null ? null : $this->dir() . (AppPresets::of($this->site) === AppPresets::BEDROCK ? '/web/' : '/') . $layout['content'] . '/mu-plugins/' . self::MU_PLUGIN;
        }
        return $this->dir() . '/wp-content/mu-plugins/' . self::MU_PLUGIN;
    }

    /** Put ManageHost's must-use plugin in place (as the site user). Returns whether it changed. */
    private function ensureMuPlugin(): bool
    {
        $path = (string) $this->muPath();
        $source = self::resource(self::MU_PLUGIN);
        if (is_file($path) && !is_link($path) && hash_file('sha256', $path) === hash_file('sha256', $source)) {
            return false;
        }
        $dir = dirname($path);
        // Written by the site user (it owns wp-content), from ManageHost's copy on stdin.
        $this->asSite('mkdir -p ' . escapeshellarg($dir) . ' && rm -f ' . escapeshellarg($path) . ' && cat > ' . escapeshellarg($path), $source);
        $this->system->log('installed the ManageHost must-use plugin (GhostParse mail, hardening)');
        return true;
    }

    /** A short shell script as the site user (root never writes inside the customer's folders). */
    private function asSite(string $script, ?string $stdinFile = null): void
    {
        $user = (string) $this->site['system_user'];
        [$code, $out] = $this->system->run(['runuser', '-u', $user, '--', 'env', '-i', 'PATH=/usr/bin:/bin', '/bin/bash', '-c', "set -e\numask 027\n{$script}"], false, $stdinFile);
        if ($code !== 0) {
            throw new ProvisioningException('Failed: ' . trim($out));
        }
    }

    /**
     * The database and its settings are created alongside this job: wait until the database exists and
     * shared/.env names it (written by another job on every server).
     */
    private function waitForSettings(string $dbName): void
    {
        if ($dbName === '') {
            return;
        }
        // A new site (WordPress chosen on the New site form) finishes its own setup first: home, PHP pool, vhost.
        $status = (string) ($this->db->scalar('SELECT status FROM sites WHERE id = ?', [$this->site['id']]) ?? '');
        if ($status === 'pending') {
            throw new DeferJob(10, 'waiting for the site to be set up');
        }
        $database = $this->db->first('SELECT id, status FROM `databases` WHERE name = ?', [$dbName]);
        $status = $database['status'] ?? null;
        // A new password (adopting) must be set in MySQL before WordPress connects with it.
        if ($database !== null && $this->db->scalar("SELECT 1 FROM jobs WHERE database_id = ? AND type IN ('database.create','database.password') AND status IN ('queued','running') LIMIT 1", [$database['id']])) {
            throw new DeferJob(10, "waiting for the database {$dbName} to be set up");
        }
        // ...and the site's .env rewritten with it: publishing queues env_sync, which queues write_env after this job.
        if ($this->db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type IN ('site.env_sync','site.write_env') AND status IN ('queued','running') LIMIT 1", [$this->site['id']])) {
            throw new DeferJob(10, 'waiting for the site\'s settings (shared/.env) to be written');
        }
        $env = Paths::siteHome((string) $this->site['system_user']) . '/shared/.env';
        $named = is_file($env) && str_contains((string) file_get_contents($env), 'DB_NAME=' . Environments::quote($dbName));
        if ($status === 'failed') {
            throw new ProvisioningException("Creating the database {$dbName} failed: see the Jobs page");
        }
        if ($status !== 'active' || !$named) {
            throw new DeferJob(10, $status !== 'active' ? "waiting for the database {$dbName}" : 'waiting for the site\'s settings (shared/.env)');
        }
    }

    /** @param array<string, mixed> $fields */
    private function record(array $fields): void
    {
        $id = (int) $this->site['id'];
        $fields['updated_at'] = gmdate('Y-m-d H:i:s');
        if ($this->db->scalar('SELECT 1 FROM wordpress_sites WHERE site_id = ?', [$id])) {
            $this->db->update('wordpress_sites', $fields, 'site_id = ?', [$id]);
        } else {
            $this->db->insert('wordpress_sites', $fields + ['site_id' => $id]);
        }
    }

    /** The table prefix a wp-config.php sets, read as text (never run). */
    public static function tablePrefix(string $config): ?string
    {
        return preg_match('/^\s*\$table_prefix\s*=\s*([\'"])([A-Za-z0-9_]{1,32})\1\s*;/m', $config, $m) ? $m[2] : null;
    }

    /** A wordpress.org slug, or an https link to a .zip (premium plugins and themes). */
    public static function package(string $value): string
    {
        $value = trim($value);
        if (preg_match('/^[a-z0-9][a-z0-9_-]{0,99}$/', $value)) {
            return $value;
        }
        if (preg_match('#^https://[A-Za-z0-9.-]+(?::\d+)?/[^\s\'"<>]{1,500}$#', $value) && strlen($value) <= 600 && !preg_match('#^https://(?:localhost|127\.|10\.|192\.168\.|169\.254\.)#i', $value)) {
            return $value;
        }
        throw new ProvisioningException('Enter a wordpress.org slug (like woocommerce) or an https link to a .zip file');
    }

    public static function slug(string $value): string
    {
        $value = trim($value);
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/', $value)) {
            throw new ProvisioningException('Invalid plugin or theme name');
        }
        return $value;
    }

    public static function login(string $value): string
    {
        $value = trim($value);
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.@-]{1,59}$/', $value)) {
            throw new ProvisioningException('Usernames use letters, digits and . _ - @ (2–60 characters)');
        }
        return $value;
    }

    public static function email(string $value): string
    {
        $value = trim($value);
        if (filter_var($value, FILTER_VALIDATE_EMAIL) === false || strlen($value) > 100) {
            throw new ProvisioningException('Enter a valid email address');
        }
        return $value;
    }

    private static function id(int $id): int
    {
        if ($id < 1) {
            throw new ProvisioningException('Choose a user');
        }
        return $id;
    }

    private static function version(string $v): ?string
    {
        $v = trim($v);
        return preg_match('/^\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?$/', $v) ? $v : null;
    }

    /** WP-CLI's JSON is one line; plugins can print notices (database errors, deprecations) before or after it. */
    private static function json(string $out): mixed
    {
        // A notice printed without a newline (WooCommerce's database errors) can share the JSON's line.
        foreach (preg_split('/\R/', $out) ?: [] as $line) {
            $line = rtrim($line);
            if (!preg_match_all('/\[\{|\[\]|\{"/', $line, $m, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            foreach ($m[0] as [, $offset]) {
                $data = json_decode(substr($line, $offset), true);
                if (is_array($data)) {
                    return $data;
                }
            }
        }
        return null;
    }

    /** @param list<string> $keys */
    private static function encodeList(mixed $rows, array $keys): ?string
    {
        if (!is_array($rows)) {
            return null;
        }
        $clean = [];
        foreach (array_slice($rows, 0, 2000) as $row) {
            if (is_array($row)) {
                $clean[] = array_map(static fn ($v) => is_scalar($v) || $v === null ? mb_substr((string) $v, 0, 300) : '', array_intersect_key($row, array_flip($keys)));
            }
        }
        return json_encode($clean, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) ?: null;
    }

    private static function stripNoise(string $err): string
    {
        // PHP deprecation notices from old plugins drown out WP-CLI's own message.
        return trim(implode("\n", array_filter(explode("\n", $err), static fn ($l) => !preg_match('/^(?:PHP )?(?:Deprecated|Notice|Strict Standards):/', $l))));
    }

    private static function firstLine(string $text): string
    {
        foreach (explode("\n", trim($text)) as $line) {
            if (str_starts_with(trim($line), 'Error:')) {
                return mb_substr(trim($line), 0, 500);
            }
        }
        return mb_substr(trim(explode("\n", trim($text))[0] ?? ''), 0, 500);
    }

    /**
     * The lines of `wp core verify-checksums --include-root` that matter: changed or missing core files, and
     * PHP files that core doesn't have in its folders (where web shells hide). Other extra files at the top
     * (verification pages, robots.txt, .user.ini) are normal.
     * @return list<string>
     */
    public static function coreProblems(string $output): array
    {
        $out = [];
        foreach (explode("\n", $output) as $line) {
            $line = trim($line);
            if (!preg_match('/^Warning: (File doesn\'t verify against checksum|File doesn\'t exist|File should not exist): (.+)$/', $line, $m)) {
                continue;
            }
            $file = trim($m[2]);
            if ($m[1] === 'File should not exist' && !preg_match('/\.(?:php\d?|phtml|phar)$/i', $file)) {
                continue;
            }
            $out[] = match ($m[1]) {
                'File should not exist' => "{$file} isn't part of WordPress",
                "File doesn't exist" => "{$file} is missing",
                default => "{$file} was changed",
            };
        }
        return array_slice($out, 0, 40);
    }
}
