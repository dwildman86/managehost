<?php
declare(strict_types=1);

use ManageHost\Provisioning\AppPresets;
use ManageHost\Provisioning\Environments;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\SiteCommand;
use ManageHost\Provisioning\Templates;
use ManageHost\Provisioning\Waf;
use ManageHost\Provisioning\WordPress;
use ManageHost\Services\WordPressService;

function wp_vhost(array $site): string
{
    return Templates::render('nginx-site.conf', [
        'domain' => 'wp.example', 'serverNames' => ['wp.example'], 'root' => '/home/sites/mh_site9/public', 'socket' => '/run/php/mh_site9.sock',
        'certificate' => '/etc/c.pem', 'privateKey' => '/etc/k.pem', 'logDir' => '/home/sites/mh_site9/logs', 'originPulls' => false, 'originPullCa' => '',
        'suspended' => false, 'preset' => AppPresets::nginx($site),
    ]);
}

/** Run a PHP script in its own process. @param list<string> $args @return array{int, string} */
function wp_php(array $args): array
{
    $p = proc_open([PHP_BINARY, ...$args], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $out = (string) stream_get_contents($pipes[1]);
    $err = (string) stream_get_contents($pipes[2]);
    $code = proc_close($p);
    return [$code, $code === 0 ? $out : $out . $err]; // a successful run's stderr is the plugin's own error_log()
}

test('wordpress: presets are valid choices with their own deploy settings and WP-Cron from the scheduler', function () {
    assert_true(AppPresets::valid(AppPresets::WORDPRESS) && AppPresets::valid(AppPresets::BEDROCK));
    assert_same(['docroot' => '.', 'shared_paths' => ['wp-content/uploads'], 'scheduler' => 'wp cron event run --due-now --quiet'], AppPresets::deploy(AppPresets::WORDPRESS));
    assert_same(['docroot' => 'web', 'shared_paths' => ['web/app/uploads'], 'scheduler' => 'wp cron event run --due-now --quiet'], AppPresets::deploy(AppPresets::BEDROCK));
    assert_true(AppPresets::isWordPress(['app_preset' => 'wordpress']) && AppPresets::isWordPress(['app_preset' => 'wordpress-bedrock']));
    assert_true(!AppPresets::isWordPress(['app_preset' => AppPresets::DESK]) && !AppPresets::isWordPress([]));
    assert_same(['core' => 'wp/', 'content' => 'app'], AppPresets::wordpressLayout(['app_preset' => AppPresets::BEDROCK]));
    assert_same([], AppPresets::phpEnv(['app_preset' => AppPresets::WORDPRESS], '/h'), 'no secrets in the FPM pool: they come from shared/.env');
});

test('wordpress: the vhost hides the installer, xmlrpc and version files, and never runs PHP where plugins write', function () {
    $v = wp_vhost(['app_preset' => AppPresets::WORDPRESS]);
    assert_true(str_contains($v, 'location ~ ^/(?:xmlrpc\.php|readme\.html|license\.txt|wp-admin/install\.php|wp-admin/setup-config\.php)$ { deny all; }'), $v);
    assert_true(str_contains($v, 'location ~* ^/wp-includes/(?!js/tinymce/wp-tinymce\.php$).+\.php$ { return 404; }'));
    assert_true(str_contains($v, 'location ~* ^/wp-content/(?:upgrade|upgrade-temp-backup|cache|backups?|languages|wflogs|uploads)/.*\.(?:php\d?|phtml|phar)$ { return 404; }'));
    assert_true(str_contains($v, 'if ($request_uri ~* "^/(?:index\.php)?\?(?:.*&)?author=\d") { return 403; }'));
    assert_true(str_contains($v, '(?:wp-config\.php|wp-config-sample\.php|composer\.json'), 'wp-config.php is never served');
    assert_true(strpos($v, 'wp-includes/(?!') < strpos($v, 'location ~ \.php$'), 'before PHP runs anything');
    $b = wp_vhost(['app_preset' => AppPresets::BEDROCK]);
    assert_true(str_contains($b, '^/wp/(?:xmlrpc\.php') && str_contains($b, '^/wp/wp-includes/(?!') && str_contains($b, '^/app/(?:upgrade|'), $b);
    $plain = wp_vhost([]);
    assert_true(!str_contains($plain, 'wp-includes') && !str_contains($plain, 'author='), 'other sites are unchanged');
});

test('wordpress: the WAF switches on the Core Rule Set\'s WordPress rules and every preset exclusion is valid', function () {
    $rules = Waf::render(['domain' => 'wp.example', 'waf_mode' => 'block', 'app_preset' => AppPresets::WORDPRESS], []);
    assert_true(str_contains((string) $rules, 'setvar:tx.crs_exclusions_wordpress=1'), (string) $rules);
    assert_true(!str_contains((string) Waf::render(['domain' => 'x.example', 'waf_mode' => 'block'], []), 'crs_exclusions_wordpress'));
    foreach ([AppPresets::WORDPRESS, AppPresets::BEDROCK] as $preset) {
        $rows = AppPresets::wafExclusions($preset);
        assert_true(count($rows) >= 8, $preset);
        foreach ($rows as [$path, $ids, $fields, $note]) {
            assert_true(Waf::validPath($path) && Waf::validRules($ids), "{$path} {$ids}");
            assert_true($fields === '' || (Waf::targets($fields) !== null && !Waf::hasRange($ids)), "{$path} {$fields}");
            assert_true($note !== '' && strlen($note) <= 255, $note);
        }
    }
    $paths = array_column(AppPresets::wafExclusions(AppPresets::BEDROCK), 0);
    assert_true(in_array('/wp/wp-admin/post.php', $paths, true) && !in_array('/wp-admin/post.php', $paths, true), 'Bedrock serves wp-admin under /wp');
    // Shoppers' notes: only the two rules plain English trips, never whole families.
    foreach (AppPresets::wafExclusions(AppPresets::WORDPRESS) as [$path, $ids, $fields]) {
        if (str_contains($fields, 'customer_note') || str_contains($fields, 'order_comments')) {
            assert_same('932115,942350', $ids);
        }
    }
});

test('wordpress: wp-config.php reads the site\'s .env, and only WP-CLI may change code', function () {
    $home = sys_get_temp_dir() . '/mh-wp-' . bin2hex(random_bytes(4));
    mkdir("{$home}/shared", 0700, true);
    mkdir("{$home}/public", 0700, true);
    copy(WordPress::resource('wp-config.php'), "{$home}/wp-config.php");
    $env = "# Managed by ManageHost\n" . implode("\n", [
        'DB_NAME=' . Environments::quote('u7_wp'), 'DB_USER=' . Environments::quote('u7_wp'), 'DB_PASSWORD=' . Environments::quote('p"a$s\\w\'ord'),
        'DB_PREFIX=' . Environments::quote('wpx_'), 'WP_HOME=' . Environments::quote('https://wp.example/'), 'AUTH_KEY=' . Environments::quote('k1'),
        'WP_ENV=' . Environments::quote('staging'), 'DB_PORT=' . Environments::quote('6033'), "PLAIN=bare value # comment", "SINGLE='a \$b'",
    ]) . "\n";
    file_put_contents("{$home}/shared/.env", $env);
    file_put_contents("{$home}/public/wp-settings.php", '<?php echo json_encode(["DB_NAME" => DB_NAME, "DB_PASSWORD" => DB_PASSWORD, "DB_HOST" => DB_HOST, "prefix" => $table_prefix,'
        . ' "home" => WP_HOME, "siteurl" => WP_SITEURL, "auth" => AUTH_KEY, "nonce" => defined("NONCE_KEY"), "env" => WP_ENVIRONMENT_TYPE, "mods" => DISALLOW_FILE_MODS,'
        . ' "edit" => DISALLOW_FILE_EDIT, "cron" => DISABLE_WP_CRON, "plain" => $_ENV["PLAIN"], "single" => $_ENV["SINGLE"]]);');
    try {
        [$code, $out] = wp_php([MH_ROOT . '/tests/fixtures/wordpress/config-harness.php', $home, "{$home}/public"]);
        assert_same(0, $code, $out);
        $c = json_decode($out, true);
        assert_same('u7_wp', $c['DB_NAME']);
        assert_same('p"a$s\\w\'ord', $c['DB_PASSWORD'], 'quoting survives the round trip');
        assert_same('127.0.0.1:6033', $c['DB_HOST'], 'TCP, with a cluster proxy\'s port');
        assert_same('wpx_', $c['prefix']);
        assert_same('https://wp.example', $c['home']);
        assert_same('https://wp.example', $c['siteurl']);
        assert_same('k1', $c['auth']);
        assert_true($c['nonce'] === false, 'a salt that isn\'t set stays undefined (WordPress then keeps its own)');
        assert_same('staging', $c['env']);
        assert_true($c['mods'] === true && $c['edit'] === true && $c['cron'] === true, 'wp-admin can\'t change code');
        assert_same('bare value', $c['plain']);
        assert_same('a $b', $c['single']);
        [, $out] = wp_php([MH_ROOT . '/tests/fixtures/wordpress/config-harness.php', $home, "{$home}/public", 'cli']);
        assert_true(json_decode($out, true)['mods'] === false, 'WP-CLI (the panel) can');
    } finally {
        exec('rm -rf ' . escapeshellarg($home));
    }
});

/** @param array<string, mixed> $case @return array<string, mixed> */
function wp_mail_case(array $case): array
{
    $file = tempnam(sys_get_temp_dir(), 'mh-wpmail');
    file_put_contents($file, json_encode($case + ['plugin' => WordPress::resource(WordPress::MU_PLUGIN)]));
    try {
        [$code, $out] = wp_php([MH_ROOT . '/tests/fixtures/wordpress/mail-harness.php', $file]);
        assert_same(0, $code, $out);
        return json_decode($out, true) ?? throw new TestFailure($out);
    } finally {
        unlink($file);
    }
}

test('wordpress: wp_mail goes to the GhostParse API, with a contact form\'s visitor as Reply-To', function () {
    $attachment = tempnam(sys_get_temp_dir(), 'mh-att');
    file_put_contents($attachment, '%PDF-1.4 test');
    try {
        $r = wp_mail_case([
            'env' => ['GHOSTPARSE_API_KEY' => 'gp_test_key', 'GHOSTPARSE_FROM' => 'hello@shop.example'],
            'mail' => [
                'to' => 'Jane Smith <jane@example.com>, bob@example.org',
                'subject' => 'Order #1203 &amp; delivery',
                'message' => '<p>Thanks for your order.<br>It ships today.</p>',
                'headers' => ["From: Mary O'Connor <mary@visitor.example>", 'Cc: shop@shop.example', 'Content-Type: text/html; charset=UTF-8', 'X-Order: 1203', 'Evil: x'],
                'attachments' => ['invoice.pdf' => $attachment],
            ],
        ]);
    } finally {
        unlink($attachment);
    }
    assert_true($r['result'] === true, json_encode($r));
    assert_same(1, count($r['posts']));
    $post = $r['posts'][0];
    assert_same('https://ghostparse.com/v1/emails', $post['url']);
    assert_same('Bearer gp_test_key', $post['headers']['Authorization']);
    $b = $post['body'];
    assert_same(['address' => 'hello@shop.example', 'name' => 'Kirkby & District Shop'], $b['from'], 'sent from the verified address, not the visitor\'s');
    assert_same('mary@visitor.example', $b['headers']['Reply-To']);
    assert_same(['jane@example.com', 'bob@example.org'], $b['to']);
    assert_same(['shop@shop.example'], $b['cc']);
    assert_same('Order #1203 & delivery', $b['subject']);
    assert_true(str_contains($b['html'], '<br>') && str_contains($b['text'], "Thanks for your order.\nIt ships today."), json_encode($b));
    assert_same('1203', $b['headers']['X-Order']);
    assert_true(!isset($b['headers']['Evil']), 'only safe headers pass');
    assert_same([['filename' => 'invoice.pdf', 'content_type' => 'application/pdf', 'content' => base64_encode('%PDF-1.4 test')]], $b['attachments']);
    assert_same([['wp_mail_succeeded', null]], $r['actions']);
    // Hardening that comes with it.
    foreach (['pre_wp_mail', 'xmlrpc_enabled', 'rest_endpoints', 'login_errors', 'wp_sitemaps_add_provider'] as $hook) {
        assert_true(in_array($hook, $r['hooks'], true), $hook);
    }
    assert_same(['/wp/v2/posts'], $r['routes_anonymous'], 'visitors can\'t list users');
    assert_true(str_contains($r['login_error'], 'username, email address or password is incorrect') && !str_contains($r['login_error'], 'derek'));
});

test('wordpress: wp_mail sends plain text, splits big lists, and reports GhostParse\'s errors', function () {
    $r = wp_mail_case(['env' => ['GHOSTPARSE_API_KEY' => 'k', 'GHOSTPARSE_FROM' => 'news@shop.example', 'GHOSTPARSE_FROM_NAME' => 'Shop News'],
        'mail' => ['to' => array_map(static fn ($i) => "member{$i}@example.com", range(1, 120)), 'subject' => 'Hi', 'message' => "Plain\ntext"]]);
    assert_same(3, count($r['posts']), 'at most 50 recipients per email');
    assert_same(['news@shop.example'], $r['posts'][0]['body']['to']);
    assert_same(50, count($r['posts'][0]['body']['bcc']));
    assert_same(20, count($r['posts'][2]['body']['bcc']));
    assert_same("Plain\ntext", $r['posts'][0]['body']['text']);
    assert_true(!isset($r['posts'][0]['body']['html']));
    assert_same(['address' => 'news@shop.example', 'name' => 'Shop News'], $r['posts'][0]['body']['from']);

    $failed = wp_mail_case(['env' => ['GHOSTPARSE_API_KEY' => 'k', 'GHOSTPARSE_FROM' => 'news@shop.example'], 'status' => 422, 'mail' => ['to' => 'a@example.com', 'subject' => 'x', 'message' => 'y']]);
    assert_true($failed['result'] === false);
    assert_same([['wp_mail_failed', 'GhostParse: The sending domain is not verified']], $failed['actions']);

    $none = wp_mail_case(['env' => [], 'mail' => ['to' => 'a@example.com', 'subject' => 'x', 'message' => 'y']]);
    assert_true($none['result'] === null && $none['posts'] === [], 'without a key WordPress carries on as usual');
});

test('wordpress: inputs for WP-CLI are checked before they reach a command line', function () {
    assert_same('woocommerce', WordPress::package('woocommerce'));
    assert_same('https://downloads.example.com/premium-plugin.1.2.zip', WordPress::package('https://downloads.example.com/premium-plugin.1.2.zip'));
    foreach (['--require=/tmp/x.php', 'http://insecure.example/x.zip', 'https://127.0.0.1/x.zip', 'https://localhost/x.zip', '../x', 'a b'] as $bad) {
        assert_throws(ProvisioningException::class, static fn () => WordPress::package($bad), $bad);
    }
    assert_same('akismet', WordPress::slug('akismet'));
    assert_throws(ProvisioningException::class, static fn () => WordPress::slug('--exec=phpinfo()'));
    assert_same('jane.smith', WordPress::login('jane.smith'));
    assert_throws(ProvisioningException::class, static fn () => WordPress::login('-x'));
    assert_throws(ProvisioningException::class, static fn () => WordPress::email('not-an-email'));
    assert_same('wpx_', WordPress::tablePrefix("<?php\n\$table_prefix = 'wpx_';\n"));
    assert_same('wp_', WordPress::tablePrefix("<?php\n  \$table_prefix  = \"wp_\";\n"));
    assert_same(null, WordPress::tablePrefix("<?php\n// \$table_prefix = 'nope_';\n\$table_prefix = getenv('P');"));
    assert_same(['/usr/bin/php8.3', SiteCommand::WP_CLI, 'plugin', 'list'], SiteCommand::resolve('wp plugin list', '8.3'));
    $args = ['wp', 'search-replace', "it's", 'a "b"', '--x=1;2'];
    assert_same($args, SiteCommand::parse(implode(' ', array_map(SiteCommand::quote(...), $args))));
});

test('wordpress: the integrity check reports changed core files and stray PHP, not harmless extras', function () {
    $out = "Warning: File doesn't verify against checksum: wp-includes/version.php\nWarning: File should not exist: google1234.html\n"
        . "Warning: File should not exist: wp-includes/css/x.php\nWarning: File doesn't exist: wp-admin/about.php\nError: WordPress installation doesn't verify against checksums.";
    assert_same(['wp-includes/version.php was changed', "wp-includes/css/x.php isn't part of WordPress", 'wp-admin/about.php is missing'], WordPress::coreProblems($out));
    assert_same([], WordPress::coreProblems("Success: WordPress installation verifies against checksums.\n"));
});

test('wordpress: each release gets the must-use plugin, and classic WordPress a wp-config.php that loads the root-owned one', function () {
    $classic = WordPress::releaseScript(['app_preset' => AppPresets::WORDPRESS], 'releases/20261206-1');
    assert_true(str_contains($classic, "mkdir -p 'releases/20261206-1/wp-content/mu-plugins'"), $classic);
    assert_true(str_contains($classic, base64_encode((string) file_get_contents(WordPress::resource(WordPress::MU_PLUGIN)))));
    assert_true(str_contains($classic, "if [ ! -e 'releases/20261206-1/wp-config.php' ]"), 'a repository\'s own wp-config.php is left alone');
    assert_true(str_contains(WordPress::releaseStub(), "require dirname(__DIR__, 2) . '/wp-config.php';"));
    $bedrock = WordPress::releaseScript(['app_preset' => AppPresets::BEDROCK], 'releases/r');
    assert_true(str_contains($bedrock, "'releases/r/web/app/mu-plugins'") && !str_contains($bedrock, 'wp-config.php'), $bedrock);
    assert_same('', WordPress::releaseScript(['app_preset' => AppPresets::DESK], 'releases/r'));
    $script = "set -e\n" . $classic;
    $tmp = sys_get_temp_dir() . '/mh-rel-' . bin2hex(random_bytes(4));
    mkdir("{$tmp}/releases/20261206-1", 0755, true);
    try {
        exec('cd ' . escapeshellarg($tmp) . ' && bash -c ' . escapeshellarg($script) . ' 2>&1', $o, $code);
        assert_same(0, $code, implode("\n", $o));
        assert_same(hash_file('sha256', WordPress::resource(WordPress::MU_PLUGIN)), hash_file('sha256', "{$tmp}/releases/20261206-1/wp-content/mu-plugins/managehost.php"));
        assert_same(WordPress::releaseStub(), file_get_contents("{$tmp}/releases/20261206-1/wp-config.php"));
    } finally {
        exec('rm -rf ' . escapeshellarg($tmp));
    }
});

test('wordpress: the panel describes queued changes in plain words', function () {
    assert_same('Install plugin woocommerce', WordPressService::describe('plugin', ['action' => 'install', 'slug' => 'woocommerce']));
    assert_same('Update plugin (all)', WordPressService::describe('plugin', ['action' => 'update', 'slug' => '--all']));
    assert_same('Add user jane (editor)', WordPressService::describe('user', ['action' => 'create', 'login' => 'jane', 'role' => 'editor']));
    assert_same('Install WordPress with WooCommerce', WordPressService::describe('install', ['woocommerce' => true]));
    assert_true(WordPressService::managesCode(['app_preset' => 'wordpress', 'deploy_repo' => null]));
    assert_true(!WordPressService::managesCode(['app_preset' => 'wordpress', 'deploy_repo' => 'git@x:y.git']) && !WordPressService::managesCode(['app_preset' => 'wordpress-bedrock', 'deploy_repo' => null]));
});
