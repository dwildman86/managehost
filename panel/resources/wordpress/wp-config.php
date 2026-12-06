<?php
/**
 * Managed by ManageHost — changes will be overwritten.
 *
 * WordPress's settings for this site come from its environment (shared/.env, set from the site's
 * Environment tab in ManageHost): the database, the salts, the site address. This file is outside the
 * web root and belongs to root, so neither visitors nor WordPress itself can read it over the web or
 * change it. WordPress finds it one folder above its own (public/wp-config.php must not exist).
 */

(static function (): void {
    $file = __DIR__ . '/shared/.env';
    $lines = is_readable($file) ? (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) : [];
    foreach ($lines as $line) {
        if (!preg_match('/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,63})\s*=\s*(.*?)\s*$/', $line, $m)) {
            continue;
        }
        [, $name, $value] = $m;
        if (strlen($value) >= 2 && $value[0] === '"' && substr($value, -1) === '"') {
            $value = preg_replace_callback('/\\\\(.)/s', static fn (array $c): string => $c[1] === 'n' ? "\n" : $c[1], substr($value, 1, -1));
        } elseif (strlen($value) >= 2 && $value[0] === "'" && substr($value, -1) === "'") {
            $value = substr($value, 1, -1);
        } else {
            $value = preg_replace('/\s+#.*$/', '', $value);
        }
        $_ENV[$name] = $_SERVER[$name] = (string) $value;
    }
})();

if (!function_exists('managehost_env')) {
    /** A setting from the environment, or the default. */
    function managehost_env(string $name, string $default = ''): string
    {
        $value = $_ENV[$name] ?? getenv($name);
        return is_string($value) && $value !== '' ? $value : $default;
    }
}

define('DB_NAME', managehost_env('DB_NAME'));
define('DB_USER', managehost_env('DB_USER'));
define('DB_PASSWORD', managehost_env('DB_PASSWORD'));
// TCP, as the rest of the platform: a database cluster publishes DB_HOST=127.0.0.1 and its proxy's DB_PORT.
define('DB_HOST', managehost_env('DB_HOST', '127.0.0.1') . (preg_match('/^\d{1,5}$/', managehost_env('DB_PORT')) ? ':' . managehost_env('DB_PORT') : ''));
define('DB_CHARSET', managehost_env('DB_CHARSET', 'utf8mb4'));
define('DB_COLLATE', managehost_env('DB_COLLATE'));

$table_prefix = preg_match('/^[A-Za-z0-9_]{1,32}$/', managehost_env('DB_PREFIX', 'wp_')) ? managehost_env('DB_PREFIX', 'wp_') : 'wp_';

foreach (['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'] as $managehost_key) {
    if (managehost_env($managehost_key) !== '') {
        define($managehost_key, managehost_env($managehost_key));
    }
}
unset($managehost_key);

if (managehost_env('WP_HOME') !== '') {
    define('WP_HOME', rtrim(managehost_env('WP_HOME'), '/'));
    define('WP_SITEURL', rtrim(managehost_env('WP_SITEURL', managehost_env('WP_HOME')), '/'));
}
define('WP_ENVIRONMENT_TYPE', in_array(managehost_env('WP_ENV'), ['local', 'development', 'staging', 'production'], true) ? managehost_env('WP_ENV') : 'production');

// Code changes only from the ManageHost panel (WP-CLI, run as the site's user): the dashboard can't
// install, update or edit plugins, themes or core, so a stolen admin login can't plant code either.
define('DISALLOW_FILE_EDIT', true);
define('DISALLOW_FILE_MODS', !(defined('WP_CLI') && WP_CLI));
define('AUTOMATIC_UPDATER_DISABLED', true);

// WP-Cron runs every minute from the site's scheduler, not on visitors' page loads.
define('DISABLE_WP_CRON', true);

define('FORCE_SSL_ADMIN', true);
define('WP_DEBUG', managehost_env('WP_DEBUG') === 'true');
define('WP_DEBUG_DISPLAY', false);
define('WP_DEBUG_LOG', WP_DEBUG ? __DIR__ . '/logs/php-error.log' : false);
if (managehost_env('WP_MEMORY_LIMIT') !== '' && preg_match('/^\d{2,4}M$/', managehost_env('WP_MEMORY_LIMIT'))) {
    define('WP_MEMORY_LIMIT', managehost_env('WP_MEMORY_LIMIT'));
}

if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/public/');
}

require_once ABSPATH . 'wp-settings.php';
