<?php
declare(strict_types=1);

/**
 * ManageHost bootstrap: autoloader, config and error handling.
 * Shared by the web front controller, the CLI and the provisioning worker.
 */

define('MH_ROOT', __DIR__);
define('MH_VERSION', trim((string) @file_get_contents(MH_ROOT . '/VERSION')) ?: 'dev');

if (PHP_VERSION_ID < 80300) {
    fwrite(STDERR, "ManageHost requires PHP 8.3 or newer (8.5 recommended).\n");
    exit(1);
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'ManageHost\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $file = MH_ROOT . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($file)) {
        require $file;
    }
});

require MH_ROOT . '/src/helpers.php';
require MH_ROOT . '/src/icons.php';

ManageHost\Core\Config::load(getenv('MH_CONFIG') ?: '/etc/managehost/config.php');

date_default_timezone_set(ManageHost\Core\Config::get('app.timezone', 'UTC'));

