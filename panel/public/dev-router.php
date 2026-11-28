<?php
// Router for PHP's built-in server during development only:
//   MH_CONFIG=./config.dev.php php -S 127.0.0.1:8080 -t public public/dev-router.php
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
if ($path !== '/' && is_file(__DIR__ . $path) && str_starts_with($path, '/assets/')) {
    return false;
}
require __DIR__ . '/index.php';
