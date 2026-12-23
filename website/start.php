<?php
declare(strict_types=1);

/**
 * "Start now" on the pricing page: sends people to the panel's sign-up form
 * with their plan chosen. The panel's address comes from PANEL_URL in the
 * site's environment (.env one folder up), or 'panel_url' in
 * contact-config.php. Without one, sign-up isn't open yet: the quote form.
 */
$plan = in_array($_GET['plan'] ?? '', ['app', 'essential', 'production'], true) ? $_GET['plan'] : 'app';
$url = '';
$envFile = dirname(__DIR__) . '/.env';
foreach (is_readable($envFile) ? (file($envFile, FILE_IGNORE_NEW_LINES) ?: []) : [] as $line) {
    if (preg_match('/^\s*(?:export\s+)?PANEL_URL\s*=\s*["\']?([^"\'\s#]+)/', $line, $m)) {
        $url = $m[1];
    }
}
if ($url === '' && is_file(__DIR__ . '/contact-config.php')) {
    $url = (string) (((array) require __DIR__ . '/contact-config.php')['panel_url'] ?? '');
}
if (!preg_match('#^https://[a-z0-9.-]+(:\d+)?$#i', rtrim($url, '/'))) {
    header('Location: contact.html?type=product', true, 302);
    exit;
}
header('Location: ' . rtrim($url, '/') . '/signup?plan=' . $plan, true, 302);
