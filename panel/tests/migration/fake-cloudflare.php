<?php
declare(strict_types=1);

/**
 * The in-memory Cloudflare stand-in (tests/FakeCloudflare.php) served over
 * HTTP, its state kept in a file, so an installer and two servers can share
 * one fake account. For the migration test only:
 *   MH_FAKE_CF_STATE=/tmp/cf.state php -S 172.17.0.1:8787 fake-cloudflare.php
 * Extra routes: POST /__seed/zone?name=…, GET /__dump (JSON of zones and records).
 */
require dirname(__DIR__) . '/FakeCloudflare.php';

$state = getenv('MH_FAKE_CF_STATE') ?: sys_get_temp_dir() . '/mh-fake-cf.state';
$lock = fopen("{$state}.lock", 'c');
flock($lock, LOCK_EX);
$fake = is_file($state) ? unserialize((string) file_get_contents($state)) : null;
if (!$fake instanceof FakeCloudflare) {
    $fake = new FakeCloudflare();
}
$uri = (string) $_SERVER['REQUEST_URI'];
header('Content-Type: application/json');
if (str_starts_with($uri, '/__seed/zone')) {
    parse_str((string) parse_url($uri, PHP_URL_QUERY), $q);
    echo json_encode(['id' => $fake->addZone((string) $q['name'])]);
} elseif ($uri === '/__dump') {
    echo json_encode(['zones' => $fake->zones, 'records' => $fake->records], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
} else {
    $payload = (string) file_get_contents('php://input');
    [$status, $body] = $fake->handle((string) $_SERVER['REQUEST_METHOD'], 'http://fake' . $uri, [], $payload !== '' ? $payload : null);
    http_response_code($status);
    echo $body;
}
// The throwaway Origin CA keys can't be serialized; a new CA per request is fine for a test.
(function (): void {
    $this->caKey = null;
    $this->caCert = null;
})->call($fake);
file_put_contents($state, serialize($fake));
flock($lock, LOCK_UN);
