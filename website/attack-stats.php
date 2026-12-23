<?php
declare(strict_types=1);

/**
 * Attacks stopped across the platform in the last 7 days, for the counter on
 * the home and security pages. Asks the panel (PANEL_URL, as start.php does,
 * or our own panel when it isn't set)
 * from this server, so visitors' browsers never talk to the panel, and keeps
 * the answer for 10 minutes. Only the panel's rounded totals are passed on.
 * If the panel can't be reached, the last answer is used for up to a day;
 * after that the counter stays hidden rather than showing old numbers.
 */
const FRESH = 600;
const STALE = 86400;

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
if ($url === '') {
    $url = (string) (getenv('PANEL_URL') ?: '');
}
// The counter shows our own platform's figures, so it needn't wait for PANEL_URL (which also
// turns on "Start now" sign-ups): without one, ask our panel. STATS_PANEL_URL overrides both.
$url = (string) (getenv('STATS_PANEL_URL') ?: ($url !== '' ? $url : 'https://panel.wildye.com'));

$cache = sys_get_temp_dir() . '/wildye-attack-stats.json';
$read = static function () use ($cache): ?array {
    $d = is_file($cache) ? json_decode((string) @file_get_contents($cache), true) : null;
    return is_array($d) && isset($d['fetched']) ? $d : null;
};
$clean = static function (mixed $d): ?array {
    if (!is_array($d) || !is_int($d['total'] ?? null) || !is_string($d['updated'] ?? null)) {
        return null;
    }
    $out = [];
    foreach (['days', 'total', 'edge', 'firewall', 'bans'] as $k) {
        $out[$k] = max(0, (int) ($d[$k] ?? 0));
    }
    $out['updated'] = preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $d['updated']) ? $d['updated'] : gmdate('Y-m-d\TH:i:s\Z');
    return $out;
};

$cached = $read();
$data = $cached !== null && time() - (int) $cached['fetched'] < FRESH ? $cached['data'] : null;
if ($data === null && preg_match('#^https://[a-z0-9.-]+(:\d+)?$#i', rtrim($url, '/'))) {
    // A user agent of its own: the edge challenges requests without one (SecurityManager), which would hide the counter.
    $ctx = stream_context_create(['http' => ['timeout' => 4, 'ignore_errors' => false, 'user_agent' => 'WILDYE-website/1.0 (+attack-stats)', 'header' => "Accept: application/json\r\n"]]);
    $fresh = $clean(json_decode((string) @file_get_contents(rtrim($url, '/') . '/public/attack-stats', false, $ctx), true));
    if ($fresh !== null) {
        $data = $fresh;
        $tmp = $cache . '.' . getmypid();
        if (@file_put_contents($tmp, json_encode(['fetched' => time(), 'data' => $data])) !== false) {
            @rename($tmp, $cache);
        }
    }
}
if ($data === null && $cached !== null && time() - (int) $cached['fetched'] < STALE) {
    $data = $cached['data'];
}

header('Content-Type: application/json');
header('X-Robots-Tag: noindex');
if ($data === null) {
    header('Cache-Control: no-store');
    http_response_code(503);
    echo '{}';
    exit;
}
header('Cache-Control: public, max-age=' . FRESH);
echo json_encode($data);
