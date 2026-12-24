<?php
declare(strict_types=1);

/**
 * The attack map on the security page: attacks in the hour to 15 minutes ago,
 * by country, with rounded counts. Asks the panel's /public/attack-map from
 * this server (found as attack-stats.php finds it), so visitors' browsers never
 * talk to the panel, and keeps the answer for 5 minutes. Only countries and
 * counts are passed on. If the panel can't be reached the last answer is used
 * for up to 2 hours; after that the map stays hidden.
 */
const FRESH = 300;
const STALE = 7200;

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

$cache = sys_get_temp_dir() . '/wildye-attack-map.json';
$read = static function () use ($cache): ?array {
    $d = is_file($cache) ? json_decode((string) @file_get_contents($cache), true) : null;
    return is_array($d) && isset($d['fetched']) ? $d : null;
};
$iso = static fn (mixed $v): ?string => is_string($v) && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $v) ? $v : null;
$clean = static function (mixed $d) use ($iso): ?array {
    if (!is_array($d) || !is_array($d['countries'] ?? null) || $iso($d['to'] ?? null) === null) {
        return null;
    }
    $rows = [];
    foreach (array_slice($d['countries'], 0, 60) as $c) {
        if (is_array($c) && is_string($c['cc'] ?? null) && preg_match('/^[A-Z]{2}$/', $c['cc'])) {
            $rows[] = ['cc' => $c['cc'], 'edge' => max(0, (int) ($c['edge'] ?? 0)), 'firewall' => max(0, (int) ($c['firewall'] ?? 0))];
        }
    }
    $home = is_array($d['home'] ?? null) ? $d['home'] : [];
    $label = is_string($home['label'] ?? null) && preg_match('/^[\p{L} .\'-]{1,40}$/u', $home['label']) ? $home['label'] : 'London';
    return [
        'from' => $iso($d['from'] ?? null) ?? $d['to'],
        'to' => $d['to'],
        'total' => array_sum(array_map(static fn ($r) => $r['edge'] + $r['firewall'], $rows)),
        'countries' => $rows,
        'home' => ['lon' => max(-180, min(180, (float) ($home['lon'] ?? -0.1))), 'lat' => max(-60, min(85, (float) ($home['lat'] ?? 51.5))), 'label' => $label],
    ];
};

$cached = $read();
$data = $cached !== null && time() - (int) $cached['fetched'] < FRESH ? $cached['data'] : null;
if ($data === null && preg_match('#^https://[a-z0-9.-]+(:\d+)?$#i', rtrim($url, '/'))) {
    $ctx = stream_context_create(['http' => ['timeout' => 4, 'ignore_errors' => false, 'user_agent' => 'WILDYE-website/1.0 (+attack-map)', 'header' => "Accept: application/json\r\n"]]);
    $fresh = $clean(json_decode((string) @file_get_contents(rtrim($url, '/') . '/public/attack-map', false, $ctx), true));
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
if ($data === null || $data['countries'] === []) {
    header('Cache-Control: no-store');
    http_response_code(503);
    echo '{}';
    exit;
}
header('Cache-Control: public, max-age=' . FRESH);
echo json_encode($data);
