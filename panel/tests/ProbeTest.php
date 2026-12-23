<?php
declare(strict_types=1);

/**
 * The behavioural probe monitor (bin/mh-probe): run for real, fed nginx JSONL
 * lines, its alerts read back.
 */

/**
 * Run mh-probe over a prepared request log from the start, stop it after a
 * few seconds and return the alerts it wrote.
 * @param list<array<string, mixed>> $requests
 * @param array<string, mixed>|null $settings
 * @return list<array<string, mixed>>
 */
function probe_run(array $requests, ?array $settings = null, string $waf = '', string $extra = '', bool $notices = false): array
{
    $dir = sys_get_temp_dir() . '/mh-probe-' . bin2hex(random_bytes(3));
    mkdir($dir);
    file_put_contents("{$dir}/requests.jsonl", implode('', array_map(static fn ($r) => json_encode($r) . "\n", $requests)));
    file_put_contents("{$dir}/audit.log", $waf);
    if ($settings !== null) {
        file_put_contents("{$dir}/probe.json", json_encode($settings));
    }
    $cmd = sprintf(
        'timeout 4 python3 -I %s --from-start --log=%s --waf-log=%s --config=%s --alerts=%s %s > /dev/null 2>%s',
        escapeshellarg(MH_ROOT . '/bin/mh-probe'),
        escapeshellarg("{$dir}/requests.jsonl"),
        escapeshellarg("{$dir}/audit.log"),
        escapeshellarg("{$dir}/probe.json"),
        escapeshellarg("{$dir}/alerts.jsonl"),
        $extra,
        escapeshellarg("{$dir}/stderr"),
    );
    exec($cmd);
    $stderr = (string) @file_get_contents("{$dir}/stderr");
    $alerts = array_values(array_filter(array_map(static fn ($l) => json_decode($l, true), file("{$dir}/alerts.jsonl", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [])));
    exec('rm -rf ' . escapeshellarg($dir));
    if (trim($stderr) !== '') {
        throw new TestFailure("mh-probe wrote to stderr: {$stderr}");
    }
    // Notices are for the control server's view across sites (probe_touches), not alerts.
    return $notices ? $alerts : array_values(array_filter($alerts, static fn ($a) => ($a['recommended_tier'] ?? '') !== 'notice'));
}

/** The behavioural (sliding-window) alerts only, without trap or slow-probing ones. */
function probe_behaviour(array $alerts): array
{
    return array_values(array_filter($alerts, static fn ($a) => !preg_match('/^(trap_paths|ai_attack_agent_ua|slow_repeat_probing|persisted_after_block)/', (string) ($a['reasons'][0] ?? ''))));
}

/** A scanner: one request every 1.5 s, sweeping paths, mostly 404s, then some hits. */
function probe_scanner(string $ip, string $site = 'shop.test', float $start = 1_700_000_000.0): array
{
    $paths = ['/.env', '/.git/config', '/wp-login.php', '/admin', '/phpmyadmin/', '/backup.zip', '/config.php.bak', '/server-status',
        '/api/v1/users', '/api/v1/users?id=1', '/api/v1/users?id=1%27', '/api/v1/users?id=1%20or%201=1', '/api/v1/users?id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '/api/v1/users?id=', '/debug', '/actuator/health', '/.aws/credentials', '/graphql', '/api/v2/orders', '/console'];
    $out = [];
    foreach ($paths as $i => $p) {
        $status = $i < 10 ? 404 : ($i % 3 === 0 ? 403 : 200);
        $out[] = ['ts' => $start + $i * 1.5, 'site' => $site, 'ip' => $ip, 'method' => 'GET', 'uri' => $p, 'status' => $status, 'bytes' => 120, 'ua' => 'Mozilla/5.0 (agent ' . ($i % 5) . ')'];
    }
    return $out;
}

test('probe monitor: a probing sweep is flagged early and escalates to the ban tier, with its reasons', function () {
    $alerts = probe_behaviour(probe_run(probe_scanner('81.2.69.7'), null, '', '--cooldown=0'));
    assert_true(count($alerts) >= 2, 'alerts as the score grows');
    assert_same('shop.test', $alerts[0]['site']);
    assert_same('81.2.69.7', $alerts[0]['ip']);
    assert_same('challenge_or_throttle', $alerts[0]['recommended_tier'], 'flagged first');
    $last = $alerts[count($alerts) - 1];
    assert_same('ban', $last['recommended_tier'], json_encode($last));
    $reasons = implode(' ', $last['reasons']);
    foreach (['endpoint_enumeration', 'iterative_mutation', 'high_error_probe_ratio', 'probe_to_discovery_shift', 'ua_rotation', 'automated_pacing'] as $r) {
        assert_true(str_contains($reasons, $r), "{$r} in {$reasons}");
    }
    assert_same(1, count(probe_behaviour(probe_run(probe_scanner('81.2.69.7')))), 'one alert per address per cooldown');
});

test('probe monitor: ordinary browsing, page assets, allowlisted and private addresses raise nothing', function () {
    $t = 1_700_000_000.0;
    $visitor = [];
    // A reader: 12 pages over 10 minutes, irregular gaps, each with its assets.
    $pages = ['/', '/about', '/blog', '/blog/1', '/blog/2', '/contact', '/blog/3', '/pricing', '/', '/blog?page=2', '/blog?page=3', '/faq'];
    foreach ($pages as $i => $p) {
        $t += [20, 45, 31, 70, 12, 55, 90, 23, 40, 66, 18, 37][$i];
        $visitor[] = ['ts' => $t, 'site' => 'shop.test', 'ip' => '81.2.69.200', 'method' => 'GET', 'uri' => $p, 'status' => 200, 'bytes' => 9000, 'ua' => 'Mozilla/5.0 Firefox'];
        foreach (['/app.css', '/app.js', '/logo.png', '/font.woff2', '/hero.jpg'] as $asset) {
            $visitor[] = ['ts' => $t + 0.1, 'site' => 'shop.test', 'ip' => '81.2.69.200', 'method' => 'GET', 'uri' => $asset . '?v=' . $i, 'status' => 200, 'bytes' => 500, 'ua' => 'Mozilla/5.0 Firefox'];
        }
    }
    assert_same([], probe_run($visitor), 'a reader');
    assert_same([], probe_run(probe_scanner('10.1.2.3')), 'private address');
    assert_same([], probe_run(probe_scanner('81.2.69.7'), ['sites' => ['shop.test' => 'observe'], 'allowlist' => ['81.2.69.0/24']]), 'allowlisted');
    assert_same([], probe_run(probe_scanner('2001:db8::5')), 'documentation IPv6 range is not public');
});

test('probe monitor: the agent\'s settings choose which sites are watched; www. counts as the site', function () {
    $settings = ['sites' => ['shop.test' => 'off', 'api.test' => 'enforce'], 'allowlist' => []];
    assert_same([], probe_run(probe_scanner('81.2.69.7'), $settings), 'site off');
    assert_same([], probe_run(probe_scanner('81.2.69.7', 'unknown.test'), $settings), 'not a site on this server');
    assert_true(count(probe_behaviour(probe_run(probe_scanner('81.2.69.8', 'api.test'), $settings))) === 1, 'enforcing site');
    assert_true(count(probe_behaviour(probe_run(probe_scanner('81.2.69.9', 'www.api.test'), $settings))) === 1, 'www. of a watched site');
});

test('probe monitor: WAF matches from the JSON audit log add to the score, IPv6 included', function () {
    $ip = '2a00:1450:4009:81f::200e';
    // A slower sweep without rotating agents scores below the bar on its own...
    $base = [];
    $paths = ['/a', '/b', '/c', '/d', '/e', '/f', '/g', '/h', '/i', '/j', '/k', '/l', '/m'];
    foreach ($paths as $i => $p) {
        $base[] = ['ts' => 1_700_000_000 + $i * [3, 9, 4, 14, 2, 7, 11, 5, 8, 3, 13, 6, 9][$i], 'site' => 'shop.test', 'ip' => $ip, 'method' => 'GET', 'uri' => $p, 'status' => 200, 'bytes' => 1, 'ua' => 'curl/8'];
    }
    assert_same([], probe_run($base), 'enumeration alone');
    // ...with WAF matches for that address, it crosses it.
    $tx = static fn (string $rule) => json_encode(['transaction' => ['client_ip' => $ip, 'host_ip' => '192.0.2.1', 'messages' => [['message' => 'x', 'details' => ['ruleId' => $rule]]]]]) . "\n";
    $alerts = probe_run($base, null, $tx('942100') . $tx('941100') . "garbage line\n");
    assert_same(1, count($alerts), 'enumeration plus WAF hits');
    assert_same(['941100', '942100'], $alerts[0]['waf_rule_ids']);
});

test('probe monitor: slow repeated probing across hours is flagged for a ban; visitors who also get real pages are not', function () {
    $t = 1_700_000_000.0;
    $drip = [];
    // One Joomla exploit attempt every 50 minutes, always refused, over nine hours.
    for ($i = 0; $i < 11; $i++) {
        $drip[] = ['ts' => $t + $i * 3000, 'site' => 'shop.test', 'ip' => '81.2.69.40', 'method' => 'GET', 'status' => 403, 'bytes' => 35, 'ua' => 'Nx-zDHub',
            'uri' => '/index.php?option=com_acym&ctrl=frontentityselect&task=loadEntityFront&offset=' . $i];
    }
    $alerts = probe_run($drip);
    assert_same(1, count($alerts), json_encode($alerts));
    assert_same(['81.2.69.40', 'ban', 'shop.test'], [$alerts[0]['ip'], $alerts[0]['recommended_tier'], $alerts[0]['site']]);
    assert_true(str_starts_with($alerts[0]['reasons'][0], 'slow_repeat_probing(errors=10,'), $alerts[0]['reasons'][0]);

    // The same errors from someone who also loads real pages: a broken link, not a probe.
    $reader = $drip;
    foreach ($reader as &$r) {
        $r['ip'] = '81.2.69.41';
    }
    unset($r);
    $reader[] = ['ts' => $t + 100, 'site' => 'shop.test', 'ip' => '81.2.69.41', 'method' => 'GET', 'uri' => '/', 'status' => 200, 'bytes' => 9000, 'ua' => 'Nx-zDHub'];
    usort($reader, static fn ($a, $b) => $a['ts'] <=> $b['ts']);
    assert_same([], probe_run($reader), 'got a real page');

    // Ten errors within one hour are left to the short-window scorer.
    $burst = [];
    for ($i = 0; $i < 12; $i++) {
        $burst[] = ['ts' => $t + $i * 200, 'site' => 'shop.test', 'ip' => '81.2.69.42', 'method' => 'GET', 'uri' => '/same', 'status' => 404, 'bytes' => 1, 'ua' => 'x'];
    }
    assert_same([], array_values(array_filter(probe_run($burst), static fn ($a) => str_starts_with($a['reasons'][0] ?? '', 'slow_'))), 'not spread over hours');
});

test('probe monitor: two decoy paths answered 404, or an AI attack agent\'s user agent, are banned on sight', function () {
    $t = 1_700_000_000.0;
    $req = static fn (float $ts, string $ip, string $uri, int $status, string $ua = 'Mozilla/5.0') => ['ts' => $ts, 'site' => 'shop.test', 'ip' => $ip, 'method' => 'GET', 'uri' => $uri, 'status' => $status, 'bytes' => 100, 'ua' => $ua];
    // ARTEX-style recon: a 404 baseline, then API docs, slowly enough to dodge the behavioural window.
    $alerts = probe_run([$req($t, '81.2.69.40', '/', 200), $req($t + 40, '81.2.69.40', '/zzz-nonexistent-xyz123', 404), $req($t + 95, '81.2.69.40', '/swagger/v1/swagger.json', 404)]);
    assert_same(1, count($alerts), json_encode($alerts));
    assert_same('ban', $alerts[0]['recommended_tier']);
    assert_true(str_starts_with($alerts[0]['reasons'][0], 'trap_paths(n=2:'), $alerts[0]['reasons'][0]);

    assert_same([], probe_run([$req($t, '81.2.69.41', '/openapi.json', 404)]), 'one stray decoy never bans');
    assert_same([], probe_run([$req($t, '81.2.69.42', '/openapi.json', 200), $req($t + 5, '81.2.69.42', '/swagger.json', 200)]), 'a site that really serves them is never trapped');
    assert_same([], probe_run([$req($t, '81.2.69.43', '/admin/config', 403), $req($t + 5, '81.2.69.43', '/console', 401)]), 'a real page refusing a visitor is not a trap');
    assert_same([], probe_run([$req($t, '10.0.0.5', '/backup.sql', 404), $req($t + 5, '10.0.0.5', '/db.sql', 404)]), 'protected addresses');

    $ua = probe_run([$req($t, '81.2.69.44', '/', 200, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest')]);
    assert_same(1, count($ua));
    assert_same('ai_attack_agent_ua(artex)', $ua[0]['reasons'][0]);
    assert_same('ban', $ua[0]['recommended_tier']);
});

test('probe monitor: lockfiles, container and cloud-metadata paths are decoys too', function () {
    $t = 1_700_000_000.0;
    $req = static fn (float $ts, string $uri) => ['ts' => $ts, 'site' => 'shop.test', 'ip' => '81.2.69.45', 'method' => 'GET', 'uri' => $uri, 'status' => 404, 'bytes' => 100, 'ua' => 'Mozilla/5.0'];
    $alerts = probe_run([$req($t, '/composer.lock'), $req($t + 30, '/latest/meta-data')]);
    assert_same(1, count($alerts), json_encode($alerts));
    assert_same('trap_paths(n=2: /composer.lock, /latest/meta-data)', $alerts[0]['reasons'][0]);
});

test('probe monitor: "Chrome" without Chrome\'s headers, refused on several paths, is throttled; real browsers and old log lines are not', function () {
    $t = 1_700_000_000.0;
    $chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    $req = static fn (int $i, string $ip, array $extra) => ['ts' => $t + $i * 25, 'site' => 'shop.test', 'ip' => $ip, 'method' => 'GET', 'uri' => '/p' . $i, 'status' => 404, 'bytes' => 100, 'ua' => $chrome, 'up' => '404'] + $extra;
    $bare = ['sfm' => '', 'chua' => '', 'https' => 'on'];
    $alerts = probe_behaviour(probe_run(array_map(static fn ($i) => $req($i, '81.2.69.80', $bare), range(0, 4))));
    assert_same(1, count($alerts), json_encode($alerts));
    assert_same(['challenge_or_throttle', 'browser_imposter(paths=4)'], [$alerts[0]['recommended_tier'], $alerts[0]['reasons'][0]]);

    $real = ['sfm' => 'navigate', 'chua' => '"Chromium";v="143"', 'https' => 'on'];
    assert_same([], probe_behaviour(probe_run(array_map(static fn ($i) => $req($i, '81.2.69.81', $real), range(0, 4)))), 'a real Chrome');
    assert_same([], probe_behaviour(probe_run(array_map(static fn ($i) => $req($i, '81.2.69.82', ['sfm' => '', 'chua' => '', 'https' => '']), range(0, 4)))), 'plain HTTP, where browsers leave the headers out');
    assert_same([], probe_behaviour(probe_run(array_map(static fn ($i) => $req($i, '81.2.69.83', []), range(0, 4)))), 'log lines from before the fields');
    assert_same([], probe_behaviour(probe_run(array_map(static fn ($i) => $req($i, '81.2.69.84', $bare), range(0, 2)))), 'three refused pages');
    assert_same([], probe_behaviour(probe_run(array_map(static fn ($i) => ['ua' => 'curl/8.5.0'] + $req($i, '81.2.69.85', $bare), range(0, 4)))), 'not claiming to be a browser');
});

test('probe monitor: carrying on after a block is a ban alert; a visitor who meets one block is not', function () {
    $t = 1_700_000_000.0;
    $req = static fn (float $ts, string $ip, string $uri, int $status) => ['ts' => $ts, 'site' => 'shop.test', 'ip' => $ip, 'method' => 'POST', 'uri' => $uri, 'status' => $status, 'bytes' => 100, 'ua' => 'python-requests/2.31'];
    // Blocked once, then 15 more refused attempts over four minutes: new encodings of the same payload.
    $agent = [$req($t, '81.2.69.60', '/api/login?u=%27', 403)];
    for ($i = 1; $i <= 15; $i++) {
        $agent[] = $req($t + $i * 16, '81.2.69.60', "/api/login?u=%27{$i}", $i % 2 ? 403 : 400);
    }
    $alerts = array_values(array_filter(probe_run($agent), static fn ($a) => str_starts_with((string) $a['reasons'][0], 'persisted_after_block')));
    assert_same(1, count($alerts), json_encode(probe_run($agent)));
    assert_same(['ban', 'shop.test'], [$alerts[0]['recommended_tier'], $alerts[0]['site']]);
    assert_true(str_starts_with($alerts[0]['reasons'][0], 'persisted_after_block(n=15,'), $alerts[0]['reasons'][0]);

    // A visitor blocked once who goes on browsing real pages, or comes back much later.
    $visitor = [$req($t, '81.2.69.61', '/admin', 403)];
    for ($i = 1; $i <= 20; $i++) {
        $visitor[] = $req($t + $i * 10, '81.2.69.61', "/page/{$i}", 200);
    }
    $late = [$req($t, '81.2.69.62', '/admin', 403)];
    for ($i = 1; $i <= 16; $i++) {
        $late[] = $req($t + 400 + $i * 10, '81.2.69.62', "/missing/{$i}", 404);
    }
    foreach (['browsing' => $visitor, 'after the window' => $late] as $what => $reqs) {
        assert_same([], array_values(array_filter(probe_run($reqs), static fn ($a) => str_starts_with((string) $a['reasons'][0], 'persisted_after_block'))), $what);
    }
    assert_same('Carried on after being blocked: 15 more refused requests in 240 seconds', \ManageHost\Provisioning\ProbeMonitor::describeReason('persisted_after_block(n=15,seconds=240)'));
});

test('probe monitor: a few refused paths on a site send the control server one notice, never an alert', function () {
    $t = 1_700_000_000.0;
    $req = static fn (float $ts, string $site, string $uri, int $status) => ['ts' => $ts, 'site' => $site, 'ip' => '81.2.69.70', 'method' => 'GET', 'uri' => $uri, 'status' => $status, 'bytes' => 100, 'ua' => 'Mozilla/5.0'];
    $reqs = [];
    foreach (['shop.test', 'api.test'] as $n => $site) {
        foreach (['/.env', '/.git/config', '/wp-login.php', '/admin.php'] as $i => $path) {
            $reqs[] = $req($t + $n * 60 + $i * 7, $site, $path, 404);
        }
    }
    $settings = ['sites' => ['shop.test' => 'observe', 'api.test' => 'observe'], 'allowlist' => []];
    assert_same([], probe_run($reqs, $settings), 'nothing for the site');
    $notices = probe_run($reqs, $settings, '', '', true);
    assert_same(2, count($notices), 'one per site per ten minutes');
    assert_same(['notice', 'probe_touch(paths=3)'], [$notices[0]['recommended_tier'], $notices[0]['reasons'][0]]);
    assert_same(['shop.test', 'api.test'], array_column($notices, 'site'));
    assert_same([], probe_run([$req($t, 'shop.test', '/a', 404), $req($t + 1, 'shop.test', '/a', 404), $req($t + 2, 'shop.test', '/b', 404)], $settings, '', '', true), 'two different paths are nothing');
});

test('probe monitor: reasons read in plain English on the Firewall tab', function () {
    $d = [\ManageHost\Provisioning\ProbeMonitor::class, 'describeReason'];
    assert_same('Mapping the site: 12 different pages in 13 requests', $d('endpoint_enumeration(12/13)'));
    assert_same('Mostly refused: 77% of requests', $d('high_error_probe_ratio(77%)'));
    assert_same('Same page tried 4 different ways', $d('iterative_mutation(variants=4)'));
    assert_same('1 firewall match', $d('waf_rule_hits(count=1)'));
    assert_same('Machine-steady timing, 14 a minute', $d('automated_pacing(14.2_rpm)'));
    assert_same('Errors turning into hits', $d('probe_to_discovery_shift'));
    assert_same('Asked for decoys: /_profiler/phpinfo, /credentials.json', $d('trap_paths(n=2: /_profiler/phpinfo, /credentials.json)'));
    assert_same('Slow probing: 14 refused requests over 6 hours', $d('slow_repeat_probing(errors=14,hours=6,sites=2)'));
    assert_same("Attack tool's browser name: hexstrike", $d('ai_attack_agent_ua(hexstrike)'));
    assert_same("Claims to be Chrome without Chrome's headers, refused on 4 pages", $d('browser_imposter(paths=4)'));
    assert_same('Something new (x=1)', $d('something_new(x=1)'));
});

/**
 * Five minutes of someone working in GhostParse Desk: every action goes to api.php?a=…, the open document syncs
 * every three seconds, the "is anything ringing" poll runs every 2.5 seconds, a meeting signals through
 * meet.php, a file is uploaded in pieces, and the app answers some requests with its own 409, 422 and 429.
 */
function probe_desk_session(string $ip, float $t = 1_700_000_000.0): array
{
    $out = [];
    $req = static function (float $ts, string $method, string $uri, int $status = 200, string $up = '200') use ($ip, &$out): void {
        $out[] = ['ts' => $ts, 'site' => 'desk.test', 'ip' => $ip, 'method' => $method, 'uri' => $uri, 'status' => $status, 'bytes' => 400, 'ua' => 'Mozilla/5.0 (Macintosh) Safari/605.1.15', 'up' => $up];
    };
    for ($s = 0.0; $s < 300; $s += 2.5) {
        $req($t + $s, 'GET', '/api.php?a=calls/ringing');
    }
    for ($s = 0.4; $s < 300; $s += 3.0) {
        $req($t + $s, 'POST', '/api.php?a=files/edit/sync');
    }
    $room = 'k3J9xQ2mZp7Lw4Rt';
    for ($s = 60.0; $s < 180; $s += 1.0) {
        $req($t + $s + 0.2, 'POST', "/meet.php?r={$room}&a=poll");
    }
    foreach ([61.0, 61.04, 61.08, 62.5, 62.54, 90.0] as $s) {
        $req($t + $s + 0.3, 'POST', "/meet.php?r={$room}&a=signal");
    }
    $req($t + 63, 'POST', "/meet.php?r={$room}&a=state");
    $token = str_repeat('Zm9vYmFyYmF6', 6);
    $req($t + 10, 'GET', '/api.php?a=files&view=mine');
    $req($t + 11, 'POST', '/api.php?a=files/upload/start');
    foreach ([0, 8388608, 16777216] as $i => $offset) {
        $req($t + 12 + $i * 2, 'POST', "/api.php?a=files/upload/piece&u={$token}&offset={$offset}");
    }
    $req($t + 20, 'GET', '/api.php?a=mail/list&folder=INBOX&page=2');
    $req($t + 21, 'GET', '/api.php?a=message&id=48213');
    $req($t + 22, 'GET', '/api.php?a=message&id=48214&view=html');
    $req($t + 30, 'POST', '/api.php?a=files/edit/open&id=55');
    $req($t + 31, 'GET', '/api.php?a=book');
    $req($t + 40, 'POST', '/api.php?a=calls/answer');
    // The app's own refusals: "too soon" on an e-sign reminder, a name that's taken, forms not filled in.
    $req($t + 100, 'POST', '/api.php?a=esign/remind', 429, '429');
    for ($i = 0; $i < 18; $i++) {
        $req($t + 101 + $i * 9, 'POST', $i % 2 ? '/api.php?a=files/rename' : '/api.php?a=team/note', $i % 2 ? 409 : 422, $i % 2 ? '409' : '422');
    }
    usort($out, static fn ($a, $b) => $a['ts'] <=> $b['ts']);
    return $out;
}

test('probe monitor: a person working in Desk (editor autosave, calls, a meeting, uploads, the app\'s own refusals) raises nothing', function () {
    $alerts = probe_run(probe_desk_session('81.2.69.90'), null, '', '--cooldown=0');
    assert_same([], $alerts, json_encode($alerts));

    // Editing and saving a document on its own: a steady sync every three seconds, opening, saving (an upload
    // in pieces), the file list. Each is a different api.php action, so none is "the same endpoint mutated".
    $t = 1_700_000_000.0;
    $edit = [];
    $add = static function (float $ts, string $method, string $uri) use (&$edit): void {
        $edit[] = ['ts' => $ts, 'site' => 'desk.test', 'ip' => '81.2.69.93', 'method' => $method, 'uri' => $uri, 'status' => 200, 'bytes' => 300, 'ua' => 'Mozilla/5.0 Firefox/131.0', 'up' => '200'];
    };
    $add($t, 'GET', '/api.php?a=files&view=recent');
    $add($t + 1, 'POST', '/api.php?a=files/edit/open&id=812');
    for ($s = 2.0; $s < 240; $s += 3.0) {
        $add($t + $s, 'POST', '/api.php?a=files/edit/sync');
    }
    foreach ([60.5, 150.5] as $save) {
        $add($t + $save, 'POST', '/api.php?a=files/upload/start');
        $add($t + $save + 0.3, 'POST', '/api.php?a=files/upload/piece&u=' . str_repeat('dGVzdA', 9) . '&offset=0');
        $add($t + $save + 0.6, 'POST', '/api.php?a=files/upload/finish');
        $add($t + $save + 0.9, 'GET', '/api.php?a=files&view=mine&folder=12');
    }
    usort($edit, static fn ($a, $b) => $a['ts'] <=> $b['ts']);
    $alerts = probe_run($edit, null, '', '--cooldown=0');
    assert_same([], $alerts, 'editing and saving: ' . json_encode($alerts));
});

test('probe monitor: each api.php?a= action is its own endpoint, but payloads mutated on one action still are', function () {
    $t = 1_700_000_000.0;
    $req = static fn (float $ts, string $uri, int $status) => ['ts' => $ts, 'site' => 'desk.test', 'ip' => '81.2.69.91', 'method' => 'GET', 'uri' => $uri, 'status' => $status, 'bytes' => 100, 'ua' => 'python-requests/2.31', 'up' => (string) $status];
    $attack = [];
    foreach (['1', "1'", '1%20or%201%3D1', '1%27%20union%20select%20password%20from%20users--', '-1', '1)%20and%20sleep(5)--', '0x41', '1%22', '1%20AND%201%3D2', '1;select%201', '%27%27', '1%2F*%2A%2F'] as $i => $id) {
        $attack[] = $req($t + $i * 7.3 + ($i % 3), "/api.php?a=message&id={$id}", $i ? 422 : 200);
    }
    $alerts = probe_behaviour(probe_run($attack));
    assert_true($alerts !== [], 'flagged');
    assert_true(str_contains(implode(' ', $alerts[0]['reasons']), 'iterative_mutation'), json_encode($alerts));

    // A route the value can't be (quotes, spaces): still the script's shapes, not a new endpoint each time.
    $routes = [];
    foreach (["x'", "x' or 1=1", 'x%22%3E%3Cscript%3E', "x'--", 'x%27%20union%20select%201', '../../etc/passwd', 'x;ls', "x' and sleep(5) and '1'='1",
        str_repeat('%41', 50) . "'", "x'||'", "x' or 'a'='a' -- comment", 'x%00'] as $i => $a) {
        $routes[] = $req($t + $i * 6.1 + ($i % 4), '/api.php?a=' . str_replace(' ', '%20', $a), 404);
    }
    assert_true(probe_behaviour(probe_run($routes)) !== [], 'payloads in the action itself are still mutation');
});

test('probe monitor: only the platform\'s own block (no upstream answer) starts the carried-on-after-a-block count', function () {
    $t = 1_700_000_000.0;
    $req = static fn (float $ts, string $uri, int $status, string $up) => ['ts' => $ts, 'site' => 'shop.test', 'ip' => '81.2.69.92', 'method' => 'POST', 'uri' => $uri, 'status' => $status, 'bytes' => 100, 'ua' => 'python-requests/2.31', 'up' => $up];
    $persisted = static fn (array $reqs) => array_values(array_filter(probe_run($reqs), static fn ($a) => str_starts_with((string) $a['reasons'][0], 'persisted_after_block')));
    $app = [$req($t, '/api/login', 429, '429')];
    $waf = [$req($t, '/api/login?u=%27', 403, '')];
    for ($i = 1; $i <= 16; $i++) {
        $app[] = $req($t + $i * 12, "/api/item/{$i}", 422, '422');
        $waf[] = $req($t + $i * 12, "/api/login?u=%27{$i}", 403, '-');
    }
    assert_same([], $persisted($app), 'the application\'s own 429');
    assert_same(1, count($persisted($waf)), 'the WAF\'s 403');
});
