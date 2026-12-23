<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\ValidationException;
use ManageHost\Security\Firewall;
use ManageHost\Security\SecurityManager;

test('security: rules are built from settings and countries are validated', function () {
    $s = SecurityManager::normalize(['block_probes' => '1', 'login_rate_limit' => '1', 'login_requests' => '8', 'block_countries' => 'kp, ir', 'security_level' => 'high', 'bot_fight_mode' => '1']);
    assert_same(['KP', 'IR'], $s['block_countries']);
    $refs = array_column(SecurityManager::customRules($s), 'ref');
    assert_same(['managehost_blocklist', 'managehost_probes', 'managehost_geo_block'], $refs);
    $rules = array_column(SecurityManager::customRules($s), 'expression', 'ref');
    assert_same('(ip.src in $managehost_blocklist)', $rules['managehost_blocklist']);
    assert_true(str_contains($rules['managehost_probes'], 'contains "/.env"'));
    assert_same('(ip.src.country in {"KP" "IR"})', $rules['managehost_geo_block']);
    $rl = SecurityManager::rateLimitRules($s)[0];
    assert_same(8, $rl['ratelimit']['requests_per_period']);
    assert_same(['cf.colo.id', 'ip.src'], $rl['ratelimit']['characteristics']);
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['block_countries' => 'USA']));
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['block_countries' => '"} or true or {"']));
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['security_level' => 'paranoid']));
});

test('security: requests claiming Chrome without Chrome\'s headers are challenged on websites, never on APIs', function () {
    assert_same([true, false], [SecurityManager::defaults()['challenge_fake_browsers'], SecurityManager::defaults('api')['challenge_fake_browsers']]);
    $on = SecurityManager::normalize(['challenge_fake_browsers' => '1']);
    $byRef = array_column(SecurityManager::customRules($on), 'expression', 'ref');
    assert_same('(' . SecurityManager::FAKE_BROWSER_EXPRESSION . ') and not cf.client.bot', $byRef['managehost_challenge']);
    assert_true(str_contains(SecurityManager::FAKE_BROWSER_EXPRESSION, 'not any(lower(http.request.headers.names[*])[*] eq "sec-fetch-mode")'));
    assert_same(false, SecurityManager::normalize([])['challenge_fake_browsers'], 'unticked on the form');
    assert_same(false, SecurityManager::normalize(['profile' => 'api', 'challenge_fake_browsers' => '1'])['challenge_fake_browsers'], 'API clients can\'t solve challenges');
    // Template-injection and SVG event probes (the arithmetic markers scripts look for) join the attack payloads.
    $probes = array_column(SecurityManager::customRules(SecurityManager::defaults()), 'expression', 'ref')['managehost_probes'];
    foreach (['onload=', '<svg', '{{7*7}}', '${7*7}'] as $p) {
        assert_true(str_contains($probes, 'contains "' . $p . '"'), $p);
    }
});

test('security: attack payloads share the probes rule, so a Free-plan zone stays within five custom rules', function () {
    $all = SecurityManager::normalize(['block_probes' => '1', 'block_attacks' => '1', 'block_cms_probes' => '1', 'block_scanners' => '1', 'block_ai_bots' => '1', 'block_fake_bots' => '1',
        'block_countries' => 'kp', 'block_asns' => 'AS64500', 'challenge_countries' => 'ru', 'challenge_asns' => 'as132203, 45102', 'challenge_empty_ua' => '1']);
    $rules = SecurityManager::customRules($all);
    assert_same(['managehost_blocklist', 'managehost_probes', 'managehost_bots', 'managehost_geo_block', 'managehost_challenge'], array_column($rules, 'ref'), 'every option on: still five rules');
    foreach ($rules as $rule) {
        assert_true(strlen($rule['expression']) <= 4000, "{$rule['ref']} is " . strlen($rule['expression']) . ' characters; keep it under 4,000');
    }
    $byRef = array_column($rules, 'expression', 'ref');
    assert_same('(ip.src.country in {"KP"}) or (ip.src.asnum in {64500})', $byRef['managehost_geo_block']);
    assert_same('((ip.src.country in {"RU"}) or (ip.src.asnum in {132203 45102}) or (http.user_agent eq "")) and not cf.client.bot', $byRef['managehost_challenge']);
    assert_same('managed_challenge', array_column($rules, 'action', 'ref')['managehost_challenge']);
    assert_true(str_contains($byRef['managehost_probes'], 'lower(http.request.uri.path) contains "/wp-includes/"') && str_contains($byRef['managehost_probes'], 'lower(http.request.uri.query) contains "option=com_"'), 'WordPress and Joomla probes');
    assert_true(str_contains($byRef['managehost_bots'], 'lower(http.user_agent) contains "palo alto networks"') && str_contains($byRef['managehost_bots'], 'contains "nx-zdhub"'), 'self-identified scanners');
    foreach (['artex', 'norma/', 'hexstrike', 'cyberstrikeai', 'spa-api-recon'] as $ua) {
        assert_true(str_contains($byRef['managehost_bots'], 'lower(http.user_agent) contains "' . $ua . '"'), "AI attack agent {$ua}");
    }
    $probes = $byRef['managehost_probes'];
    assert_same('[ManageHost] Block exploit probes, WordPress/Joomla probes and attack payloads', array_column($rules, 'description', 'ref')['managehost_probes']);
    foreach (['union select', 'union all select', 'information_schema', 'sleep(', 'benchmark(', 'load_file(', 'into outfile', "' or '1'='1", '<script', 'javascript:', 'onerror=', '/etc/passwd', '${jndi:', 'base64_decode(', 'eval('] as $p) {
        assert_true(str_contains($probes, 'lower(url_decode(http.request.uri)) contains "' . $p . '"'), $p);
    }
    assert_true(str_contains($probes, 'contains "/.env"'), 'probes still there');
    assert_true(strlen($probes) < 4096, 'within Cloudflare\'s expression length limit: ' . strlen($probes));
    $bare = (string) preg_replace('/"[^"]*"/', '""', $probes); // brackets inside the quoted patterns don't count
    assert_same(substr_count($bare, '('), substr_count($bare, ')'), 'balanced parentheses');
    assert_same(0, substr_count($bare, '"' . '"' . '"'), 'no quote breaks out of a string');

    $attacksOnly = array_column(SecurityManager::customRules(SecurityManager::normalize(['block_attacks' => '1'])), 'expression', 'ref')['managehost_probes'];
    assert_true(!str_contains($attacksOnly, '/.env') && !str_contains($attacksOnly, '/wp-includes/') && str_contains($attacksOnly, 'union select'));
    assert_same(['managehost_blocklist'], array_column(SecurityManager::customRules(SecurityManager::normalize([])), 'ref'), 'all off: no rule');
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['block_asns' => 'AS1} or true or {']));
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['profile' => 'api', 'challenge_asns' => 'AS132203']));
    // New zones get WordPress/Joomla probe blocking and the Tencent Cloud challenge; zones saved earlier keep CMS blocking off.
    assert_same([true, [132203]], [SecurityManager::defaults()['block_cms_probes'], SecurityManager::defaults()['challenge_asns']]);
    assert_same([], SecurityManager::defaults('api')['challenge_asns']);
    assert_same(false, SecurityManager::settingsFor(['security' => json_encode(['block_probes' => true])])['block_cms_probes'], 'an existing zone might run WordPress');
    assert_same(true, SecurityManager::settingsFor(['security' => json_encode(['block_probes' => true])])['block_scanners']);
    assert_same(true, SecurityManager::settingsFor(['security' => null])['block_cms_probes']);
    assert_true(SecurityManager::defaults()['block_attacks'] && SecurityManager::defaults('api')['block_attacks'], 'on by default, existing zones included');
    assert_true(SecurityManager::settingsFor(['security' => json_encode(['block_probes' => true])])['block_attacks'], 'zones saved before this setting get it');
});

test('security: merge keeps customer rules, replaces ours and puts ours first', function () {
    $existing = [
        ['id' => 'c1', 'ref' => 'customer_allow_office', 'expression' => '(ip.src eq 198.51.100.7)', 'action' => 'skip', 'action_parameters' => ['ruleset' => 'current'], 'version' => '3', 'last_updated' => 'x'],
        ['id' => 'm1', 'ref' => 'managehost_probes', 'expression' => 'old', 'action' => 'block'],
    ];
    $merged = SecurityManager::merge($existing, [['ref' => 'managehost_blocklist', 'expression' => 'new', 'action' => 'block']]);
    assert_same(['managehost_blocklist', 'customer_allow_office'], array_column($merged, 'ref'));
    assert_true(!isset($merged[1]['version']) && !isset($merged[1]['last_updated']), 'read-only fields stripped');
    assert_same('c1', $merged[1]['id']);
});

test('security: sync applies rules via Cloudflare and reports plan-limit failures without stopping', function () {
    $fake = new FakeCloudflare();
    $zoneId = $fake->addZone('example.com');
    $fake->rulesets[$zoneId]['http_request_firewall_custom'] = [['id' => 'c1', 'ref' => 'mine', 'expression' => 'true', 'action' => 'log']];
    $fake->failPhases = ['http_ratelimit'];
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, security TEXT, security_synced_at TEXT, security_message TEXT)');
    $pdo->exec('INSERT INTO zones (id) VALUES (1)');
    $db = new \ManageHost\Core\Database($pdo);
    $warnings = (new SecurityManager($db, $fake->client()))->sync(['id' => 1, 'cf_zone_id' => $zoneId, 'security' => null]);
    assert_same(1, count($warnings), implode("\n", $warnings));
    assert_true(str_starts_with($warnings[0], 'Rate limiting:'));
    assert_same(['managehost_blocklist', 'managehost_probes', 'managehost_bots', 'managehost_challenge', 'mine'], array_column($fake->rulesets[$zoneId]['http_request_firewall_custom'], 'ref'));
    assert_same('medium', $fake->settings[$zoneId]['security_level']);
    assert_same('on', $fake->settings[$zoneId]['browser_check']);
    assert_same(true, $fake->botFight[$zoneId]);
    assert_same(['managehost_blocklist'], array_column($fake->lists, 'name'));
    $row = $db->first('SELECT * FROM zones WHERE id = 1');
    assert_true(str_contains((string) $row['security_message'], 'exceeded maximum'));
    assert_same(true, json_decode($row['security'], true)['block_probes']);
    // AI crawlers: training, search and assistants blocked; Labyrinth and the managed robots.txt on.
    $agents = array_fill_keys(['anthropic_agent', 'google_agent', 'instinct', 'muse', 'openai_agent'], 'block');
    assert_same(['enable_js' => true, 'ai_bots_protection' => 'block', 'crawler_protection' => 'enabled', 'is_robots_txt_managed' => true, 'ai_training' => 'block', 'ai_search' => 'block', 'ai_user' => 'block', 'ai_agents' => $agents], $fake->botManagement[$zoneId], 'Bot Fight Mode goes with JS detections; AI training, search, assistants and agents blocked');
    $bots = $fake->rulesets[$zoneId]['http_request_firewall_custom'][2]['expression'];
    assert_true(str_contains($bots, 'lower(http.user_agent) contains "gptbot"') && str_contains($bots, 'lower(http.user_agent) contains "claudebot"') && str_contains($bots, 'lower(http.user_agent) contains "perplexity-user"'), 'AI user agents blocked in the bots rule');
    assert_true(str_contains($bots, 'lower(http.user_agent) contains "googlebot"') && str_contains($bots, ') and not cf.client.bot)'), 'claimed search-engine bots blocked unless verified');
});

test('security: AI and fake-bot blocking fall back cleanly where the plan refuses them', function () {
    $fake = new FakeCloudflare();
    $zoneId = $fake->addZone('example.org');
    $fake->aiPerPurposeUnsupported = true;
    $fake->verifiedBotUnsupported = true;
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE zones (id INTEGER PRIMARY KEY, security TEXT, security_synced_at TEXT, security_message TEXT)');
    $pdo->exec('INSERT INTO zones (id) VALUES (1)');
    $warnings = (new SecurityManager(new \ManageHost\Core\Database($pdo), $fake->client()))->sync(['id' => 1, 'cf_zone_id' => $zoneId, 'security' => null]);
    assert_same(2, count($warnings), implode("\n", $warnings));
    $rules = array_column($fake->rulesets[$zoneId]['http_request_firewall_custom'], 'expression', 'ref');
    assert_true(!str_contains(implode(' ', $rules), 'cf.client.bot') && str_contains($rules['managehost_bots'], '"gptbot"') && str_contains($rules['managehost_probes'], '/.env'), 'everything else still applied');
    assert_true(str_starts_with($rules['managehost_challenge'], '((ip.src.asnum in {132203}) or (ip.src.country eq "T1") or (ip.src.asnum in {9009 ')
        && str_ends_with($rules['managehost_challenge'], '}))'), 'challenges still applied, without the verified-bot exemption: ' . $rules['managehost_challenge']);
    assert_true(!str_contains($rules['managehost_challenge'], 'sec-fetch-mode'), 'no fake-browser challenge where Googlebot can\'t be told apart');
    assert_same('block', $fake->botManagement[$zoneId]['ai_bots_protection'], 'the all-in-one switch is used instead');
    assert_true(!isset($fake->botManagement[$zoneId]['ai_training']));
    // The API profile leaves AI Labyrinth off (no HTML pages), and settings can be switched off.
    $api = SecurityManager::normalize(['profile' => 'api', 'block_ai_bots' => '1', 'ai_robots_txt' => '1']);
    assert_same([true, false, true, false], [$api['block_ai_bots'], $api['ai_labyrinth'], $api['ai_robots_txt'], $api['block_fake_bots']]);
    $off = SecurityManager::customRules(SecurityManager::normalize(['profile' => 'website', 'block_probes' => '1']));
    assert_true(!str_contains($off[1]['expression'], 'gptbot'), 'unticked: AI user agents not blocked');
    // Cloudflare refuses an expression over 4,096 characters, which would drop the whole rule set.
    foreach (['website', 'api'] as $profile) {
        foreach (SecurityManager::customRules(SecurityManager::defaults($profile)) as $rule) {
            assert_true(strlen($rule['expression']) <= 4000, "{$rule['ref']} is " . strlen($rule['expression']) . ' characters; keep it under 4,000');
        }
    }
});

test('firewall: address normalisation and protected ranges', function () {
    assert_same('203.0.113.9', Firewall::normalize('203.0.113.9'));
    assert_same('203.0.113.0/24', Firewall::normalize('203.0.113.77/24'));
    assert_same('2001:db8:aaaa:bbbb::/64', Firewall::normalize('2001:db8:aaaa:bbbb:1:2:3:4'));
    assert_same(null, Firewall::normalize('203.0.113.9/4'));
    assert_same(null, Firewall::normalize('not-an-ip'));
    Config::set(['server' => ['ipv4' => '203.0.113.10'], 'firewall' => ['allowlist' => ['198.51.100.0/24']]]);
    assert_same('private or reserved address', Firewall::protectedReason('10.0.0.5'));
    assert_same("this server's own address", Firewall::protectedReason('203.0.113.0/24'));
    assert_same('on the firewall allowlist', Firewall::protectedReason('198.51.100.20'));
    assert_same(null, Firewall::protectedReason('192.0.2.200') === 'private or reserved address' ? null : Firewall::protectedReason('8.8.4.4'));
    Config::set([]);
});

test('security: API profile never challenges and rate-limits the API path instead of logins', function () {
    $s = SecurityManager::defaults('api');
    assert_same('api', $s['profile']);
    assert_same(false, $s['bot_fight_mode']);
    assert_same(false, $s['browser_check']);
    assert_same('essentially_off', $s['security_level']);
    $custom = SecurityManager::customRules(['challenge_empty_ua' => true, 'challenge_countries' => ['RU']] + $s);
    assert_same([], array_values(array_filter($custom, fn ($r) => $r['action'] !== 'block')), 'no challenge actions in the API profile');
    $rl = SecurityManager::rateLimitRules($s);
    assert_same(['managehost_api_ratelimit'], array_column($rl, 'ref'));
    assert_same('true', $rl[0]['expression'], 'whole host by default');
    assert_same(200, $rl[0]['ratelimit']['requests_per_period']);

    $n = SecurityManager::normalize(['profile' => 'api', 'api_rate_limit' => '1', 'api_requests' => '500', 'api_path' => '/v1/', 'block_probes' => '1', 'security_level' => 'low', 'bot_fight_mode' => '1', 'browser_check' => '1']);
    assert_same(false, $n['bot_fight_mode'], 'forced off for APIs');
    assert_same(false, $n['browser_check'], 'forced off for APIs');
    assert_same('(starts_with(http.request.uri.path, "/v1/"))', SecurityManager::rateLimitRules($n)[0]['expression']);
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['profile' => 'api', 'challenge_countries' => 'RU']));
    assert_same('essentially_off', SecurityManager::normalize(['profile' => 'api', 'security_level' => 'under_attack'])['security_level'], 'any challenging level is overridden for APIs');
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['profile' => 'api', 'api_path' => '/v1/" or true or "']));
    assert_same('website', SecurityManager::settingsFor(['security' => null])['profile'], 'existing zones stay on the website profile');
});

test('cloudflare: refusals show the reason Cloudflare gives in messages, not just "Bad Request"', function () {
    $fake = new FakeCloudflare();
    $zoneId = $fake->addZone('example.net');
    $e = assert_throws(\ManageHost\Cloudflare\CloudflareException::class, fn () => $fake->client()->request('PUT', "/zones/{$zoneId}/bot_management", ['fight_mode' => true]));
    assert_true(str_contains($e->getMessage(), 'Bad Request (10400)') && str_contains($e->getMessage(), 'cannot enable Fight_Mode while EnableJS is disabled'), $e->getMessage());
    $fake->client()->setBotFightMode($zoneId, true);   // sends JS detections with it
    assert_same(true, $fake->botFight[$zoneId]);
});

test('security: Tor and VPN networks are challenged by default, can be blocked or allowed, and never challenged on APIs', function () {
    $web = SecurityManager::defaults();
    assert_same(['challenge', 'challenge'], [$web['tor'], $web['vpn_networks']]);
    assert_same(['off', 'off'], [SecurityManager::defaults('api')['tor'], SecurityManager::defaults('api')['vpn_networks']]);
    assert_same('challenge', SecurityManager::settingsFor(['security' => json_encode(['profile' => 'website', 'block_probes' => true])])['tor'], 'existing zones get it on their next apply');

    $rules = array_column(SecurityManager::customRules($web), null, 'ref');
    $challenge = $rules['managehost_challenge']['expression'];
    assert_true(str_contains($challenge, '(ip.src.country eq "T1")'), $challenge);
    assert_true(str_contains($challenge, '9009') && str_contains($challenge, '60068') && str_contains($challenge, '14061'), $challenge);
    assert_true(str_contains($challenge, 'not cf.client.bot'), 'search engines pass');
    foreach ([16509, 15169, 8075, 13335] as $cloud) { // AWS, Google, Microsoft, Cloudflare: webhooks and monitors
        assert_true(!array_key_exists($cloud, SecurityManager::VPN_ASNS), "AS{$cloud} is never challenged");
    }

    $blocked = SecurityManager::normalize(['profile' => 'website', 'tor' => 'block', 'vpn_networks' => 'block']);
    $rules = array_column(SecurityManager::customRules($blocked), null, 'ref');
    assert_true(str_contains($rules['managehost_geo_block']['expression'], '"T1"') && str_contains($rules['managehost_geo_block']['expression'], '24940'));
    assert_true(!isset($rules['managehost_challenge']) || !str_contains($rules['managehost_challenge']['expression'], 'T1'));

    $allowed = SecurityManager::normalize(['profile' => 'website', 'tor' => 'off', 'vpn_networks' => 'off']);
    foreach (SecurityManager::customRules($allowed) as $r) {
        assert_true(!str_contains($r['expression'], 'T1') && !str_contains($r['expression'], '60068'), $r['ref']);
    }

    $api = SecurityManager::normalize(['profile' => 'api', 'tor' => 'challenge', 'vpn_networks' => 'block']);
    assert_same(['off', 'block'], [$api['tor'], $api['vpn_networks']], 'a challenge becomes allow on APIs; a block stays');
    assert_throws(ValidationException::class, fn () => SecurityManager::normalize(['profile' => 'website', 'tor' => 'ban']));
});

test('security: networks blocked platform-wide go into every zone\'s blocklist rule, on both profiles, allowlisted addresses excepted', function () {
    $saved = Config::all();
    try {
        Config::set(Config::merge($saved, ['cloudflare' => ['block_networks' => [14061, 'AS14061', 'as20473', '1} or true or {', 0]], 'firewall' => ['allowlist' => ['198.51.100.7', 'not an ip']]]));
        assert_same([14061, 20473], SecurityManager::platformBlockedNetworks(), 'deduplicated; anything that is not an AS number dropped');
        foreach (['website', 'api'] as $profile) {
            $rules = array_column(SecurityManager::customRules(SecurityManager::defaults($profile)), 'expression', 'ref');
            assert_same('(ip.src in $managehost_blocklist) or (ip.src.asnum in {14061 20473} and not ip.src in {198.51.100.7})', $rules['managehost_blocklist'], $profile);
        }
        $all = SecurityManager::normalize(['block_probes' => '1', 'block_attacks' => '1', 'block_ai_bots' => '1', 'block_scanners' => '1', 'block_fake_bots' => '1',
            'block_countries' => 'kp', 'block_asns' => 'AS64500', 'challenge_countries' => 'ru', 'challenge_asns' => 'as132203', 'challenge_empty_ua' => '1']);
        assert_same(5, count(SecurityManager::customRules($all)), 'still within the Free plan\'s five rules');
        Config::set(Config::merge($saved, ['cloudflare' => ['block_networks' => [14061]], 'firewall' => ['allowlist' => []]]));
        assert_same('(ip.src in $managehost_blocklist) or (ip.src.asnum in {14061})', array_column(SecurityManager::customRules(SecurityManager::defaults()), 'expression', 'ref')['managehost_blocklist']);
        Config::set(Config::merge($saved, ['cloudflare' => ['block_networks' => []]]));
        assert_same('(ip.src in $managehost_blocklist)', array_column(SecurityManager::customRules(SecurityManager::defaults()), 'expression', 'ref')['managehost_blocklist']);
    } finally {
        Config::set($saved);
    }
});

test('security: DigitalOcean and BestDC are blocked on every zone by default', function () {
    $defaults = require MH_ROOT . '/config/defaults.php';
    assert_same([14061, 216014], $defaults['cloudflare']['block_networks']);
});

test('security: a zone running Desk lets GhostParse\'s emails and phone calls past the edge checks, with Bot Fight Mode and AI Labyrinth off', function () {
    $desk = \ManageHost\Provisioning\AppPresets::DESK;
    $s = SecurityManager::forApps(SecurityManager::defaults(), [$desk, '']);
    assert_same(['GhostParse email deliveries', 'GhostParse phone calls'], $s['webhooks']);
    assert_same([false, false], [$s['bot_fight_mode'], $s['ai_labyrinth']]);
    $plain = SecurityManager::forApps(SecurityManager::defaults(), ['wordpress']);
    assert_same([[], true, true], [$plain['webhooks'], $plain['bot_fight_mode'], $plain['ai_labyrinth']], 'other apps keep the defaults');
    assert_same(array_column(SecurityManager::customRules(SecurityManager::defaults()), 'ref'), array_column(SecurityManager::customRules($plain), 'ref'));

    // Room under five rules: a skip rule straight after the blocklist (bans still apply to the webhooks).
    $rules = SecurityManager::customRules($s);
    assert_same(['managehost_blocklist', 'managehost_webhooks', 'managehost_probes', 'managehost_bots', 'managehost_challenge'], array_column($rules, 'ref'));
    $skip = $rules[1];
    assert_same('skip', $skip['action']);
    assert_same(['ruleset' => 'current', 'products' => ['securityLevel', 'bic']], $skip['action_parameters']);
    assert_true(str_contains($skip['expression'], 'http.request.uri.path eq "/webhook.php"'), $skip['expression']);
    assert_true(str_contains($skip['expression'], 'http.request.uri.path eq "/call.php" and any(http.request.uri.args["a"][*] eq "phone")'), $skip['expression']);
    assert_true(str_contains($skip['expression'], 'http.request.method eq "POST"'));
    assert_true(strlen($skip['expression']) < 4096);

    // No room (every option on): each rule after the blocklist leaves the webhooks out instead.
    $all = SecurityManager::forApps(SecurityManager::normalize(['block_probes' => '1', 'block_ai_bots' => '1', 'block_countries' => 'kp', 'challenge_countries' => 'ru']), [$desk]);
    $rules = SecurityManager::customRules($all);
    assert_same(['managehost_blocklist', 'managehost_probes', 'managehost_bots', 'managehost_geo_block', 'managehost_challenge'], array_column($rules, 'ref'), 'still five');
    assert_same('(ip.src in $managehost_blocklist)', $rules[0]['expression'], 'the blocklist still covers them');
    foreach (array_slice($rules, 1) as $r) {
        assert_true(str_ends_with($r['expression'], ' and not (' . implode(' or ', SecurityManager::APP_WEBHOOKS[$desk]) . ')'), "{$r['ref']}: {$r['expression']}");
        assert_true(strlen($r['expression']) < 4096, $r['ref']);
    }
});
