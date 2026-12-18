<?php
declare(strict_types=1);

use ManageHost\Provisioning\Waf;
use ManageHost\Provisioning\WafEvents;
use ManageHost\Provisioning\WafLiveTest;
use ManageHost\Services\WafService;
use ManageHost\Provisioning\Templates;

test('waf: per-site rules set the engine, paranoia, threshold and methods, then exclusions', function () {
    $site = ['id' => 4, 'domain' => 'shop.test', 'waf_mode' => 'block', 'waf_paranoia' => 2, 'waf_threshold' => 7];
    $rules = (string) Waf::render($site, [
        ['id' => 1, 'rule_ids' => '942100', 'path_prefix' => null, 'target' => null],
        ['id' => 2, 'rule_ids' => '941000-941999', 'path_prefix' => '/admin/editor', 'target' => null],
        ['id' => 3, 'rule_ids' => '941100', 'path_prefix' => '/profile', 'target' => 'ARGS:user[bio]'],
    ]);
    assert_true(str_contains($rules, "SecRuleEngine On\n"));
    assert_true(str_contains($rules, 'setvar:tx.paranoia_level=2,setvar:tx.executing_paranoia_level=2,setvar:tx.inbound_anomaly_score_threshold=7'));
    assert_true(str_contains($rules, "setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"));
    assert_true(str_contains($rules, 'SecAction "id:11001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"'));
    assert_true(str_contains($rules, 'SecRule REQUEST_FILENAME "@beginsWith /admin/editor" "id:11002,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=941000-941999"'));
    assert_true(str_contains($rules, 'ctl:ruleRemoveTargetById=941100;ARGS:user[bio]'));

    $more = (string) Waf::render($site, [
        ['id' => 4, 'rule_ids' => 'attack-sqli', 'path_prefix' => null, 'target' => 'ARGS:password ARGS:new_password'],
        ['id' => 5, 'rule_ids' => 'attack-xss', 'path_prefix' => '/webhook.php', 'target' => null],
        ['id' => 6, 'rule_ids' => '942100', 'path_prefix' => null, 'target' => 'ARGS:a,ARGS:b'],
    ]);
    assert_true(str_contains($more, 'SecAction "id:11001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:password,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:new_password"'));
    assert_true(str_contains($more, '"@beginsWith /webhook.php" "id:11002,phase:1,pass,nolog,t:none,ctl:ruleRemoveByTag=attack-xss"'));
    assert_true(str_contains($more, 'ctl:ruleRemoveTargetById=942100;ARGS:a,ctl:ruleRemoveTargetById=942100;ARGS:b"'));

    assert_true(str_contains((string) Waf::render(['waf_mode' => 'detect'] + $site, []), 'SecRuleEngine DetectionOnly'));
    assert_same(null, Waf::render(['waf_mode' => 'off'] + $site, []));
    assert_true(str_contains((string) Waf::render(['waf_paranoia' => 9, 'waf_threshold' => 0] + $site, []), 'paranoia_level=4,'), 'clamped');
});

test('waf: nothing that could break out of the rules file gets written', function () {
    foreach (['942100', '1', '941000-941999'] as $ok) {
        assert_true(Waf::validRuleIds($ok), $ok);
    }
    foreach (['', '942100"', '9421000000', '941999-941000', '942100,942101', 'abc', '942100 '] as $bad) {
        assert_true(!Waf::validRuleIds($bad), $bad);
    }
    foreach (['/', '/api/', '/api/v1/items', '/a.b-c_d~e'] as $ok) {
        assert_true(Waf::validPath($ok), $ok);
    }
    foreach (['api', '/a b', '/a"', "/a\n", '/a{b}', "/a'"] as $bad) {
        assert_true(!Waf::validPath($bad), $bad);
    }
    foreach (['ARGS', 'ARGS:body', 'ARGS_POST:user[bio]', 'REQUEST_COOKIES:session', 'REQUEST_HEADERS:x-signature'] as $ok) {
        assert_true(Waf::validTarget($ok), $ok);
    }
    foreach (['ARGS:x;ctl:ruleEngine=Off', 'TX:anomaly_score', 'ARGS:a b', 'ARGS:"x"', 'args:x'] as $bad) {
        assert_true(!Waf::validTarget($bad), $bad);
    }
    foreach (['attack-sqli', 'attack-xss', 'attack-injection-php', 'attack-rce'] as $ok) {
        assert_true(Waf::validTag($ok) && Waf::validRules($ok), $ok);
    }
    foreach (['attack-', 'sqli', 'attack-sqli,ctl:ruleEngine=Off', 'attack-SQLI', 'attack-sqli ', 'attack-a-b-c-d-e', 'attack-xss,', ',942100',
        'attack-xss, attack-sqli', 'attack-xss,attack-xss', '1,2,3,4,5,6,7,8,9', '942100;942101'] as $bad) {
        assert_true(!Waf::validRules($bad), $bad);
    }
    foreach (['942100,942190', 'attack-xss,attack-sqli,attack-rce', '920420,920470', '941000-941999,942100'] as $ok) {
        assert_true(Waf::validRules($ok), $ok);
    }
    assert_true(Waf::hasRange('941000-941999,942100') && !Waf::hasRange('attack-xss,942100') && !Waf::hasRange('attack-injection-php'));
    // A path can be limited to some values of one query parameter (apps routed through one script).
    assert_same(['/api.php', 'a', ['send', 'files/edit/sync', 'v1.2']], Waf::pathParts('/api.php?a=send,files/edit/sync,v1.2'));
    assert_same(['/api/', null, []], Waf::pathParts('/api/'));
    foreach (['/api.php?a=', '/api.php?=send', '/api.php?a=send&b=x', '/api.php?a=send,', '/api.php?a=se"nd', '/api.php?a=x)|.*(', '/api.php?1a=x', '/api.php?a=x?y', '/api.php?a=x y'] as $bad) {
        assert_true(!Waf::validPath($bad), $bad);
    }
    assert_same(['ARGS:a', 'ARGS:b'], Waf::targets(' ARGS:a, ARGS:b ARGS:a '));
    foreach (['', 'ARGS:a TX:x', 'ARGS:a;ctl:ruleEngine=Off', implode(' ', array_map(static fn ($i) => "ARGS:f{$i}", range(1, 9)))] as $bad) {
        assert_same(null, Waf::targets($bad), $bad);
    }
    $site = ['id' => 1, 'domain' => 'x.test', 'waf_mode' => 'block'];
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => Waf::render($site, [['id' => 9, 'rule_ids' => '942100', 'path_prefix' => null, 'target' => 'ARGS:a "x']]));
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => Waf::render($site, [['id' => 9, 'rule_ids' => '1"', 'path_prefix' => null, 'target' => null]]));
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => Waf::render($site, [['id' => 9, 'rule_ids' => '1-5', 'path_prefix' => null, 'target' => 'ARGS:x']]));
});

test('waf: an exclusion can name several families and be limited to some actions of one script', function () {
    $conf = (string) Waf::render(['id' => 1, 'domain' => 'x.test', 'waf_mode' => 'block'], [
        ['id' => 1, 'rule_ids' => 'attack-xss,attack-sqli', 'path_prefix' => '/api.php?a=send,v1.2', 'target' => 'ARGS:json.html ARGS:json.text'],
        ['id' => 2, 'rule_ids' => '920420,920470', 'path_prefix' => '/call.php?a=voicemail', 'target' => null],
        ['id' => 3, 'rule_ids' => '942100,942190', 'path_prefix' => '/x', 'target' => null],
    ]);
    $want = "SecRule REQUEST_FILENAME \"@beginsWith /api.php\" \"id:11001,phase:1,pass,nolog,t:none,chain\"\n"
        . "    SecRule &ARGS_GET:a \"@eq 1\" \"chain\"\n"
        . "    SecRule ARGS_GET:a \"@rx ^(?:send|v1[.]2)$\" \"t:none,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.html,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.text,"
        . "ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.html,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:json.text\"\n";
    assert_true(str_contains($conf, $want), $conf);
    assert_true(str_contains($conf, "    SecRule ARGS_GET:a \"@rx ^(?:voicemail)$\" \"t:none,ctl:ruleRemoveById=920420,ctl:ruleRemoveById=920470\"\n"), $conf);
    assert_true(str_contains($conf, "SecRule REQUEST_FILENAME \"@beginsWith /x\" \"id:11003,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100,ctl:ruleRemoveById=942190\"\n"), $conf);
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => Waf::render(['id' => 1, 'domain' => 'x.test', 'waf_mode' => 'block'],
        [['id' => 9, 'rule_ids' => 'attack-xss', 'path_prefix' => '/api.php?a=x|y', 'target' => null]]));
});

test('waf: audit log lines become events without headers; matches below the threshold are ignored', function () {
    $msg = static fn (string $id, string $text, string $data = '', array $tags = ['paranoia-level/1']) => ['message' => $text, 'details' => ['ruleId' => $id, 'data' => $data, 'tags' => $tags]];
    $line = static fn (array $messages, string $engine = 'Enabled', int $code = 403) => json_encode(['transaction' => [
        'client_ip' => '198.51.100.4', 'time_stamp' => 'Sun Nov 29 10:30:36 2026', 'unique_id' => '1795.63',
        'request' => ['method' => 'POST', 'uri' => '/login?next=%2F', 'headers' => ['Host' => 'www.Shop.test:443', 'User-Agent' => 'sqlmap/1.8', 'Cookie' => 'session=secret', 'Authorization' => 'Bearer secret']],
        'response' => ['http_code' => $code], 'producer' => ['secrules_engine' => $engine], 'messages' => $messages,
    ]]) . "\n";
    $attack = [
        $msg('920350', 'Host header is a numeric IP address'),
        $msg('942100', 'SQL Injection Attack Detected via libinjection', "Matched Data: s&1c found within ARGS:user: ' OR 1=1--"),
        $msg('942100', 'duplicate'),
        $msg('949110', 'Inbound Anomaly Score Exceeded (Total Score: 8)', '', []),
        $msg('980130', 'Inbound Anomaly Score Exceeded (Total Inbound Score: 8 ...)', '', []),
    ];
    $e = WafEvents::parse($line($attack), new DateTimeZone('UTC'));
    assert_same('shop.test', preg_replace('/^www\./', '', $e['host']));
    assert_same(['blocked', '198.51.100.4', 'POST', '/login?next=%2F', 403, 8, '920350,942100', 'sqlmap/1.8', '2026-11-29 10:30:36'],
        [$e['action'], $e['client_ip'], $e['method'], $e['uri'], $e['status'], $e['score'], $e['rule_ids'], $e['user_agent'], $e['occurred_at']]);
    assert_same(2, count($e['messages']));
    assert_same(['id' => 942100, 'msg' => 'SQL Injection Attack Detected via libinjection', 'data' => "Matched Data: s&1c found within ARGS:user: ' OR 1=1--", 'pl' => 1], $e['messages'][1]);
    assert_true(!str_contains(json_encode($e), 'secret'), 'cookies and authorization are never kept');

    assert_same('detected', WafEvents::parse($line($attack, 'DetectionOnly', 200))['action']);
    assert_same(null, WafEvents::parse($line([$msg('920350', 'Host header is a numeric IP address')], 'Enabled', 200)), 'notice only: not an event');
    assert_same('blocked', WafEvents::parse($line([$msg('200002', 'Failed to parse request body.')], 'Enabled', 400))['action'], 'unparseable body');
    assert_same(null, WafEvents::parse('not json'));
    assert_same('2026-11-29 09:30:36', WafEvents::parse($line($attack), new DateTimeZone('Europe/Paris'))['occurred_at'], 'local time converted to UTC');
});

test('waf live test: the audit entry for a test request gives every matched rule, its field, the score and the verdict', function () {
    $token = str_repeat('ab', 16);
    $msg = static fn (string $id, int $sev, string $text, string $match, string $data = '', array $tags = ['attack-xss', 'paranoia-level/1']) => ['message' => $text, 'details' => ['ruleId' => $id, 'severity' => (string) $sev, 'match' => $match, 'data' => $data, 'tags' => $tags]];
    $line = static fn (array $messages, string $engine = 'Enabled', int $code = 403, string $tok = '') => json_encode(['transaction' => [
        'client_ip' => '127.0.0.1', 'request' => ['method' => 'POST', 'uri' => '/profile', 'headers' => ['Host' => 'shop.test', 'X-MH-WAF-Test' => $tok ?: $token]],
        'response' => ['http_code' => $code], 'producer' => ['secrules_engine' => $engine], 'messages' => $messages,
    ]]) . "\n";
    $marker = $msg('10990', 0, '', "Matched \"Operator `Rx' with parameter `^[a-f0-9]{32}$' against variable `REQUEST_HEADERS:X-MH-WAF-Test' (Value: `{$token}' )", '', []);
    $xss = [
        $marker,
        $msg('941100', 2, 'XSS Attack Detected via libinjection', 'detected XSS using libinjection.', 'Matched Data: XSS data found within ARGS:json.bio: <script>alert(1)</script>'),
        $msg('941110', 2, 'XSS Filter - Category 1: Script Tag Vector', "Matched \"Operator `Rx' with parameter `(?i)<script' against variable `ARGS:json.bio' (Value: `<script>alert(1)</script>' )"),
        $msg('941110', 2, 'XSS Filter - Category 1: Script Tag Vector', "Matched \"Operator `Rx' with parameter `(?i)<script' against variable `ARGS:json.name' (Value: `<script>' )"),
        $msg('949110', 2, 'Inbound Anomaly Score Exceeded (Total Score: 15)', "against variable `TX:ANOMALY_SCORE' (Value: `15' )", '', []),
        $msg('980170', 0, 'Anomaly Scores', '', '', []),
    ];
    $r = WafLiveTest::analyse($line($xss), $token);
    assert_same([15, true, 'Enabled', 403], [$r['score'], $r['blocking'], $r['engine'], $r['http_status']]);
    assert_same([941100, 941110], array_column($r['rules'], 'id'), 'marker and summary rules left out, repeats merged');
    assert_same(['ARGS:json.bio'], $r['rules'][0]['fields'], 'libinjection names the field in its data');
    assert_same(['ARGS:json.bio', 'ARGS:json.name'], $r['rules'][1]['fields']);
    assert_same(['critical', 5, 1, 'attack-xss'], [$r['rules'][1]['severity'], $r['rules'][1]['points'], $r['rules'][1]['pl'], $r['rules'][1]['family']]);

    // Under the threshold: no 949110, so the score is added up from the severities.
    $low = WafLiveTest::analyse($line([$marker, $msg('920350', 4, 'Host header is a numeric IP address', "against variable `REQUEST_HEADERS:Host' (Value: `1.2.3.4' )", '', ['attack-protocol', 'paranoia-level/1'])], 'DetectionOnly', 204), $token);
    assert_same([3, false, 'DetectionOnly', ['REQUEST_HEADERS:Host']], [$low['score'], $low['blocking'], $low['engine'], $low['rules'][0]['fields']]);
    // Nothing matched: still recorded (the marker rule), an empty list.
    $clean = WafLiveTest::analyse($line([$marker], 'Enabled', 204), $token);
    assert_same([[], 0, false, 204], [$clean['rules'], $clean['score'], $clean['blocking'], $clean['http_status']]);
    // ModSecurity's own body checks refuse outright, whatever the score.
    $body = WafLiveTest::analyse($line([$marker, $msg('200002', 2, 'Failed to parse request body.', '', '', [])], 'Enabled', 400), $token);
    assert_same([true, true, 0], [$body['blocking'], $body['rules'][0]['engine'], $body['rules'][0]['points']]);
    // Someone else's request, or a different test: not this one.
    assert_same(null, WafLiveTest::analyse($line($xss, 'Enabled', 403, str_repeat('cd', 16)), $token));
    assert_same(null, WafLiveTest::analyse('not json', $token));

    // Fields an exclusion can name, and those it can't.
    assert_same('ARGS:q', WafLiveTest::field("against variable `ARGS:q' (Value: `x' )", ''));
    assert_same('REQUEST_COOKIES:session', WafLiveTest::field("against variable `REQUEST_COOKIES:session' (Value: `x' )", ''));
    assert_same(null, WafLiveTest::field("against variable `REQUEST_URI' (Value: `/x' )", ''));
    assert_same(null, WafLiveTest::field("against variable `TX:ANOMALY_SCORE' (Value: `5' )", ''));
    assert_same(null, WafLiveTest::field("against variable `ARGS:a\"b' (Value: `x' )", ''), 'nothing that could break out of the rules file');

    // The collector never records a test request, however it scored.
    assert_same(null, WafEvents::parse($line($xss)), 'tests are not attacks');
    array_shift($xss);
    assert_true(WafEvents::parse($line($xss)) !== null, 'the same request without the marker is');
});

test('waf live test: requests are checked before they are sent', function () {
    [$req, $errors] = WafService::testRequest('post', '/api/items?x=1', 'json', '{"a":1}', "Cookie: s=1\r\nX-Api-Key:  abc ");
    assert_same([], $errors);
    assert_same(['POST', '/api/items?x=1', 'application/json', '{"a":1}', [['Cookie', 's=1'], ['X-Api-Key', 'abc']]], [$req['method'], $req['path'], $req['content_type'], $req['body'], $req['headers']]);
    assert_same(null, WafService::testRequest('GET', '/', 'json', '', '')[0]['content_type'], 'no body, no type');
    $bad = static fn (string $m, string $p, string $t = '', string $b = '', string $h = '') => array_keys(WafService::testRequest($m, $p, $t, $b, $h)[1]);
    assert_same(['test_method'], $bad('TRACE', '/'));
    assert_same(['test_path'], $bad('GET', 'http://evil.test/'));
    assert_same(['test_path'], $bad('GET', '/a b'));
    assert_same(['test_path'], $bad('GET', "/a\r\nHost: x"));
    assert_same(['test_type'], $bad('POST', '/', 'yaml', 'x'));
    assert_same(['test_body'], $bad('GET', '/', 'form', 'a=1'));
    assert_same(['test_body'], $bad('POST', '/', 'text', str_repeat('x', 65537)));
    assert_same(['test_headers'], $bad('GET', '/', '', '', 'Host: other.test'));
    assert_same(['test_headers'], $bad('GET', '/', '', '', 'X-MH-WAF-Test: ' . str_repeat('a', 32)));
    assert_same(['test_headers'], $bad('GET', '/', '', '', 'not a header'));
    assert_same(['test_headers'], $bad('GET', '/', '', '', implode("\n", array_map(static fn ($i) => "X-H{$i}: v", range(1, 11)))));
});

test('waf live test: each site gets a loopback-only test entrance with its own rules, unless its firewall is off or it is suspended', function () {
    $conf = Templates::render('nginx-site.conf', vhost_vars(['wafRules' => '/etc/managehost-waf/sites/example.com.conf', 'wafTestPort' => 8781]));
    $entrance = substr($conf, (int) strpos($conf, 'listen 127.0.0.1:8781;'));
    assert_true(str_contains($entrance, "server_name example.com www.example.com;\n    access_log off;"), $conf);
    assert_true(str_contains($entrance, 'modsecurity_rules_file /etc/managehost-waf/sites/example.com.conf;'));
    assert_true(str_contains($entrance, '"id:10990,phase:1,pass,nolog,auditlog,t:none"'));
    assert_true(str_contains($entrance, 'try_files /nonexistent =204;') && !str_contains($entrance, 'fastcgi_pass'), 'never reaches the site\'s code');
    assert_true(!preg_match('/listen (?!127\.0\.0\.1)[^;]*8781/', $conf), 'loopback only');
    assert_true(!str_contains(Templates::render('nginx-site.conf', vhost_vars(['wafRules' => '', 'wafTestPort' => 8781])), '8781'), 'firewall off: no entrance');
    assert_true(!str_contains(Templates::render('nginx-site.conf', vhost_vars(['wafRules' => '/x.conf', 'wafTestPort' => 0])), '127.0.0.1:0'), 'live tests switched off');
});
