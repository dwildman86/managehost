<?php
declare(strict_types=1);

use ManageHost\Provisioning\Waf;
use ManageHost\Provisioning\WafEvents;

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
