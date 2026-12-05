<?php
declare(strict_types=1);

use ManageHost\Provisioning\Egress;

test('egress: hosts are typed as names (URLs, wildcards and ports trimmed); addresses and junk are refused', function () {
    assert_same('api.stripe.com', Egress::normalizeHost('https://API.Stripe.com/v1/charges?x=1'));
    assert_same('example.com', Egress::normalizeHost('*.example.com'));
    assert_same('hooks.example.co.uk', Egress::normalizeHost('hooks.example.co.uk:8443'));
    assert_same(null, Egress::normalizeHost('1.2.3.4'));
    assert_same(null, Egress::normalizeHost('localhost'));
    assert_same(null, Egress::normalizeHost('bad_host.com'));
    assert_same(null, Egress::normalizeHost('evil.com;rm -rf'));
    assert_same('evil.com', Egress::normalizeHost('evil.com/#x;rm'), 'a URL keeps only its host');
    $p = Egress::parseHosts("api.example.com, *.cdn.example.net\n\nhttp://hooks.example.org/x 10.0.0.1");
    assert_same(['api.example.com', 'cdn.example.net', 'hooks.example.org'], $p['hosts']);
    assert_same(['10.0.0.1'], $p['bad']);
});

test('egress: a site may reach its ticked services and its own hosts, subdomains included', function () {
    $site = ['egress_services' => 'stripe,anthropic,nonsense,webpush', 'egress_hosts' => "api.example.com\nstripe.com"];
    assert_same(['stripe', 'anthropic', 'webpush'], Egress::services($site));
    $d = Egress::domains($site);
    foreach (['stripe.com', 'anthropic.com', 'fcm.googleapis.com', 'push.apple.com', 'api.example.com'] as $want) {
        assert_true(in_array($want, $d, true), "{$want} allowed");
    }
    assert_same(count(array_unique($d)), count($d), 'no duplicates');
    assert_true(Egress::covers('stripe.com', 'api.stripe.com'));
    assert_true(Egress::covers('stripe.com', 'stripe.com'));
    assert_true(!Egress::covers('stripe.com', 'evilstripe.com'), 'a suffix is not a subdomain');
    // The services the scouts' site needs are all offered.
    foreach (['stripe', 'truelayer', 'ghostparse', 'anthropic', 'turnstile', 'webpush'] as $k) {
        assert_true(isset(Egress::SERVICES[$k]), $k);
    }
});

test('egress: the resolver adds each allowed host to every site whose list covers it', function () {
    $conf = Egress::dnsConfig([
        ['id' => 7, 'domains' => ['stripe.com', 'anthropic.com']],
        ['id' => 9, 'domains' => ['api.stripe.com']],
    ], ['127.0.0.53', 'not-an-ip'], 5354, '/var/log/managehost-egress/dns.log');
    assert_true(str_contains($conf, "port=5354\n"));
    assert_true(str_contains($conf, "server=127.0.0.53\n"));
    assert_true(!str_contains($conf, 'not-an-ip'));
    // dnsmasq uses only the most specific line, so api.stripe.com must name site 7 too.
    assert_true(str_contains($conf, 'nftset=/api.stripe.com/4#inet#managehost_egress#a7_4,6#inet#managehost_egress#a7_6,4#inet#managehost_egress#a9_4,6#inet#managehost_egress#a9_6' . "\n"));
    assert_true(str_contains($conf, 'nftset=/stripe.com/4#inet#managehost_egress#a7_4,6#inet#managehost_egress#a7_6' . "\n"));
    assert_true(!preg_match('#nftset=/stripe\.com/.*a9_#', $conf), 'site 9 only allowed api.stripe.com');
});

test('egress: rules send each site user through its own chain; builds are exempt; enforce refuses, observe records', function () {
    $rules = Egress::ruleset([
        ['id' => 7, 'uid' => 100007, 'mode' => 'enforce'],
        ['id' => 9, 'uid' => 100009, 'mode' => 'observe'],
    ], 998, ['203.0.113.10', '2001:db8::5', 'junk; flush ruleset'], 5354, ['7'], ['sets' => ['a7_4', 'a3_4', 'd3_6'], 'chains' => ['out', 'site3', 'site7']]);
    assert_true(str_contains($rules, 'meta skuid { 100007, 100009 } meta l4proto { tcp, udp } th dport 53 redirect to :5354'));
    assert_true(str_contains($rules, 'meta skgid 998 accept'), 'builds exempt');
    assert_true(str_contains($rules, 'meta skuid vmap { 100007 : jump site7, 100009 : jump site9 }'));
    assert_true(str_contains($rules, '203.0.113.10') && str_contains($rules, '2001:db8::5'), 'platform servers allowed');
    assert_true(!str_contains($rules, 'junk') && !str_contains($rules, 'flush ruleset'), 'bad addresses dropped');
    assert_true(!str_contains($rules, '169.254'), 'cloud metadata is never allowed');
    assert_true(str_contains($rules, "flush set inet managehost_egress a7_4\n"), 'a changed list starts empty');
    assert_true(!str_contains($rules, 'flush set inet managehost_egress a9_4'));
    assert_true(str_contains($rules, "delete chain inet managehost_egress site3\n") && str_contains($rules, "delete set inet managehost_egress a3_4\n") && str_contains($rules, "delete set inet managehost_egress d3_6\n"), 'stale parts removed');
    assert_true(!str_contains($rules, 'delete chain inet managehost_egress site7'));
    [$s7, $s9] = [substr($rules, strpos($rules, 'add rule inet managehost_egress site7')), substr($rules, strpos($rules, 'add rule inet managehost_egress site9'))];
    $s7 = substr($s7, 0, strpos($s7, 'add rule inet managehost_egress site9'));
    assert_true(str_contains($s7, 'reject with tcp reset'), 'enforce refuses');
    assert_true(!str_contains($s9, 'reject'), 'observe only records');
    assert_true(str_contains($s9, 'update @d9_4 { ip daddr . th dport }'));
    // The boot copy has no deletes or flushes that could fail on an empty kernel table.
    $boot = Egress::ruleset([['id' => 7, 'uid' => 100007, 'mode' => 'enforce']], 998, [], 5354);
    assert_true(!str_contains($boot, 'delete ') && !str_contains($boot, 'flush set'));
});

test('egress: allowed names pinned in /etc/hosts are allowed by address', function () {
    $hosts = tempnam(sys_get_temp_dir(), 'mh-hosts');
    file_put_contents($hosts, "127.0.0.1 localhost\n160.79.104.10 api.anthropic.com # pinned\n203.0.113.9 evil.example\n2001:db8::9 push.apple.com\n");
    try {
        $pinned = Egress::pinned(['anthropic.com', 'apple.com'], $hosts);
        assert_same(['160.79.104.10', '2001:db8::9'], $pinned);
        $rules = Egress::ruleset([['id' => 7, 'uid' => 100007, 'mode' => 'enforce', 'pinned' => $pinned]], 998, [], 5354);
        assert_true(str_contains($rules, 'add rule inet managehost_egress site7 ip daddr { 160.79.104.10 } accept'));
        assert_true(str_contains($rules, 'add rule inet managehost_egress site7 ip6 daddr { 2001:db8::9 } accept'));
    } finally {
        @unlink($hosts);
    }
});

test('egress: refused destinations are read from nftables and named from the resolver log', function () {
    $json = '{"nftables":[{"metainfo":{}},{"set":{"family":"inet","name":"d7_4","elem":[{"elem":{"val":{"concat":["178.63.67.106",443]},"expires":3599}},{"elem":{"val":{"concat":["1.1.1.1",8080]}}},{"elem":{"val":{"concat":["nonsense",1]}}}]}}]}';
    assert_same([['178.63.67.106', 443], ['1.1.1.1', 8080]], Egress::parseSet($json));
    assert_same([], Egress::parseSet('not json'));

    $log = sys_get_temp_dir() . '/mh-egress-' . bin2hex(random_bytes(3)) . '.log';
    file_put_contents($log, "Dec  5 19:16:09 dnsmasq[1]: query[A] webhook.site from 127.0.0.1\nDec  5 19:16:09 dnsmasq[1]: reply webhook.site is 178.63.67.106\nDec  5 19:16:09 dnsmasq[1]: reply x.example is <CNAME>\n");
    try {
        $state = [];
        assert_same(['178.63.67.106' => 'webhook.site'], Egress::readNames($log, $state));
        file_put_contents($log, "Dec  5 19:17:00 dnsmasq[1]: reply api.stripe.com is 198.202.176.175\nDec  5 19:17:00 dnsmasq[1]: reply half.example is 9.9.9.9", FILE_APPEND);
        $names = Egress::readNames($log, $state);
        assert_same('api.stripe.com', $names['198.202.176.175']);
        assert_true(!isset($names['9.9.9.9']), 'a half-written line waits for the next run');
        assert_same('webhook.site', $names['178.63.67.106'], 'names are kept between runs');
    } finally {
        @unlink($log);
    }
});

test('egress: the generated rules load in nftables', function () {
    if (!is_executable('/usr/sbin/nft') || posix_geteuid() !== 0) {
        return; // checked where nftables is available
    }
    $rules = Egress::ruleset([['id' => 7, 'uid' => 100007, 'mode' => 'enforce'], ['id' => 9, 'uid' => 100009, 'mode' => 'observe']], 998, ['203.0.113.10', '2001:db8::5'], 5354);
    $file = tempnam(sys_get_temp_dir(), 'mh-egress');
    file_put_contents($file, str_replace('managehost_egress', 'mh_egress_test', $rules));
    exec('/usr/sbin/nft -c -f ' . escapeshellarg($file) . ' 2>&1', $out, $code);
    @unlink($file);
    assert_same(0, $code, implode("\n", $out));
});
