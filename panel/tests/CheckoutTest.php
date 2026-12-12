<?php
declare(strict_types=1);

use ManageHost\Provisioning\CspReports;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\Templates;
use ManageHost\Security\CheckoutMonitor;

const CHECKOUT_HTML = <<<'HTML'
<!doctype html><html><head>
<script src="/assets/app.js?ver=2"></script>
<script src="https://js.stripe.com/v3/" integrity="sha384-abc"></script>
<script type="application/ld+json">{"@type":"Product"}</script>
<script>var wc = {"nonce":"a1b2c3d4e5f6","ajax":"/?wc-ajax=update"};</script>
<link rel="modulepreload" href="https://cdn.example.net/m.js">
</head><body>
<form action="/basket" method="post"></form>
<iframe src="https://js.stripe.com/v3/elements-inner-card.html"></iframe>
<a href="https://buy.stripe.com/abc">Pay now</a>
<a href="https://twitter.com/shop">Follow us</a>
</body></html>
HTML;

test('checkout: scripts, frames, forms and payment links are found in a page', function () {
    $found = CheckoutMonitor::parse(CHECKOUT_HTML, 'https://shop.example/checkout/');
    $srcs = array_column($found['scripts'], 'src');
    assert_same('https://shop.example/assets/app.js?ver=2', $srcs[0]);
    assert_same('https://js.stripe.com/v3/', $srcs[1]);
    assert_same('sha384-abc', $found['scripts'][1]['integrity']);
    assert_same('inline', $found['scripts'][2]['kind'], 'JSON-LD is not a script; the inline one is');
    assert_same('https://cdn.example.net/m.js', $srcs[3], 'module preloads count');
    assert_same(4, count($found['scripts']));
    $targets = array_map(static fn ($t) => $t['kind'] . ' ' . $t['host'], $found['targets']);
    assert_same(['iframe js.stripe.com', 'link buy.stripe.com'], $targets, 'the basket form and the social link are not payment targets');
});

test('checkout: inline scripts hash the same across visits when only nonces and timestamps change', function () {
    $a = CheckoutMonitor::normaliseInline('var wc = {"nonce":"a1b2c3d4e5f6","t":1733900000};');
    $b = CheckoutMonitor::normaliseInline('var wc = {"nonce":"99ffee88dd77","t":1733999999};');
    assert_same($a, $b);
    assert_true(CheckoutMonitor::normaliseInline('fetch("https://evil.example/c")') !== CheckoutMonitor::normaliseInline('fetch("/ok")'));
});

test('checkout: payment targets must be the processor or listed hosts', function () {
    $page = ['processor' => 'stripe', 'extra_hosts' => "pay.acme.test\n*.psp.test"];
    $hosts = CheckoutMonitor::allowedHosts($page);
    foreach (['js.stripe.com', 'stripe.com', 'm.stripe.network', 'pay.acme.test', 'eu.psp.test'] as $ok) {
        assert_true(CheckoutMonitor::hostAllowed($ok, $hosts), $ok);
    }
    foreach (['stripe.com.evil.test', 'evilstripe.com', 'psp.test.evil', 'acme.test'] as $bad) {
        assert_true(!CheckoutMonitor::hostAllowed($bad, $hosts), $bad);
    }
    assert_throws(ProvisioningException::class, fn () => CheckoutMonitor::parseHosts('not a host!'));
    assert_same(['pay.acme.test'], CheckoutMonitor::parseHosts('https://pay.acme.test/'));
});

test('checkout: paths are checked before they reach nginx', function () {
    assert_same('/checkout/', CheckoutMonitor::normalisePath('https://shop.example/checkout/?step=2'));
    assert_same('/basket', CheckoutMonitor::normalisePath('basket'));
    foreach (['/a b', '/x";', '/../etc', '/$host', '/a{b}'] as $bad) {
        assert_throws(ProvisioningException::class, fn () => CheckoutMonitor::normalisePath($bad), $bad);
    }
});

test('checkout: differences from the baseline are described', function () {
    $baseline = [
        'scripts' => json_encode([
            ['kind' => 'external', 'src' => 'https://shop.example/app.js', 'sha256' => 'aaa'],
            ['kind' => 'external', 'src' => 'https://js.stripe.com/v3/', 'sha256' => 'bbb'],
            ['kind' => 'inline', 'src' => 'inline: x', 'sha256' => 'ccc'],
        ]),
        'headers' => json_encode(['strict-transport-security' => 'max-age=31536000', 'x-frame-options' => 'SAMEORIGIN']),
        'targets' => json_encode([['kind' => 'iframe', 'url' => 'https://js.stripe.com/v3/x.html', 'host' => 'js.stripe.com']]),
    ];
    $same = CheckoutMonitor::diff($baseline, json_decode($baseline['scripts'], true), json_decode($baseline['headers'], true), json_decode($baseline['targets'], true));
    assert_same([], $same);
    $changes = CheckoutMonitor::diff($baseline, [
        ['kind' => 'external', 'src' => 'https://shop.example/app.js', 'sha256' => 'zzz'],
        ['kind' => 'external', 'src' => 'https://js.stripe.com/v3/', 'sha256' => 'bbb'],
        ['kind' => 'external', 'src' => 'https://evil.example/skim.js', 'sha256' => 'ddd'],
        ['kind' => 'inline', 'src' => 'inline: y', 'sha256' => 'eee'],
    ], ['strict-transport-security' => 'max-age=31536000'], [['kind' => 'iframe', 'url' => 'https://pay.evil.example/x.html', 'host' => 'pay.evil.example']]);
    foreach (['script https://shop.example/app.js changed', 'new script https://evil.example/skim.js', '1 new or changed inline script',
              'header x-frame-options no longer sent', 'new payment target: iframe pay.evil.example/x.html', 'payment target gone: iframe js.stripe.com/v3/x.html'] as $want) {
        assert_true(in_array($want, $changes, true), "{$want}\n" . implode("\n", $changes));
    }
});

test('checkout: the policy reaches nginx only for the checkout paths, and only when it is safe to write', function () {
    $site = ['checkout_csp_mode' => 'report', 'checkout_csp' => json_encode(['paths' => ['/checkout/', '/pay.now'], 'policy' => "script-src 'self' https://js.stripe.com; report-uri /.well-known/mh-csp-report"])];
    $csp = CheckoutMonitor::vhostCsp($site);
    assert_same('Content-Security-Policy-Report-Only', $csp['header']);
    assert_same(['/checkout/', '/pay.now'], $csp['paths']);
    assert_same('^/checkout/?(?:\\?.*)?$', CheckoutMonitor::pathRegex('/checkout/'));
    assert_same('^/pay\\.now/?(?:\\?.*)?$', CheckoutMonitor::pathRegex('/pay.now'));
    assert_same('Content-Security-Policy', CheckoutMonitor::vhostCsp(['checkout_csp_mode' => 'enforce'] + $site)['header']);
    assert_same(null, CheckoutMonitor::vhostCsp(['checkout_csp_mode' => 'off'] + $site));
    assert_same(null, CheckoutMonitor::vhostCsp(['checkout_csp_mode' => 'report', 'checkout_csp' => json_encode(['paths' => ['/c'], 'policy' => 'script-src "x"; } evil {'])]), 'quotes and braces never reach the config');

    $vhost = Templates::render('nginx-site.conf', [
        'domain' => 'shop.example', 'serverNames' => ['shop.example'], 'root' => '/home/sites/u/public', 'socket' => '/run/php/u.sock',
        'certificate' => '/c.pem', 'privateKey' => '/k.pem', 'logDir' => '/home/sites/u/logs', 'originPulls' => false, 'originPullCa' => '',
        'suspended' => false, 'csp' => $csp, 'cspVar' => 'mh_csp_7', 'cspLog' => '/var/log/managehost/csp-reports.log',
    ]);
    assert_true(str_contains($vhost, 'map $request_uri $mh_csp_7 {'), $vhost);
    assert_true(str_contains($vhost, '"~^/checkout/?(?:\\?.*)?$" "script-src \'self\' https://js.stripe.com; report-uri /.well-known/mh-csp-report";'), $vhost);
    assert_true(str_contains($vhost, 'add_header Content-Security-Policy-Report-Only $mh_csp_7 always;'), $vhost);
    assert_true(str_contains($vhost, 'location = /.well-known/mh-csp-report {'), $vhost);
    $plain = Templates::render('nginx-site.conf', [
        'domain' => 'shop.example', 'serverNames' => ['shop.example'], 'root' => '/r', 'socket' => '/s', 'certificate' => '/c', 'privateKey' => '/k',
        'logDir' => '/l', 'originPulls' => false, 'originPullCa' => '', 'suspended' => false,
    ]);
    assert_true(!str_contains($plain, 'mh_csp') && !str_contains($plain, 'mh-csp-report'), 'nothing without a policy');
});

test('checkout: both browser report formats are read', function () {
    $old = CspReports::parse(json_encode(['csp-report' => ['document-uri' => 'https://shop.example/checkout/', 'violated-directive' => 'script-src-elem', 'effective-directive' => 'script-src-elem',
        'blocked-uri' => 'https://evil.example/skim.js', 'source-file' => 'https://shop.example/checkout/', 'line-number' => 12, 'disposition' => 'report']]));
    assert_same('https://evil.example/skim.js', $old[0]['blocked_uri']);
    assert_same('script-src-elem', $old[0]['directive']);
    assert_same(12, $old[0]['line_number']);
    $new = CspReports::parse(json_encode([
        ['type' => 'csp-violation', 'url' => 'https://shop.example/checkout/', 'body' => ['documentURL' => 'https://shop.example/checkout/', 'effectiveDirective' => 'frame-src', 'blockedURL' => 'https://pay.evil.example/', 'disposition' => 'enforce', 'sample' => '']],
        ['type' => 'deprecation', 'body' => []],
    ]));
    assert_same(1, count($new));
    assert_same('frame-src', $new[0]['directive']);
    assert_same('enforce', $new[0]['disposition']);
    assert_same([], CspReports::parse('not json'));
    assert_same([], CspReports::parse(json_encode(['csp-report' => 'x'])));
});

test('checkout: the fetcher never reaches private or local addresses', function () {
    foreach (['https://127.0.0.1/x.js', 'https://10.0.0.5/x.js', 'https://169.254.169.254/latest/meta-data/', 'http://example.com/', 'file:///etc/passwd'] as $url) {
        assert_throws(\RuntimeException::class, fn () => CheckoutMonitor::httpGet($url, 1000), $url);
    }
});
