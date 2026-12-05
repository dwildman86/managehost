<?php
declare(strict_types=1);

test('pwa: installable manifest, and a service worker that never stores panel pages', function () {
    $c = new \ManageHost\Controllers\PwaController();
    $req = new \ManageHost\Core\Request('GET', '/manifest.webmanifest');
    $m = $c->manifest($req);
    assert_same('application/manifest+json', $m->headers['Content-Type']);
    $j = json_decode($m->body, true);
    assert_same('standalone', $j['display']);
    assert_same('/', $j['scope']);
    $sizes = array_column($j['icons'], 'sizes');
    assert_true(in_array('192x192', $sizes, true) && in_array('512x512', $sizes, true), 'needs 192 and 512 icons');
    assert_true(in_array('maskable', array_column($j['icons'], 'purpose'), true));
    foreach ($j['icons'] as $i) {
        assert_true(is_file(dirname(__DIR__) . '/public' . strtok($i['src'], '?')), "icon file {$i['src']}");
    }
    assert_true(is_file(dirname(__DIR__) . '/public/assets/icons/apple-touch-icon.png'));

    $sw = $c->serviceWorker($req)->body;
    assert_true(str_contains($sw, "mh-static-" . MH_VERSION), 'cache is versioned');
    assert_true(str_contains($sw, "req.method !== 'GET'"), 'only GETs');
    assert_true(str_contains($sw, "fetch(req).catch(() => caches.match('/offline'))"), 'pages always from the network, offline page as fallback');
    assert_same(1, substr_count($sw, 'c.put('), 'only one place stores responses');
    assert_true(str_contains($sw, "url.pathname.startsWith('/assets/')"), 'and only static assets');
    assert_true(str_contains($c->offline($req)->body, "You're offline"));
});
