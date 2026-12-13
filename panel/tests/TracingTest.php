<?php
declare(strict_types=1);

use ManageHost\Apm\Otlp;
use ManageHost\Apm\Traces;
use ManageHost\Apm\Tracing;
use ManageHost\Core\Config;

/** nginx's log_format escape=json, as nginx does it (ngx_escape_json). */
function nginx_json_escape(string $s): string
{
    $out = '';
    for ($i = 0, $n = strlen($s); $i < $n; $i++) {
        $c = $s[$i];
        $o = ord($c);
        $out .= match (true) {
            $c === '"' || $c === '\\' => '\\' . $c,
            $c === "\n" => '\n', $c === "\r" => '\r', $c === "\t" => '\t', $c === "\x08" => '\b', $c === "\x0c" => '\f',
            $o < 0x20 => sprintf('\u%04X', $o),
            default => $c,
        };
    }
    return $out;
}

test('tracing: OTLP exports from the OpenTelemetry PHP SDK are read the same as protobuf and JSON', function () {
    $dir = __DIR__ . '/fixtures';
    $pb = Otlp::decode((string) file_get_contents("{$dir}/otlp-error.pb"), false);
    $json = Otlp::decode((string) file_get_contents("{$dir}/otlp-error.json"), true);
    foreach ([$pb, $json] as $spans) {
        assert_same(2, count($spans));
        [$db, $root] = $spans;
        assert_same(['SELECT orders', 3, 'mysql', 'shop.test', 'test'], [$db['name'], $db['kind'], $db['attrs']['db.system'], $db['service'], $db['scope']]);
        assert_same($root['span_id'], $db['parent_id']);
        assert_same(['GET /orders/{id}', 2, '', 2, 'boom', 500], [$root['name'], $root['kind'], $root['parent_id'], $root['status'], $root['status_message'], $root['attrs']['http.response.status_code']]);
        assert_same('exception', $root['events'][0][0]);
        assert_same(['RuntimeException', 'Order 42 not found'], [$root['events'][0][2]['exception.type'], $root['events'][0][2]['exception.message']]);
        assert_true($root['end'] > $root['start'] && $root['start'] > 1_700_000_000_000_000_000);
    }
    // Ids in JSON may be base64 (protobuf's JSON mapping) instead of hex.
    $doc = json_decode((string) file_get_contents("{$dir}/otlp-error.json"), true);
    $doc['resourceSpans'][0]['scopeSpans'][0]['spans'][1]['traceId'] = base64_encode((string) hex2bin($json[1]['trace_id']));
    assert_same($json[1]['trace_id'], Otlp::fromJson((string) json_encode($doc))[1]['trace_id']);
});

test('tracing: broken, truncated and hostile protobuf never throws and yields only valid spans', function () {
    $good = (string) file_get_contents(__DIR__ . '/fixtures/otlp-ok.pb');
    for ($cut = 0; $cut < strlen($good); $cut += 7) {
        foreach (Otlp::fromProtobuf(substr($good, 0, $cut)) as $s) {
            assert_true(preg_match('/^[0-9a-f]{32}$/', $s['trace_id']) === 1 && $s['end'] >= $s['start']);
        }
    }
    mt_srand(42);
    for ($i = 0; $i < 300; $i++) {
        $junk = '';
        for ($j = 0, $n = mt_rand(1, 200); $j < $n; $j++) {
            $junk .= chr(mt_rand(0, 255));
        }
        Otlp::fromProtobuf($junk);
        Otlp::fromProtobuf(substr($good, 0, 40) . $junk);
    }
    // A length that runs past the end, and a varint that never ends.
    assert_same([], Otlp::fromProtobuf("\x0a\xff\xff\x03abc"));
    assert_same([], Otlp::fromProtobuf("\x0a" . str_repeat("\xff", 20)));
    assert_same([], Otlp::fromJson('{"resourceSpans": "nope"}'));
    assert_same([], Otlp::fromJson('not json'));
});

test('tracing: the receiver\'s log lines give back the exact bytes the app sent', function () {
    $body = (string) file_get_contents(__DIR__ . '/fixtures/otlp-error.pb') . "\"\\\x00\x1b\n\r\t\x08\x0c\x7f\xff";
    $token = str_repeat('ab', 24);
    $line = '{"ts":1797107664.593,"token":"' . $token . '","type":"application/x-protobuf","enc":"","body":"' . nginx_json_escape($body) . "\"}\n";
    $e = Tracing::line($line);
    assert_true($e !== null);
    assert_same([$token, 'application/x-protobuf', ''], [$e['token'], $e['type'], $e['enc']]);
    assert_true($e['body'] === $body, 'byte for byte');
    assert_same(null, Tracing::line('{"ts":1,"token":"short","type":"","enc":"","body":""}'));
    assert_same(null, Tracing::line('{"ts":1,"token":"' . $token . '","type":"","enc":"","body":"cut off'));
});

test('tracing: a trace is kept for an error, for being slow, or by its trace id', function () {
    $spans = Otlp::decode((string) file_get_contents(__DIR__ . '/fixtures/otlp-error.pb'), false);
    $s = Tracing::summarise($spans);
    assert_same([true, 'request', 'GET', '/orders/{id}', 500, true, 'RuntimeException', 'Order 42 not found', 'shop.test', 31], [
        $s['has_root'], $s['kind'], $s['method'], $s['route'], $s['http_status'], $s['error'], $s['error_type'], $s['error_message'], $s['service'], $s['duration_ms'],
    ]);
    assert_same('error', Tracing::decide($s, str_repeat('f', 32), 0, 1000));
    $ok = Tracing::summarise(Otlp::decode((string) file_get_contents(__DIR__ . '/fixtures/otlp-ok.pb'), false));
    assert_same([false, 200, null], [$ok['error'], $ok['http_status'], $ok['error_type']]);
    assert_same('slow', Tracing::decide($ok, str_repeat('f', 32), 0, 20));
    assert_same(null, Tracing::decide($ok, str_repeat('0', 32), 0, 1000), 'keep 0%: only errors and slow ones');
    assert_same('sample', Tracing::decide($ok, str_repeat('f', 31) . '0', 100, 1000));
    assert_same('sample', Tracing::decide($ok, str_repeat('0', 24) . '0000ffff', 1, 1000), 'a low id is in a 1% sample...');
    assert_same(null, Tracing::decide($ok, str_repeat('0', 24) . 'ffff0000', 1, 1000), '...a high one is not, on every server');
    $kept = 0;
    for ($i = 0; $i < 2000; $i++) {
        $kept += Tracing::decide($ok, bin2hex(random_bytes(16)), 10, 0) === 'sample' ? 1 : 0;
    }
    assert_true($kept > 120 && $kept < 290, "about 10% kept: {$kept}");

    // A later part of a trace (no root here): its topmost span stands in, and the duration covers the part.
    $part = [$spans[0]];
    $p = Tracing::summarise($part);
    assert_same([false, 'SELECT orders', 'other', 20], [$p['has_root'], $p['name'], $p['kind'], $p['duration_ms']]);
    // A queue job: a consumer span.
    $job = $spans[0];
    $job['parent_id'] = '';
    $job['kind'] = 5;
    $job['attrs'] = ['messaging.system' => 'redis'];
    assert_same('job', Tracing::summarise([$job])['kind']);
});

test('tracing: secrets are taken out of attributes and URLs before a trace is stored', function () {
    $clean = Tracing::clean([
        'http.request.header.authorization' => ['Bearer abc'],
        'http.request.header.cookie' => 'laravel_session=x',
        'http.request.header.x-api-key' => 'k',
        'db.query.text' => 'SELECT * FROM users WHERE id = ?',
        'url.full' => 'https://shop.test/reset?token=abc&page=2&api_key=K&password=p&Signature=s&x=1',
        'url.query' => 'access_token=t&q=shoes',
        'app.secret_key' => 'zzz',
        'user.id' => 42,
        'http.route' => '/orders/{id}',
        'long' => str_repeat('x', 5000),
    ], 64);
    assert_same('[redacted]', $clean['http.request.header.authorization']);
    assert_same('[redacted]', $clean['http.request.header.cookie']);
    assert_same('[redacted]', $clean['http.request.header.x-api-key']);
    assert_same('[redacted]', $clean['app.secret_key']);
    assert_same('SELECT * FROM users WHERE id = ?', $clean['db.query.text']);
    assert_same('https://shop.test/reset?token=[redacted]&page=2&api_key=[redacted]&password=[redacted]&Signature=[redacted]&x=1', $clean['url.full']);
    assert_same('access_token=[redacted]&q=shoes', $clean['url.query']);
    assert_same([42, '/orders/{id}'], [$clean['user.id'], $clean['http.route']]);
    assert_same(1001, mb_strlen($clean['long']));
    assert_same(3, count(Tracing::clean(['a' => 1, 'b' => 2, 'c' => 3, 'd' => 4], 3)));
});

test('tracing: spans are packed small, unpacked the same, and a huge trace keeps its errors', function () {
    $spans = Otlp::decode((string) file_get_contents(__DIR__ . '/fixtures/otlp-error.pb'), false);
    [$packed, $count, $dropped] = Tracing::pack($spans);
    assert_same([2, 0], [$count, $dropped]);
    $back = Tracing::unpack($packed);
    assert_same(['GET /orders/{id}', 'SELECT orders'], array_column($back, 'n'), 'sorted by start');
    assert_same(0, $back[0]['s']);
    assert_true($back[1]['s'] > 0 && $back[0]['d'] > $back[1]['d']);
    assert_same('Order 42 not found', $back[0]['e'][0]['a']['exception.message']);
    assert_same([], Tracing::unpack('not gzip'));

    $many = [];
    $base = $spans[1];
    for ($i = 0; $i < Tracing::MAX_SPANS + 50; $i++) {
        $s = $spans[0];
        $s['span_id'] = sprintf('%016x', $i + 1);
        $s['start'] = $base['start'] + $i * 1000;
        $s['end'] = $s['start'] + 500;
        $s['status'] = $i === Tracing::MAX_SPANS + 40 ? 2 : 0; // a late failing span
        $many[] = $s;
    }
    [$packed, $count, $dropped] = Tracing::pack($many);
    assert_same([Tracing::MAX_SPANS, 50], [$count, $dropped]);
    assert_same(1, count(array_filter(Tracing::unpack($packed), static fn ($s) => $s['st'] === 2)), 'the failing span is kept');
});

test('tracing: the waterfall puts children under parents in start order, and survives missing parents and loops', function () {
    $spans = [
        ['id' => 'c', 'p' => 'a', 's' => 30, 'd' => 5],
        ['id' => 'a', 'p' => '', 's' => 0, 'd' => 100],
        ['id' => 'b', 'p' => 'a', 's' => 10, 'd' => 5],
        ['id' => 'd', 'p' => 'b', 's' => 11, 'd' => 1],
        ['id' => 'x', 'p' => 'gone', 's' => 50, 'd' => 1],
        ['id' => 'l1', 'p' => 'l2', 's' => 60, 'd' => 1],
        ['id' => 'l2', 'p' => 'l1', 's' => 61, 'd' => 1],
    ];
    $tree = Traces::tree($spans);
    assert_same(['a', 'b', 'd', 'c', 'x'], array_slice(array_column($tree, 'id'), 0, 5));
    assert_same([0, 1, 2, 1, 0], array_slice(array_column($tree, 'depth'), 0, 5));
    assert_true($tree[4]['orphan'], 'a span whose parent never arrived starts its own tree');
    assert_true(count($tree) <= 7);
});

test('tracing: the app\'s OpenTelemetry settings, and the site\'s token from this server\'s key', function () {
    $dir = sys_get_temp_dir() . '/mh-otel-' . bin2hex(random_bytes(4));
    $old = Config::all();
    Config::set(array_replace_recursive($old, ['paths' => ['otel_key' => "{$dir}/otel.key"]]));
    try {
        $site = ['id' => 7, 'domain' => 'shop.test', 'tracing_enabled' => 1, 'tracing_sample' => 25, 'environment' => 'production'];
        assert_same([], Tracing::env(['tracing_enabled' => 0] + $site, true));
        assert_same([], Tracing::env($site, false), 'no receiver on this server yet: nothing to export to');
        $env = Tracing::env($site, true);
        assert_same('600', decoct(fileperms("{$dir}/otel.key") & 0777));
        $token = Tracing::token(7);
        assert_same(48, strlen($token));
        assert_true($token !== Tracing::token(8));
        assert_same($token, Tracing::token(7), 'the same key, the same token');
        assert_same("x-mh-token={$token}", $env['OTEL_EXPORTER_OTLP_TRACES_HEADERS']);
        assert_same(['parentbased_traceidratio', '0.25', 'shop.test', Tracing::ENDPOINT], [$env['OTEL_TRACES_SAMPLER'], $env['OTEL_TRACES_SAMPLER_ARG'], $env['OTEL_SERVICE_NAME'], $env['OTEL_EXPORTER_OTLP_TRACES_ENDPOINT']]);
        assert_same('parentbased_always_on', Tracing::env(['tracing_sample' => 100] + $site, true)['OTEL_TRACES_SAMPLER']);
        assert_same('deployment.environment.name=staging', Tracing::env(['environment' => 'staging'] + $site, true)['OTEL_RESOURCE_ATTRIBUTES']);
        // Every value is one the PHP pool template accepts.
        $pool = \ManageHost\Provisioning\Templates::render('fpm-pool.conf', ['domain' => 'shop.test', 'user' => 'mh_site7', 'home' => '/home/sites/mh_site7', 'socket' => '/run/x.sock',
            'phpVersion' => '8.4', 'maxChildren' => 5, 'env' => $env]);
        foreach ($env as $k => $v) {
            assert_true(str_contains($pool, "env[{$k}] = \"{$v}\""), "{$k} reaches the pool");
        }
        // And PHP-FPM accepts it: an = in an unquoted value is a syntax error that stops PHP-FPM loading.
        $fpm = trim((string) shell_exec('command -v php-fpm8.3 php-fpm8.4 php-fpm8.5 php-fpm8.6 2>/dev/null | head -1'));
        if ($fpm !== '') {
            mkdir("{$dir}/pool.d");
            mkdir("{$dir}/logs");
            $real = \ManageHost\Provisioning\Templates::render('fpm-pool.conf', ['domain' => 'shop.test', 'user' => 'nobody', 'home' => $dir, 'socket' => "{$dir}/fpm.sock",
                'phpVersion' => '8.4', 'maxChildren' => 5, 'env' => $env]);
            file_put_contents("{$dir}/pool.d/site.conf", str_replace(['group = nobody', 'listen.owner = www-data', 'listen.group = www-data'], ['group = nogroup', 'listen.owner = nobody', 'listen.group = nogroup'], $real));
            file_put_contents("{$dir}/fpm.conf", "[global]\nerror_log = {$dir}/fpm.log\ninclude = {$dir}/pool.d/*.conf\n");
            exec(escapeshellarg($fpm) . ' -t -y ' . escapeshellarg("{$dir}/fpm.conf") . ' 2>&1', $out, $code);
            assert_same(0, $code, implode("\n", $out));
        }
    } finally {
        Config::set($old);
        exec('rm -rf ' . escapeshellarg($dir));
        @rmdir($dir);
    }
});

test('tracing: the SDK\'s "no HTTP client" warning is recognised and explained, other messages are not', function () {
    $msg = 'OpenTelemetry: [warning] Error during opentelemetry initialization: No PSR-18 clients found. Make sure to install a package providing "psr/http-client-implementation". Example: "php-http/guzzle7-adapter".';
    $advice = \ManageHost\Apm\Tracing::setupAdvice($msg);
    assert_true($advice !== null && str_contains($advice, 'composer require php-http/guzzle7-adapter'), (string) $advice);
    assert_true(\ManageHost\Apm\Tracing::setupAdvice('No PSR-17 request factories found. Make sure to install a package providing "psr/http-factory-implementation".') !== null);
    assert_same(null, \ManageHost\Apm\Tracing::setupAdvice('RuntimeException: Queue connection refused'));
    assert_same(null, \ManageHost\Apm\Tracing::setupAdvice('Undefined variable $psr18'));
});
