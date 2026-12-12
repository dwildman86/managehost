<?php
declare(strict_types=1);

use ManageHost\Apm\ErrorLog;
use ManageHost\Apm\Routes;

test('apm: PHP error log entries, with uncaught exceptions, traces and warnings', function () {
    $home = '/home/sites/mh_site7';
    $log = <<<LOG
[12-Dec-2026 10:00:00 UTC] PHP Fatal error:  Uncaught RuntimeException: Payment 4412 failed for "ann@shop.test" in /home/sites/mh_site7/releases/20261212093000-abc/app/Pay.php:42
Stack trace:
#0 /home/sites/mh_site7/releases/20261212093000-abc/public/index.php(12): App\\Pay->charge()
#1 {main}
  thrown in /home/sites/mh_site7/releases/20261212093000-abc/app/Pay.php on line 42
[12-Dec-2026 10:00:05 Europe/London] PHP Warning:  Undefined array key "email" in /home/sites/mh_site7/current/app/Form.php on line 9
[12-Dec-2026 10:00:06 UTC] PHP Warning:  Undefined array key "email" in /home/sites/mh_site7/current/app/Form.php on line 11
[12-Dec-2026 10:00:07 UTC] PHP Deprecated:  strlen(): Passing null to parameter #1 (\$string) of type string is deprecated in /home/sites/mh_site7/current/vendor/x/y.php on line 3
[12-Dec-2026 10:00:08 UTC] PHP Parse error:  syntax error, unexpected token "}" in /home/sites/mh_site7/current/app/Broken.php on line 7
[12-Dec-2026 10:00:09 UTC] Something the app logged itself
LOG;
    $e = ErrorLog::parsePhp(explode("\n", $log), $home);
    assert_same(6, count($e));
    assert_same(['fatal', 'RuntimeException', 'app/Pay.php', 42], [$e[0]['level'], $e[0]['class'], $e[0]['file'], $e[0]['line']]);
    assert_same('Payment 4412 failed for "ann@shop.test"', $e[0]['message']);
    assert_same("#0 public/index.php(12): App\\Pay->charge()\n#1 {main}", $e[0]['trace'], 'release directory taken out of the trace');
    assert_same(strtotime('2026-12-12 10:00:00 UTC'), $e[0]['at']);
    assert_same(strtotime('2026-12-12 10:00:05 Europe/London'), $e[1]['at'], 'the log\'s own time zone');
    assert_same(['warning', 'app/Form.php', 9, 'Undefined array key "email"'], [$e[1]['level'], $e[1]['file'], $e[1]['line'], $e[1]['message']]);
    assert_same('deprecated', $e[3]['level']);
    assert_same(['fatal', 'app/Broken.php'], [$e[4]['level'], $e[4]['file']]);
    assert_same(['notice', 'Something the app logged itself'], [$e[5]['level'], $e[5]['message']]);

    $groups = ErrorLog::aggregate($e, [strtotime('2026-12-12 10:00:01 UTC') => 'POST /checkout/pay']);
    assert_same(5, count($groups), 'the two "Undefined array key" warnings on different lines are one issue');
    $pay = $groups[ErrorLog::fingerprint('fatal', 'RuntimeException', $e[0]['message'], 'app/Pay.php')];
    assert_same('POST /checkout/pay', $pay['url'], 'named by the 5xx a moment later');
    assert_same('RuntimeException: Payment 4412 failed for "ann@shop.test"', $pay['message']);
    $warn = $groups[ErrorLog::fingerprint('warning', null, 'Undefined array key "email"', 'app/Form.php')];
    assert_same([2, 11, null], [$warn['occurrences'], $warn['line'], $warn['url']], 'warnings are never matched to pages');
});

test('apm: the same problem with different values is one fingerprint; a different one is not', function () {
    $a = ErrorLog::fingerprint('error', 'PDOException', 'SQLSTATE[23000]: Duplicate entry \'ann@x.test\' for key \'users.email\' (id 41)', 'app/User.php');
    $b = ErrorLog::fingerprint('fatal', 'PDOException', 'SQLSTATE[23000]: Duplicate entry \'bob@y.test\' for key \'users.email\' (id 977)', 'app/User.php');
    $c = ErrorLog::fingerprint('error', 'PDOException', 'SQLSTATE[23000]: Duplicate entry \'bob@y.test\' for key \'orders.ref\' (id 977)', 'app/User.php');
    assert_same($a, $b, 'values, ids and fatal-vs-error don\'t split an issue');
    assert_true($a !== $c, 'a different key is a different problem');
    assert_same('Order {n} of {uuid} hash {hex} ?', ErrorLog::normalise("Order 12 of 1b4e28ba-2fa1-11d2-883f-0016d3cca427 hash deadbeefdeadbeefdead 'some long value with spaces'"));
    assert_same('app/x.php', ErrorLog::relative('/home/sites/mh_site1/releases/20260101-abc/app/x.php'));
    assert_same('app/x.php', ErrorLog::relative('/srv/s/mh_site1/current/app/x.php', '/srv/s/mh_site1'));
});

test('apm: Laravel log entries at warning and above, with the exception and its stack trace', function () {
    $log = <<<'LOG'
[2026-12-12 10:00:00] production.ERROR: Call to undefined method App\Models\Order::total() {"userId":3,"exception":"[object] (BadMethodCallException(code: 0): Call to undefined method App\\Models\\Order::total() at /home/sites/mh_site7/releases/r1/vendor/laravel/framework/src/Illuminate/Support/Traits/ForwardsCalls.php:67)
[stacktrace]
#0 /home/sites/mh_site7/releases/r1/app/Http/Controllers/OrderController.php(20): Illuminate\\Database\\Eloquent\\Model->__call()
#1 {main}
[previous exception] [object] (Exception(code: 0): inner at /x.php:1)
[stacktrace]
#0 /should/not/appear.php(1)
"}
[2026-12-12 10:00:01] production.INFO: User signed in {"id":3}
[2026-12-12 10:00:02] production.WARNING: Slow query [] []
[2026-12-12 10:00:03] local.CRITICAL: Queue down
LOG;
    $e = ErrorLog::parseLaravel(explode("\n", $log), '/home/sites/mh_site7');
    assert_same(3, count($e), 'INFO is the application\'s own logging');
    assert_same(['error', 'BadMethodCallException', 'vendor/laravel/framework/src/Illuminate/Support/Traits/ForwardsCalls.php', 67], [$e[0]['level'], $e[0]['class'], $e[0]['file'], $e[0]['line']]);
    assert_same('Call to undefined method App\Models\Order::total()', $e[0]['message']);
    assert_true(str_contains((string) $e[0]['trace'], 'app/Http/Controllers/OrderController.php(20)') && !str_contains((string) $e[0]['trace'], 'should/not'), (string) $e[0]['trace']);
    assert_same(['warning', 'Slow query'], [$e[1]['level'], $e[1]['message']]);
    assert_same(['fatal', 'Queue down'], [$e[2]['level'], $e[2]['message']]);
});

test('apm: URLs grouped into routes', function () {
    foreach ([
        '/' => '/',
        '/product/123' => '/product/{id}',
        '/product/123/?ref=mail&token=secret' => '/product/{id}',
        '/orders/1b4e28ba-2fa1-11d2-883f-0016d3cca427/items/9' => '/orders/{uuid}/items/{id}',
        '/blog/my-first-post-here/' => '/blog/{slug}',
        '/wp-admin/admin-ajax.php' => '/wp-admin/admin-ajax.php',
        '/wp-content/uploads/2026/05/photo.JPG' => '/wp-content/*.jpg',
        '/favicon.ico' => '/favicon.ico',
        '/reset/01HZY3K7Q9X2V8R4T6B1N5M0PA' => '/reset/{token}',
        '/files/d41d8cd98f00b204e9800998ecf8427e' => '/files/{hash}',
        '/users/ann@shop.test' => '/users/{email}',
        '/api/v1/orders' => '/api/v1/orders',
        'http://evil.test/x' => '(other)',
    ] as $in => $want) {
        assert_same($want, Routes::normalise($in), $in);
    }
    assert_same('OTHER', Routes::method('PROPFIND'));
});

test('apm: route tallies keep a histogram, cap the routes an hour, and give percentiles', function () {
    $tally = [];
    $seen = [];
    $at = strtotime('2026-12-12 10:15:00 UTC');
    foreach ([0.05, 0.08, 0.2, 0.3, 0.9, 1.5, 12.0] as $i => $s) {
        Routes::add($tally, $seen, $at, 'GET', "/product/{$i}", $i === 6 ? 502 : 200, $s, $s - 0.01);
    }
    Routes::add($tally, $seen, $at, 'GET', '/static/app.css', 200, 0.001, null);
    $t = $tally['2026-12-12 10:00:00|GET|/product/{id}'];
    assert_same([7, 1, 12000, 7], [$t['requests'], $t['s5xx'], $t['max_ms'], $t['php_requests']]);
    assert_same([2, 1, 1, 1, 1, 0, 0, 1], $t['h']);
    assert_same(0, $tally['2026-12-12 10:00:00|GET|/static/*.css']['php_requests'], 'answered by nginx: no PHP time');
    assert_same(375, Routes::percentile($t['h'], 0.5, $t['max_ms']), 'the median (300 ms) falls in the 250–500 band');
    assert_true(Routes::percentile($t['h'], 0.95, $t['max_ms']) > 10000);
    assert_same(null, Routes::percentile([0, 0, 0, 0, 0, 0, 0, 0], 0.5));
    assert_same(0.03, Routes::upstreamSeconds('0.010, 0.020'));
    assert_same(null, Routes::upstreamSeconds('-'));

    $tally = [];
    $seen = [];
    foreach (range(1, Routes::MAX_PER_HOUR + 5) as $i) {
        Routes::add($tally, $seen, $at, 'GET', "/page-{$i}x", 200, 0.1, 0.1);
    }
    assert_same(Routes::MAX_PER_HOUR + 1, count($tally), 'routes past the cap are counted as (other)');
    assert_same(5, $tally['2026-12-12 10:00:00|GET|(other)']['requests']);
    Routes::add($tally, $seen, $at + 3600, 'GET', '/fresh', 200, 0.1, 0.1);
    assert_true(isset($tally['2026-12-12 11:00:00|GET|/fresh']), 'a new hour starts a new list');
});
