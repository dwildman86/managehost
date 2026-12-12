<?php
declare(strict_types=1);

use ManageHost\Apm\SlowQueries;
use ManageHost\Provisioning\AppHealth;
use ManageHost\Provisioning\Anonymiser;
use ManageHost\Reports\Capacity;
use ManageHost\Security\PackageAudit;
use ManageHost\Security\Packages;

test('slow queries: log entries, query shapes and hints', function () {
    $log = <<<LOG
/usr/sbin/mysqld, Version: 8.0.40. started with:
# Time: 2026-12-12T10:00:00.123456Z
# User@Host: shop_u[shop_u] @ localhost []  Id:    12
# Query_time: 2.500000  Lock_time: 0.000100 Rows_sent: 1  Rows_examined: 900000
use shop_db;
SET timestamp=1797069600;
SELECT * FROM orders
  WHERE email = 'ann@x.test' AND id IN (1, 2, 3) -- find
  ORDER BY created_at DESC LIMIT 10;
# Time: 2026-12-12T10:00:01.000000Z
# User@Host: shop_u[shop_u] @ localhost []  Id:    12
# Query_time: 1.100000  Lock_time: 0.900000 Rows_sent: 0  Rows_examined: 0
INSERT INTO log (a, b) VALUES (1, 'x'), (2, 'y');
LOG;
    $e = SlowQueries::parse(explode("\n", $log));
    assert_same(2, count($e));
    assert_same(['shop_u', 'shop_db', 2.5, 900000, 1797069600], [$e[0]['user'], $e[0]['schema'], $e[0]['seconds'], $e[0]['rows_examined'], $e[0]['at']]);
    assert_same('shop_db', $e[1]['schema'], 'the schema carries over to the next entry');
    assert_same('SELECT * FROM orders WHERE email = ? AND id IN (?) ORDER BY created_at DESC LIMIT ?', SlowQueries::normalise($e[0]['sql']));
    assert_same('INSERT INTO log (a, b) VALUES (?)', SlowQueries::normalise($e[1]['sql']));
    assert_same(SlowQueries::normalise("select 1 from t where x = 0x1F and y = \"q\""), SlowQueries::normalise("select 2 from t where x = 0xAA and y = 'r'"));

    assert_true(str_contains((string) SlowQueries::hint(['calls' => 2, 'rows_examined' => 1800000, 'rows_sent' => 2, 'lock_ms' => 0, 'total_ms' => 5000, 'query' => 'x']), 'missing index'));
    assert_true(str_contains((string) SlowQueries::hint(['calls' => 1, 'rows_examined' => 0, 'rows_sent' => 0, 'lock_ms' => 900, 'total_ms' => 1100, 'query' => 'x']), 'locks'));
    assert_same(null, SlowQueries::hint(['calls' => 1, 'rows_examined' => 10, 'rows_sent' => 10, 'lock_ms' => 0, 'total_ms' => 1100, 'query' => 'x']));
});

test('background jobs: Supervisor status, scheduler state and what counts as a problem', function () {
    $status = "mh_site7-workers:mh_site7-w-default_00   RUNNING   pid 1, uptime 0:10:00\n"
        . "mh_site7-workers:mh_site7-w-default_01   FATAL     Exited too quickly\n"
        . "mh_site7-workers:mh_site7-w-mail_00      STARTING\n"
        . "mh_site7-workers:mh_site7-w-mail_01      BACKOFF   Exited too quickly\n"
        . "mh_site70-workers:mh_site70-w-default_00 FATAL\n";
    assert_same([1, ['default fatal', 'mail backoff']], AppHealth::workerCounts($status, 'mh_site7'), "another site's similarly named workers don't count");

    $dir = sys_get_temp_dir() . '/mh-health-' . bin2hex(random_bytes(4));
    mkdir($dir);
    file_put_contents("{$dir}/state", "1797069600 0\n");
    assert_same(['2026-12-12 10:00:00', 0], AppHealth::schedulerState("{$dir}/state"));
    file_put_contents("{$dir}/bad", 'nonsense');
    assert_same([null, null], AppHealth::schedulerState("{$dir}/bad"));
    symlink("{$dir}/state", "{$dir}/link");
    assert_same([null, null], AppHealth::schedulerState("{$dir}/link"), 'a link is not followed');
    array_map('unlink', glob("{$dir}/*"));
    rmdir($dir);

    $now = strtotime('2026-12-12 12:00:00 UTC');
    $ok = ['scheduler_here' => 1, 'scheduler_last_run' => '2026-12-12 11:59:00', 'workers_short_since' => null, 'workers_running' => 2, 'workers_expected' => 2, 'workers_failing' => null,
        'queue_oldest_seconds' => 30, 'queue_waiting' => 3, 'failed_1h' => 0, 'failed_last' => null];
    assert_same([], AppHealth::problems($ok, $now));
    $bad = ['scheduler_last_run' => '2026-12-12 11:30:00', 'workers_short_since' => '2026-12-12 11:50:00', 'workers_running' => 1, 'workers_failing' => 'default fatal',
        'queue_oldest_seconds' => 1800, 'queue_waiting' => 40, 'failed_1h' => 25, 'failed_last' => 'RuntimeException: SMTP down'] + $ok;
    assert_same(['scheduler', 'workers', 'queue', 'failed'], array_column(AppHealth::problems($bad, $now), 0));
    assert_same([], AppHealth::problems(['workers_short_since' => '2026-12-12 11:59:00', 'workers_running' => 1] + $ok, $now), 'a worker restarting a minute ago is not a problem yet');
    assert_same([], AppHealth::problems(['scheduler_here' => 0, 'scheduler_last_run' => '2026-12-01 00:00:00'] + $ok, $now), 'the scheduler runs on another server');
});

test('packages: composer.lock and package-lock.json read into name and version', function () {
    $composer = json_encode(['packages' => [
        ['name' => 'guzzlehttp/guzzle', 'version' => '7.4.0'], ['name' => 'laravel/framework', 'version' => 'v10.48.2'],
        ['name' => 'acme/fork', 'version' => 'dev-main'], ['name' => '../evil', 'version' => '1.0'],
    ], 'packages-dev' => [['name' => 'phpunit/phpunit', 'version' => '9.6.0']]]);
    assert_same([
        ['ecosystem' => 'Packagist', 'name' => 'guzzlehttp/guzzle', 'version' => '7.4.0', 'dev' => 0],
        ['ecosystem' => 'Packagist', 'name' => 'laravel/framework', 'version' => '10.48.2', 'dev' => 0],
        ['ecosystem' => 'Packagist', 'name' => 'phpunit/phpunit', 'version' => '9.6.0', 'dev' => 1],
    ], Packages::composer((string) $composer));

    $v3 = json_encode(['lockfileVersion' => 3, 'packages' => [
        '' => ['name' => 'app'], 'node_modules/lodash' => ['version' => '4.17.15'], 'node_modules/@babel/core' => ['version' => '7.0.0', 'dev' => true],
        'node_modules/a/node_modules/lodash' => ['version' => '4.17.15', 'dev' => true], 'node_modules/local' => ['link' => true, 'resolved' => '../x'],
        'node_modules/git-dep' => ['version' => 'git+ssh://git@github.com/x/y.git#abc'],
    ]]);
    assert_same([['npm', 'lodash', '4.17.15', 0], ['npm', '@babel/core', '7.0.0', 1]],
        array_map(static fn ($p) => array_values($p), Packages::npm((string) $v3)), 'the same version twice is one package, needed at runtime');
    $v1 = json_encode(['lockfileVersion' => 1, 'dependencies' => ['express' => ['version' => '4.17.1', 'dependencies' => ['qs' => ['version' => '6.7.0']]]]]);
    assert_same(['express@4.17.1', 'qs@6.7.0'], array_map(static fn ($p) => "{$p['name']}@{$p['version']}", Packages::npm((string) $v1)));
    assert_same([], Packages::composer('not json'));
});

test('package audit: OSV severities and fixes, Wordfence version ranges', function () {
    assert_same('high', PackageAudit::osvSeverity(['database_specific' => ['severity' => 'HIGH']]));
    assert_same('medium', PackageAudit::osvSeverity(['database_specific' => ['severity' => 'MODERATE']]));
    assert_same('critical', PackageAudit::osvSeverity(['severity' => [['type' => 'CVSS_V3', 'score' => '9.8']]]));
    assert_same('unknown', PackageAudit::osvSeverity(['severity' => [['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N']]]));
    $affected = [
        ['package' => ['ecosystem' => 'Packagist', 'name' => 'guzzlehttp/guzzle'], 'ranges' => [['events' => [['introduced' => '0'], ['fixed' => '6.5.8'], ['introduced' => '7.0.0'], ['fixed' => '7.4.5']]]]],
        ['package' => ['ecosystem' => 'Packagist', 'name' => 'guzzlehttp/psr7'], 'ranges' => [['events' => [['fixed' => '7.4.1']]]]],
    ];
    assert_same('7.4.5', PackageAudit::osvFixed($affected, 'Packagist', 'guzzlehttp/guzzle', '7.4.0'));
    assert_same('6.5.8', PackageAudit::osvFixed($affected, 'Packagist', 'guzzlehttp/guzzle', '6.0.0'), 'the lowest fix above the version');
    assert_same(null, PackageAudit::osvFixed($affected, 'npm', 'guzzlehttp/guzzle', '7.4.0'));

    $ranges = ['* - 5.8.3' => ['from_version' => '*', 'from_inclusive' => true, 'to_version' => '5.8.3', 'to_inclusive' => true]];
    assert_true(PackageAudit::wordfenceAffects($ranges, '5.8.0'));
    assert_true(PackageAudit::wordfenceAffects($ranges, '5.8.3'));
    assert_true(!PackageAudit::wordfenceAffects($ranges, '5.8.4'));
    assert_true(!PackageAudit::wordfenceAffects(['2.0 - 3.0' => ['from_version' => '2.0', 'from_inclusive' => false, 'to_version' => '3.0', 'to_inclusive' => false]], '2.0'));
});

test('anonymiser: personal columns recognised by name, rules and the SQL', function () {
    $cols = static fn (string $table, array $c) => array_map(static fn ($name, $type) => ['table' => $table, 'column' => $name, 'type' => $type, 'nullable' => true], array_keys($c), $c);
    $columns = array_merge(
        $cols('users', ['id' => 'int', 'name' => 'varchar', 'email' => 'varchar', 'password' => 'varchar', 'remember_token' => 'varchar', 'date_of_birth' => 'date', 'created_at' => 'timestamp']),
        $cols('products', ['id' => 'int', 'name' => 'varchar', 'email_template' => 'text']),
        $cols('orders', ['shipping_address_1' => 'varchar', 'billing_postcode' => 'varchar', 'customer_ip_address' => 'varchar', 'notes' => 'text', 'phone' => 'int']),
        $cols('wp_usermeta', ['umeta_id' => 'bigint', 'meta_key' => 'varchar', 'meta_value' => 'longtext']),
        $cols('wp_users', ['user_email' => 'varchar', 'user_pass' => 'varchar', 'display_name' => 'varchar', 'user_login' => 'varchar']),
        $cols('sessions', ['id' => 'varchar', 'payload' => 'text']),
        $cols('audit', ['what' => 'text']),
    );
    [$rules, $errors] = Anonymiser::rules("orders.notes = text\naudit = empty\nusers.name = keep\n# just a comment\nbad line\nx.y = nonsense\nz = text");
    assert_same(['orders.notes' => 'text', 'audit' => 'empty', 'users.name' => 'keep'], $rules);
    assert_same(3, count($errors));
    $plan = Anonymiser::plan($columns, $rules);
    assert_same(['email' => 'email', 'password' => 'password', 'remember_token' => 'null', 'date_of_birth' => 'date'], $plan['columns']['users'], 'name kept by the site\'s rule');
    assert_true(!isset($plan['columns']['products']), 'a product name and an email template are not personal data');
    assert_same(['shipping_address_1' => 'address', 'billing_postcode' => 'postcode', 'customer_ip_address' => 'ip', 'notes' => 'text'], $plan['columns']['orders'], 'a phone stored as a number is left alone');
    assert_same(['user_email' => 'email', 'user_pass' => 'password', 'display_name' => 'name'], $plan['columns']['wp_users']);
    assert_same(['sessions', 'audit'], $plan['empty']);
    assert_true(in_array(['table' => 'wp_usermeta', 'key' => 'billing_%', 'value' => 'empty'], $plan['meta'], true));

    $sql = Anonymiser::sql($plan, ['users' => ['remember_token' => ['nullable' => true]]], "\$2y\$10\$it's");
    assert_true(in_array('DELETE FROM `sessions`', $sql, true));
    $users = (string) current(array_filter($sql, static fn ($s) => str_starts_with($s, 'UPDATE `users`')));
    assert_true(str_contains($users, "`email` = IF(`email` IS NULL OR `email` = '', `email`, CONCAT('user-', LEFT(SHA2(`email`, 256), 12), '@example.invalid'))"), $users);
    assert_true(str_contains($users, "'\$2y\$10\$it''s'"), 'the hash is quoted');
    assert_true(str_contains($users, '`remember_token` = IF(`remember_token` IS NULL OR `remember_token` = \'\', `remember_token`, NULL)'));
    assert_true(str_contains($users, "`date_of_birth` = IF(`date_of_birth` IS NULL, `date_of_birth`, '1970-01-01')"), 'a date is never compared with an empty string');
    assert_true(in_array("UPDATE `wp_usermeta` SET meta_value = '' WHERE meta_key LIKE 'billing\\\\_%' AND meta_value <> ''", $sql, true), implode("\n", $sql));
});

test('capacity: a straight line through daily figures, and days to a level', function () {
    $day = 86400;
    $points = [];
    for ($i = 0; $i < 10; $i++) {
        $points[] = [1797000000 + $i * $day, 60.0 + $i];
    }
    $t = Capacity::trend($points);
    assert_true(abs($t['slope'] - 1.0) < 1e-9 && abs($t['last'] - 69.0) < 1e-9 && $t['r2'] > 0.999, json_encode($t));
    assert_same(21, Capacity::daysUntil($t, 90.0));
    assert_same(0, Capacity::daysUntil($t, 50.0), 'already past it');
    assert_same(null, Capacity::daysUntil(['slope' => -0.5, 'last' => 60.0], 90.0), 'shrinking never gets there');
    assert_same(null, Capacity::trend(array_slice($points, 0, 5)), 'a week of figures first');
    $noisy = [];
    foreach ([10, 80, 15, 70, 20, 75, 12, 85] as $i => $v) {
        $noisy[] = [1797000000 + $i * $day, (float) $v];
    }
    assert_true(Capacity::trend($noisy)['r2'] < 0.5, 'a poor fit, which is not forecast');
});
