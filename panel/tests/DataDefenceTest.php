<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Security\DataWatch;
use ManageHost\Security\Decoys;

test('data watch: a site is compared with its own busiest hours, never below the floor', function () {
    // Too little history: only far larger amounts count.
    assert_same(500_000, DataWatch::threshold([10, 20, 30], 100_000, 10));
    // 14 days of quiet hours: the floor.
    assert_same(100_000, DataWatch::threshold(array_fill(0, 300, 2_000), 100_000, 10));
    // A busy site: 10 × its 95th percentile; a few odd hours (an export now and then) don't move it.
    $busy = array_merge(array_fill(0, 290, 40_000), array_fill(0, 9, 60_000), [9_000_000]);
    assert_same(400_000, DataWatch::threshold($busy, 100_000, 10));
    // Counters reset when MySQL restarts.
    assert_same(150, DataWatch::delta(1000, 1150));
    assert_same(40, DataWatch::delta(1000, 40));
});

test('data watch: bytes are added up per address and hour, ignoring known integrations', function () {
    $old = Config::all();
    Config::set(Config::merge($old, ['data_watch' => ['ignore_ips' => ['198.51.100.0/24', '2001:db8::/32']]]));
    try {
        $state = [];
        $at = strtotime('2026-12-18 10:15:00 UTC');
        DataWatch::tally($state, $at, '203.0.113.9', '/api/users?page=1', 1_000_000);
        DataWatch::tally($state, $at + 60, '203.0.113.9', '/api/users?page=2', 2_000_000);
        DataWatch::tally($state, $at + 60, '203.0.113.9', '/export.csv', 500);
        DataWatch::tally($state, $at, '198.51.100.7', '/api/users', 9_000_000);
        DataWatch::tally($state, $at, '2001:db8::5', '/api/users', 9_000_000);
        DataWatch::tally($state, $at, '127.0.0.1', '/health', 9_000_000);
        DataWatch::tally($state, $at + 3600, '203.0.113.9', '/', 10);
        assert_same(['2026-12-18 10:00:00', '2026-12-18 11:00:00'], array_keys($state['hours']));
        $h = $state['hours']['2026-12-18 10:00:00'];
        assert_same(['203.0.113.9'], array_keys($h));
        assert_same(3_000_500, $h['203.0.113.9']['b']);
        assert_same(['/api/users' => 3_000_000, '/export.csv' => 500], $h['203.0.113.9']['p']);
    } finally {
        Config::set($old);
    }
    assert_true(DataWatch::inCidr('10.1.2.3', '10.0.0.0/8'));
    assert_true(!DataWatch::inCidr('11.1.2.3', '10.0.0.0/8'));
    assert_true(DataWatch::inCidr('192.0.2.77', '192.0.2.64/26'));
    assert_true(!DataWatch::inCidr('192.0.2.128', '192.0.2.64/26'));
    assert_true(DataWatch::inCidr('203.0.113.9', '203.0.113.9'));
    assert_true(!DataWatch::inCidr('203.0.113.9', '2001:db8::/32'));
    assert_same('2.1 GB', DataWatch::bytes(2_254_857_830));
});

/** information_schema.COLUMNS rows, as Decoys reads them. */
function decoy_col(string $name, string $type, bool $null = false, ?string $def = null, string $extra = '', string $key = '', ?int $len = null, ?string $ctype = null): array
{
    return ['name' => $name, 'type' => $type, 'ctype' => $ctype ?? $type, 'nullable' => $null ? 'YES' : 'NO', 'def' => $def, 'extra' => $extra, 'ckey' => $key, 'len' => $len];
}

test('decoys: a Laravel users table and WordPress\'s are filled with a made-up person', function () {
    $laravel = [
        decoy_col('id', 'bigint', false, null, 'auto_increment', 'PRI'),
        decoy_col('name', 'varchar', false, null, '', '', 255),
        decoy_col('email', 'varchar', false, null, '', 'UNI', 255),
        decoy_col('email_verified_at', 'timestamp', true),
        decoy_col('password', 'varchar', false, null, '', '', 255),
        decoy_col('remember_token', 'varchar', true, null, '', '', 100),
        decoy_col('created_at', 'timestamp', true),
        decoy_col('role', 'enum', false, null, '', '', null, "enum('customer','admin')"),
        decoy_col('team_id', 'bigint', true),
    ];
    $plan = Decoys::plan($laravel, ['id'], ['team_id']);
    assert_true(is_array($plan), (string) (is_string($plan) ? $plan : ''));
    assert_same(['id', 'email'], [$plan['key'], $plan['email']]);
    $decoy = ['first_name' => 'Olivia', 'last_name' => 'Hartley', 'email' => 'olivia.hartley.3fa9c@decoys.example', 'token' => 'olivia.hartley.3fa9c'];
    $row = Decoys::row($plan['columns'], $decoy);
    assert_same(['name', 'email', 'password', 'role'], array_keys($row));
    assert_same('Olivia Hartley', $row['name']);
    assert_same('olivia.hartley.3fa9c@decoys.example', $row['email']);
    assert_true(password_get_info($row['password'])['algo'] === PASSWORD_BCRYPT, 'a real hash of a password nobody knows');
    assert_same('customer', $row['role'], 'the first, least privileged choice');

    $wp = [
        decoy_col('ID', 'bigint', false, null, 'auto_increment', 'PRI'),
        decoy_col('user_login', 'varchar', false, '', '', 'MUL', 60),
        decoy_col('user_pass', 'varchar', false, '', '', '', 255),
        decoy_col('user_nicename', 'varchar', false, '', '', 'MUL', 50),
        decoy_col('user_email', 'varchar', false, '', '', 'MUL', 100),
        decoy_col('user_registered', 'datetime', false, '0000-00-00 00:00:00'),
        decoy_col('display_name', 'varchar', false, '', '', '', 250),
    ];
    $plan = Decoys::plan($wp, ['ID'], []);
    assert_same(['ID', 'user_email'], [$plan['key'], $plan['email']]);
    $row = Decoys::row($plan['columns'], $decoy);
    assert_same(['user_login' => 'olivia.hartley.3fa9c', 'user_nicename' => 'olivia.hartley.3fa9c', 'user_email' => 'olivia.hartley.3fa9c@decoys.example', 'display_name' => 'Olivia Hartley'],
        array_diff_key($row, ['user_pass' => 1]));
});

test('decoys: tables that can\'t take one safely are left alone, with the reason', function () {
    $base = [decoy_col('id', 'int', false, null, 'auto_increment', 'PRI'), decoy_col('email', 'varchar', false, null, '', '', 191)];
    assert_same('no email column', Decoys::plan([decoy_col('id', 'int', false, null, 'auto_increment', 'PRI')], ['id'], []));
    assert_same('account_id must link to another table', Decoys::plan([...$base, decoy_col('account_id', 'int')], ['id'], ['account_id']));
    assert_same('no single-column primary key', Decoys::plan($base, ['id', 'email'], []));
    assert_same('its key is neither a counter nor text', Decoys::plan([decoy_col('id', 'int', false, null, '', 'PRI'), decoy_col('email', 'varchar', false, null, '', '', 191)], ['id'], []));
    assert_same('shape (geometry) can\'t be filled in', Decoys::plan([...$base, decoy_col('shape', 'geometry')], ['id'], []));
    assert_same('number must be unique and isn\'t text', Decoys::plan([...$base, decoy_col('number', 'int', false, null, '', 'UNI')], ['id'], []));
    // A text key: a UUID.
    $uuid = Decoys::plan([decoy_col('id', 'char', false, null, '', 'PRI', 36), decoy_col('email', 'varchar', false, null, '', '', 191)], ['id'], []);
    $row = Decoys::row($uuid['columns'], ['first_name' => 'A', 'last_name' => 'B', 'email' => 'a.b.1@x.example', 'token' => 'a.b.1']);
    assert_true((bool) preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $row['id']), $row['id']);
});

test('decoys: each made-up person has an address of its own on the decoy domain', function () {
    $old = Config::all();
    Config::set(Config::merge($old, ['data_watch' => ['decoy_domain' => 'mail-check.example']]));
    try {
        assert_true(Decoys::enabled());
        $a = Decoys::person();
        $b = Decoys::person();
        assert_true((bool) preg_match('/^[a-z]+\.[a-z]+\.[0-9a-f]{5}@mail-check\.example$/', $a['email']), $a['email']);
        assert_same($a['token'] . '@mail-check.example', $a['email']);
        assert_true($a['email'] !== $b['email'] || $a['token'] !== $b['token']);
        Config::set(Config::merge($old, ['data_watch' => ['decoy_domain' => 'not a domain']]));
        assert_true(!Decoys::enabled());
    } finally {
        Config::set($old);
    }
});

test('offsite: copies are locked for the retention, at the second provider only', function () {
    assert_same(['COMPLIANCE', 'GOVERNANCE'], \ManageHost\Backup\Offsite::MODES);
    $src = (string) file_get_contents(__DIR__ . '/../src/Backup/Offsite.php');
    assert_true(!preg_match('/->to->delete\(/', $src), 'nothing here deletes from the locked bucket');
    $creds = (string) file_get_contents(__DIR__ . '/../src/Backup/BackupCredentials.php');
    assert_true(str_contains($creds, "unset(\$items['backups']['s3'], \$items['backups']['offsite'])"), 'servers other than control never keep the second provider\'s key');
});
