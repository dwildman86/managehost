<?php
declare(strict_types=1);

use ManageHost\Controllers\DataController;
use ManageHost\Data\Browser;
use ManageHost\Data\BrowserException;

test('data tab: statements that only read run as the read-only account; anything else needs confirming', function () {
    foreach (['SELECT 1', "  -- note\nselect * from users", '/* why */ SHOW TABLES', 'EXPLAIN SELECT * FROM t', 'DESCRIBE users', '(SELECT 1) UNION (SELECT 2)',
        'WITH x AS (SELECT 1) SELECT * FROM x', "SELECT 'DELETE FROM t' AS s", 'TABLE users', 'VALUES ROW(1, 2)'] as $sql) {
        assert_true(Browser::isRead($sql), $sql);
    }
    foreach (['UPDATE users SET x = 1', 'delete from t where id = 1', 'INSERT INTO t VALUES (1)', 'ALTER TABLE t ADD c INT', 'DROP TABLE t', 'TRUNCATE t',
        'WITH x AS (SELECT 1) UPDATE t SET a = 1', 'CALL p()', 'SELECT * FROM t INTO OUTFILE \'/tmp/x\'', '/*!40101 SET NAMES utf8 */', 'REPLACE INTO t VALUES (1)', 'OPTIMIZE TABLE t'] as $sql) {
        assert_true(!Browser::isRead($sql), $sql);
    }
});

test('data tab: one statement at a time, and nothing that reaches files or other databases', function () {
    assert_same('SELECT 1', Browser::single("  SELECT 1;  \n"));
    assert_same("SELECT ';' AS semi", Browser::single("SELECT ';' AS semi;"));
    assert_same('SELECT `a;b` FROM t', Browser::single('SELECT `a;b` FROM t'));
    foreach ([
        'SELECT 1; DROP TABLE users' => 'one statement',
        '' => 'Type a statement',
        '-- only a comment' => 'Type a statement',
        "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t" => 'files',
        "SELECT * FROM t INTO OUTFILE '/tmp/x'" => 'files',
        "select 1 into dumpfile '/tmp/x'" => 'files',
        'USE mysql' => 'outside this database',
        "GRANT ALL ON *.* TO 'x'@'%'" => 'outside this database',
        "CREATE USER 'x'@'%'" => 'outside this database',
        'DROP DATABASE shop' => 'outside this database',
        'SET GLOBAL read_only = 1' => 'outside this database',
        'KILL 12' => 'outside this database',
        "SET PASSWORD = 'x'" => 'outside this database',
    ] as $sql => $why) {
        $e = assert_throws(BrowserException::class, fn () => Browser::single($sql));
        assert_true(str_contains($e->getMessage(), $why), "{$sql}: {$e->getMessage()}");
    }
});

test('data tab: filters and the search box become bound parameters, never SQL', function () {
    $cols = [
        ['name' => 'id', 'text' => false, 'numeric' => true],
        ['name' => 'email', 'text' => true, 'numeric' => false],
        ['name' => 'na`me', 'text' => true, 'numeric' => false],
    ];
    [$where, $params] = Browser::where($cols, [
        ['column' => 'email', 'op' => 'contains', 'value' => "50%_off' OR 1=1 --"],
        ['column' => 'id', 'op' => '>=', 'value' => '10'],
        ['column' => 'na`me', 'op' => 'null'],
    ], '');
    assert_same('`email` LIKE ? AND `id` >= ? AND `na``me` IS NULL', $where);
    assert_same(["%50\\%\\_off' OR 1=1 --%", '10'], $params);
    // Search: every text column, and number columns when the search is a number.
    [$where, $params] = Browser::where($cols, [], '42');
    assert_same('(`id` = ? OR `email` LIKE ? OR `na``me` LIKE ?)', $where);
    assert_same(['42', '%42%', '%42%'], $params);
    [$where] = Browser::where($cols, [], 'bob');
    assert_same('(`email` LIKE ? OR `na``me` LIKE ?)', $where);
    assert_throws(BrowserException::class, fn () => Browser::where($cols, [['column' => 'password', 'op' => '=', 'value' => 'x']], ''));
    assert_throws(BrowserException::class, fn () => Browser::where($cols, [['column' => 'id', 'op' => 'OR 1=1 --', 'value' => 'x']], ''));
});

test('data tab: long and binary values are cut or shown as bytes; passwords and tokens are hidden in the log', function () {
    assert_same(null, Browser::cell(null));
    assert_same('12', Browser::cell(12));
    assert_same('hé', Browser::cell('hé'));
    assert_same(['bin' => 3, 'hex' => 'ff00fe'], Browser::cell("\xff\x00\xfe"));
    $long = Browser::cell(str_repeat('a', Browser::MAX_CELL + 5));
    assert_same(Browser::MAX_CELL + 5, $long['cut']);
    assert_same(Browser::MAX_CELL, strlen($long['text']));
    foreach (['password', 'user_pass', 'remember_token', 'api_key', 'password_hash', 'totp_secret', 'card_number', 'cvv'] as $c) {
        assert_true(Browser::sensitive($c), $c);
    }
    foreach (['email', 'name', 'passenger', 'compass', 'tokens_used_count', 'id'] as $c) {
        assert_true(!Browser::sensitive($c), $c);
    }
    assert_same("email: 'a@x.test' → 'b@x.test'; password: (hidden) → (hidden)", DataController::changes(
        ['id' => '5', 'email' => 'a@x.test', 'password' => 'old', 'name' => 'Bob'],
        ['id' => '5', 'email' => 'b@x.test', 'password' => 'new', 'name' => 'Bob'],
    ));
    assert_same("was id='5', password=(hidden)", DataController::changes(['id' => '5', 'password' => 'x'], null));
    assert_same('no change', DataController::changes(['id' => '1'], ['id' => '1']));
});
