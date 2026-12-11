<?php
declare(strict_types=1);

use ManageHost\Backup\BackupManager;
use ManageHost\Backup\PointInTime;

function pitr_sample(): string
{
    return (string) file_get_contents(__DIR__ . '/fixtures/binlog-sample.sql');
}

test('point in time: a segment is cut after the dump position and before the moment, at transaction boundaries', function () {
    $text = "-- managehost-binlog binlog.000056 237 1563\n" . pitr_sample();

    // Everything after the start of the file, no moment reached.
    [$sql, $count, $stopped] = PointInTime::cut($text, ['binlog.000056', 4], PHP_INT_MAX);
    assert_true(!$stopped);
    assert_same(4, $count, 'three changes to this database and one empty transaction of another');
    assert_true(str_contains($sql, 'Update_rows') && str_contains($sql, "Start: binlog"));
    assert_true(str_ends_with($sql, "/*!50530 SET @@SESSION.PSEUDO_SLAVE_MODE=0*/;\n"), 'the closing lines are kept');
    assert_same(1, substr_count($sql, "DELIMITER ;\n"));

    // From a dump taken at 1059, up to the second the update happened: only the second insert.
    [$sql, $count, $stopped] = PointInTime::cut($text, ['binlog.000056', 1059], 1796992901);
    assert_true($stopped, 'the moment was reached');
    assert_same(1, $count);
    assert_true(str_contains($sql, '# at 1193') && !str_contains($sql, '# at 387') && !str_contains($sql, 'Update_rows'));
    assert_true(str_contains($sql, "Start: binlog"), 'the format description stays: the rows need it');
    assert_true(str_contains($sql, "DELIMITER ;\n"), 'closed even when cut short');

    // A moment before every change: nothing replays.
    [$sql, $count, $stopped] = PointInTime::cut($text, ['binlog.000056', 237], 1796992800);
    assert_same(0, $count);
    assert_true($stopped && !str_contains($sql, 'Write_rows'));

    // Sections of files before the dump's are skipped; later files are kept whole.
    $two = "-- managehost-binlog binlog.000055 900 2000\n" . pitr_sample() . "\n-- managehost-binlog binlog.000056 4 1563\n" . pitr_sample();
    [$sql, $count] = PointInTime::cut($two, ['binlog.000056', 1345], PHP_INT_MAX);
    assert_same(1, $count, 'only the update, from the second file');
    [, $count] = PointInTime::cut($two, ['binlog.000054', 99], PHP_INT_MAX);
    assert_same(8, $count, 'both files');
});

test('point in time: segments chain from a dump without gaps, or not at all', function () {
    $seg = fn (int $id, string $ff, int $fp, string $tf, int $tp) => ['id' => $id, 'binlog_from_file' => $ff, 'binlog_from_pos' => $fp, 'binlog_to_file' => $tf, 'binlog_to_pos' => $tp];
    $segments = [
        $seg(1, 'binlog.000001', 100, 'binlog.000001', 500),
        $seg(2, 'binlog.000001', 500, 'binlog.000002', 300),
        $seg(3, 'binlog.000002', 300, 'binlog.000002', 900),
    ];
    assert_same([1, 2, 3], array_column(PointInTime::chain($segments, ['binlog.000001', 200]), 'id'), 'the dump falls inside the first');
    assert_same([2, 3], array_column(PointInTime::chain($segments, ['binlog.000001', 500]), 'id'), 'the dump at a segment end');
    assert_same([], PointInTime::chain($segments, ['binlog.000002', 900]), 'nothing changed since the dump');
    assert_same(null, PointInTime::chain($segments, ['binlog.000001', 50]), 'shipping started after the dump');

    // A restart (purged log) leaves a gap: the chain stops before it.
    $gap = [...$segments, $seg(4, 'binlog.000005', 4, 'binlog.000005', 800)];
    assert_same([1, 2, 3], array_column(PointInTime::chain($gap, ['binlog.000001', 200]), 'id'));

    assert_true(PointInTime::compare(['binlog.000002', 4], ['binlog.000001', 9999]) > 0);
    assert_same(0, PointInTime::compare(['binlog.000002', 4], ['binlog.000002', 4]));
});

test('point in time: changes are recognised per database, and a dump says where it stands in the binary log', function () {
    assert_true(PointInTime::touches(pitr_sample(), 'pitr_a'));
    assert_true(!PointInTime::touches(pitr_sample(), 'pitr_b'), 'its empty transaction holds no change');
    assert_true(PointInTime::touches("# at 4\nuse `shop`/*!*/;\nALTER TABLE t ADD c INT\n", 'shop'), 'table changes');
    assert_true(!PointInTime::touches("Table_map: `shop_old`.`t`", 'shop'));

    $dir = sys_get_temp_dir() . '/mh-pitr-' . bin2hex(random_bytes(3));
    mkdir($dir);
    file_put_contents("{$dir}/a.sql", "-- MySQL dump\n--\n-- Position to start replication or point-in-time recovery from\n--\n\n-- CHANGE MASTER TO MASTER_LOG_FILE='binlog.000056', MASTER_LOG_POS=1563;\n");
    file_put_contents("{$dir}/b.sql", "-- CHANGE REPLICATION SOURCE TO SOURCE_LOG_FILE='mysql-bin.000003', SOURCE_LOG_POS=157;\n");
    file_put_contents("{$dir}/c.sql", "-- MySQL dump\nCREATE TABLE t (id INT);\n");
    assert_same(['binlog.000056', 1563], BackupManager::dumpPosition("{$dir}/a.sql"));
    assert_same(['mysql-bin.000003', 157], BackupManager::dumpPosition("{$dir}/b.sql"), 'MySQL 8.4 wording');
    assert_same(null, BackupManager::dumpPosition("{$dir}/c.sql"));
    array_map('unlink', glob("{$dir}/*"));
    rmdir($dir);
});

test('point in time: binary log segments are kept for the window and never count as backups', function () {
    $now = strtotime('2026-12-11 12:00:00 UTC');
    $rows = [
        ['id' => 3, 'kind' => 'binlog', 'scope' => 'database', 'status' => 'done', 'started_at' => '2026-12-11 11:55:00'],
        ['id' => 2, 'kind' => 'binlog', 'scope' => 'database', 'status' => 'failed', 'started_at' => '2026-12-06 11:55:00'],
        ['id' => 1, 'kind' => 'binlog', 'scope' => 'database', 'status' => 'done', 'started_at' => '2026-12-01 11:55:00'],
    ];
    $kept = BackupManager::keep($rows, ['days' => 14, 'frequent' => false, 'extended' => false, 'pitr_days' => 7], $now);
    sort($kept);
    assert_same([2, 3], $kept, 'the newest is not kept for being newest; failed ones within the window stay');
});
