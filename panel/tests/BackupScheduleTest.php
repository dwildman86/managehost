<?php
declare(strict_types=1);

use ManageHost\Backup\BackupManager;

test('backup schedule: daily for every site; frequent adds 6-hourly full and hourly database backups', function () {
    $daily = ['backup_frequency' => 'daily'];
    $frequent = ['backup_frequency' => 'frequent'];
    assert_same('full', BackupManager::dueFor($daily, 3, 3, true));
    assert_same(null, BackupManager::dueFor($daily, 4, 3, true));
    $plan = [];
    foreach (range(0, 23) as $h) {
        $plan[$h] = BackupManager::dueFor($frequent, $h, 3, true);
    }
    assert_same(['full', 'full', 'full', 'full'], [$plan[3], $plan[9], $plan[15], $plan[21]], 'every 6 hours from the daily hour');
    assert_same(20, count(array_filter($plan, fn ($s) => $s === 'database')), 'databases every other hour');
    assert_same(null, BackupManager::dueFor($frequent, 4, 3, false), 'no databases: nothing to do between full backups');
    $saved = \ManageHost\Core\Config::all();
    try {
        \ManageHost\Core\Config::set(['backups' => ['schedule' => '*-*-* 01:45:00']]);
        assert_same(1, BackupManager::dailyHour(), 'the hour of the configured schedule');
        \ManageHost\Core\Config::set(['backups' => ['daily_hour' => 22]]);
        assert_same(22, BackupManager::dailyHour());
    } finally {
        \ManageHost\Core\Config::set($saved);
    }
});

test('backup retention: 48 h of database backups, 7 days of frequent ones, dailies, and weekly/monthly when extended', function () {
    $now = (int) strtotime('2026-11-29 12:00:00 UTC');
    $rows = [];
    $id = 0;
    // A year of history: hourly database backups and 6-hourly full backups for the last 10 days, then one full a day.
    for ($h = 0; $h < 240; $h++) {
        $t = $now - $h * 3600;
        $rows[] = ['id' => ++$id, 'scope' => $h % 6 === 0 ? 'full' : 'database', 'status' => 'done', 'started_at' => gmdate('Y-m-d H:i:s', $t)];
    }
    for ($d = 10; $d < 400; $d++) {
        $rows[] = ['id' => ++$id, 'scope' => 'full', 'status' => 'done', 'started_at' => gmdate('Y-m-d 03:30:00', $now - $d * 86400)];
    }
    $rows[] = ['id' => ++$id, 'scope' => 'full', 'status' => 'failed', 'started_at' => gmdate('Y-m-d H:i:s', $now - 3 * 86400)];
    $rows[] = ['id' => ++$id, 'scope' => 'full', 'status' => 'failed', 'started_at' => gmdate('Y-m-d H:i:s', $now - 30 * 86400)];
    $byId = array_column($rows, null, 'id');
    $kept = fn (array $policy) => array_map(fn ($i) => $byId[$i], BackupManager::keep($rows, $policy, $now));
    $count = fn (array $list, callable $f) => count(array_filter($list, $f));

    $standard = $kept(['days' => 14, 'frequent' => false, 'extended' => false]);
    assert_same(0, $count($standard, fn ($b) => $b['scope'] === 'database' && $now - strtotime($b['started_at'] . ' UTC') > 48 * 3600), 'no database backup older than 48 h');
    assert_same(true, $count($standard, fn ($b) => $b['scope'] === 'full' && $b['status'] === 'done') <= 15, 'about one full backup a day for 14 days');
    assert_same(0, $count($standard, fn ($b) => $b['status'] === 'done' && $b['scope'] === 'full' && $now - strtotime($b['started_at'] . ' UTC') > 15 * 86400));
    assert_same(1, $count($standard, fn ($b) => $b['status'] === 'failed'), 'a recent failure stays visible, an old one goes');

    $frequent = $kept(['days' => 14, 'frequent' => true, 'extended' => false]);
    assert_same(28, $count($frequent, fn ($b) => $b['scope'] === 'full' && $b['status'] === 'done' && $now - strtotime($b['started_at'] . ' UTC') <= 7 * 86400 - 1), 'every 6-hourly full backup for 7 days');

    $extended = $kept(['days' => 14, 'frequent' => false, 'extended' => true]);
    $old = array_filter($extended, fn ($b) => $b['scope'] === 'full' && $b['status'] === 'done' && $now - strtotime($b['started_at'] . ' UTC') > 14 * 86400);
    assert_true(count($old) >= 20 && count($old) <= 26, 'about 12 weekly plus 12 monthly copies beyond the dailies: ' . count($old));
    assert_same(0, $count($extended, fn ($b) => $now - strtotime($b['started_at'] . ' UTC') > 367 * 86400 && $b['status'] === 'done'), 'nothing past a year');

    // The newest good full backup is always kept, however old.
    $ancient = [['id' => 1, 'scope' => 'full', 'status' => 'done', 'started_at' => '2020-01-01 03:30:00']];
    assert_same([1], BackupManager::keep($ancient, ['days' => 14, 'frequent' => false, 'extended' => false], $now));
});
