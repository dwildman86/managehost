<?php
declare(strict_types=1);

use ManageHost\Security\Evidence;
use ManageHost\Security\Incidents;

test('incident: files that look planted, and the ones that are expected', function () {
    $since = strtotime('2026-12-17 00:00:00 UTC');
    $old = $since - 86400 * 30;
    $new = $since + 3600;
    // Code where the app keeps data is listed whenever it changed.
    assert_same('code in shared/ (survives deploys)', Evidence::suspicious('shared/storage/app/public/x.php', $old, $since));
    assert_same('code in an uploads folder', Evidence::suspicious('public_html/wp-content/uploads/2026/12/a.phtml', $old, $since));
    assert_same('code in shared/ (survives deploys)', Evidence::suspicious('/shared/public/.htaccess', $old, $since));
    assert_same('code in shared/ (survives deploys)', Evidence::suspicious('/network/storage/app/public/x.php', $old, $since), 'shared/ on network storage');
    assert_same('code in an uploads folder', Evidence::suspicious('public_html/wp-content/uploads/.user.ini', $old, $since));
    // Pictures in uploads are not.
    assert_same(null, Evidence::suspicious('public_html/wp-content/uploads/2026/12/a.jpg', $new, $since));
    // Laravel's compiled views and cache, and logs, are expected.
    assert_same(null, Evidence::suspicious('shared/storage/framework/views/0a1b2c.php', $new, $since));
    assert_same(null, Evidence::suspicious('shared/storage/framework/cache/data/ab/cd.php', $new, $since));
    assert_same(null, Evidence::suspicious('logs/php.sh', $new, $since));
    assert_same(null, Evidence::suspicious('tmp/.cache/composer/.htaccess', $new, $since));
    // Code in a release: only when it arrived more than 15 minutes after the release was built.
    $built = $since + 600;
    assert_same(null, Evidence::suspicious('releases/20261217/app/Http/Kernel.php', $built + 30, $since, $built));
    assert_same('code added to a release after it was built', Evidence::suspicious('releases/20261217/public/wp.php', $built + 3600, $since, $built));
    assert_same(null, Evidence::suspicious('releases/20261101/public/old.php', $old + 3600, $since, $old), 'before the window');
    // Anything else: changed in the window.
    assert_same('code changed in the window', Evidence::suspicious('public_html/wp-includes/load.php', $new, $since));
    assert_same(null, Evidence::suspicious('public_html/wp-includes/load.php', $old, $since));
    assert_same(null, Evidence::suspicious('public_html/readme.txt', $new, $since));
});

test('incident: folder names are checked before they become paths', function () {
    assert_same(Evidence::root() . '/INC-2026-12-18-shop.example.com', Evidence::folder('INC-2026-12-18-shop.example.com'));
    assert_same(Evidence::root() . '/INC-2026-12-18-shop.example.com-2', Evidence::folder('INC-2026-12-18-shop.example.com-2'));
    foreach (['INC-2026-12-18-../../etc', 'INC-2026-12-18-a/b', 'shop.example.com', 'INC-2026-12-18-Shop.com', "INC-2026-12-18-a\n"] as $bad) {
        assert_throws(\InvalidArgumentException::class, fn () => Evidence::folder($bad), $bad);
    }
});

test('incident: first alert times from the form are read as UTC', function () {
    assert_same(strtotime('2026-12-18 03:40:00 UTC'), Incidents::time('2026-12-18T03:40'));
    assert_same(strtotime('2026-12-18 03:40:15 UTC'), Incidents::time(' 2026-12-18 03:40:15 '));
    assert_same(null, Incidents::time('yesterday'));
    assert_same(null, Incidents::time('2026-12-18'));
    assert_same(null, Incidents::time('2026-12-18 03:40; DROP'));
});

test('incident: the manifest has a checksum of every file but itself', function () {
    $dir = sys_get_temp_dir() . '/mh-evidence-' . bin2hex(random_bytes(4));
    mkdir("{$dir}/sub", 0700, true);
    file_put_contents("{$dir}/a.txt", 'one');
    file_put_contents("{$dir}/sub/b.tsv", 'two');
    Evidence::manifest($dir);
    Evidence::manifest($dir); // a second run doesn't list the first manifest
    $lines = file("{$dir}/MANIFEST.sha256", FILE_IGNORE_NEW_LINES);
    assert_same([hash('sha256', 'one') . '  ./a.txt', hash('sha256', 'two') . '  ./sub/b.tsv'], $lines);
    exec('rm -rf ' . escapeshellarg($dir));
});

test('incident: every secret the page offers to change has a label, and the routes are admin-only', function () {
    assert_same(['databases', 'wordpress_salts', 'ssh_keys', 'sftp_password', 'deploy_key', 'webhook', 'backup_key'], array_keys(Incidents::ROTATE));
    $app = (string) file_get_contents(__DIR__ . '/../src/Core/App.php');
    preg_match_all("#->(get|post)\('/sites/\{id\}/incident[^']*', \[Controllers\\\\IncidentController::class, '\w+'\](, \\\$(\w+))?\)#", $app, $m, PREG_SET_ORDER);
    assert_same(9, count($m));
    foreach ($m as $r) {
        assert_true(in_array($r[3] ?? '', ['admin', 'adminConfirm'], true), $r[0]);
    }
});
