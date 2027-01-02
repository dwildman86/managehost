<?php
declare(strict_types=1);

/** The installer's CIS Phase A step (installer/lib.sh cis_phase_a). */
function cis_lib(): string
{
    return (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
}

function cis_function(): string
{
    preg_match('/^cis_phase_a\(\) \{\n(.*?)\n\}\n/ms', cis_lib(), $m) || throw new RuntimeException('cis_phase_a not found');
    return $m[1];
}

test('cis phase A: every file it adds is a managed path, so a failed update takes it away again', function () {
    preg_match_all('#\s(/etc/[\w./-]+-cis\.conf|/etc/modprobe\.d/managehost-cis\.conf)\b#', cis_function(), $m);
    $written = array_values(array_unique(array_filter($m[1], static fn ($p) => !str_contains($p, '*'))));
    assert_true(count($written) === 4, 'modprobe, sysctl, limits and coredump: ' . implode(', ', $written));
    preg_match('/^managed_paths\(\) \{.*?^\}/ms', cis_lib(), $mp);
    foreach ($written as $path) {
        assert_true(str_contains($mp[0], $path), "{$path} is in managed_paths");
    }
    $update = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/update.sh');
    assert_true(str_contains($update, 'mh-pre-cis'), 'the rollback puts back the settings it commented out');
});

test('cis phase A: runs under the update script\'s set -e and ERR trap', function () {
    // "[[ x ]] && y" returns 1 when x is false, which can end the update with a rollback.
    foreach (explode("\n", cis_function()) as $n => $line) {
        assert_true(!preg_match('/^\s*\[\[.*\]\]\s*(&&|\|\|)/', $line), 'line ' . ($n + 1) . ' uses an if instead: ' . trim($line));
    }
    assert_true(str_contains(cis_lib(), 'if [[ "${CIS_HARDENING:-yes}" == "yes" ]]; then cis_phase_a; cis_phase_d; cis_phase_e; fi'), 'CIS_HARDENING=no leaves a server out');
    assert_true(str_contains(cis_lib(), "printf 'CIS_HARDENING=%q\\n'"), 'and the choice survives updates');
});

test('cis phase A: kernel settings leave out what the plan says to check first', function () {
    $sysctl = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/cis/sysctl-managehost-cis.conf');
    $keys = [];
    foreach (explode("\n", $sysctl) as $line) {
        if (preg_match('/^([a-z][\w.]+)\s*=\s*(\S+)$/', $line, $m)) {
            $keys[$m[1]] = $m[2];
        }
    }
    assert_same('0', $keys['net.ipv4.ip_forward']);
    assert_same('0', $keys['net.ipv6.conf.all.forwarding']);
    foreach (['net.ipv6.conf.all.accept_ra', 'net.ipv6.conf.default.accept_ra'] as $k) {
        assert_true(!isset($keys[$k]), "{$k} is only set where IPv6 doesn't use router advertisements");
    }
    $lib = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
    assert_true(str_contains($lib, "grep -q 'proto ra' <<< \"\${routes}\" || [[ -n \"\${dynamic}\" ]]"), 'a route or address from router advertisements keeps them on');
    assert_true(str_contains($lib, '    cis_accept_ra') && str_contains($lib, '/etc/sysctl.d/61-managehost-cis-ra.conf \\'), 'run in Phase A, and managed');
    assert_same('2', $keys['kernel.randomize_va_space']);
    assert_same('0', $keys['net.ipv4.conf.all.send_redirects']);
    assert_same('1', $keys['net.ipv4.tcp_syncookies']);
    $modules = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/cis/modprobe-managehost-cis.conf');
    foreach (['squashfs', 'nfs', 'overlay'] as $kept) {
        assert_true(!preg_match("/^install {$kept}\\b/m", $modules), "{$kept} stays available");
    }
    assert_true(str_contains($modules, 'install usb-storage /bin/false') && str_contains($modules, 'blacklist cramfs'));
});

test('cis phase A: the rsync command stays; only legacy packages go, and only on their own', function () {
    $f = cis_function();
    assert_true(str_contains($f, 'rsync.service') && !preg_match('/purge[^\n]*\brsync\b/', $f), 'only the rsync daemon is turned off');
    assert_true(str_contains($f, 'apt-get -s purge'), 'removal is simulated first');
    assert_true(str_contains($f, 'other packages would go with them'), 'and skipped if it would take anything else');
    assert_true(str_contains($f, '/var/spool/cron/crontabs'), 'accounts with their own crontab keep cron');
});
