<?php
declare(strict_types=1);

/** The installer's CIS Phase D and E steps (installer/lib.sh cis_phase_d, cis_phase_e). */
function cis_de_body(string $fn): string
{
    preg_match('/^' . $fn . '\(\) \{\n(.*?)\n\}\n/ms', cis_lib(), $m) || throw new RuntimeException("{$fn} not found");
    return $m[1];
}

test('cis phases D and E: every file they write is a managed path, so a failed update puts it back', function () {
    preg_match('/^managed_paths\(\) \{.*?^\}/ms', cis_lib(), $mp);
    $body = cis_de_body('cis_phase_d') . "\n" . cis_de_body('cis_phase_e');
    preg_match_all('#(?<![\w${}])(/(?:etc|usr/share/pam-configs)/[\w./-]+)#', $body, $m);
    $skip = ['/etc/shadow', '/etc/pam.d', '/etc/pam.d.mh-failed', '/etc/security/pwquality.conf.d', '/etc/systemd/journald.conf.d', '/usr/share/pam-configs'];
    $written = array_values(array_filter(array_unique($m[1]), static fn (string $p): bool => !in_array(rtrim($p, '/.'), $skip, true) && !str_ends_with($p, '/')));
    assert_true(count($written) >= 15, implode(', ', $written));
    foreach ($written as $path) {
        assert_true(str_contains($mp[0], $path), "{$path} is in managed_paths");
    }
    foreach (['common-auth', 'common-account', 'common-password', 'common-session', 'su'] as $f) {
        assert_true(str_contains($mp[0], "/etc/pam.d/{$f}"), "pam-auth-update rewrites {$f}: it is snapshotted too");
    }
});

test('cis phases D and E: run under the update script\'s set -e, and PAM changes are tested and put back', function () {
    foreach (['cis_phase_d', 'cis_phase_e', 'cis_var_log_modes', 'login_def', 'pam_works'] as $fn) {
        foreach (explode("\n", cis_de_body($fn)) as $n => $line) {
            assert_true(!preg_match('/^\s*\[\[.*\]\]\s*(&&|\|\|)/', $line), "{$fn} line " . ($n + 1) . ' uses an if instead: ' . trim($line));
        }
    }
    $d = cis_de_body('cis_phase_d');
    assert_true(str_contains($d, '! pam_works'), 'PAM is tested after the change');
    assert_true(str_contains($d, 'cp -a "${pamd}/." /etc/pam.d/'), 'and put back if it fails');
    assert_true(str_contains($d, 'visudo -cf "${tmp}"'), 'sudoers is checked before it is installed');
    assert_true(str_contains(cis_de_body('pam_works'), 'sudo -n'), 'sudo must keep working');
    // Logins need group write on these, and the journal manages its own files.
    foreach (["! -name 'wtmp*'", "! -name 'btmp*'", "! -name 'lastlog*'", "! -name '*.journal*'"] as $keep) {
        assert_true(str_contains((string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/cis/cron-managehost-cis-logs'), $keep), $keep);
    }
});

test('cis phase D: login.defs keeps its comments and a second run changes nothing', function () {
    $dir = sys_get_temp_dir() . '/mh-logindefs-' . bin2hex(random_bytes(4));
    mkdir($dir);
    try {
        $file = "{$dir}/login.defs";
        $stock = "#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.\nPASS_MAX_DAYS\t99999\n#UMASK is the default umask value for pam_umask\nUMASK\t\t022\n";
        file_put_contents($file, $stock);
        preg_match('/^login_def\(\) \{.*?^\}/ms', cis_lib(), $fn);
        $script = $fn[0] . "\nfor i in 1 2; do login_def PASS_MAX_DAYS 365; login_def UMASK 027; login_def ENCRYPT_METHOD YESCRYPT; done\n";
        exec('LOGIN_DEFS=' . escapeshellarg($file) . ' bash -c ' . escapeshellarg($script), $out, $code);
        assert_same(0, $code);
        assert_same("#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.\nPASS_MAX_DAYS\t365\n#UMASK is the default umask value for pam_umask\nUMASK\t027\nENCRYPT_METHOD\tYESCRYPT\n", file_get_contents($file));
    } finally {
        exec('rm -rf ' . escapeshellarg($dir));
    }
});

test('cis on edge and email servers: their agent installers apply Phases A, D and E before the agent', function () {
    foreach (['edge-agent.sh', 'email-agent.sh'] as $f) {
        $s = (string) file_get_contents(dirname(__DIR__, 2) . "/installer/{$f}");
        $at = strpos($s, "\ncis_agent_server\n");
        assert_true($at !== false && $at < strpos($s, 'deploy_code '), "{$f} hardens before installing the agent");
    }
    $fn = cis_de_body('cis_agent_server');
    foreach (['cis_phase_a', 'cis_phase_d', 'cis_phase_e', 'cis_chrony_servers', 'CIS_HARDENING'] as $part) {
        assert_true(str_contains($fn, $part), $part);
    }
    // pam_umask gives sudo the login.defs umask (027): commands run with sudo keep 022.
    $sudoers = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/cis/sudoers-managehost-cis');
    assert_true(str_contains($sudoers, "Defaults umask=0022\nDefaults umask_override"), 'sudo keeps umask 022');
    // The edge's own sysctl file sets some of the same keys to the same values: it is left alone.
    assert_true(str_contains(cis_function(), 'grep -Eqv "=[[:space:]]*${want}[[:space:]]*$"'), 'only lines with a different value are commented out');
});

test('cis phase E: the log-group listing is one pass and can never fail the update', function () {
    $lib = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
    preg_match('/^cis_phase_e\(\) \{.*?^\}/ms', $lib, $m);
    $e = $m[0] ?? '';
    assert_true($e !== '' && !str_contains($e, 'getent passwd "${g}"'), 'no lookup per file (it took minutes on control)');
    assert_true(str_contains($e, "if (++c == 10) exit }' || true)\""), 'stopping early under pipefail is not an error');
    assert_true(str_contains($lib, 'if why="$(visudo -cf "${tmp}" 2>&1)"; then'), 'a refused sudoers file says why');
    // Ubuntu 26.04's sudo-rs refuses logfile and umask: each setting is tried on its own and kept only if accepted.
    assert_true(str_contains($lib, 'if visudo -cf "${tmp}.try" > /dev/null 2>&1; then mv "${tmp}.try" "${tmp}"; else skipped+=('), 'one setting at a time');
    assert_true(\ManageHost\Security\CisScan::exception('sudo_custom_logfile') !== null, 'sudo-rs logs to the journal instead');
});

test('cis phase D: nullok goes even when pam-auth-update\'s record is stale (after a rollback), and rollbacks keep its record', function () {
    $lib = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
    assert_true(str_contains($lib, "for f in /etc/pam.d/common-auth /etc/pam.d/common-password; do\n        if [[ -f \"\${f}\" ]]; then sed -i -E 's/[[:space:]]+nullok\\b//' \"\${f}\"; fi"), 'from the live files too');
    assert_true(str_contains($lib, "        /var/lib/pam \\\n"), 'update snapshots restore pam-auth-update\'s record');
    assert_true(str_contains($lib, 'cp -a /var/lib/pam/. "${paml}/"') && str_contains($lib, 'mv /var/lib/pam.mh-tmp /var/lib/pam'), 'and so does Phase D\'s own put-back');
});

test('cis phase D: PAM built from the profiles alone, pwquality in the file the scan reads, bash umask', function () {
    $lib = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
    assert_true(str_contains($lib, 'rm -f /var/lib/pam/auth /var/lib/pam/account /var/lib/pam/password /var/lib/pam/session /var/lib/pam/session-noninteractive'), 'stale record dropped, seen kept');
    assert_true(str_contains($lib, 'pam-auth-update --package --force --enable'), 'rebuilt');
    assert_true(str_contains($lib, "! grep -qE '^password.*pam_unix\\.so.*use_authtok' /etc/pam.d/common-password"), 'use_authtok checked');
    assert_true(str_contains($lib, ">> /etc/security/pwquality.conf") && str_contains($lib, "        /etc/security/pwquality.conf \\\n"), 'pwquality.conf written and snapshotted');
    assert_true(str_contains($lib, 'umask 027') && str_contains($lib, "        /etc/bash.bashrc \\\n"), 'bash.bashrc umask, snapshotted');
    $conf = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/cis/pwquality-managehost-cis.conf');
    foreach (['difok = 2', 'dcredit = -1', 'ucredit = -1', 'lcredit = -1', 'ocredit = -1', 'minlen = 14'] as $want) {
        assert_true(str_contains($conf, $want), $want);
    }
});

test('cis: log modes and groups kept daily, and ubuntu-standard goes with ftp once what it pulled in is kept', function () {
    $job = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/cis/cron-managehost-cis-logs');
    assert_true(str_contains($job, '-exec chmod u-x,g-wx,o-rwx {} +') && str_contains($job, '-exec chgrp adm {} +'), 'modes and groups');
    assert_true(str_contains($job, "! -name 'wtmp*'") && !str_contains($job, 'history.log'), 'utmp files left, apt logs included');
    $lib = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
    assert_true(str_contains($lib, 'ubuntu-standard|ubuntu-server|ubuntu-server-minimal|ubuntu-minimal) meta+=') && str_contains($lib, 'xargs -r apt-mark manual'), 'metapackages');
});

test('cis: chrony falls back to plain NTP when NTS (TCP 4460) is blocked, added once', function () {
    $lib = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
    $fn = substr($lib, strpos($lib, 'cis_chrony_servers() {'));
    $fn = substr($fn, 0, strpos($fn, "\n}\n"));
    assert_true(str_contains($fn, "'authselectmode prefer'"), 'NTS first, plain NTP if none can be reached');
    assert_true(str_contains($fn, "pool 0.ubuntu.pool.ntp.org iburst maxsources 3"), 'three plain servers so a wrong one is outvoted');
    assert_true(str_contains($fn, "! grep -q '^# ManageHost time fallback'"), 'only once');
    assert_true(str_contains($fn, "! grep -q '^authselectmode'"), 'a mode set by hand is left alone');
});

test('cis: agents link mh (Phase B revert needs it), legacy purge waits for apt, DNS log not group-writable', function () {
    $root = dirname(__DIR__, 2);
    foreach (['edge-agent.sh', 'email-agent.sh'] as $f) {
        $sh = (string) file_get_contents("{$root}/installer/{$f}");
        assert_true(str_contains($sh, 'ln -sf "${INSTALL_DIR}/bin/mh" /usr/local/bin/mh'), "{$f} links mh");
    }
    assert_true(str_contains((string) file_get_contents(dirname(__DIR__) . '/src/Security/SshHardening.php'), "'/usr/local/bin/mh', 'security', 'ssh-revert'"), 'the revert timer runs that path');
    $lib = (string) file_get_contents("{$root}/installer/lib.sh");
    assert_true(str_contains($lib, 'apt-get -o DPkg::Lock::Timeout=300 purge -y -qq "${legacy[@]}"'), 'waits for unattended-upgrades');
    assert_true(str_contains((string) file_get_contents("{$root}/installer/templates/managehost-egress-dns.service"), "\nUMask=0027\n"), 'dnsmasq log 0640');
});

test('cis: the legacy purge takes a bundle that asks for an FTP client with it, and refuses if apt would install anything', function () {
    $lib = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/lib.sh');
    assert_true(str_contains($lib, 'apt-get -s purge "${legacy[@]}" "${meta[@]}"'), 'the bundle is in the simulation from the start');
    assert_true(str_contains($lib, "awk '/^Inst /{print \$2}'"), 'installs are looked for');
    assert_true(str_contains($lib, '&& apt-cache depends --no-suggests --no-recommends "${m}"'), 'not --installed: ftp-ssl standing in for ftp hides the dependency');
    assert_true(str_contains($lib, 'if (( ${#other[@]} )) || [[ -n "${inst}" ]]; then'), 'and stop it');
    assert_true(str_contains((string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/managehost-egress-dns.service'), "ExecStartPost=-/bin/sh -c 'sleep 3; chmod 0640 /var/log/managehost-egress/dns.log"), 'DNS log mode once dnsmasq has opened it');
});
