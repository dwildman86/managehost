<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\System;
use ManageHost\Security\CisScan;

test('cis: oscap output is read even with its carriage return before the tab', function () {
    $out = "--- Starting Evaluation ---\n\nTitle\r\tPackage \"prelink\" Must not be Installed\nRule\r\txccdf_org.ssgproject.content_rule_package_prelink_removed\nResult\r\tpass\n\n"
        . "Title\r\tDisable SSH Root Login\nRule\r\txccdf_org.ssgproject.content_rule_sshd_disable_root_login\nIdent\r\tCCE-1234\nResult\r\tfail\n\n"
        . "W: oscap: Entity name 'value' from state not found\n"
        . "Title\tInstall AIDE\nRule\txccdf_org.ssgproject.content_rule_package_aide_installed\nResult\tnotapplicable\n";
    assert_same([
        'package_prelink_removed' => 'pass',
        'sshd_disable_root_login' => 'fail',
        'package_aide_installed' => 'notapplicable',
    ], CisScan::parseResults($out));
    assert_same([], CisScan::parseResults('OpenSCAP Error: no such profile'));
});

test('cis: the score counts only rules that were checked, and failures keep their CIS section', function () {
    $rules = [
        'sshd_disable_root_login' => ['title' => 'Disable SSH Root Login', 'severity' => 'medium', 'cis' => '5.1.20'],
        'mount_option_dev_shm_noexec' => ['title' => 'Add noexec Option to /dev/shm', 'severity' => 'medium', 'cis' => '1.1.2.2.4'],
    ];
    $r = CisScan::summarise([
        'a' => 'pass', 'b' => 'pass', 'c' => 'pass',
        'sshd_disable_root_login' => 'fail',
        'mount_option_dev_shm_noexec' => 'fail',
        'firewall_single_service_active' => 'unknown',
        'x' => 'notapplicable', 'y' => 'notselected',
    ], $rules, 'Ubuntu 24.04');
    assert_same(['pass' => 3, 'fail' => 2, 'other' => 1, 'notapplicable' => 2], $r['counts']);
    assert_same(60.0, $r['score']);
    assert_same(3, count($r['failures']), 'fail and unknown are both listed');
    assert_same(['rule' => 'sshd_disable_root_login', 'result' => 'fail', 'severity' => 'medium', 'cis_ref' => '5.1.20', 'title' => 'Disable SSH Root Login'], $r['failures'][0]);
    assert_same('unknown', $r['failures'][2]['severity'], 'a rule missing from the index still gets a row');
    assert_true(str_contains($r['summary'], '3 of 5 checks pass (60%)'), $r['summary']);
    assert_same(null, CisScan::summarise(['x' => 'notapplicable'], [], 'Ubuntu 24.04')['score'], 'nothing checked: no score');
});

test('cis: each failing rule maps to the phase of the plan that fixes it', function () {
    assert_same('B', CisScan::phase('sshd_set_max_auth_tries'));
    assert_same('C', CisScan::phase('mount_option_dev_shm_noexec'));
    assert_same('C', CisScan::phase('partition_for_tmp'));
    assert_same('D', CisScan::phase('accounts_umask_etc_bashrc'));
    assert_same('D', CisScan::phase('use_pam_wheel_group_for_su'));
    assert_same('D', CisScan::phase('package_pam_pwquality_installed'));
    assert_same('E', CisScan::phase('permissions_local_var_log'));
    assert_same('E', CisScan::phase('audit_rules_time_settimeofday'));
    assert_same('A', CisScan::phase('sysctl_kernel_randomize_va_space'));
    assert_same('A', CisScan::phase('kernel_module_cramfs_disabled'));
    assert_true(CisScan::exception('package_nginx_removed') !== null, 'web servers need nginx');
    assert_true(CisScan::exception('nftables_ensure_default_deny_policy') !== null);
    assert_same(null, CisScan::exception('sshd_set_max_auth_tries'));
    // From the first scan of the control server.
    assert_same('B', CisScan::phase('disable_host_auth'), 'host-based auth is an SSH setting');
    assert_same('D', CisScan::phase('account_disable_post_pw_expiration'));
    assert_same('A', CisScan::phase('grub2_password'), 'not D just because the name says password');
    foreach (['package_timesyncd_installed', 'service_chronyd_disabled', 'package_ufw_removed', 'service_nftables_enabled', 'package_rsync_removed', 'service_nginx_disabled'] as $rule) {
        assert_true(CisScan::exception($rule) !== null, "{$rule} is one of the benchmark's alternatives, or something the platform needs");
    }
    assert_same(null, CisScan::exception('service_rsyncd_disabled'), 'the rsync daemon can still go');
    // Checked on 2 January: every server's IPv6 default route is static, so accept_ra is turned off (where that still holds).
    foreach (['sysctl_net_ipv6_conf_all_accept_ra', 'sysctl_net_ipv6_conf_default_accept_ra'] as $rule) {
        assert_true(CisScan::decision($rule) === null && CisScan::exception($rule) === null, "{$rule} is fixed");
    }
    // Decided on 31 December: recorded exceptions, or checked by ManageHost's own host checks.
    foreach (['aide_build_database', 'grub2_uefi_password', 'all_apparmor_profiles_in_enforce_complain_mode', 'set_ufw_default_rule', 'ufw_rules_for_open_ports', 'file_permissions_ungroupowned'] as $rule) {
        assert_true(CisScan::exception($rule) !== null && CisScan::decision($rule) === null, "{$rule} is decided");
    }
    // Fixed instead: Phase D (nullok), Phase A (forwarding off), chrony's server lines.
    foreach (['no_empty_passwords_unix', 'sysctl_net_ipv4_ip_forward', 'chronyd_configure_pool_and_server'] as $rule) {
        assert_true(CisScan::exception($rule) === null && CisScan::decision($rule) === null, "{$rule} is fixed, not excused");
    }
    assert_same(null, CisScan::decision('sysctl_kernel_randomize_va_space'));
});

test('cis: the working list names each rule once, with every server it fails on', function () {
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT)');
    $pdo->exec('CREATE TABLE cis_failures (id INTEGER PRIMARY KEY, scan_id INT, server_id INT, rule TEXT, result TEXT, severity TEXT, cis_ref TEXT, title TEXT)');
    $db = new Database($pdo);
    $db->insert('servers', ['id' => 1, 'name' => 'web1']);
    $db->insert('servers', ['id' => 2, 'name' => 'web2']);
    foreach ([[1, 'sshd_set_max_auth_tries', '5.1.16'], [2, 'sshd_set_max_auth_tries', '5.1.16'], [2, 'package_nginx_removed', '2.1.18'], [1, 'sysctl_x', '3.3.10'], [1, 'sysctl_y', '3.3.2']] as [$s, $rule, $ref]) {
        $db->insert('cis_failures', ['scan_id' => 7, 'server_id' => $s, 'rule' => $rule, 'result' => 'fail', 'severity' => 'medium', 'cis_ref' => $ref, 'title' => $rule]);
    }
    $db->insert('cis_failures', ['scan_id' => 6, 'server_id' => 1, 'rule' => 'old', 'result' => 'fail', 'severity' => 'low', 'cis_ref' => null, 'title' => 'old']);
    $list = CisScan::workingList($db, 7);
    assert_same(['package_nginx_removed', 'sysctl_y', 'sysctl_x', 'sshd_set_max_auth_tries'], array_column($list, 'rule'), 'by phase, then section in number order');
    assert_same(['web1', 'web2'], $list[3]['servers']);
    assert_same('B', $list[3]['phase']);
    assert_true($list[0]['exception'] !== null);
});

test('cis: the bundled content unpacks, matches its checksum and has the Level 1 server profile', function () {
    $saved = Config::all();
    $dir = sys_get_temp_dir() . '/mh-cis-' . bin2hex(random_bytes(4));
    Config::set(Config::merge($saved, ['paths' => ['cis' => $dir]]));
    try {
        $scan = new CisScan(new Database(new PDO('sqlite::memory:')), new class extends System {
            public function ensureDir(string $path, int $mode, ?string $owner = null, ?string $group = null): void
            {
                @mkdir($path, $mode, true);
            }
        });
        [$file, $note] = $scan->content('24.04');
        assert_same(CisScan::CONTENT_SHA256, hash_file('sha256', $file));
        assert_same('', $note);
        assert_same('1', trim((string) shell_exec('grep -c ' . escapeshellarg('Profile id="' . CisScan::PROFILE . '"') . ' ' . escapeshellarg($file))), 'the profile is in the content');
        [$any, $note] = $scan->content('26.04');
        assert_true($any !== $file && str_contains($note, '26.04'), 'other releases are scored against the 24.04 benchmark, and say so');
        assert_true(!str_contains((string) file_get_contents($any), 'cpe:/o:canonical:ubuntu_linux:24.04::~~lts~~~"/>'), 'without the 24.04-only platform check');
        $rules = $scan->rules($file);
        assert_true(count($rules) > 300, 'every rule is indexed');
        assert_same(['title' => 'Disable SSH Root Login', 'severity' => 'medium', 'cis' => '5.1.20'], $rules['sshd_disable_root_login']);
        assert_true(is_file($dir . '/rules-' . substr(CisScan::CONTENT_SHA256, 0, 12) . '.json'), 'the index is cached');

        // A tampered copy is replaced from the release, not used.
        file_put_contents($file, 'tampered');
        [$file] = $scan->content('24.04');
        assert_same(CisScan::CONTENT_SHA256, hash_file('sha256', $file));
    } finally {
        Config::set($saved);
        exec('rm -rf ' . escapeshellarg($dir));
    }
});

test('cis scan on edge and email servers: runs in its own process, heartbeats go on, the result is recorded', function () {
    $pdo = new \PDO('sqlite::memory:');
    $pdo->exec('CREATE TABLE cis_scan_hosts (scan_id INT, server_id INT, status TEXT, os TEXT, passed INT, failed INT, other INT, score REAL, detail TEXT, finished_at TEXT)');
    $pdo->exec('CREATE TABLE cis_failures (scan_id INT, server_id INT, rule TEXT, title TEXT, severity TEXT, cis_ref TEXT, result TEXT)');
    $pdo->exec("INSERT INTO cis_scan_hosts (scan_id, server_id, status) VALUES (9, 3, 'queued')");
    $db = new \ManageHost\Core\Database($pdo);
    $scan = new \ManageHost\Security\CisScan($db, new \ManageHost\Provisioning\System(static fn () => null));
    $result = ['os' => 'Ubuntu 26.04', 'score' => 91.5, 'counts' => ['pass' => 200, 'fail' => 1, 'other' => 0, 'notapplicable' => 5],
        'failures' => [['rule' => 'grub2_password', 'title' => 'Set Boot Loader Password', 'severity' => 'high', 'cis_ref' => '1.4.1', 'result' => 'fail']], 'summary' => 'Ubuntu 26.04: 91.5%'];
    $script = 'sleep(5); echo ' . var_export(json_encode($result), true) . ';';
    $ticks = 0;
    $summary = $scan->hostInBackground(9, 3, function () use (&$ticks) { $ticks++; }, [PHP_BINARY, '-r', $script]);
    assert_same('Ubuntu 26.04: 91.5%', $summary);
    assert_true($ticks >= 2, "heartbeats while it ran: {$ticks}");
    assert_same('done', $pdo->query('SELECT status FROM cis_scan_hosts')->fetchColumn());
    assert_same('grub2_password', $pdo->query('SELECT rule FROM cis_failures WHERE server_id = 3')->fetchColumn());

    // A scan that can't run (no OpenSCAP) is recorded as failed, with its reason.
    $pdo->exec("UPDATE cis_scan_hosts SET status = 'queued'");
    try {
        $scan->hostInBackground(9, 3, static fn () => null, [PHP_BINARY, '-r', 'echo json_encode(["error" => "OpenSCAP is not installed"]);']);
        assert_true(false, 'should fail');
    } catch (\ManageHost\Provisioning\ProvisioningException $e) {
        assert_same('OpenSCAP is not installed', $e->getMessage());
    }
    assert_same('failed', $pdo->query('SELECT status FROM cis_scan_hosts')->fetchColumn());
});

test('cis scan: edge and email servers are scanned, and their agents accept the job', function () {
    $src = (string) file_get_contents(dirname(__DIR__) . '/src/Security/CisScan.php');
    assert_true(str_contains($src, "kind IN ('web','edge','email')"), 'all kinds');
    assert_true(in_array('cisscan.host', \ManageHost\Edge\EdgeAgent::JOBS, true) && in_array('cisscan.host', \ManageHost\Email\EmailAgent::JOBS, true), 'agents');
    foreach (['edge-agent.sh', 'email-agent.sh'] as $f) {
        $sh = (string) file_get_contents(dirname(__DIR__, 2) . "/installer/{$f}");
        assert_true(str_contains($sh, 'openscap-scanner') && str_contains($sh, 'php-xml'), "{$f} installs OpenSCAP and PHP's XML reader");
    }
});

test('cis scan: the stand-alone scan needs no database driver (edge and email servers have only pdo_mysql)', function () {
    $mh = (string) file_get_contents(dirname(__DIR__) . '/bin/mh');
    assert_true(!str_contains($mh, "sqlite::memory:"), 'no SQLite in mh');
    assert_true(substr_count($mh, 'new \ManageHost\Security\CisScan(null, new System(') === 2, 'both stand-alone scans pass no database');
    $scan = new CisScan(null, new System(static fn () => null));
    try {
        $scan->finish(1);
        assert_true(false, 'should need a database');
    } catch (\ManageHost\Provisioning\ProvisioningException $e) {
        assert_true(str_contains($e->getMessage(), 'control database'), $e->getMessage());
    }
});
