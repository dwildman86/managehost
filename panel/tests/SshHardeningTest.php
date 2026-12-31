<?php
declare(strict_types=1);

use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Security\SshHardening;

test('ssh hardening: root login follows the administrator logins, and only known algorithms are listed', function () {
    $all = ['kex' => ['sntrup761x25519-sha512@openssh.com', 'curve25519-sha256', 'diffie-hellman-group14-sha256'], 'ciphers' => ['chacha20-poly1305@openssh.com', 'aes128-ctr', 'aes128-cbc'], 'macs' => ['hmac-sha2-256-etm@openssh.com', 'hmac-sha1']];
    $root = SshHardening::render(true, $all);
    assert_true(str_contains($root, "PermitRootLogin prohibit-password\n"), $root);
    assert_true(str_contains($root, "AllowGroups root mh-admins mh-sftp mh-ssh\n"), $root);
    $admins = SshHardening::render(false, $all);
    assert_true(str_contains($admins, "PermitRootLogin no\n"));
    assert_true(str_contains($admins, "AllowGroups mh-admins mh-sftp mh-ssh\n"));
    foreach (["PasswordAuthentication no\n", "MaxAuthTries 4\n", "DisableForwarding yes\n", "LogLevel VERBOSE\n", "Banner /etc/issue.net\n", "PermitUserEnvironment no\n"] as $line) {
        assert_true(str_contains($admins, $line), $line);
    }
    assert_true(str_contains($admins, "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha256\n"), 'post-quantum first, unknown ones left out');
    assert_true(str_contains($admins, "Ciphers chacha20-poly1305@openssh.com,aes128-ctr\n"), 'no CBC');
    assert_true(str_contains($admins, "MACs hmac-sha2-256-etm@openssh.com\n"), 'no SHA-1');
    $admin = SshHardening::renderAdmins();
    assert_true(str_contains($admin, "Match Group mh-admins\n    DisableForwarding no\n    AllowTcpForwarding local\n"), $admin);
});

test('ssh hardening: another file overriding our settings, or limiting logins, is caught', function () {
    $ours = "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\nmaxauthtries 4\npermituserenvironment no\ndisableforwarding yes\nbanner /etc/issue.net\nallowgroups mh-admins\nallowgroups mh-sftp\n";
    assert_same([], SshHardening::overridden($ours, false));
    assert_same(['permitrootlogin is no, not without-password'], SshHardening::overridden($ours, true));
    assert_same([], SshHardening::overridden(str_replace('permitrootlogin no', 'permitrootlogin without-password', $ours), true));
    $other = str_replace('passwordauthentication no', 'passwordauthentication yes', $ours) . "allowusers someone\n";
    assert_same(['passwordauthentication is yes, not no', 'allowusers is set elsewhere (someone)'], SshHardening::overridden($other, false));
    assert_same(['AllowGroups does not include mh-admins'], SshHardening::overridden(str_replace("allowgroups mh-admins\n", '', $ours), false));
});

test('ssh hardening: confirming needs a new session; an unconfirmed change is put back', function () {
    if (posix_geteuid() !== 0) {
        return;   // writes the state file under /etc/managehost
    }
    $saved = @file_get_contents(SshHardening::STATE);
    $dropin = @file_get_contents(SshHardening::DROPIN);
    @mkdir(dirname(SshHardening::STATE), 0755, true);
    $h = new SshHardening(new System(static fn (string $l) => null));
    try {
        // Not applied: nothing to confirm.
        @unlink(SshHardening::STATE);
        assert_throws(ProvisioningException::class, fn () => $h->confirm(time()));
        assert_same('nothing to put back (never applied)', $h->revert());

        // Applied at T: a session from before T can't confirm, one from after can.
        $t = time() - 100;
        file_put_contents(SshHardening::STATE, json_encode(['status' => 'pending', 'applied_at' => $t, 'previous' => []]));
        assert_throws(ProvisioningException::class, fn () => $h->confirm($t - 5));
        assert_throws(ProvisioningException::class, fn () => $h->confirm(0), 'not under SSH at all');
        assert_true(str_starts_with($h->confirm($t + 5), 'Confirmed'));
        assert_same('confirmed', SshHardening::state()['status']);
        assert_same('nothing to put back (confirmed)', $h->revert(), 'a confirmed change is never reverted');

        // Not confirmed in time: the previous file comes back (here: there was none, so it goes).
        file_put_contents(SshHardening::DROPIN, "# test\n");
        file_put_contents(SshHardening::STATE, json_encode(['status' => 'pending', 'applied_at' => $t, 'previous' => [SshHardening::DROPIN => null]]));
        $h->revert();
        assert_true(!is_file(SshHardening::DROPIN), 'the new file was taken away');
        assert_same('reverted', SshHardening::state()['status']);
        assert_same(null, $h->reapply(), 'a reverted server is left alone by updates');
    } finally {
        $saved === false ? @unlink(SshHardening::STATE) : file_put_contents(SshHardening::STATE, $saved);
        $dropin === false ? @unlink(SshHardening::DROPIN) : file_put_contents(SshHardening::DROPIN, $dropin);
    }
});

test('ssh hardening: PermitRootLogin in other settings files is commented out, with a copy kept', function () {
    $dir = sys_get_temp_dir() . '/mh-sshd-' . bin2hex(random_bytes(4));
    mkdir($dir);
    try {
        $ours = $dir . '/05-managehost-cis.conf';
        file_put_contents($ours, "PermitRootLogin no\n");
        file_put_contents($dir . '/10-template-spec.conf', "PasswordAuthentication no\nPermitRootLogin yes\n");
        file_put_contents($dir . '/50-cloud-init.conf', "PasswordAuthentication no\n");
        $changed = \ManageHost\Security\SshHardening::quietOtherRootLogin($dir, [$ours]);
        assert_same([$dir . '/10-template-spec.conf'], $changed);
        $t = (string) file_get_contents($dir . '/10-template-spec.conf');
        assert_true(str_contains($t, "PasswordAuthentication no\n# PermitRootLogin yes"), $t);
        assert_same(0, preg_match('/^\s*PermitRootLogin/m', $t), 'no live line left');
        assert_same("PasswordAuthentication no\nPermitRootLogin yes\n", file_get_contents($dir . '/10-template-spec.conf.mh-pre-cis'), 'the original is kept');
        assert_same("PermitRootLogin no\n", file_get_contents($ours), 'ours is left alone');
        assert_same([], \ManageHost\Security\SshHardening::quietOtherRootLogin($dir, [$ours]), 'a second run changes nothing');
    } finally {
        exec('rm -rf ' . escapeshellarg($dir));
    }
});
