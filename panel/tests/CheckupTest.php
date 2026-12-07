<?php
declare(strict_types=1);

use ManageHost\Security\HostChecks;

test('checkup: sshd -T output tells whether passwords and root sign-in are allowed', function () {
    assert_same(['ssh_password' => 'no', 'ssh_root' => 'prohibit-password'], HostChecks::sshd("port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n"));
    assert_same(['ssh_password' => 'yes', 'ssh_root' => 'yes'], HostChecks::sshd("PasswordAuthentication yes\nPermitRootLogin yes"));
    // Keyboard-interactive asks for the same password through PAM.
    assert_same('yes', HostChecks::sshd("passwordauthentication no\nkbdinteractiveauthentication yes\npermitrootlogin no")['ssh_password']);
    assert_same(['ssh_password' => 'unknown', 'ssh_root' => 'unknown'], HostChecks::sshd(''));
});
