<?php

declare(strict_types=1);

use ManageHost\Security\MountHardening;

test('cis mounts: our fstab block, kept apart from lines already there', function () {
    $fstab = "LABEL=cloudimg-rootfs / ext4 defaults 0 1\n";
    $block = MountHardening::block(MountHardening::others($fstab));
    assert_true(str_contains($block, "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n"), $block);
    assert_true(str_contains($block, "/var/lib/managehost-mounts/tmp /tmp none bind,nodev,nosuid,noexec 0 0\n"), $block);
    assert_true(str_contains($block, "/var/lib/managehost-mounts/var-tmp /var/tmp none bind,nodev,nosuid,noexec 0 0\n"), $block);
    $with = $fstab . "\n" . $block;
    assert_same($fstab, rtrim(MountHardening::strip($with), "\n") . "\n", 'strip takes only our block');
    assert_same([], MountHardening::others($with), 'our own lines are not "others"');
    // A /tmp someone else set up (tmpfs, its own disk) is left alone.
    $theirs = $fstab . "tmpfs /tmp tmpfs defaults,size=2g 0 0\n# /var/tmp commented out\n";
    assert_same(['/tmp' => 'tmpfs /tmp tmpfs defaults,size=2g 0 0'], MountHardening::others($theirs));
    assert_true(!str_contains(MountHardening::block(MountHardening::others($theirs)), ' /tmp '), 'no second /tmp line');
});

test('cis mounts: missing options are reported per mount', function () {
    $now = MountHardening::current(static fn (string $t): string => ['/dev/shm' => 'rw,nosuid,nodev,noexec,relatime', '/tmp' => 'rw,nosuid,relatime'][$t] ?? '');
    assert_same([], $now['/dev/shm']['missing']);
    assert_same(['nodev', 'noexec'], $now['/tmp']['missing']);
    assert_same(false, $now['/var/tmp']['mounted']);
});
