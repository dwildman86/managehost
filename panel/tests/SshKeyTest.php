<?php
declare(strict_types=1);

use ManageHost\Core\SshKey;

test('ssh keys: parses ed25519 and matches ssh-keygen fingerprint', function () {
    $key = SshKey::parse('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHvtb1FWqCIkFXK2ZGoOtItNetW2R8cPQlOZPl5U8Gud dev@laptop');
    assert_true($key !== null);
    assert_same('SHA256:+siKd9iGdd2dDJYOcu2yl/OFOI55VwBJdQ6aUgqaSJs', $key->fingerprint());
    assert_same('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHvtb1FWqCIkFXK2ZGoOtItNetW2R8cPQlOZPl5U8Gud dev@laptop', $key->line());
});

test('ssh keys: rejects options, mismatched types, weak RSA and junk', function () {
    $good = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHvtb1FWqCIkFXK2ZGoOtItNetW2R8cPQlOZPl5U8Gud dev@laptop';
    assert_same(null, SshKey::parse('command="/bin/sh" ' . $good));
    assert_same(null, SshKey::parse('ssh-rsa ' . explode(' ', $good)[1]), 'blob type must match');
    assert_same(null, SshKey::parse('ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDJVxIH6be9B1AR/+NWPDC3JmwKBdPQ9aPd4NJmFcMs6UxE3v9305kHy/f3LaQ7CNTchP/5yYgBtkRh/mZzFiIu4bsL6tTRS9fIIJM3rROKAc/ftgafi/Ud+tETpSu8bKEpOsupftVLvDJOKihzzuLdp37wVWI31iM3RjxmAqL1kQ== root@vm'), '1024-bit RSA');
    assert_same(null, SshKey::parse('ssh-ed25519 not-base64!!'));
    assert_same(null, SshKey::parse(''));
    $withNewline = SshKey::parse($good . "\nssh-ed25519 AAAA injected");
    assert_true($withNewline === null || !str_contains($withNewline->line(), "\n"), 'no newline injection');
});
