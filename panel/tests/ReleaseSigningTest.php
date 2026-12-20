<?php
declare(strict_types=1);

test('signed releases: only a tag signed by a listed key counts; the newest such tag is the one to update to', function () {
    if (trim((string) shell_exec('command -v ssh-keygen git 2>/dev/null | wc -l')) !== '2') {
        return; // tools missing: nothing to check here
    }
    $dir = sys_get_temp_dir() . '/mh-release-' . bin2hex(random_bytes(4));
    mkdir($dir);
    $sh = static function (string $cmd) use ($dir): string {
        exec('cd ' . escapeshellarg($dir) . ' && ' . $cmd . ' 2>&1', $out, $code);
        if ($code !== 0) {
            throw new TestFailure("{$cmd}: " . implode("\n", $out));
        }
        return trim(implode("\n", $out));
    };
    try {
        $sh("ssh-keygen -q -t ed25519 -N '' -f good -C release && ssh-keygen -q -t ed25519 -N '' -f other -C other");
        $git = 'git -C repo -c user.email=t@example.test -c user.name=t -c commit.gpgsign=false -c tag.gpgsign=false -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen';
        $sh("git init -q repo && echo 1 > repo/f && {$git} add f && {$git} commit -qm one && {$git} -c user.signingkey={$dir}/good.pub tag -s v1.0.0 -m v1.0.0");
        $sh("echo 2 > repo/f && {$git} commit -qam two && {$git} -c user.signingkey={$dir}/other.pub tag -s v1.1.0 -m v1.1.0");
        $sh("echo 3 > repo/f && {$git} commit -qam three && {$git} tag v1.2.0 && {$git} tag -a v1.3.0 -m unsigned");
        $sh('echo "# release keys" > signers && echo "release namespaces=\"git\" $(cat good.pub)" >> signers');
        $lib = dirname(__DIR__, 2) . '/installer/release-verify.sh';
        $run = static function (string $call, string $signers = 'signers') use ($sh, $lib, $dir): string {
            return $sh('REPO_DIR=' . escapeshellarg("{$dir}/repo") . ' MH_ETC=/nonexistent MH_RELEASE_SIGNERS=' . escapeshellarg("{$dir}/{$signers}")
                . ' bash -c ' . escapeshellarg('git_() { git -C "$REPO_DIR" "$@"; }; . ' . escapeshellarg($lib) . "; {$call}"));
        };
        assert_same('yes', $run('release_signing_required && echo yes || echo no'));
        assert_same('release', $run('release_tag_verified v1.0.0'));
        foreach (['v1.1.0' => 'another key', 'v1.2.0' => 'a lightweight tag', 'v1.3.0' => 'an unsigned tag', 'v9.9.9' => 'no such tag'] as $tag => $why) {
            assert_same('refused', $run("release_tag_verified {$tag} > /dev/null && echo ok || echo refused"), $why);
        }
        assert_same('v1.0.0', $run('release_newest_verified'), 'newer tags that are not signed by a listed key are passed over');
        $sh("{$git} checkout -q v1.1.0");
        assert_same('refused', $run('release_head_verified > /dev/null && echo ok || echo refused'));
        $sh("{$git} checkout -q v1.0.0");
        assert_same('v1.0.0', $run('release_head_verified'));
        // No file, or only comments: not required (update.sh warns instead).
        $sh('echo "# nothing yet" > empty');
        assert_same('no', $run('release_signing_required && echo yes || echo no', 'empty'));
        assert_same('no', $run('release_signing_required && echo yes || echo no', 'missing'));
    } finally {
        exec('rm -rf ' . escapeshellarg($dir));
    }
});

test('signed releases: update.sh checks the signature before running any of the new code', function () {
    $script = (string) file_get_contents(dirname(__DIR__, 2) . '/installer/update.sh');
    $verify = strpos($script, 'release_tag_verified "${TAG}"');
    $reexec = strpos($script, 'exec bash "${SCRIPT_DIR}/update.sh"');
    $head = strpos($script, 'HEAD_TAG="$(release_head_verified)"');
    $newCode = strpos($script, 'cfg php.versions');
    assert_true($verify !== false && $reexec !== false && $verify < $reexec, 'the tag is checked before the new updater runs');
    assert_true($head !== false && $newCode !== false && $head < $newCode, 'and the checkout before the new panel code runs');
    assert_true(str_contains($script, 'git_ checkout --quiet --detach "${TARGET}"'), 'the verified commit is what gets checked out, not the name again');
});
