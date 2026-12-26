<?php
declare(strict_types=1);

/** The WILDYE Firewall source shipped with ManageHost and built by the installer and update. */
test('edge firewall build: the source ships with the release and the update builds it without failing', function () {
    $root = dirname(__DIR__, 2);
    assert_true((bool) preg_match('/^[0-9a-f]{40}$/', trim((string) @file_get_contents("{$root}/edge-firewall/SOURCE"))), 'SOURCE names the wildye-firewall commit');
    foreach (['go.mod', 'go.sum', 'cmd/wfw/main.go', 'deploy/build.sh', 'deploy/install.sh'] as $f) {
        assert_true(is_file("{$root}/edge-firewall/{$f}"), "edge-firewall/{$f}");
    }
    $lib = (string) file_get_contents("{$root}/installer/lib.sh");
    preg_match('/^build_edge_firewall\(\) \{.*?^\}/ms', $lib, $fn);
    assert_true(isset($fn[0]), 'build_edge_firewall is in lib.sh');
    assert_true(str_contains($fn[0], '.git') && str_contains($fn[0], '.source'), 'leaves a hand-managed checkout alone, and only rebuilds when the source changes');
    foreach (['update.sh', 'install.sh'] as $script) {
        $s = (string) file_get_contents("{$root}/installer/{$script}");
        assert_true((bool) preg_match('/^\s*build_edge_firewall .*\|\| warn /m', $s), "{$script} builds it, and a failure only warns (never rolls an update back)");
    }
    foreach (explode("\n", $fn[0]) as $n => $line) {
        assert_true(!preg_match('/^\s*\[\[.*\]\]\s*&&/', $line), 'line ' . ($n + 1) . ' uses an if: ' . trim($line));
    }
});
