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

test('nothing resets /etc/managehost: the panel\'s pool (group managehost) must keep reading config.php', function () {
    // ensureDir() sets the owner and mode of a directory that already exists; on dirname() of a file in
    // /etc/managehost that made it root:root and locked the panel out of its config (v0.89.2).
    $src = dirname(__DIR__) . '/src';
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($src, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        if ($f->getExtension() !== 'php') {
            continue;
        }
        $lines = file($f->getPathname());
        foreach ($lines as $i => $line) {
            if (preg_match('/ensureDir\(dirname\((self::stateFile\(\)|\$path)\), 0750, \'root\', \'root\'\)/', $line)
                && str_contains(implode('', array_slice($lines, max(0, $i - 3), 3)), '/etc/managehost') === false
                && !preg_match('/if \(!is_dir\(dirname\(/', $lines[$i - 1] ?? '')) {
                throw new RuntimeException(basename($f->getPathname()) . ':' . ($i + 1) . ' sets a directory that may be /etc/managehost to root:root without checking it is missing');
            }
        }
    }
    foreach (['Edge/EdgeTrust.php', 'Edge/LetsEncrypt.php'] as $file) {
        assert_true((bool) preg_match('/if \(!is_dir\(dirname\(/', (string) file_get_contents("{$src}/{$file}")), "{$file} only creates the directory when it's missing");
    }
});

