<?php
declare(strict_types=1);

// The updater refuses code that doesn't lint; so do the tests, for files no other test loads.
test('lint: every PHP file in the panel and installer parses', function () {
    $root = dirname(__DIR__, 2);
    $files = [];
    foreach (['panel/src', 'panel/views', 'panel/bin', 'panel/config', 'panel/public', 'panel/migrations', 'installer'] as $dir) {
        if (!is_dir("{$root}/{$dir}")) {
            continue;
        }
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("{$root}/{$dir}", FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if ($f->isFile() && ($f->getExtension() === 'php' || str_starts_with((string) file_get_contents($f->getPathname(), false, null, 0, 64), '#!/usr/bin/env php'))) {
                $files[] = $f->getPathname();
            }
        }
    }
    assert_true(count($files) > 50, 'found ' . count($files) . ' files');
    $bad = [];
    foreach (array_chunk($files, 50) as $chunk) {
        foreach ($chunk as $file) {
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($file) . ' 2>&1', $out, $code);
            if ($code !== 0) {
                $bad[] = implode(' ', $out);
            }
            $out = [];
        }
    }
    assert_same([], $bad);
});
