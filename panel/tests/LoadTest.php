<?php
declare(strict_types=1);

test('load: every class in src loads (no signature clashes or other compile-time errors)', function () {
    $root = MH_ROOT . '/src';
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
    $count = 0;
    foreach ($it as $file) {
        $path = (string) $file;
        if (!str_ends_with($path, '.php') || in_array(basename($path), ['helpers.php', 'icons.php'], true)) {
            continue;
        }
        $class = 'ManageHost\\' . str_replace('/', '\\', substr($path, strlen($root) + 1, -4));
        assert_true(class_exists($class) || interface_exists($class) || trait_exists($class) || enum_exists($class), "{$class} loads");
        $count++;
    }
    assert_true($count > 50, "found {$count} classes");
});
