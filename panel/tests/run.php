<?php
declare(strict_types=1);

/**
 * Minimal test runner (no dependencies).
 *   php tests/run.php                    unit tests
 *   MH_TEST_INTEGRATION=1 php tests/run.php   also run root integration tests
 *     (needs root, a local MySQL/Percona with root over auth_socket, nginx and php-fpm)
 */

putenv('MH_CONFIG=/nonexistent');
require dirname(__DIR__) . '/bootstrap.php';
require __DIR__ . '/FakeCloudflare.php';

final class TestFailure extends Exception
{
}

function assert_true(bool $cond, string $message = 'expected true'): void
{
    if (!$cond) {
        throw new TestFailure($message);
    }
}

function assert_same(mixed $expected, mixed $actual, string $message = ''): void
{
    if ($expected !== $actual) {
        throw new TestFailure(($message ? "{$message}: " : '') . 'expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

function assert_throws(string $class, callable $fn, string $message = ''): Throwable
{
    try {
        $fn();
    } catch (Throwable $e) {
        if ($e instanceof $class) {
            return $e;
        }
        throw new TestFailure("expected {$class}, got " . $e::class . ': ' . $e->getMessage());
    }
    throw new TestFailure($message ?: "expected {$class} to be thrown");
}

$tests = [];
function test(string $name, callable $fn): void
{
    global $tests;
    $tests[] = [$name, $fn];
}

foreach (glob(__DIR__ . '/*Test.php') as $file) {
    require $file;
}

// MH_TEST_FILTER=regex runs only matching tests (integration setup always runs).
$filter = getenv('MH_TEST_FILTER') ?: '';
$passed = $failed = 0;
foreach ($tests as [$name, $fn]) {
    if ($filter !== '' && !preg_match('~' . str_replace('~', '\~', $filter) . '~i', $name) && $name !== 'integration: setup') {
        continue;
    }
    try {
        $fn();
        $passed++;
        echo "  \e[32m✓\e[0m {$name}\n";
    } catch (Throwable $e) {
        $failed++;
        echo "  \e[31m✗ {$name}\e[0m\n    " . $e::class . ': ' . $e->getMessage() . "\n";
        if (!$e instanceof TestFailure) {
            echo '    at ' . $e->getFile() . ':' . $e->getLine() . "\n";
        }
    }
}
echo "\n{$passed} passed, {$failed} failed\n";
exit($failed > 0 ? 1 : 0);
