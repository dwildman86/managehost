<?php
declare(strict_types=1);

/** Filters are checked with fail2ban's own matcher when it is installed. */
function f2b_matches(string $log, string $filter): array
{
    $cmd = sprintf('fail2ban-regex --print-all-matched %s %s 2>&1', escapeshellarg(__DIR__ . "/fixtures/{$log}"), escapeshellarg(dirname(MH_ROOT) . "/installer/templates/fail2ban/filter-{$filter}.conf"));
    exec($cmd, $out, $code);
    $text = implode("\n", $out);
    if ($code !== 0) {
        throw new TestFailure("fail2ban-regex failed: {$text}");
    }
    // Matched lines are listed after the "Lines: ..." summary, each prefixed with "|  ".
    $matched = [];
    $after = false;
    foreach ($out as $line) {
        if (str_starts_with($line, 'Lines:')) {
            $after = true;
            continue;
        }
        if ($after && preg_match('/^\|\s+(\S+)/', $line, $m)) {
            $matched[] = $m[1];
        }
    }
    return [$text, $matched];
}

test('fail2ban: filters catch attacks and ignore legitimate traffic', function () {
    if (trim((string) shell_exec('command -v fail2ban-regex')) === '') {
        echo "    (skipped: fail2ban not installed)\n";
        return;
    }
    [$text] = f2b_matches('nginx-access.log', 'managehost-probes');
    assert_true(str_contains($text, '4 matched, 6 missed'), $text);
    [$text] = f2b_matches('nginx-access.log', 'managehost-wp-login');
    assert_true(str_contains($text, '2 matched, 8 missed'), "only failed POSTs (200), not the 302 success:\n{$text}");
    [$text] = f2b_matches('panel-auth.log', 'managehost-panel');
    assert_true(str_contains($text, '5 matched, 0 missed'), $text);
    assert_true(!str_contains($text, 'ip=1.1.1.1 kind'), 'log injection was neutralised by the logger');
    // Scanning: any 404, except what browsers request on their own (and successful pages).
    [$text] = f2b_matches('nginx-scan.log', 'managehost-scan');
    assert_true(str_contains($text, '3 matched, 1 missed') && str_contains($text, '4 ignored'), $text);
});
