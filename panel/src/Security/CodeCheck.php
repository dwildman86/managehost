<?php
declare(strict_types=1);

namespace ManageHost\Security;

/**
 * Checks a release before it can go live (Releases::build, on the first server, before the
 * release commands run):
 *
 *  - syntax: every PHP file of the site's own code, with the site's PHP version (php -l)
 *  - Composer: composer.json and composer.lock are valid JSON; the lock matches composer.json
 *  - secrets: private keys, cloud and payment keys, tokens, and .env files committed to git
 *  - the OWASP scan (CodeScanner): report only
 *
 * Syntax errors, broken composer.json and secrets block the deploy when the site's mode is
 * "block" (the default); "warn" deploys anyway and reports them. Anything found under tests/
 * or fixtures/ is reported, never blocking (test keys are normal there).
 */
final class CodeCheck
{
    /** Values never stored or shown: the first characters and the length only. */
    private const SECRET_PATTERNS = [
        // The key itself, not code that writes the header line.
        'private-key' => ['/-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----(?:\\\\[rn]|\\s)+(?:[\\w-]+: [^\\n]*\\s+)*[A-Za-z0-9+\\/=]{40,}/', 'A private key'],
        'aws-key' => ['/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/', 'An AWS access key'],
        'github-token' => ['/\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/', 'A GitHub token'],
        'stripe-live' => ['/\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/', 'A live Stripe secret key'],
        'slack-token' => ['/\bxox[abprs]-[0-9A-Za-z-]{10,}\b/', 'A Slack token'],
        'google-key' => ['/\bAIza[0-9A-Za-z_\-]{35}\b/', 'A Google API key'],
        'sendgrid-key' => ['/\bSG\.[\w-]{22}\.[\w-]{43}\b/', 'A SendGrid key'],
        'anthropic-key' => ['/\bsk-ant-[A-Za-z0-9_\-]{20,}/', 'An Anthropic API key'],
        'openai-key' => ['/\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}/', 'An OpenAI API key'],
        'twilio-key' => ['/\bSK[0-9a-f]{32}\b/', 'A Twilio API key'],
        'mailgun-key' => ['/\bkey-[0-9a-f]{32}\b/', 'A Mailgun key'],
        'db-url' => ['/\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis):\/\/[^\s:@\/]+:(?!(?:pass(?:word)?|secret|root|user|test|changeme|example|\*+|x+|\$\{?\w+\}?|%[\w()]+|<[^>]*>|\{\w+\})@)[^\s@\/\'"]{6,}@/', 'A database address with its password'],
    ];
    private const TEXT_EXT = '/\.(php|phtml|inc|js|mjs|cjs|ts|json|ya?ml|env|ini|conf|config|xml|txt|md|sh|py|rb|pem|key|crt|sql|neon|toml|properties|twig|html?|vue|jsx|tsx)$|^[^.]+$/i';
    private const MAX_BYTES = 1048576;

    /**
     * @param (callable(list<string>, string): array{0: int, 1: string})|null $lint runs php -l
     *        on a list of files (relative to the folder) and returns [exit code, output]
     */
    public function __construct(private readonly ?\Closure $lint = null)
    {
    }

    /**
     * @return array{status: string, blocked: bool, files: int, summary: string, findings: list<array<string, mixed>>}
     */
    public function run(string $root, string $mode = 'block', bool $scan = true): array
    {
        $root = rtrim($root, '/');
        $findings = [...$this->syntax($root), ...$this->composer($root), ...$this->secrets($root)];
        $files = 0;
        if ($scan) {
            $r = (new CodeScanner())->scanDir($root);
            $files = $r['files'];
            $findings = [...$findings, ...$r['findings']];
        }
        $blocking = array_values(array_filter($findings, static fn ($f) => $f['blocking']));
        $blocked = $mode === 'block' && $blocking !== [];
        $counts = [];
        foreach ($findings as $f) {
            $counts[$f['check']] = ($counts[$f['check']] ?? 0) + 1;
        }
        $parts = [];
        foreach (['syntax' => 'syntax error(s)', 'composer' => 'Composer problem(s)', 'secret' => 'committed secret(s)', 'owasp' => 'security finding(s)'] as $k => $label) {
            if (!empty($counts[$k])) {
                $parts[] = "{$counts[$k]} {$label}";
            }
        }
        $high = count(array_filter($findings, static fn ($f) => $f['check'] === 'owasp' && $f['severity'] === 'high'));
        return [
            'status' => $blocking !== [] ? 'failed' : ($findings !== [] ? 'warnings' : 'passed'),
            'blocked' => $blocked,
            'files' => $files,
            'summary' => $parts === [] ? 'No problems found' : implode(', ', $parts) . ($high > 0 ? " ({$high} high)" : ''),
            'findings' => $findings,
        ];
    }

    /** A one-line reason for a blocked deploy, naming the first few problems. */
    public static function blockMessage(array $result): string
    {
        $first = array_slice(array_values(array_filter($result['findings'], static fn ($f) => $f['blocking'])), 0, 3);
        return 'Code checks stopped the deploy: ' . implode('; ', array_map(static fn ($f) => "{$f['file']}" . ($f['line'] ? ":{$f['line']}" : '') . " {$f['message']}", $first))
            . '. Fix and push again, or set the site\'s code checks to "warn".';
    }

    // -------------------------------------------------------------- syntax

    /** @return list<array<string, mixed>> */
    public function syntax(string $root): array
    {
        if ($this->lint === null) {
            return [];
        }
        $all = iterator_to_array(CodeScanner::phpFiles($root, true), false);
        if ($all === []) {
            return [];
        }
        $out = [];
        foreach (array_chunk($all, 400) as $chunk) {
            [, $text] = ($this->lint)($chunk, $root);
            $seen = [];
            foreach (explode("\n", $text) as $line) {
                if (!preg_match('/(?:PHP )?(Parse error|Fatal error|Deprecated):\s*(.+?) in (.+?) on line (\d+)/', $line, $m)) {
                    continue;
                }
                $file = ltrim(str_starts_with($m[3], $root) ? substr($m[3], strlen($root)) : $m[3], '/');
                if (isset($seen["{$file}:{$m[4]}"]) || $m[1] === 'Deprecated') {
                    continue;
                }
                $seen["{$file}:{$m[4]}"] = true;
                $test = self::isTest($file);
                $out[] = ['check' => 'syntax', 'rule' => 'php-lint', 'owasp' => null, 'severity' => 'high', 'file' => $file, 'line' => (int) $m[4],
                    'message' => trim($m[2]), 'code' => '', 'blocking' => !$test];
            }
        }
        return $out;
    }

    /** php -l as a command (System::run): with the site's PHP, as its user, four at a time. */
    public static function linter(\ManageHost\Provisioning\System $system, string $phpBinary, ?string $user): \Closure
    {
        return static function (array $files, string $root) use ($system, $phpBinary, $user): array {
            $list = tempnam(sys_get_temp_dir(), 'mhlint');
            file_put_contents($list, implode("\0", array_map(static fn ($f) => "{$root}/{$f}", $files)));
            @chmod($list, 0644);
            try {
                $cmd = ['timeout', '300', 'xargs', '-0', '-n', '1', '-P', '4', $phpBinary, '-n', '-d', 'display_errors=stdout', '-d', 'error_reporting=E_ALL & ~E_DEPRECATED', '-l'];
                return $system->run($user !== null ? ['runuser', '-u', $user, '--', ...$cmd] : $cmd, false, $list);
            } finally {
                @unlink($list);
            }
        };
    }

    // ------------------------------------------------------------ composer

    /** @return list<array<string, mixed>> */
    public function composer(string $root): array
    {
        $out = [];
        $add = static function (string $file, string $msg, bool $blocking) use (&$out): void {
            $out[] = ['check' => 'composer', 'rule' => 'composer', 'owasp' => null, 'severity' => $blocking ? 'high' : 'medium', 'file' => $file, 'line' => 0, 'message' => $msg, 'code' => '', 'blocking' => $blocking];
        };
        if (!is_file("{$root}/composer.json")) {
            return [];
        }
        $json = json_decode((string) file_get_contents("{$root}/composer.json"), true);
        if (!is_array($json)) {
            $add('composer.json', 'composer.json isn\'t valid JSON: ' . json_last_error_msg() . '. Composer can\'t install anything from it.', true);
            return $out;
        }
        if (!is_file("{$root}/composer.lock")) {
            if (!empty($json['require']) && count(array_filter(array_keys((array) $json['require']), static fn ($p) => !preg_match('/^(php|ext-.+|lib-.+)$/', (string) $p))) > 0) {
                $add('composer.lock', 'There is no composer.lock: each deploy may install different package versions than you tested. Commit composer.lock.', false);
            }
            return $out;
        }
        $lock = json_decode((string) file_get_contents("{$root}/composer.lock"), true);
        if (!is_array($lock)) {
            $add('composer.lock', 'composer.lock isn\'t valid JSON (a merge conflict?). Run composer update --lock and commit it.', true);
            return $out;
        }
        if (isset($lock['content-hash']) && $lock['content-hash'] !== self::contentHash($json)) {
            $add('composer.lock', 'composer.lock is out of date with composer.json: run composer update --lock (or composer update) and commit both.', false);
        }
        return $out;
    }

    /** Composer's content-hash of composer.json (Composer\Package\Locker::getContentHash). */
    public static function contentHash(array $json): string
    {
        $keys = ['name', 'version', 'require', 'require-dev', 'conflict', 'replace', 'provide', 'minimum-stability', 'prefer-stable', 'repositories', 'extra'];
        $relevant = array_intersect_key($json, array_flip($keys));
        if (isset($json['config']['platform'])) {
            $relevant['config']['platform'] = $json['config']['platform'];
        }
        ksort($relevant);
        return md5((string) json_encode($relevant));
    }

    // ------------------------------------------------------------- secrets

    /** @return list<array<string, mixed>> */
    public function secrets(string $root): array
    {
        $out = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            static fn (\SplFileInfo $f): bool => !$f->isLink() && (!$f->isDir() || !in_array(strtolower($f->getFilename()), ['vendor', 'node_modules', '.git'], true)),
        ));
        foreach ($it as $f) {
            /** @var \SplFileInfo $f */
            if (!$f->isFile() || count($out) >= 100) {
                continue;
            }
            $rel = ltrim(substr($f->getPathname(), strlen($root)), '/');
            $name = $f->getFilename();
            $test = self::isTest($rel);
            if (preg_match('/^\.env(\.[\w-]+)?$/', $name) && !preg_match('/\.(example|sample|dist|template|defaults?|testing|test|ci)$/i', $name)) {
                $out[] = self::secret($rel, 0, 'env-file', "{$name} is committed: it normally holds the app's passwords and keys. Remove it from git (and change what was in it); the panel's Environment page sets them instead.", $test);
                continue;
            }
            if (preg_match('/^(id_(rsa|dsa|ecdsa|ed25519)|.*\.(p12|pfx|keystore|jks))$/i', $name)) {
                $out[] = self::secret($rel, 0, 'key-file', "{$name} looks like a private key file. Remove it from git and replace the key.", $test);
                continue;
            }
            if ($f->getSize() > self::MAX_BYTES || !preg_match(self::TEXT_EXT, $name) || preg_match('/\.(min\.js|map|lock)$/', $name)) {
                continue;
            }
            $text = (string) @file_get_contents($f->getPathname());
            if (str_contains(substr($text, 0, 8000), "\0")) {
                continue;
            }
            foreach (self::SECRET_PATTERNS as $rule => [$re, $label]) {
                if (preg_match($re, $text, $m, PREG_OFFSET_CAPTURE)) {
                    $line = substr_count(substr($text, 0, $m[0][1]), "\n") + 1;
                    $src = explode("\n", $text)[$line - 1] ?? '';
                    if (stripos($src, 'mh-ignore') !== false || preg_match('/example|dummy|placeholder|xxxx|your[_-]?key|changeme/i', $src)) {
                        continue;
                    }
                    $shown = substr($m[0][0], 0, 6) . '…';
                    $out[] = self::secret($rel, $line, $rule, "{$label} is committed ({$shown}). Anyone with the repository has it: remove it, replace the key, and set it on the Environment page.", $test);
                }
            }
        }
        return $out;
    }

    private static function secret(string $file, int $line, string $rule, string $msg, bool $test): array
    {
        return ['check' => 'secret', 'rule' => $rule, 'owasp' => 'A02', 'severity' => 'high', 'file' => $file, 'line' => $line, 'message' => $msg, 'code' => '', 'blocking' => !$test];
    }

    public static function isTest(string $path): bool
    {
        foreach (explode('/', strtolower($path)) as $seg) {
            if (in_array($seg, CodeScanner::TEST_DIRS, true)) {
                return true;
            }
        }
        return false;
    }
}
