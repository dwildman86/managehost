<?php
declare(strict_types=1);

namespace ManageHost\Security;

/**
 * A static scan of a site's own PHP for the OWASP Top 10 patterns that show in code:
 * injection (SQL built from variables, shell calls, eval, include of request data, XSS),
 * no PDO (mysqli, the removed mysql_ functions), unsafe unserialize, request data reaching
 * file and URL functions (path traversal, SSRF), weak hashing and randomness for secrets,
 * loose comparison of secrets, open redirects, and debug settings left on.
 *
 * It reads code through PHP's tokenizer, never runs it, so `eval` in a string or a comment
 * isn't reported. Request data means the superglobals ($_GET, $_POST, $_REQUEST, $_COOKIE,
 * $_FILES, $_SERVER, php://input); it doesn't follow values between variables or functions,
 * so findings are graded by how sure it can be:
 *
 *   high    request data goes straight in, or the construct is dangerous on its own (eval)
 *   medium  a variable goes in: safe only if it was checked first
 *   low     worth a look (mysqli rather than PDO, a shell call with a fixed command)
 *
 * Report only: it never stops a deploy. A line ending in a `mh-ignore` comment is skipped.
 */
final class CodeScanner
{
    public const MAX_FILE_BYTES = 2 * 1048576;
    public const MAX_FINDINGS = 500;
    public const PER_FILE = 25;
    /** Not the site's own code: libraries, frameworks' cores, builds. */
    public const SKIP_DIRS = ['vendor', 'node_modules', '.git', 'wp-admin', 'wp-includes', 'storage', 'cache', 'bower_components'];
    public const TEST_DIRS = ['tests', 'test', 'spec', 'fixtures', '__tests__'];
    public const SEVERITY = ['high' => 3, 'medium' => 2, 'low' => 1];

    private const SUPERGLOBALS = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$_SERVER', '$_ENV', '$HTTP_RAW_POST_DATA'];
    private const SHELL = ['exec', 'shell_exec', 'system', 'passthru', 'popen', 'proc_open', 'pcntl_exec'];
    private const SQL_FUNCS = ['mysqli_query', 'mysqli_multi_query', 'mysqli_real_query', 'mysql_query', 'mysql_db_query', 'mysql_unbuffered_query', 'pg_query', 'sqlite_query', 'db2_exec', 'odbc_exec'];
    private const SQL_METHODS = ['query', 'exec', 'multi_query', 'real_query', 'prepare', 'get_results', 'get_row', 'get_var', 'get_col', 'raw', 'whereRaw', 'selectRaw', 'orderByRaw', 'havingRaw', 'statement', 'unprepared'];
    private const FILE_FUNCS = ['file_get_contents', 'fopen', 'file', 'readfile', 'file_put_contents', 'unlink', 'copy', 'rename', 'opendir', 'scandir', 'simplexml_load_file', 'parse_ini_file', 'highlight_file', 'show_source', 'fsockopen', 'curl_init', 'get_headers', 'getimagesize', 'mkdir', 'rmdir'];
    private const ESCAPES = ['htmlspecialchars', 'htmlentities', 'esc_html', 'esc_attr', 'esc_url', 'esc_js', 'e', 'intval', 'floatval', 'strip_tags', 'json_encode', 'urlencode', 'rawurlencode', 'number_format', 'filter_var', 'wp_kses', 'sanitize_text_field', 'absint', 'escape', 'h', 'http_build_query', 'count', 'isset', 'empty', 'in_array', 'is_numeric', 'ctype_digit', 'basename'];
    private const SECRET_NAME = '/pass(word|wd)?|pwd|secret|token|nonce|salt|otp|api_?key|reset|signature|hmac|csrf/i';

    /** @var list<array<string, mixed>> */
    private array $findings = [];
    private int $files = 0;
    private string $file = '';
    /** @var list<string> */
    private array $lines = [];
    private int $fileCount = 0;
    private bool $mysqliNoted = false;

    /**
     * Scan a folder (a release, as exported from git).
     * @return array{files: int, findings: list<array<string, mixed>>, truncated: bool}
     */
    public function scanDir(string $root): array
    {
        $this->findings = [];
        $this->files = 0;
        $root = rtrim($root, '/');
        $truncated = false;
        foreach (self::phpFiles($root) as $rel) {
            if (count($this->findings) >= self::MAX_FINDINGS) {
                $truncated = true;
                break;
            }
            $this->files++;
            $code = @file_get_contents("{$root}/{$rel}");
            if (is_string($code)) {
                $this->scanCode($rel, $code);
            }
        }
        usort($this->findings, static fn ($a, $b) => [self::SEVERITY[$b['severity']], $a['file'], $a['line']] <=> [self::SEVERITY[$a['severity']], $b['file'], $b['line']]);
        return ['files' => $this->files, 'findings' => array_slice($this->findings, 0, self::MAX_FINDINGS), 'truncated' => $truncated];
    }

    /**
     * The PHP files to look at, relative to $root: no libraries, no tests, nothing huge, no links.
     * @return \Generator<string>
     */
    public static function phpFiles(string $root, bool $withTests = false): \Generator
    {
        $skip = $withTests ? self::SKIP_DIRS : [...self::SKIP_DIRS, ...self::TEST_DIRS];
        $it = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
                static fn (\SplFileInfo $f): bool => !$f->isLink() && (!$f->isDir() || !in_array(strtolower($f->getFilename()), $skip, true)),
            ),
        );
        foreach ($it as $f) {
            /** @var \SplFileInfo $f */
            if ($f->isFile() && preg_match('/\.(php|phtml|php[3-8]|inc)$/i', $f->getFilename()) && !str_ends_with($f->getFilename(), '.blade.php') && $f->getSize() <= self::MAX_FILE_BYTES) {
                yield ltrim(substr($f->getPathname(), strlen($root)), '/');
            }
        }
    }

    /** @return list<array<string, mixed>> findings for one file's code */
    public function scanCode(string $file, string $code): array
    {
        $this->file = $file;
        $this->lines = explode("\n", $code);
        $this->fileCount = 0;
        $this->mysqliNoted = false;
        $before = count($this->findings);
        try {
            $tokens = token_get_all($code);
        } catch (\Throwable) {
            return [];
        }
        // Significant tokens only: [id|char, text, line].
        $t = [];
        $line = 1;
        foreach ($tokens as $tok) {
            if (is_array($tok)) {
                $line = $tok[2];
                if (in_array($tok[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                    continue;
                }
                $t[] = [$tok[0], $tok[1], $line];
            } else {
                $t[] = [$tok, $tok, $line];
            }
        }
        $n = count($t);
        for ($i = 0; $i < $n; $i++) {
            [$id, $text, $ln] = $t[$i];
            if ($id === T_EVAL) {
                $this->add('eval', 'A03', 'high', $ln, 'eval() runs a string as PHP: any way for request data to reach it is remote code execution. Replace it.');
                continue;
            }
            if (in_array($id, [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
                if (in_array($t[$i - 1][0] ?? null, [T_FUNCTION, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) {
                    continue; // a method called require()
                }
                $expr = $this->until($t, $i + 1, [';', T_CLOSE_TAG]);
                if ($this->hasRequest($expr)) {
                    $this->add('include-request', 'A03', 'high', $ln, 'A file is included from request data: local or remote file inclusion. Map the input to a fixed list of files.');
                }
                continue;
            }
            if ($id === '`') {
                $this->add('backticks', 'A03', $this->hasRequest($this->until($t, $i + 1, ['`'])) ? 'high' : 'medium', $ln, 'Backticks run a shell command. Use a library function, or proc_open with an argument list.');
                for ($i++; $i < $n && $t[$i][0] !== '`'; $i++);
                continue;
            }
            if (in_array($id, [T_ECHO, T_PRINT, T_OPEN_TAG_WITH_ECHO], true)) {
                $expr = $this->outputPart($this->until($t, $i + 1, [';', T_CLOSE_TAG]));
                if ($this->hasRequest($expr) && !$this->calls($expr, self::ESCAPES) && !$this->hasCast($expr)) {
                    $this->add('xss', 'A03', 'high', $ln, 'Request data is printed without escaping: cross-site scripting. Wrap it in htmlspecialchars().');
                }
                continue;
            }
            if ($id === T_IS_EQUAL || $id === T_IS_NOT_EQUAL) {
                $l = $t[$i - 1] ?? null;
                $r = $t[$i + 1] ?? null;
                foreach ([$l, $r] as $side) {
                    if ($side !== null && $side[0] === T_VARIABLE && preg_match('/token|hash|signature|hmac|secret|csrf/i', $side[1]) && !preg_match('/count|len|type|name/i', $side[1])) {
                        $this->add('loose-compare', 'A07', 'low', $ln, "{$side[1]} is compared with ==: use hash_equals() for secrets (a constant-time, exact comparison).");
                        break;
                    }
                }
                continue;
            }
            if ($id === T_VARIABLE && in_array($t[$i + 1][0] ?? null, ['=', T_CONCAT_EQUAL], true) && in_array($t[$i + 2][0] ?? null, [T_CONSTANT_ENCAPSED_STRING, '"', T_START_HEREDOC], true)) {
                // $sql = "SELECT … $var" / 'SELECT …' . $var
                $sev = $this->sqlTaint($this->until($t, $i + 2, [';']));
                if ($sev !== null) {
                    $this->add('sql-built', 'A03', $sev, $ln, "SQL is built by joining values into {$text}: SQL injection unless each one is a fixed name or a cast number. Use PDO prepared statements with placeholders.");
                }
                continue;
            }
            if (!in_array($id, [T_STRING, T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED], true) || ($t[$i + 1][0] ?? null) !== '(') {
                continue;
            }
            $prev = $t[$i - 1][0] ?? null;
            if (in_array($prev, [T_FUNCTION, T_CONST, T_NEW], true)) {
                if ($prev === T_NEW && strtolower($text) === 'mysqli') {
                    $this->noPdo($ln);
                }
                continue;
            }
            $name = strtolower(ltrim(substr($text, (int) strrpos('\\' . $text, '\\')), '\\'));
            $method = in_array($prev, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON], true);
            $args = $this->args($t, $i + 1);
            if ($method) {
                if (in_array($text, self::SQL_METHODS, true) && ($sev = $this->sqlTaint($this->firstArg($args))) !== null) {
                    $this->add('sql-concat', 'A03', $sev, $ln, "SQL with values joined in is passed to ->{$text}(): SQL injection unless each one is a fixed name or a cast number. Use placeholders (prepare() with ? or :name) and bind the values.");
                }
                continue;
            }
            $this->call($name, $args, $ln);
        }
        return array_slice($this->findings, $before);
    }

    /** @param list<array{0: int|string, 1: string, 2: int}> $args */
    private function call(string $name, array $args, int $ln): void
    {
        $req = $this->hasRequest($args);
        $var = $this->hasVariable($args);
        if (in_array($name, self::SHELL, true)) {
            $escaped = $this->calls($args, ['escapeshellarg', 'escapeshellcmd']);
            $sev = $req && !$escaped ? 'high' : ($var && !$escaped ? 'medium' : 'low');
            if (in_array($name, ['proc_open', 'pcntl_exec'], true) && !$req) {
                $sev = 'low'; // usually an argument list, which never meets a shell
            }
            $this->add('shell', 'A03', $sev, $ln, "{$name}() runs a shell command" . ($var ? ($escaped ? ' (its input is escaped)' : ' built from variables: command injection unless each one is escaped with escapeshellarg()') : '') . '. Prefer a PHP function, or proc_open() with an argument list.');
            return;
        }
        if (in_array($name, self::SQL_FUNCS, true)) {
            if (str_starts_with($name, 'mysql_')) {
                $this->add('mysql-ext', 'A06', 'high', $ln, "{$name}() is from the mysql extension, removed in PHP 7 and without prepared statements. Move to PDO.");
            } elseif (str_starts_with($name, 'mysqli_')) {
                $this->noPdo($ln);
            }
            $sqlArg = $name === 'pg_query' || str_starts_with($name, 'mysqli_') ? $this->nthArg($args, 1) ?: $this->firstArg($args) : $this->firstArg($args);
            if (($sev = $this->sqlTaint($sqlArg)) !== null) {
                $this->add('sql-concat', 'A03', $sev, $ln, "SQL with values joined in is passed to {$name}(): SQL injection unless each one is a fixed name or a cast number. Use PDO prepared statements.");
            }
            return;
        }
        if (str_starts_with($name, 'mysqli_')) {
            $this->noPdo($ln);
            return;
        }
        if (str_starts_with($name, 'mysql_')) {
            $this->add('mysql-ext', 'A06', 'high', $ln, "{$name}() is from the mysql extension, removed in PHP 7. Move to PDO.");
            return;
        }
        switch ($name) {
            case 'assert':
                if ($args !== [] && in_array($args[0][0], [T_CONSTANT_ENCAPSED_STRING, '"'], true)) {
                    $this->add('assert-string', 'A03', 'high', $ln, 'assert() with a string evaluates it as code on old PHP versions. Pass an expression.');
                }
                return;
            case 'create_function':
                $this->add('create-function', 'A03', 'high', $ln, 'create_function() is eval() underneath (removed in PHP 8). Use a closure.');
                return;
            case 'preg_replace':
                if ($args !== [] && $args[0][0] === T_CONSTANT_ENCAPSED_STRING && preg_match('/([\/#~!|@%]).*\1[a-zA-Z]*e[a-zA-Z]*[\'"]$/s', $args[0][1])) {
                    $this->add('preg-e', 'A03', 'high', $ln, 'preg_replace() with the /e modifier runs the replacement as PHP. Use preg_replace_callback().');
                }
                return;
            case 'unserialize':
                if (!$this->mentions($args, 'allowed_classes')) {
                    $this->add('unserialize', 'A08', $req ? 'high' : 'medium', $ln, 'unserialize() on ' . ($req ? 'request data' : 'data that may come from outside') . ' can build any object (PHP object injection). Use json_decode(), or pass [\'allowed_classes\' => false].');
                }
                return;
            case 'extract':
                if ($req) {
                    $this->add('extract-request', 'A03', 'high', $ln, 'extract() on request data lets a visitor set any variable in this scope. Read the fields you need by name.');
                }
                return;
            case 'parse_str':
                if (count(array_filter($args, static fn ($a) => $a[0] === ',')) === 0) {
                    $this->add('parse-str', 'A03', 'medium', $ln, 'parse_str() without a result array sets variables in this scope. Pass a second argument.');
                }
                return;
            case 'md5':
            case 'sha1':
                if ($this->namedLike($args, '/pass(word|wd)?|pwd/i')) {
                    $stored = $this->assignedTo($ln, '/pass|pwd|hash|digest/i') || preg_match('/[!=]==?|insert|update/i', (string) ($this->lines[$ln - 1] ?? ''));
                    $this->add('weak-hash', 'A02', $stored ? 'high' : 'low', $ln, "{$name}() is used on a password: fast hashes are cracked in seconds. Use password_hash() and password_verify().");
                }
                return;
            case 'rand':
            case 'mt_rand':
            case 'uniqid':
            case 'lcg_value':
            case 'str_shuffle':
                if ($this->assignedTo($ln, self::SECRET_NAME)) {
                    $this->add('weak-random', 'A02', 'medium', $ln, "{$name}() is predictable and is used for a secret value. Use random_bytes() or random_int().");
                }
                return;
            case 'mcrypt_encrypt':
            case 'mcrypt_decrypt':
                $this->add('mcrypt', 'A02', 'medium', $ln, 'mcrypt was removed in PHP 7.2 and is unmaintained. Use sodium_crypto_secretbox() or openssl with AES-GCM.');
                return;
            case 'openssl_encrypt':
            case 'openssl_decrypt':
                if ($this->mentions($args, 'ecb')) {
                    $this->add('ecb', 'A02', 'medium', $ln, 'ECB mode leaks patterns in the data. Use AES-256-GCM.');
                }
                return;
            case 'phpinfo':
                $this->add('phpinfo', 'A05', 'medium', $ln, 'phpinfo() shows the server\'s configuration and environment (sometimes secrets) to whoever opens the page. Remove it.');
                return;
            case 'ini_set':
                if ($this->mentions($args, 'display_errors') && !preg_match('/[\'"](0|off|false|stderr)[\'"]|\bfalse\b|,\s*0\s*$/i', $this->text($args))) {
                    $this->add('display-errors', 'A05', 'low', $ln, 'display_errors is switched on: errors show visitors file paths and queries. Log them instead.');
                }
                return;
            case 'header':
                $text = strtolower($this->text($args));
                if (str_contains($text, 'location') && $req && $this->redirectFromRequest($args)) {
                    $this->add('open-redirect', 'A01', 'medium', $ln, 'A redirect goes to an address from the request: an open redirect used in phishing. Allow only your own paths or a fixed list.');
                } elseif (str_contains($text, 'access-control-allow-origin') && str_contains($text, '*')) {
                    $this->add('cors-any', 'A05', 'low', $ln, 'Access-Control-Allow-Origin: * lets any website read these responses. Name the origins that need it.');
                }
                return;
            case 'move_uploaded_file':
                if ($this->mentions($args, "'name'") || $this->mentions($args, '"name"')) {
                    $this->add('upload-name', 'A01', 'high', $ln, 'An upload is saved under the name the visitor sent (it may be ../ or .php). Generate the file name, and check the type.');
                }
                return;
            case 'session_id':
                if ($req) {
                    $this->add('session-fixation', 'A07', 'medium', $ln, 'The session ID is taken from the request: session fixation. Let PHP create it, and call session_regenerate_id(true) at sign-in.');
                }
                return;
            case 'libxml_disable_entity_loader':
                if ($this->mentions($args, 'false')) {
                    $this->add('xxe', 'A05', 'medium', $ln, 'External XML entities are switched on: XXE can read local files. Leave them off.');
                }
                return;
            case 'curl_setopt':
                if ($this->mentions($args, 'CURLOPT_SSL_VERIFYPEER') && preg_match('/,\s*(false|0)\s*$/i', $this->text($args))) {
                    $this->add('tls-verify-off', 'A02', 'medium', $ln, 'TLS certificate checks are switched off: anyone on the network path can read and change this traffic.');
                } elseif ($this->mentions($args, 'CURLOPT_URL') && $req) {
                    $this->add('ssrf', 'A10', 'high', $ln, 'A request is sent to an address from the request: server-side request forgery (internal services, cloud metadata). Allow only fixed hosts.');
                }
                return;
        }
        if (in_array($name, self::FILE_FUNCS, true) && $req && !$this->mentions($args, 'php://input')) {
            $ssrf = in_array($name, ['curl_init', 'fsockopen', 'get_headers'], true);
            $this->add($ssrf ? 'ssrf' : 'path-request', $ssrf ? 'A10' : 'A01', 'high', $ln, $ssrf
                ? "{$name}() opens an address from the request: server-side request forgery. Allow only fixed hosts."
                : "{$name}() uses a path or address from the request: path traversal (../) or SSRF. Map the input to known files, or use basename() and a fixed folder.");
        }
    }

    /** Whether a Location header's address begins with request data (or a host from it). */
    private function redirectFromRequest(array $args): bool
    {
        foreach ($args as $k => [$id, $text]) {
            if ($id === T_CONSTANT_ENCAPSED_STRING && stripos($text, 'location') !== false) {
                $rest = trim((string) preg_replace('/^.*location\s*:/is', '', trim($text, '\'"')));
                if ($rest !== '' && !preg_match('#^(https?:)?//$#i', $rest)) {
                    return false; // a fixed path or host comes first
                }
                $operand = [];
                for ($j = $k + 2, $n = count($args); $j < $n && $args[$j][0] !== '.'; $j++) {
                    $operand[] = $args[$j];
                }
                return ($args[$k + 1][0] ?? null) === '.' && $this->hasRequest($operand) && !$this->hasCast($operand);
            }
            if ($id === '"' ) {
                return true; // "Location: {$_GET['next']}"
            }
        }
        return true;
    }

    private function noPdo(int $ln): void
    {
        if ($this->mysqliNoted) {
            return;
        }
        $this->mysqliNoted = true;
        $this->add('no-pdo', 'A03', 'low', $ln, 'This file uses mysqli rather than PDO. Fine with prepared statements throughout; PDO with placeholders is the platform\'s recommendation.');
    }

    private function add(string $rule, string $owasp, string $severity, int $line, string $message): void
    {
        $src = (string) ($this->lines[$line - 1] ?? '');
        if (stripos($src, 'mh-ignore') !== false || $this->fileCount >= self::PER_FILE) {
            return;
        }
        $this->fileCount++;
        $this->findings[] = [
            'check' => 'owasp', 'rule' => $rule, 'owasp' => $owasp, 'severity' => $severity,
            'file' => $this->file, 'line' => $line, 'message' => $message,
            'code' => mb_substr(trim($src), 0, 200), 'blocking' => false,
        ];
    }

    // ---------------------------------------------------------------- tokens

    /** Tokens from $from up to (not including) the first stop token at depth 0. */
    private function until(array $t, int $from, array $stops): array
    {
        $out = [];
        $depth = 0;
        for ($i = $from, $n = count($t); $i < $n; $i++) {
            $id = $t[$i][0];
            if ($depth === 0 && in_array($id, $stops, true)) {
                break;
            }
            $depth += in_array($id, ['(', '[', '{', T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true) ? 1 : (in_array($id, [')', ']', '}'], true) ? -1 : 0);
            if ($depth < 0) {
                break;
            }
            $out[] = $t[$i];
        }
        return $out;
    }

    /** The tokens between a call's parentheses ($open is the "(" index). */
    private function args(array $t, int $open): array
    {
        return $this->until($t, $open + 1, [')']);
    }

    private function hasRequest(array $tokens): bool
    {
        foreach ($tokens as $k => [$id, $text]) {
            if ($id === T_VARIABLE && $text === '$_FILES') {
                $keys = strtolower(implode(' ', array_column(array_slice($tokens, $k + 1, 6), 1)));
                if (preg_match('/[\'"](tmp_name|size|error)[\'"]/', $keys)) {
                    continue; // made by PHP, not the visitor
                }
            }
            if ($id === T_VARIABLE && in_array($text, self::SUPERGLOBALS, true)) {
                if ($text === '$_SERVER' || $text === '$_ENV') {
                    // Only the parts a visitor controls.
                    $key = strtoupper((string) ($tokens[$k + 2][1] ?? ''));
                    if (!preg_match('/HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|ARGV/', $key)) {
                        continue;
                    }
                }
                return true;
            }
            if ($id === T_CONSTANT_ENCAPSED_STRING && stripos($text, 'php://input') !== false) {
                return true;
            }
        }
        return false;
    }

    /** What an echo prints: for `cond ? a : b`, only a and b. */
    private function outputPart(array $tokens): array
    {
        $depth = 0;
        foreach ($tokens as $k => [$id]) {
            $depth += in_array($id, ['(', '['], true) ? 1 : (in_array($id, [')', ']'], true) ? -1 : 0);
            if ($depth === 0 && $id === '?') {
                return array_slice($tokens, $k + 1);
            }
        }
        return $tokens;
    }

    private function hasVariable(array $tokens): bool
    {
        foreach ($tokens as [$id, $text]) {
            if ($id === T_VARIABLE && $text !== '$this') {
                return true;
            }
        }
        return false;
    }

    private function hasCast(array $tokens): bool
    {
        return isset($tokens[0]) && in_array($tokens[0][0], [T_INT_CAST, T_DOUBLE_CAST, T_BOOL_CAST], true);
    }

    /** Whether any of these functions is called in the tokens. */
    private function calls(array $tokens, array $names): bool
    {
        foreach ($tokens as $k => [$id, $text]) {
            if (in_array($id, [T_STRING, T_NAME_FULLY_QUALIFIED], true) && ($tokens[$k + 1][0] ?? null) === '(' && in_array(strtolower(ltrim($text, '\\')), $names, true)) {
                return true;
            }
        }
        return false;
    }

    private function mentions(array $tokens, string $needle): bool
    {
        return stripos($this->text($tokens), $needle) !== false;
    }

    private function text(array $tokens): string
    {
        return implode(' ', array_column($tokens, 1));
    }

    /** A string that is SQL: it starts with a statement (the first piece of text in the expression). */
    private function isSqlString(array $tokens): bool
    {
        foreach ($tokens as [$id, $text]) {
            if (in_array($id, [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true)) {
                return (bool) preg_match('/^[\'"]?\s*(\(?\s*select\s.+?\sfrom\s|insert\s+(ignore\s+)?into\s|update\s+\S+\s+set\s|delete\s+from\s|replace\s+into\s|(select|update|delete)\s*$)/is', $text);
            }
            if ($id === T_VARIABLE || $id === T_STRING) {
                return false; // the text doesn't start the string
            }
        }
        return false;
    }

    /** Names that are usually SQL structure (built from fixed lists), not values. */
    private const STRUCTURAL = '/^\$?(this|[mntqp]|px|db|sql|query|where|wheres|conds?|conditions|clauses?|sets?|cols?|columns?|fields?|select|order(by)?|sort|dir|direction|limit|offset|placeholders?|ph|marks|qs|in|joins?|tables?|tbl|schema|prefix|alias|filters?|scope|group(by)?|having|parts|list|[a-z_]*(table|column|cols|sql|where|placeholders|clause|order|limit|marks|prefix|schema))$/i';
    /** Calls that make a value safe in SQL (or are structure). */
    private const SQL_SAFE = ['intval', 'floatval', 'absint', 'count', 'max', 'min', 'abs', 'round', 'implode', 'join', 'str_repeat', 'array_fill', 'quote', 'quoteidentifier', 'quote_identifier', 'escape', 'real_escape_string', 'mysqli_real_escape_string', 'pg_escape_string', 'pg_escape_literal', 'esc_sql', 'prepare', 'placeholders', 'in', 'ident', 'identifier', 'qi', 'q', 'table', 'column', 'gmdate', 'date', 'time'];

    /** The tokens of a call's first argument. */
    private function firstArg(array $args): array
    {
        return $this->nthArg($args, 0);
    }

    private function nthArg(array $args, int $n): array
    {
        $out = [[]];
        $depth = 0;
        foreach ($args as $tok) {
            $id = $tok[0];
            if ($depth === 0 && $id === ',') {
                $out[] = [];
                continue;
            }
            $depth += in_array($id, ['(', '[', '{', T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true) ? 1 : (in_array($id, [')', ']', '}'], true) ? -1 : 0);
            $out[count($out) - 1][] = $tok;
        }
        return $out[$n] ?? [];
    }

    /**
     * Is this string expression SQL with values joined in? null when it's not SQL or every
     * joined piece looks safe (a cast, an escape, a structural name); otherwise the severity.
     */
    private function sqlTaint(array $tokens): ?string
    {
        if (!$this->isSqlString($tokens)) {
            return null;
        }
        $literals = '';
        foreach ($tokens as [$id, $text]) {
            if ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE) {
                $literals .= ' ' . $text;
            }
        }
        $prepared = (bool) preg_match('/(=|\(|,|\bin|\blike|\bthen|\bvalues)\s*(\?|:[a-z_]\w*)/i', $literals);
        $worst = 0;
        $n = count($tokens);
        $depth = 0;
        $inString = false;
        for ($k = 0; $k < $n; $k++) {
            $id = $tokens[$k][0];
            if ($id === '"' || $id === T_START_HEREDOC || $id === T_END_HEREDOC) {
                $inString = $id === T_START_HEREDOC || ($id === '"' && !$inString);
                continue;
            }
            if (!$inString) {
                if (in_array($id, ['(', '['], true)) {
                    $depth++;
                } elseif (in_array($id, [')', ']'], true)) {
                    $depth--;
                }
                if ($depth > 0) {
                    continue;
                }
            }
            if (in_array($id, [T_INT_CAST, T_DOUBLE_CAST, T_BOOL_CAST], true)) {
                $k = $this->skipOperand($tokens, $k + 1);
                continue;
            }
            if (!$inString && in_array($id, [T_STRING, T_NAME_FULLY_QUALIFIED], true) && ($tokens[$k + 1][0] ?? null) === '(') {
                if (!in_array(strtolower(ltrim($tokens[$k][1], '\\')), self::SQL_SAFE, true) && !$this->constantLike($tokens[$k][1])) {
                    $worst = max($worst, $this->hasRequest($this->args($tokens, $k + 1)) ? 3 : 2);
                }
                $k = $this->skipOperand($tokens, $k + 1);
                continue;
            }
            if ($id === T_VARIABLE) {
                $name = $tokens[$k][1];
                $next = $tokens[$k + 1][0] ?? null;
                if (in_array($name, self::SUPERGLOBALS, true)) {
                    $worst = 3;
                    continue;
                }
                if (in_array($next, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) {
                    $m = $k + 2;
                    while (true) { // $this->admin->quote(), $this->pdo()->quote(): the last member decides
                        $after = $m + 1;
                        if (($tokens[$after][0] ?? null) === '(') {
                            for ($depth = 0; $after < $n; $after++) {
                                $depth += $tokens[$after][0] === '(' ? 1 : ($tokens[$after][0] === ')' ? -1 : 0);
                                if ($depth === 0) {
                                    break;
                                }
                            }
                            $after++;
                        }
                        if (!in_array($tokens[$after][0] ?? null, [T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) {
                            break;
                        }
                        $m = $after + 1;
                    }
                    $member = (string) ($tokens[$m][1] ?? '');
                    $call = ($tokens[$m + 1][0] ?? null) === '(';
                    if (($call && in_array(strtolower($member), self::SQL_SAFE, true)) || (!$call && preg_match(self::STRUCTURAL, $member)) || ($name === '$this' && !$call && preg_match('/table|prefix|schema|db/i', $member))) {
                        $k = $this->skipOperand($tokens, $k);
                        continue;
                    }
                    $worst = max($worst, 2);
                    $k = $this->skipOperand($tokens, $k);
                    continue;
                }
                if (preg_match(self::STRUCTURAL, $name) && $next !== '[') {
                    continue;
                }
                $worst = max($worst, 2);
            }
        }
        if ($worst === 3) {
            return 'high';
        }
        return $worst === 2 && !$prepared ? 'medium' : null;
    }

    /** Index of the last token of the operand starting at $k (a variable with ->/[]/() chains, or a call). */
    private function skipOperand(array $t, int $k): int
    {
        $n = count($t);
        while ($k < $n) {
            $id = $t[$k][0];
            if ($id === '(' || $id === '[') {
                $depth = 0;
                for (; $k < $n; $k++) {
                    $depth += in_array($t[$k][0], ['(', '['], true) ? 1 : (in_array($t[$k][0], [')', ']'], true) ? -1 : 0);
                    if ($depth === 0) {
                        break;
                    }
                }
            }
            $next = $t[$k + 1][0] ?? null;
            if (in_array($next, ['(', '[', T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_STRING, T_VARIABLE], true)
                && !($next === T_STRING && in_array($id, [T_STRING, T_VARIABLE, ')', ']'], true))
                && !($next === T_VARIABLE && $id !== T_DOUBLE_COLON)) {
                $k++;
                continue;
            }
            return $k;
        }
        return $k;
    }

    private function constantLike(string $name): bool
    {
        return (bool) preg_match('/^[A-Z][A-Z0-9_]+$/', ltrim($name, '\\'));
    }

    private function namedLike(array $tokens, string $pattern): bool
    {
        foreach ($tokens as [$id, $text]) {
            if (($id === T_VARIABLE || $id === T_CONSTANT_ENCAPSED_STRING || $id === T_STRING) && preg_match($pattern, $text)) {
                return true;
            }
        }
        return false;
    }

    /** Whether the source line assigns to (or returns into) something named like a secret. */
    private function assignedTo(int $line, string $pattern): bool
    {
        $src = (string) ($this->lines[$line - 1] ?? '');
        return (bool) preg_match('/(\$[\w>\-\[\]\'"]*?(' . trim($pattern, '/i') . ')[\w\'"\]]*\s*=|[\'"]\w*(' . trim($pattern, '/i') . ')\w*[\'"]\s*=>)/i', $src);
    }
}
