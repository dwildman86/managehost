<?php
declare(strict_types=1);

use ManageHost\Core\Database;
use ManageHost\Provisioning\System;
use ManageHost\Security\CodeCheck;
use ManageHost\Security\CodeDrift;
use ManageHost\Security\CodeScanner;

/** A fresh folder with these files in it. */
function cc_tree(array $files): string
{
    $dir = sys_get_temp_dir() . '/mh-cc-' . bin2hex(random_bytes(4));
    foreach ($files as $path => $body) {
        @mkdir(dirname("{$dir}/{$path}"), 0777, true);
        file_put_contents("{$dir}/{$path}", $body);
    }
    @mkdir($dir, 0777, true);
    return $dir;
}

function cc_rm(string $dir): void
{
    if (is_link($dir) || is_file($dir)) {
        unlink($dir);
        return;
    }
    foreach (array_diff(scandir($dir) ?: [], ['.', '..']) as $f) {
        cc_rm("{$dir}/{$f}");
    }
    rmdir($dir);
}

/** The rules the scanner reports for one snippet of PHP. */
function cc_rules(string $code): array
{
    return array_map(static fn ($f) => "{$f['rule']}:{$f['severity']}", (new CodeScanner())->scanCode('x.php', $code));
}

function cc_check(): CodeCheck
{
    return new CodeCheck(CodeCheck::linter(new System(static fn () => null), PHP_BINARY, null));
}

test('scanner: injection, eval and shell calls are found, graded by where the input comes from', function () {
    assert_same(['sql-concat:high'], cc_rules('<?php $db->query("SELECT * FROM t WHERE id = " . $_GET["id"]);'));
    assert_same(['sql-built:medium'], cc_rules('<?php $sql = "SELECT * FROM users WHERE name = \'$name\'";'));
    assert_same(['eval:high'], cc_rules('<?php eval($code);'));
    assert_same(['shell:high'], cc_rules('<?php system("ls " . $_POST["dir"]);'));
    assert_same(['shell:medium'], cc_rules('<?php exec("convert " . $file);'));
    assert_same(['shell:low'], cc_rules('<?php exec("convert " . escapeshellarg($file));'));
    assert_same(['backticks:medium'], cc_rules('<?php $x = `ls`;'));
    assert_same(['include-request:high'], cc_rules('<?php include $_GET["page"] . ".php";'));
    assert_same(['xss:high'], cc_rules('<?php echo $_GET["q"];'));
    assert_same(['unserialize:high'], cc_rules('<?php $c = unserialize($_COOKIE["cart"]);'));
    assert_same(['extract-request:high'], cc_rules('<?php extract($_POST);'));
    assert_same(['path-request:high'], cc_rules('<?php readfile("files/" . $_GET["f"]);'));
    assert_same(['ssrf:high'], cc_rules('<?php $c = curl_init($_GET["url"]);'));
    assert_same(['weak-hash:high'], cc_rules('<?php $hash = md5($password);'));
    assert_same(['weak-random:medium'], cc_rules('<?php $token = mt_rand();'));
    assert_same(['open-redirect:medium'], cc_rules('<?php header("Location: " . $_GET["next"]);'));
    assert_same(['mysql-ext:high'], cc_rules('<?php mysql_query("SELECT 1");'));
    assert_same(['no-pdo:low'], cc_rules('<?php $c = mysqli_connect("h", "u", "p"); mysqli_query($c, "SELECT 1");'));
    assert_same(['no-pdo:low'], cc_rules('<?php $c = new mysqli("h", "u", "p");'));
    assert_same(['phpinfo:medium'], cc_rules('<?php phpinfo();'));
    assert_same(['loose-compare:low'], cc_rules('<?php if ($token == $given) {}'));
    assert_same(['tls-verify-off:medium'], cc_rules('<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);'));
    assert_same(['upload-name:high'], cc_rules('<?php move_uploaded_file($_FILES["f"]["tmp_name"], "up/" . $_FILES["f"]["name"]);'));
});

test('scanner: safe code, strings, comments and checked lines stay quiet', function () {
    $quiet = [
        '<?php $s = $pdo->prepare("SELECT * FROM t WHERE id = ?"); $s->execute([(int) $_GET["id"]]);',
        '<?php $db->query("SELECT * FROM t WHERE id = " . (int) $id);',
        '<?php $db->query("SELECT * FROM {$table} WHERE id = ?", [$id]);',
        '<?php $db->query("SELECT * FROM t WHERE name = " . $pdo->quote($name));',
        '<?php $db->query("SELECT * FROM t WHERE name = " . $this->pdo()->quote($name));',
        '<?php $site = $db->first("SELECT * FROM sites WHERE id = ?", [$id]) ?? throw new Exception("Site {$id} not found");',
        '<?php $msg = "We were not able to collect the payment of {$amount} from your card";',
        '<?php echo htmlspecialchars($_GET["q"], ENT_QUOTES);',
        '<?php ?><option <?= ($_GET["t"] ?? "") === $et ? "selected" : "" ?>>',
        '<?php ?><a href="?<?= http_build_query(array_merge($_GET, ["page" => 2])) ?>">',
        '<?php $h = fopen($_FILES["file"]["tmp_name"], "r");',
        '<?php header("Location: /threads.php?id=" . (int) $_POST["id"]);',
        '<?php $s = "eval() is dangerous"; // eval($x)',
        '<?php system($cmd); // mh-ignore: fixed command list',
        '<?php class A { public static function require(): void {} }',
        '<?php $c = unserialize($raw, ["allowed_classes" => false]);',
        '<?php $hash = password_hash($password, PASSWORD_DEFAULT);',
        '<?php if (hash_equals($token, $given)) {}',
        '<?php $t = bin2hex(random_bytes(16));',
        '<?php $x = $obj->exec("anything");',
    ];
    foreach ($quiet as $code) {
        assert_same([], cc_rules($code), $code);
    }
});

test('scanner: libraries, tests and big files are skipped; findings are capped per file', function () {
    $dir = cc_tree([
        'app/a.php' => '<?php eval($a);',
        'vendor/lib/b.php' => '<?php eval($b);',
        'node_modules/x/c.php' => '<?php eval($c);',
        'tests/d.php' => '<?php eval($d);',
        'wp-includes/e.php' => '<?php eval($e);',
        'app/many.php' => '<?php ' . str_repeat("eval(\$x);\n", 40),
        'app/view.blade.php' => '{{ eval($x) }}',
    ]);
    try {
        $r = (new CodeScanner())->scanDir($dir);
        assert_same(2, $r['files']);
        $byFile = array_count_values(array_column($r['findings'], 'file'));
        assert_same(1, $byFile['app/a.php']);
        assert_same(CodeScanner::PER_FILE, $byFile['app/many.php']);
        assert_true(!isset($byFile['vendor/lib/b.php']) && !isset($byFile['tests/d.php']));
        assert_same('high', $r['findings'][0]['severity']);
    } finally {
        cc_rm($dir);
    }
});

test('checks: syntax errors and committed secrets stop the deploy; tests and examples do not', function () {
    $stripe = 'sk_live_' . str_repeat('a1B2', 6);
    $dir = cc_tree([
        'public/index.php' => "<?php\necho 'ok';\n",
        'src/Broken.php' => "<?php\nfunction broken( {\n",
        'src/Pay.php' => "<?php\n\$key = '{$stripe}';\n",
        'tests/PayTest.php' => "<?php\n\$key = '{$stripe}';\n",
        '.env' => "DB_PASSWORD=hunter2\n",
        '.env.example' => "DB_PASSWORD=\n",
        'config/sample.php' => "<?php \$dsn = 'mysql://user:password@localhost/db';\n",
    ]);
    try {
        $r = cc_check()->run($dir, 'block');
        assert_same('failed', $r['status']);
        assert_true($r['blocked']);
        $blocking = array_map(static fn ($f) => "{$f['check']}:{$f['file']}", array_filter($r['findings'], static fn ($f) => $f['blocking']));
        sort($blocking);
        assert_same(['secret:.env', 'secret:src/Pay.php', 'syntax:src/Broken.php'], array_values($blocking));
        $testHit = array_values(array_filter($r['findings'], static fn ($f) => $f['file'] === 'tests/PayTest.php'));
        assert_true(count($testHit) === 1 && $testHit[0]['blocking'] === false);
        // The secret itself is never stored.
        assert_true(!str_contains(json_encode($r['findings']), $stripe));
        assert_true(str_contains(CodeCheck::blockMessage($r), 'src/Broken.php:2'));

        $warn = cc_check()->run($dir, 'warn');
        assert_true(!$warn['blocked']);
        assert_same('failed', $warn['status']);
    } finally {
        cc_rm($dir);
    }
});

test('checks: Composer files', function () {
    $json = ['require' => ['php' => '^8.2', 'monolog/monolog' => '^3.0']];
    $ok = cc_tree(['composer.json' => json_encode($json), 'composer.lock' => json_encode(['content-hash' => CodeCheck::contentHash($json), 'packages' => []])]);
    $stale = cc_tree(['composer.json' => json_encode($json), 'composer.lock' => json_encode(['content-hash' => 'old', 'packages' => []])]);
    $broken = cc_tree(['composer.json' => '{"require": {', 'composer.lock' => '{}']);
    $noLock = cc_tree(['composer.json' => json_encode($json)]);
    try {
        assert_same([], cc_check()->composer($ok));
        $f = cc_check()->composer($stale);
        assert_true(count($f) === 1 && !$f[0]['blocking'] && str_contains($f[0]['message'], 'out of date'));
        $f = cc_check()->composer($broken);
        assert_true(count($f) === 1 && $f[0]['blocking']);
        $f = cc_check()->composer($noLock);
        assert_true(count($f) === 1 && !$f[0]['blocking']);
        // A clean tree passes.
        $r = cc_check()->run($ok, 'block');
        assert_same('passed', $r['status']);
        assert_same('No problems found', $r['summary']);
    } finally {
        array_map('cc_rm', [$ok, $stale, $broken, $noLock]);
    }
});

test('checks: code that writes a key header is not a committed key', function () {
    $body = str_repeat('QUJDRA', 12);
    $dir = cc_tree([
        'src/Keys.php' => "<?php\nreturn \"-----BEGIN OPENSSH PRIVATE KEY-----\\n\" . chunk_split(base64_encode(\$b));\n",
        'deploy/id_ed25519.txt' => "-----BEGIN OPENSSH PRIVATE KEY-----\n{$body}\n-----END OPENSSH PRIVATE KEY-----\n",
    ]);
    try {
        $f = cc_check()->secrets($dir);
        assert_same(['deploy/id_ed25519.txt'], array_column($f, 'file'));
    } finally {
        cc_rm($dir);
    }
});

function cc_db(): Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec("CREATE TABLE code_drift (id INTEGER PRIMARY KEY, site_id INT, server_id INT, release_id TEXT, status TEXT, added INT DEFAULT 0, changed INT DEFAULT 0, removed INT DEFAULT 0, php_changes INT DEFAULT 0, findings TEXT, checked_at TEXT, UNIQUE (site_id, server_id))");
    return new Database($pdo);
}

test('drift: the live release is compared with what was deployed', function () {
    $home = cc_tree([
        'releases/20261224120000-1/public/index.php' => '<?php echo 1;',
        'releases/20261224120000-1/public/app.css' => 'body{}',
        'releases/20261224120000-1/bootstrap/cache/routes.php' => '<?php return [];',
        'shared/storage/log.txt' => 'x',
    ]);
    symlink('releases/20261224120000-1', "{$home}/current");
    symlink('../../shared/storage', "{$home}/releases/20261224120000-1/storage");
    $db = cc_db();
    $drift = new CodeDrift($db);
    $site = ['id' => 7, 'system_user' => 'mh_x'];
    try {
        assert_same(4, CodeDrift::record($home, '20261224120000-1', "{$home}/releases/20261224120000-1") + 1); // 2 files + 1 link (cache ignored)
        assert_same('clean', $drift->check($site, 3, $home)['status']);

        // Uploads through the shared link and run-time caches aren't code changes.
        file_put_contents("{$home}/shared/storage/new.php", '<?php');
        file_put_contents("{$home}/releases/20261224120000-1/bootstrap/cache/config.php", '<?php');
        assert_same('clean', $drift->check($site, 3, $home)['status']);

        // A dropped PHP file and an edited stylesheet.
        file_put_contents("{$home}/releases/20261224120000-1/public/shell.php", '<?php system($_GET["c"]);');
        file_put_contents("{$home}/releases/20261224120000-1/public/app.css", 'body{color:red}');
        $row = $drift->check($site, 3, $home);
        assert_same(['changed', 1, 1, 0, 1], [$row['status'], $row['added'], $row['changed'], $row['removed'], $row['php_changes']]);
        $files = json_decode($row['findings'], true);
        assert_same(['file' => 'public/shell.php', 'what' => 'added', 'php' => true], $files[0]);
        assert_same(1, (int) $db->scalar('SELECT COUNT(*) FROM code_drift'));

        // Accepting makes the live files the reference.
        assert_same('clean', $drift->check($site, 3, $home, true)['status']);
        assert_same('clean', $db->first('SELECT status FROM code_drift WHERE site_id = 7')['status']);

        // Manifests of removed releases are cleared.
        CodeDrift::record($home, '20260101000000-1', "{$home}/shared");
        CodeDrift::prune($home);
        assert_true(!is_file(CodeDrift::manifestPath($home, '20260101000000-1')) && is_file(CodeDrift::manifestPath($home, '20261224120000-1')));

        // Not deployed from git: nothing to compare.
        unlink("{$home}/current");
        assert_same(null, $drift->check($site, 3, $home));
    } finally {
        cc_rm($home);
    }
});

test('drift: alerts are critical for PHP changes and warnings otherwise', function () {
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $db = new Database($pdo);
    $pdo->exec("CREATE TABLE code_drift (id INTEGER PRIMARY KEY, site_id INT, server_id INT, release_id TEXT, status TEXT, added INT, changed INT, removed INT, php_changes INT, findings TEXT, checked_at TEXT)");
    $pdo->exec('CREATE TABLE sites (id INTEGER PRIMARY KEY, domain TEXT)');
    $pdo->exec('CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT)');
    $pdo->exec("INSERT INTO sites VALUES (1, 'a.test'), (2, 'b.test')");
    $pdo->exec("INSERT INTO servers VALUES (3, 'web1')");
    $pdo->exec("INSERT INTO code_drift (site_id, server_id, release_id, status, added, changed, removed, php_changes, findings, checked_at) VALUES
        (1, 3, 'r1', 'changed', 1, 0, 0, 1, '[{\"file\":\"public/x.php\",\"what\":\"added\",\"php\":true}]', '2026-12-24 10:00:00'),
        (2, 3, 'r2', 'changed', 0, 1, 0, 0, '[{\"file\":\"robots.txt\",\"what\":\"changed\",\"php\":false}]', '2026-12-24 10:00:00')");
    $alerts = [];
    (new \ManageHost\Alerts\Alerts($db))->codeDrift(static function (string $key, string $kind, string $severity, string $subject, ?string $detail) use (&$alerts): void {
        $alerts[] = ['key' => $key, 'severity' => $severity, 'detail' => $detail];
    });
    assert_same(['code.drift:1:3' => 'critical', 'code.drift:2:3' => 'warning'], array_column($alerts, 'severity', 'key'));
    assert_true(str_contains($alerts[0]['detail'], 'public/x.php'));
});
