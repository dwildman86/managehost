<?php
declare(strict_types=1);

use ManageHost\Provisioning\Templates;
use ManageHost\Security\PhpLock;

test('php lock: lists the PHP a site ships, never uploads, dot-folders, links or odd names', function () {
    $root = sys_get_temp_dir() . '/mh-phplock-' . bin2hex(random_bytes(3));
    $shared = "{$root}-shared";
    foreach (['public/admin', 'public/api/v1', 'public/assets/uploads/site', 'public/Upload', 'public/.well-known', "../" . basename($shared) . '/files'] as $d) {
        mkdir("{$root}/{$d}", 0755, true);
    }
    foreach (['index.php', 'login.php', 'admin/members.php', 'api/v1/orders.php', 'assets/uploads/site/shell.php', 'Upload/x.php',
        '.well-known/a.php', 'readme.txt', 'style.css', 'admin/notes.PHP', 'admin/we ird.php'] as $f) {
        file_put_contents("{$root}/public/{$f}", '<?php');
    }
    file_put_contents("{$shared}/files/linked.php", '<?php');
    symlink("{$shared}/files", "{$root}/public/storage");
    try {
        $list = PhpLock::scan("{$root}/public");
        assert_same(['/admin/members.php', '/api/v1/orders.php', '/index.php', '/login.php'], $list);
        // current → releases/<id>: the link itself is followed, links inside it are not.
        symlink("{$root}/public", "{$root}/current");
        assert_same($list, PhpLock::scan("{$root}/current"));
        file_put_contents("{$root}/list", PhpLock::encode([...$list, '/../etc/passwd.php', '/a b.php']));
        assert_same($list, PhpLock::read("{$root}/list"), 'only safe paths survive');
        assert_same(null, PhpLock::read("{$root}/missing"));
        assert_same('/home/sites/x/releases/abc.php-files', PhpLock::listFile('/home/sites/x', 'abc'));
        assert_same('/home/sites/x/php-files', PhpLock::listFile('/home/sites/x', null));
    } finally {
        exec('rm -rf ' . escapeshellarg($root) . ' ' . escapeshellarg($shared) . ' ' . escapeshellarg("{$root}-x"));
    }
});

test('php lock: the vhost maps the allowed files and refuses the rest; uploads never run PHP', function () {
    $vars = ['domain' => 'shop.test', 'serverNames' => ['shop.test'], 'root' => '/home/sites/s/current/public', 'socket' => '/run/php/s.sock',
        'certificate' => '/c.pem', 'privateKey' => '/k.pem', 'logDir' => '/home/sites/s/logs', 'originPulls' => false, 'originPullCa' => '/ca.pem', 'suspended' => false];
    $open = Templates::render('nginx-site.conf', $vars);
    assert_true(!str_contains($open, 'map $uri'), 'no lock: no map');
    assert_true(str_contains($open, 'location ~* /uploads?/.*\.(?:php\d?|phtml|phar)$ { return 404; }'), 'uploads never run PHP');
    assert_true(strpos($open, '/uploads?/') < strpos($open, 'location ~ \.php$'), 'the uploads rule comes first (regex locations match in order)');

    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => Templates::render('nginx-site.conf', $vars + ['phpAllow' => ['/index.php', "/x.php 1;\n}\nserver {"], 'phpMapVar' => PhpLock::mapVar(7)]), 'an unsafe name never reaches nginx');
    $locked = Templates::render('nginx-site.conf', $vars + ['phpAllow' => ['/index.php', '/admin/members.php'], 'phpMapVar' => PhpLock::mapVar(7)]);
    assert_true(str_contains($locked, "map \$uri \$mh_php_7 {\n    default 0;\n    /index.php 1;\n    /admin/members.php 1;\n}"), $locked);
    assert_true(str_contains($locked, "location ~ \\.php$ {\n        if (\$mh_php_7 = 0) { return 404; }"), 'unlisted PHP is a 404');
    assert_true(strpos($locked, 'map $uri') < strpos($locked, 'server {'), 'the map sits outside the server block');

    $suspended = Templates::render('nginx-site.conf', $vars + ['phpAllow' => null, 'phpMapVar' => PhpLock::mapVar(7), 'suspended' => true]);
    assert_true(!str_contains($suspended, 'mh_php_7'));
});
