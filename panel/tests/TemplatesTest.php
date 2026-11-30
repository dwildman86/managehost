<?php
declare(strict_types=1);

use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\Templates;

function vhost_vars(array $over = []): array
{
    return $over + [
        'domain' => 'example.com',
        'serverNames' => ['example.com', 'www.example.com'],
        'root' => '/home/sites/mh_site1/public',
        'socket' => '/run/php/managehost-mh_site1.sock',
        'certificate' => '/etc/managehost/ssl/example.com.crt',
        'privateKey' => '/etc/managehost/ssl/example.com.key',
        'logDir' => '/home/sites/mh_site1/logs',
        'originPulls' => true,
        'originPullCa' => '/etc/managehost/ssl/cloudflare-origin-pull-ca.pem',
        'suspended' => false,
    ];
}

test('templates: nginx vhost includes Origin cert, origin pulls and the FPM socket', function () {
    $conf = Templates::render('nginx-site.conf', vhost_vars());
    assert_true(str_contains($conf, 'server_name example.com www.example.com;'));
    assert_true(str_contains($conf, 'ssl_certificate     /etc/managehost/ssl/example.com.crt;'));
    assert_true(str_contains($conf, 'ssl_verify_client on;'));
    assert_true(str_contains($conf, 'fastcgi_pass unix:/run/php/managehost-mh_site1.sock;'));
    assert_true(substr_count($conf, '{') === substr_count($conf, '}'), 'balanced braces');
});

test('templates: suspended vhost serves 503 and no PHP', function () {
    $conf = Templates::render('nginx-site.conf', vhost_vars(['suspended' => true, 'originPulls' => false]));
    assert_true(str_contains($conf, 'return 503'));
    assert_true(!str_contains($conf, 'fastcgi_pass'));
    assert_true(!str_contains($conf, 'ssl_verify_client'));
});

test('templates: values with config syntax are refused', function () {
    assert_throws(ProvisioningException::class, fn () => Templates::render('nginx-site.conf', vhost_vars(['serverNames' => ['example.com; include /etc/passwd']])));
    assert_throws(ProvisioningException::class, fn () => Templates::render('nginx-site.conf', vhost_vars(['root' => '/home/sites/x}']))); 
});

test('templates: fpm pool isolates the site', function () {
    $conf = Templates::render('fpm-pool.conf', [
        'domain' => 'example.com', 'user' => 'mh_site1', 'home' => '/home/sites/mh_site1',
        'socket' => '/run/php/managehost-mh_site1.sock', 'phpVersion' => '8.5', 'maxChildren' => 10,
    ]);
    assert_true(str_contains($conf, "[managehost-mh_site1]\nuser = mh_site1\ngroup = mh_site1\n"));
    assert_true(str_contains($conf, 'php_admin_value[open_basedir] = /home/sites/mh_site1/:'));
    assert_true(str_contains($conf, "listen = /run/php/managehost-mh_site1.sock\nlisten.owner = www-data"));
    assert_true(str_contains($conf, "\nchdir = /home/sites/mh_site1/\n"), 'starts in the home folder, which always exists');
    assert_true(!str_contains($conf, 'chdir = /home/sites/mh_site1/public'), 'never public/: if it were missing, PHP-FPM (and the panel) would not start');
});
