<?php
declare(strict_types=1);

/**
 * End-to-end worker tests against the real system: useradd, nginx -t,
 * php-fpm -t and MySQL/Percona. Cloudflare is faked. Opt-in only:
 *   sudo MH_TEST_INTEGRATION=1 php tests/run.php
 * WARNING: modifies /etc/nginx and creates Linux users. Use a throwaway VM/container.
 */

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\System;
use ManageHost\Provisioning\Worker;
use ManageHost\Services\DatabaseService;
use ManageHost\Services\JobQueue;
use ManageHost\Services\SiteService;

if (getenv('MH_TEST_INTEGRATION') !== '1') {
    return;
}

/** Validates configs for real but doesn't need systemd to reload services. */
final class TestSystem extends System
{
    public function reloadService(string $service): void
    {
        $this->log("(test) reload {$service}");
    }
}

final class Itest
{
    public static Database $db;
    public static FakeCloudflare $cf;
    public static Worker $worker;
    public static JobQueue $queue;
    public static PDO $root;
    public static string $php;
    public static array $admin;
    public static array $alice;
    public static array $bob;

    public static function setUp(): void
    {
        $base = '/srv/mh-test';
        exec('rm -rf ' . escapeshellarg($base));
        self::$php = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        Config::set([
            'app' => ['panel_domain' => 'panel.platform.test'],
            'server' => ['ipv4' => '192.0.2.10', 'ipv6' => '2001:db8::10'],
            'php' => ['versions' => [self::$php], 'max_children' => 4],
            'cloudflare' => ['authenticated_origin_pulls' => true],
            'paths' => [
                'sites_root' => "{$base}/sites",
                'nginx_sites' => '/etc/nginx/managehost/sites',
                'ssl' => "{$base}/ssl",
                'backups' => "{$base}/backups",
            ],
        ]);

        // nginx base config exactly as the installer writes it.
        $tpl = dirname(MH_ROOT) . '/installer/templates';
        @mkdir('/etc/nginx/managehost/sites', 0755, true);
        @mkdir('/etc/nginx/managehost/snippets', 0755, true);
        @mkdir($base, 0755, true);
        @mkdir("{$base}/ssl", 0700, true);
        @unlink('/etc/nginx/sites-enabled/default');
        copy("{$tpl}/nginx-managehost.conf", '/etc/nginx/conf.d/managehost.conf');
        copy("{$tpl}/nginx-default.conf", '/etc/nginx/managehost/default.conf');
        copy("{$tpl}/security-headers.conf", '/etc/nginx/managehost/snippets/security-headers.conf');
        file_put_contents('/etc/nginx/managehost/cloudflare-realip.conf', "set_real_ip_from 173.245.48.0/20;\nreal_ip_header CF-Connecting-IP;\n");
        array_map('unlink', glob('/etc/nginx/managehost/sites/*.conf') ?: []);
        // A stand-in for Cloudflare's origin-pull CA.
        $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_x509_export(openssl_csr_sign(openssl_csr_new(['commonName' => 'origin-pull'], $k), null, $k, 1), $pem);
        file_put_contents("{$base}/ssl/cloudflare-origin-pull-ca.pem", $pem);

        self::$root = Database::connect('', 0, null, 'root', '', '/var/run/mysqld/mysqld.sock')->pdo();
        self::$root->exec('DROP DATABASE IF EXISTS managehost_itest');
        self::$root->exec('CREATE DATABASE managehost_itest');
        foreach (['u2_shop', 'u3_blog'] as $leftover) {
            self::$root->exec("DROP DATABASE IF EXISTS `{$leftover}`");
            self::$root->exec("DROP USER IF EXISTS '{$leftover}'@'localhost', '{$leftover}'@'127.0.0.1'");
        }
        self::$db = Database::connect('', 0, 'managehost_itest', 'root', '', '/var/run/mysqld/mysqld.sock');
        Database::setConnection(self::$db);
        $sql = (string) preg_replace('/^\s*--.*$/m', '', (string) file_get_contents(MH_ROOT . '/migrations/001_initial.sql'));
        foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
            self::$db->pdo()->exec($stmt);
        }
        foreach (['admin' => 'admin', 'alice' => 'customer', 'bob' => 'customer'] as $name => $role) {
            $id = self::$db->insert('users', ['name' => $name, 'email' => "{$name}@example.test", 'password_hash' => 'x', 'role' => $role, 'created_at' => gmdate('Y-m-d H:i:s')]);
            self::${$name} = self::$db->first('SELECT * FROM users WHERE id = ?', [$id]);
        }
        // Clean up after earlier runs: users, pools and vhosts for mh_site*.
        exec("getent passwd | grep -o '^mh_site[0-9]*' | xargs -r -n1 userdel -r 2>/dev/null");
        array_map('unlink', glob('/etc/php/*/fpm/pool.d/managehost-mh_site*.conf') ?: []);
        if (!is_readable('/proc/net/if_inet6')) {
            // Container without IPv6: mirror what the installer does.
            file_put_contents('/etc/nginx/managehost/default.conf', preg_replace('/^\s*listen \[::\].*\n/m', '', (string) file_get_contents('/etc/nginx/managehost/default.conf')));
        }

        self::$cf = new FakeCloudflare();
        self::$queue = new JobQueue(self::$db);
        self::$worker = new Worker(self::$db, self::$queue, new TestSystem(), self::$cf->client(), self::$root);
    }

    /** Run every queued job; return the last processed job row. */
    public static function work(): array
    {
        $last = null;
        while ($job = self::$queue->claim()) {
            ob_start();
            self::$worker->process($job);
            ob_end_clean();
            $last = self::$db->first('SELECT * FROM jobs WHERE id = ?', [$job['id']]);
        }
        return $last ?? throw new TestFailure('no job was queued');
    }

    public static function sites(): SiteService
    {
        return new SiteService(self::$db, self::$queue);
    }
}

test('integration: setup', fn () => Itest::setUp());

test('integration: site.create provisions user, pool, zone, DNS, Origin cert and vhost', function () {
    $id = Itest::sites()->create(Itest::$alice, 'alice-shop.test', Itest::$php, true, (int) Itest::$alice['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], "job log:\n" . $job['log']);
    $site = Itest::$db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same('active', $site['status']);
    assert_true(posix_getpwnam($site['system_user']) !== false, 'linux user exists');

    $home = "/srv/mh-test/sites/{$site['system_user']}";
    assert_true(is_file("{$home}/public/index.php"), 'placeholder index.php');
    assert_same('0750', substr(sprintf('%o', fileperms($home)), -4));
    assert_same('www-data', posix_getgrgid(filegroup($home))['name']);
    assert_true(is_file('/etc/php/' . Itest::$php . "/fpm/pool.d/managehost-{$site['system_user']}.conf"), 'fpm pool');

    $zone = Itest::$db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]);
    assert_same('alice-shop.test', $zone['name']);
    assert_same('pending', $zone['status']);
    $cfZone = $zone['cf_zone_id'];
    assert_same('strict', Itest::$cf->settings[$cfZone]['ssl']);
    assert_same('on', Itest::$cf->settings[$cfZone]['always_use_https']);
    assert_same(true, Itest::$cf->originPulls[$cfZone]);

    $records = array_values(Itest::$cf->records[$cfZone]);
    $byType = array_column($records, null, 'type');
    assert_same('192.0.2.10', $byType['A']['content']);
    assert_same('2001:db8::10', $byType['AAAA']['content']);
    assert_same('alice-shop.test', $byType['CNAME']['content']);
    assert_true($byType['A']['proxied'] && $byType['CNAME']['proxied'], 'records are proxied');
    assert_same(3, count(json_decode($site['dns_record_ids'], true)));

    $cert = openssl_x509_parse((string) file_get_contents('/srv/mh-test/ssl/alice-shop.test.crt'));
    assert_true(str_contains($cert['extensions']['subjectAltName'] ?? $cert['subject']['CN'], 'alice-shop.test'));
    assert_same(['alice-shop.test', 'www.alice-shop.test'], Itest::$cf->certificates[$site['cf_cert_id']]['hostnames']);
    assert_same('0600', substr(sprintf('%o', fileperms('/srv/mh-test/ssl/alice-shop.test.key')), -4));

    $vhost = (string) file_get_contents('/etc/nginx/managehost/sites/alice-shop.test.conf');
    assert_true(str_contains($vhost, 'ssl_verify_client on;'));
    exec('nginx -t 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));
});

test('integration: a subdomain site reuses the owner\'s zone', function () {
    $id = Itest::sites()->create(Itest::$alice, 'blog.alice-shop.test', Itest::$php, false, (int) Itest::$alice['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    assert_same(1, (int) Itest::$db->scalar('SELECT COUNT(*) FROM zones'));
    $site = Itest::$db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same((int) Itest::$db->scalar('SELECT id FROM zones'), (int) $site['zone_id']);
});

test('integration: customers cannot attach to zones they do not own', function () {
    Itest::sites()->create(Itest::$bob, 'evil.alice-shop.test', Itest::$php, false, (int) Itest::$bob['id']);
    $job = Itest::work();
    assert_same('failed', $job['status']);
    assert_true(str_contains($job['log'], 'belongs to another account'), $job['log']);

    Itest::$cf->addZone('platform.test');
    Itest::sites()->create(Itest::$bob, 'shop.platform.test', Itest::$php, false, (int) Itest::$bob['id']);
    $job = Itest::work();
    assert_same('failed', $job['status']);
    assert_true(str_contains($job['log'], 'ask an administrator'), $job['log']);
    assert_same(0, count(glob('/etc/nginx/managehost/sites/*platform*') ?: []), 'no vhost written');
});

test('integration: suspend, restore and reissue certificate', function () {
    $site = Itest::$db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $svc = Itest::sites();
    $svc->queue($site, 'site.suspend', 1);
    assert_same('done', Itest::work()['status']);
    assert_true(str_contains((string) file_get_contents('/etc/nginx/managehost/sites/alice-shop.test.conf'), 'return 503'));
    $svc->queue($site, 'site.unsuspend', 1);
    assert_same('done', Itest::work()['status']);
    assert_same('active', Itest::$db->scalar('SELECT status FROM sites WHERE id = ?', [$site['id']]));

    $old = $site['cf_cert_id'];
    $svc->queue($site, 'site.reissue_certificate', 1);
    assert_same('done', Itest::work()['status']);
    $new = Itest::$db->scalar('SELECT cf_cert_id FROM sites WHERE id = ?', [$site['id']]);
    assert_true($new !== $old, 'new certificate id');
    assert_same(true, Itest::$cf->certificates[$old]['revoked']);
});

test('integration: database create, password reset and drop on Percona/MySQL', function () {
    $site = Itest::$db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $svc = new DatabaseService(Itest::$db, Itest::$queue);
    [$id, $name, $user, $password] = $svc->create(Itest::$alice, 'shop', (int) $site['id'], (int) Itest::$alice['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    assert_true(!str_contains($job['payload'], $password), 'password scrubbed from the job payload');

    $tcp = new PDO('mysql:host=127.0.0.1;dbname=' . $name, $user, $password);
    $tcp->exec('CREATE TABLE t (id INT)');
    $sock = new PDO("mysql:unix_socket=/var/run/mysqld/mysqld.sock;dbname={$name}", $user, $password);
    assert_same(1, count($sock->query('SHOW TABLES')->fetchAll()));
    assert_throws(PDOException::class, fn () => $tcp->exec('CREATE DATABASE u2_other'));

    $row = Itest::$db->first('SELECT * FROM `databases` WHERE id = ?', [$id]);
    $newPassword = $svc->resetPassword($row, 1);
    assert_same('done', Itest::work()['status']);
    new PDO('mysql:host=127.0.0.1;dbname=' . $name, $user, $newPassword);
    assert_throws(PDOException::class, fn () => new PDO('mysql:host=127.0.0.1;dbname=' . $name, $user, $password));

    $svc->delete($row, 1);
    assert_same('done', Itest::work()['status']);
    assert_same(false, Itest::$root->query("SHOW DATABASES LIKE '{$name}'")->fetch());
    assert_same(0, (int) Itest::$root->query("SELECT COUNT(*) FROM mysql.user WHERE user = '{$user}'")->fetchColumn());
});

test('integration: site.delete removes everything and archives files', function () {
    $site = Itest::$db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $zone = Itest::$db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]);
    Itest::sites()->delete($site, 1);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    assert_same(null, Itest::$db->first('SELECT id FROM sites WHERE id = ?', [$site['id']]));
    assert_same(false, posix_getpwnam($site['system_user']));
    assert_true(!is_file('/etc/nginx/managehost/sites/alice-shop.test.conf'), 'vhost removed');
    assert_true(!is_file('/srv/mh-test/ssl/alice-shop.test.key'), 'key removed');
    assert_same(true, Itest::$cf->certificates[$site['cf_cert_id']]['revoked']);
    $remaining = array_column(Itest::$cf->records[$zone['cf_zone_id']], 'name');
    assert_true(!in_array('alice-shop.test', $remaining, true) && !in_array('www.alice-shop.test', $remaining, true), 'site DNS records removed');
    assert_same(1, count(glob('/srv/mh-test/backups/alice-shop.test-*.tar.gz') ?: []), 'files archived');
    exec('nginx -t 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));
});
