<?php
declare(strict_types=1);

use ManageHost\Backup\BackupBroker;
use ManageHost\Backup\BackupTargets;
use ManageHost\Backup\DirectStore;
use ManageHost\Backup\S3Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Nodes\Sealer;

/** A fake S3 server on a free port; returns [endpoint, folder, stop]. */
function bt_fake_s3(): array
{
    $dir = sys_get_temp_dir() . '/mh-fake-s3-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700, true);
    $sock = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) stream_socket_get_name($sock, false), strrpos((string) stream_socket_get_name($sock, false), ':') + 1);
    fclose($sock);
    $proc = proc_open(['php', '-S', "127.0.0.1:{$port}", __DIR__ . '/fixtures/fake-s3.php'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null, ['MH_FAKE_S3_DIR' => $dir] + getenv());
    for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
        usleep(50000);
    }
    return ["http://127.0.0.1:{$port}", $dir, static function () use ($proc, $dir): void {
        proc_terminate($proc);
        proc_close($proc);
        array_map('unlink', glob("{$dir}/*") ?: []);
        @rmdir($dir);
    }];
}

function bt_db(): Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec('CREATE TABLE backup_targets (id INTEGER PRIMARY KEY, user_id INT UNIQUE, endpoint TEXT, region TEXT, bucket TEXT, prefix TEXT DEFAULT \'\', path_style INT DEFAULT 0, access_key TEXT, secret_sealed TEXT, enabled INT DEFAULT 1, status TEXT DEFAULT \'unchecked\', last_error TEXT, checked_at TEXT, created_at TEXT, updated_at TEXT, updated_by INT)');
    $pdo->exec('CREATE TABLE sites (id INTEGER PRIMARY KEY, user_id INT, domain TEXT)');
    $pdo->exec('CREATE TABLE servers (id INTEGER PRIMARY KEY, public_ipv4 TEXT, public_ipv6 TEXT, private_ip TEXT)');
    $pdo->exec('CREATE TABLE backups (id INTEGER PRIMARY KEY, site_id INT, scope TEXT, server_id INT, kind TEXT, label TEXT, status TEXT, trigger_type TEXT, encrypted INT, key_id TEXT, storage_key TEXT, target_id INT, size_bytes INT, error TEXT, started_at TEXT, finished_at TEXT, verified_at TEXT)');
    $pdo->exec('CREATE TABLE site_placements (site_id INT, server_id INT)');
    $pdo->exec('CREATE TABLE backup_grants (id INTEGER PRIMARY KEY, server_id INT, op TEXT, backup_id INT, size_bytes INT, status TEXT, object_key TEXT, upload_id TEXT, urls TEXT, error TEXT, answered_at TEXT, checked_at TEXT, created_at TEXT)');
    $pdo->exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY, user_id INT, action TEXT, details TEXT, ip TEXT, created_at TEXT)');
    $pdo->exec("INSERT INTO sites (id, user_id, domain) VALUES (1, 7, 'shop.test'), (2, 8, 'other.test')");
    $pdo->exec("INSERT INTO servers (id, public_ipv4, private_ip) VALUES (1, '198.51.100.10', '10.0.0.2')");
    return new Database($pdo);
}

/** Vault keys in a temp folder, the fake S3 behind "s3.customer.test" (resolving to a public address). */
function bt_with(callable $fn): void
{
    $keys = sys_get_temp_dir() . '/mh-bt-keys-' . bin2hex(random_bytes(4));
    mkdir($keys, 0700, true);
    $old = Config::all();
    Config::set(Config::merge($old, ['paths' => ['vault_key' => "{$keys}/vault.key", 'vault_pub' => "{$keys}/vault.pub"], 'backups' => ['customer_storage' => true, 'prefix' => 'managehost']]));
    [$endpoint, $dir, $stop] = bt_fake_s3();
    try {
        Sealer::ensureKeyFile(Sealer::vaultKeyPath(), Sealer::vaultPublicPath());
        $db = bt_db();
        $resolve = static fn (string $host): array => match ($host) {
            's3.customer.test' => ['203.0.113.50'],
            'sneaky.test' => ['10.0.0.2'],
            'ours.test' => ['198.51.100.10'],
            default => [],
        };
        // Whatever the endpoint saved, talk to the fake (path style, plain http).
        $factory = static fn (array $c): S3Client => new S3Client($endpoint, $c['region'], $c['bucket'], $c['access_key'], $c['secret_key'], true);
        $fn($db, new BackupTargets($db, $resolve, $factory), $dir, $endpoint);
    } finally {
        $stop();
        Config::set($old);
        array_map('unlink', glob("{$keys}/*") ?: []);
        @rmdir($keys);
    }
}

function bt_input(array $over = []): array
{
    return $over + ['endpoint' => 'https://s3.customer.test', 'region' => 'eu-west-2', 'bucket' => 'acme-backups', 'prefix' => 'mh/', 'access_key' => 'AKTEST', 'secret_key' => 'shh-secret', 'path_style' => ''];
}

test('backup storage: details are checked, endpoints must be public, and the secret is sealed', function () {
    bt_with(function (Database $db, BackupTargets $targets) {
        foreach ([
            ['endpoint' => 'http://s3.customer.test'],
            ['endpoint' => 'https://localhost'],
            ['endpoint' => 'https://sneaky.test'],
            ['endpoint' => 'https://ours.test'],
            ['endpoint' => 'https://169.254.169.254'],
            ['bucket' => 'No_Caps'],
            ['prefix' => '../up'],
            ['access_key' => ''],
            ['secret_key' => ''],
        ] as $bad) {
            $threw = false;
            try {
                $targets->save(7, bt_input($bad), 1);
            } catch (ValidationException) {
                $threw = true;
            }
            assert_true($threw, 'refused: ' . json_encode($bad));
        }
        assert_same(null, $targets->forAccount(7));

        $msg = $targets->save(7, bt_input(), 1);
        assert_true(str_contains($msg, 'acme-backups'), $msg);
        $t = $targets->forAccount(7);
        assert_same('ok', $t['status']);
        assert_same('mh', $t['prefix']);
        assert_true(!str_contains((string) $t['secret_sealed'], 'shh-secret'), 'secret sealed');
        assert_same('shh-secret', Sealer::fromVault((string) $t['secret_sealed']));
        assert_same((int) $t['id'], $targets->forSite(1));
        assert_same(null, $targets->forSite(2), 'other accounts use the platform bucket');
    });
});

test('backup storage: a failing check is recorded, and changes without a new secret are checked by the worker', function () {
    bt_with(function (Database $db, BackupTargets $targets) {
        $threw = false;
        try {
            $targets->save(7, bt_input(['access_key' => 'WRONGKEY']), 1);
        } catch (ValidationException $e) {
            $threw = true;
            assert_true(str_contains($e->getMessage(), 'InvalidAccessKeyId') || str_contains($e->getMessage(), '403'), $e->getMessage());
        }
        assert_true($threw, 'bad key refused');
        $t = $targets->forAccount(7);
        assert_same('failed', $t['status']);
        assert_same(null, $targets->forSite(1), 'not used until it works');

        // Fix the key without retyping the secret: the panel can't open it, so the worker checks.
        $msg = $targets->save(7, bt_input(['access_key' => 'AKTEST', 'secret_key' => '']), 1);
        assert_true(str_contains($msg, 'minute'), $msg);
        assert_same('unchecked', $targets->forAccount(7)['status']);
        assert_same(1, $targets->checkPending());
        assert_same('ok', $targets->forAccount(7)['status']);

        $targets->setEnabled(7, false);
        assert_same(null, $targets->forSite(1), 'paused: back to the platform bucket');
        $targets->setEnabled(7, true);
        assert_same((int) $t['id'], $targets->forSite(1));
    });
});

test('backup storage: the broker and the control store put, read and prune backups in the account\'s bucket', function () {
    bt_with(function (Database $db, BackupTargets $targets, string $dir) {
        $targets->save(7, bt_input(), 1);
        $tid = (int) $targets->forAccount(7)['id'];
        $platform = new S3Client('https://platform.invalid', 'us-east-1', 'platform', 'x', 'y', true);
        $now = time();
        $stamp = gmdate('Y-m-d H:i:s', $now);
        $db->insert('site_placements', ['site_id' => 1, 'server_id' => 1]);

        // A node's backup: the broker names it in the customer's bucket and presigns there.
        $bid = $db->insert('backups', ['site_id' => 1, 'scope' => 'full', 'server_id' => 1, 'kind' => 'site', 'label' => 'shop.test', 'status' => 'running', 'trigger_type' => 'manual', 'encrypted' => 1, 'started_at' => $stamp]);
        $db->insert('backup_grants', ['server_id' => 1, 'op' => 'put', 'backup_id' => $bid, 'size_bytes' => 11, 'created_at' => $stamp]);
        $broker = new BackupBroker($db, $platform, S3Client::PART_SIZE, $targets);
        $broker->runOnce($now);
        $grant = $db->first('SELECT * FROM backup_grants WHERE backup_id = ?', [$bid]);
        assert_same('ready', $grant['status'], (string) $grant['error']);
        $b = $db->first('SELECT * FROM backups WHERE id = ?', [$bid]);
        assert_same($tid, (int) $b['target_id']);
        assert_true(str_starts_with((string) $b['storage_key'], 'mh/'), (string) $b['storage_key']);
        $put = json_decode((string) $grant['urls'], true)['put'];
        assert_true(str_contains($put, '/acme-backups/mh/'), $put);
        assert_true(!str_contains($put, 'platform'), 'not the platform bucket');

        // The node uploads with the link; the broker checks it in the customer's bucket.
        $ch = curl_init($put);
        curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => 'PUT', CURLOPT_POSTFIELDS => 'ciphertext!', CURLOPT_RETURNTRANSFER => true]);
        curl_exec($ch);
        assert_same(200, curl_getinfo($ch, CURLINFO_RESPONSE_CODE));
        $db->update('backup_grants', ['status' => 'done'], 'id = ?', [$grant['id']]);
        $broker->runOnce($now);
        $b = $db->first('SELECT * FROM backups WHERE id = ?', [$bid]);
        assert_same('done', $b['status'], (string) $b['error']);
        assert_true($b['verified_at'] !== null, 'verified');

        // Restores fetch from the same bucket.
        $db->insert('backup_grants', ['server_id' => 1, 'op' => 'get', 'backup_id' => $bid, 'size_bytes' => 0, 'created_at' => $stamp]);
        $broker->runOnce($now);
        $get = json_decode((string) $db->scalar("SELECT urls FROM backup_grants WHERE op = 'get'"), true)['get'];
        assert_same('ciphertext!', file_get_contents($get));

        // The control server's own store, and retention deletes, use the account's bucket too.
        $store = new DirectStore($db, $platform, $targets);
        $cid = $db->insert('backups', ['site_id' => 1, 'scope' => 'full', 'server_id' => 1, 'kind' => 'site', 'label' => 'shop.test', 'status' => 'running', 'trigger_type' => 'manual', 'encrypted' => 1, 'started_at' => $stamp]);
        $tmp = tempnam(sys_get_temp_dir(), 'mh');
        file_put_contents($tmp, 'second');
        $key = $store->put($db->first('SELECT * FROM backups WHERE id = ?', [$cid]), $tmp);
        $row = $db->first('SELECT * FROM backups WHERE id = ?', [$cid]);
        assert_same($tid, (int) $row['target_id']);
        $store->get($row, $tmp);
        assert_same('second', file_get_contents($tmp));
        $store->delete($key, $tid);
        assert_same(1, count(glob("{$dir}/*") ?: []), 'only the first backup left: ' . implode(', ', glob("{$dir}/*") ?: []));
        unlink($tmp);

        // Can't forget the storage while it holds kept backups.
        $threw = false;
        try {
            $targets->remove(7);
        } catch (ValidationException) {
            $threw = true;
        }
        assert_true($threw, 'remove refused while backups are kept there');
        $db->query('UPDATE backups SET storage_key = NULL WHERE target_id = ?', [$tid]);
        $targets->remove(7);
        assert_same(null, $targets->forAccount(7));
    });
});
