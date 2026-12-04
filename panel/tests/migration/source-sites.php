<?php
declare(strict_types=1);

/**
 * Migration test: give the freshly installed source control server real
 * content, through the panel's own services and its running worker.
 *   php source-sites.php /opt/managehost
 * Prints JSON: what the test checks on the new server afterwards.
 */
require ($argv[1] ?? '/opt/managehost') . '/bootstrap.php';

use ManageHost\Core\Database;
use ManageHost\Services\AccessService;
use ManageHost\Services\AppConfigService;
use ManageHost\Services\DatabaseService;
use ManageHost\Services\JobQueue;
use ManageHost\Services\SiteService;

$db = Database::connection();
$jobs = new JobQueue($db);
$php = (string) \ManageHost\Core\Config::get('php.versions')[0];
$admin = $db->first("SELECT * FROM users WHERE role = 'admin' ORDER BY id LIMIT 1");
$cid = $db->insert('users', ['name' => 'Carol', 'email' => 'carol@example.test', 'password_hash' => password_hash('carol-password-1', PASSWORD_DEFAULT), 'role' => 'customer', 'created_at' => gmdate('Y-m-d H:i:s')]);
$carol = $db->first('SELECT * FROM users WHERE id = ?', [$cid]);

$wait = static function () use ($db): void {
    for ($i = 0; $i < 600; $i++) {
        if ((int) $db->scalar("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')") === 0) {
            $failed = $db->all("SELECT id, type, log FROM jobs WHERE status = 'failed'");
            if ($failed !== []) {
                fwrite(STDERR, json_encode($failed, JSON_PRETTY_PRINT) . "\n");
                exit(1);
            }
            return;
        }
        usleep(500_000);
    }
    fwrite(STDERR, "jobs did not finish\n");
    exit(1);
};

$sites = new SiteService($db, $jobs);
$ids = [];
foreach (['shop.example', 'blog.example', 'api.example', 'docs.example'] as $domain) {
    $ids[$domain] = $sites->create($carol, $domain, $php, $domain === 'shop.example', (int) $admin['id']);
}
$wait();
$site = static fn (string $d): array => $db->first('SELECT * FROM sites WHERE domain = ?', [$d]);

// shop.example: a database with a row; the page answers 200 only when it can read it.
[, $dbName, $dbUser, $dbPassword] = (new DatabaseService($db, $jobs))->create($carol, 'store', $ids['shop.example'], (int) $admin['id']);
$wait();
$pdo = new PDO("mysql:unix_socket=/var/run/mysqld/mysqld.sock;dbname={$dbName}", $dbUser, $dbPassword);
$pdo->exec('CREATE TABLE orders (id INT PRIMARY KEY, item VARCHAR(50))');
$pdo->exec("INSERT INTO orders VALUES (1, 'teapot'), (2, 'kettle')");
$shop = $site('shop.example');
$home = "/home/sites/{$shop['system_user']}";
file_put_contents("{$home}/public/index.php", sprintf(<<<'PHP'
<?php
try {
    $pdo = new PDO('mysql:host=127.0.0.1;dbname=%s', '%s', '%s');
    $n = (int) $pdo->query('SELECT COUNT(*) FROM orders')->fetchColumn();
    echo "orders: {$n}";
} catch (Throwable $e) {
    http_response_code(500);
    echo 'database error: ', $e->getMessage();
}
PHP, $dbName, $dbUser, $dbPassword));
file_put_contents("{$home}/public/uploads.txt", "a file the customer uploaded\n");
exec("chown {$shop['system_user']}:www-data {$home}/public/index.php {$home}/public/uploads.txt");

// blog.example: SFTP with a password, a scheduler (cron) and a queue worker (Supervisor).
$blog = $site('blog.example');
$access = new AccessService($db, $jobs);
$access->setMode($blog, 'sftp', true, (int) $admin['id']);
$access->generatePassword($blog, (int) $admin['id']);
$app = new AppConfigService($db, $jobs);
$app->saveWorker($blog, 'queue', 'php -r "while (true) { sleep(5); }"', 1, (int) $admin['id']);
$app->setScheduler($site('blog.example'), 'php -r "file_put_contents(\'tick\', date(\'c\'));"', (int) $admin['id']);
$wait();

// api.example: a different status code, which the new server must give too.
$api = $site('api.example');
file_put_contents("/home/sites/{$api['system_user']}/public/index.php", '<?php http_response_code(404); echo "no route";');

// docs.example: suspended (no PHP pool answers; it must stay suspended).
$sites->queue($site('docs.example'), 'site.suspend', (int) $admin['id']);
$wait();

echo json_encode([
    'db' => $dbName,
    'users' => array_map(static fn ($d) => $site($d)['system_user'], array_combine(array_keys($ids), array_keys($ids))),
]), "\n";
