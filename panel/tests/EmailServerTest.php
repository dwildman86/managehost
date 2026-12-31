<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Email\EmailAgent;
use ManageHost\Email\EmailServers;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

function es_db(): Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $pdo->exec("CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT, role TEXT, kind TEXT DEFAULT 'web', status TEXT, public_key TEXT, email_status TEXT, email_status_at TEXT, resources TEXT)");
    $pdo->exec("CREATE TABLE email_releases (id INTEGER PRIMARY KEY, name TEXT, sha256 TEXT, size_bytes INT, received_bytes INT DEFAULT 0, status TEXT DEFAULT 'uploading', uploaded_by INT, created_at TEXT)");
    $pdo->exec('CREATE TABLE email_release_chunks (release_id INT, n INT, data BLOB, PRIMARY KEY (release_id, n))');
    $pdo->exec("CREATE TABLE email_update_runs (id INTEGER PRIMARY KEY, server_id INT, release_id INT, status TEXT DEFAULT 'queued', from_version TEXT, to_version TEXT, output TEXT, requested_by INT, created_at TEXT, started_at TEXT, finished_at TEXT)");
    $pdo->exec("CREATE TABLE jobs (id INTEGER PRIMARY KEY, type TEXT, payload TEXT, status TEXT, created_by INT, site_id INT, database_id INT, server_id INT, barrier_id INT, run_after TEXT, priority INT DEFAULT 0, attempts INT DEFAULT 0, log TEXT, created_at TEXT, started_at TEXT, finished_at TEXT)");
    $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)');
    $pdo->exec("INSERT INTO servers (id, name, role, kind, status, public_key) VALUES (1, 'control', 'control', 'web', 'active', 'k'), (5, 'mail1', 'node', 'email', 'active', 'k')");
    return new Database($pdo);
}

/** A fake server: canned answers for each command the agent runs. */
function es_exec(array $over = []): callable
{
    $answers = $over + [
        'systemctl show emailparser.service -p LoadState -p ActiveState' => [0, "LoadState=loaded\nActiveState=active\n"],
        'systemctl show nginx.service -p LoadState -p ActiveState' => [0, "LoadState=loaded\nActiveState=active\n"],
        'systemctl show mysql.service -p LoadState -p ActiveState' => [0, "LoadState=loaded\nActiveState=active\n"],
        'systemctl show postfix.service -p LoadState -p ActiveState' => [0, "LoadState=loaded\nActiveState=active\n"],
        'systemctl show fail2ban.service -p LoadState -p ActiveState' => [0, "LoadState=loaded\nActiveState=active\n"],
        'systemctl show rspamd.service -p LoadState -p ActiveState' => [0, "LoadState=loaded\nActiveState=failed\n"],
        'mysqladmin --connect-timeout=3 status' => [0, 'Uptime: 86400  Threads: 7  Questions: 1000  Slow queries: 2  Opens: 50  Flush tables: 3  Open tables: 40  Queries per second avg: 0.011'],
        'nginx -t' => [0, 'nginx: configuration file /etc/nginx/nginx.conf test is successful'],
        'ufw status' => [0, "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n25/tcp                     ALLOW       Anywhere\n443                        ALLOW       Anywhere\n"],
        'fail2ban-client status' => [0, "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, postfix-sasl\n"],
        'fail2ban-client status sshd' => [0, "Status for the jail: sshd\n`- Actions\n   |- Currently banned:\t3\n"],
        'fail2ban-client status postfix-sasl' => [0, "`- Actions\n   |- Currently banned:\t1\n"],
        'postqueue -j' => [0, '{"queue_name":"deferred","queue_id":"A1"}' . "\n" . '{"queue_name":"active","queue_id":"B2"}' . "\n"],
    ];
    return static function (array $cmd) use ($answers): array {
        $key = implode(' ', $cmd);
        if (isset($answers[$key])) {
            return $answers[$key];
        }
        if (str_starts_with($key, 'systemctl show ') && str_ends_with($key, '-p LoadState -p ActiveState')) {
            return [0, "LoadState=not-found\nActiveState=inactive\n"];
        }
        return [1, ''];
    };
}

function es_tmp(): string
{
    $d = sys_get_temp_dir() . '/mh-es-' . bin2hex(random_bytes(4));
    mkdir($d, 0700, true);
    return $d;
}

test('email servers: the agent reports the mail stack, and problems become alerts', function () {
    $db = es_db();
    $app = es_tmp();
    file_put_contents("{$app}/package.json", '{"name":"emailparser","version":"2.4.0"}');
    file_put_contents("{$app}/RELEASE", "revision=abc1234\nbuilt=2026-12-20T10:00:00Z\n");
    file_put_contents("{$app}/.env", "HTTP_PORT=3100\nSECRET_KEY=never-read\n");
    $old = Config::all();
    Config::set(Config::merge($old, ['email' => ['app_dir' => $app]]));
    try {
        $asked = [];
        $agent = new EmailAgent($db, new System(), 5, es_exec(), static function (string $url) use (&$asked): array {
            $asked[] = $url;
            return [200, '{"ok":true}'];
        }, $app . '/state');
        $now = time();
        $st = $agent->check($now);
        assert_same(['http://127.0.0.1:3100/health'], $asked, 'the port comes from .env');
        assert_true($st['health']['ok'], 'healthy');
        assert_same('2.4.0', $st['release']['version']);
        assert_same('abc1234', $st['release']['revision']);
        assert_same('2026-12-20T10:00:00Z', $st['release']['built']);
        assert_same(['emailparser' => 'active', 'nginx' => 'active', 'mysql' => 'active', 'postfix' => 'active', 'fail2ban' => 'active', 'rspamd' => 'failed'], $st['services'], 'units not installed are left out');
        assert_same(86400, $st['mysql']['uptime']);
        assert_same(7, $st['mysql']['threads']);
        assert_true($st['nginx']['config_ok']);
        assert_true($st['firewall']['active']);
        assert_same(3, count($st['firewall']['rules']));
        assert_same(['sshd' => 3, 'postfix-sasl' => 1], $st['fail2ban']);
        assert_same(['total' => 2, 'deferred' => 1], $st['queue']);
        assert_true(!str_contains(json_encode($st), 'never-read'), 'no secrets from .env');

        $agent->tick($now);
        $row = $db->first('SELECT email_status FROM servers WHERE id = 5');
        assert_true(is_array(json_decode((string) $row['email_status'], true)), 'saved for the panel');

        assert_same([], EmailAgent::problems($st, 'mail1', $now), 'healthy: no alerts (rspamd is not core)');

        $bad = $st;
        $bad['health'] = ['ok' => false, 'code' => 502];
        $bad['services']['postfix'] = 'failed';
        $bad['firewall']['active'] = false;
        $bad['nginx'] = ['config_ok' => false, 'detail' => 'unknown directive'];
        $bad['queue']['deferred'] = 250;
        $keys = array_column(EmailAgent::problems($bad, 'mail1', $now), 0);
        assert_same(['email.health', 'email.services', 'email.nginx', 'email.firewall', 'email.queue'], $keys);
        assert_same([], EmailAgent::problems($bad, 'mail1', $now + 3600), 'an old report raises nothing (the offline alert covers it)');

        // GhostParse down: /health refused.
        $down = new EmailAgent($db, new System(), 5, es_exec(['ufw status' => [0, "Status: inactive\n"]]), static fn (string $u): array => throw new RuntimeException('Connection refused'), $app . '/state');
        $st2 = $down->check($now);
        assert_true(!$st2['health']['ok']);
        assert_true($st2['firewall']['active'] === false);
        assert_true(in_array('email.firewall', array_column(EmailAgent::problems($st2, 'mail1', $now), 0), true));

        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $agent->restart('mysql'), 'MySQL is never restarted from the panel');
        assert_same(false, in_array('site.deploy', EmailAgent::JOBS, true), 'web jobs are refused');
    } finally {
        Config::set($old);
        exec('rm -rf ' . escapeshellarg($app));
    }
});

test('email servers: releases upload in pieces, are checked, and installs are queued for the server', function () {
    $db = es_db();
    $svc = new EmailServers($db, new JobQueue($db));
    $data = gzencode('GhostParse') . random_bytes(EmailServers::CHUNK + 1000); // gzip's magic, two pieces
    $sha = hash('sha256', $data);

    assert_throws(ValidationException::class, fn () => $svc->startRelease('evil.sh', strlen($data), '', 1));
    assert_throws(ValidationException::class, fn () => $svc->startRelease('ghostparse-1.tar.gz', strlen($data), 'nothex', 1));

    // A wrong checksum: nothing is kept.
    $id = $svc->startRelease('ghostparse-2.4.0-20261220.tar.gz', strlen($data), str_repeat('a', 64), 1);
    $at = 0;
    while ($at < strlen($data)) {
        $at = $svc->chunk($id, $at, substr($data, $at, EmailServers::CHUNK));
    }
    assert_throws(ValidationException::class, fn () => $svc->completeRelease($id));
    assert_same(0, (int) $db->scalar('SELECT COUNT(*) FROM email_release_chunks WHERE release_id = ?', [$id]));

    // The right one, pasted as the .sha256 file's line.
    $id = $svc->startRelease('ghostparse-2.4.0-20261220.tar.gz', strlen($data), "{$sha}  ghostparse-2.4.0-20261220.tar.gz\n", 1);
    assert_same(0, $svc->chunk($id, 500, 'xx'), 'a piece out of order is answered with where to resume');
    $at = 0;
    while ($at < strlen($data)) {
        $at = $svc->chunk($id, $at, substr($data, $at, EmailServers::CHUNK));
    }
    assert_same(2, (int) $db->scalar('SELECT COUNT(*) FROM email_release_chunks WHERE release_id = ?', [$id]));
    $r = $svc->completeRelease($id);
    assert_same($sha, $r['sha256']);
    assert_same(1, count($svc->releases()));

    // Install: a run and a job for that server only.
    assert_throws(ValidationException::class, fn () => $svc->install(1, $id, 1), 'not an email server');
    $run = $svc->install(5, $id, 1);
    $job = $db->first("SELECT * FROM jobs WHERE type = 'email.update'");
    assert_same(5, (int) $job['server_id']);
    assert_same(['run_id' => $run], json_decode((string) $job['payload'], true));
    assert_true($svc->busy(5));
    assert_throws(ValidationException::class, fn () => $svc->install(5, $id, 1), 'one install at a time');
    assert_throws(ValidationException::class, fn () => $svc->restart(5, 'mysql', 1));
    $svc->restart(5, 'postfix', 1);
    assert_same('email.restart', $db->scalar('SELECT type FROM jobs ORDER BY id DESC LIMIT 1'));
});

test('email servers: an install runs the package\'s own updater, and rolls back when GhostParse isn\'t healthy', function () {
    $db = es_db();
    $root = es_tmp();
    $app = "{$root}/app";
    $backups = "{$root}/backups";
    mkdir($app);
    file_put_contents("{$app}/package.json", '{"version":"1.0.0"}');
    file_put_contents("{$app}/RELEASE", "revision=old1111\n");
    // A package like deploy/package.sh makes: one folder with deploy/update.sh. This updater
    // backs up the app, then copies the release in (what apply-release.sh does, in short).
    $make = static function (string $version, string $rev) use ($root): array {
        $src = "{$root}/build-{$rev}/ghostparse-{$version}";
        mkdir("{$src}/deploy", 0755, true);
        file_put_contents("{$src}/package.json", json_encode(['version' => $version]));
        file_put_contents("{$src}/RELEASE", "revision={$rev}\n");
        file_put_contents("{$src}/deploy/update.sh", <<<'SH'
            set -e
            pkg="$1"; app="$GHOSTPARSE_APP_DIR"; mkdir -p "$GHOSTPARSE_BACKUPS"
            work=$(mktemp -d); tar -xzf "$pkg" -C "$work"
            set -- "$work"/*; if [ $# -eq 1 ] && [ -f "$1/package.json" ]; then new=$1; else new=$work; fi
            tar -C "$app" -czf "$GHOSTPARSE_BACKUPS/before-$(date +%s%N).tar.gz" .
            cp "$new/package.json" "$new/RELEASE" "$app/"
            echo "installed $(cat "$app/RELEASE")"
            SH);
        $file = "{$root}/ghostparse-{$version}-x.tar.gz";
        exec('tar -C ' . escapeshellarg(dirname($src)) . ' -czf ' . escapeshellarg($file) . ' ' . escapeshellarg(basename($src)));
        return [basename($file), (string) file_get_contents($file)];
    };
    $old = Config::all();
    Config::set(Config::merge($old, ['email' => ['app_dir' => $app]]));
    try {
        $svc = new EmailServers($db, new JobQueue($db));
        $upload = static function (array $pkg) use ($svc): int {
            [$name, $data] = $pkg;
            $id = $svc->startRelease($name, strlen($data), hash('sha256', $data), 1);
            $svc->chunk($id, 0, $data);
            $svc->completeRelease($id);
            return $id;
        };
        $healthy = true;
        $agent = new EmailAgent($db, new System(static function (string $l): void {}), 5, es_exec(), static function () use (&$healthy): array {
            return $healthy ? [200, '{"ok":true}'] : [502, 'bad gateway'];
        }, "{$root}/state");
        $agent->healthWait = 1;
        $agent->backupDir = $backups;

        // A good release.
        $done = static fn () => $db->query("UPDATE jobs SET status = 'done'"); // what the agent's job loop does after update()
        $run = $svc->install(5, $upload($make('1.1.0', 'new2222')), 1);
        $agent->update($run);
        $done();
        $r = $db->first('SELECT * FROM email_update_runs WHERE id = ?', [$run]);
        assert_same('done', $r['status'], (string) $r['output']);
        assert_true(str_contains((string) $r['from_version'], 'old1111'), (string) $r['from_version']);
        assert_true(str_contains((string) $r['to_version'], 'new2222'), (string) $r['to_version']);
        assert_true(str_contains((string) file_get_contents("{$app}/RELEASE"), 'new2222'));
        assert_same([], glob("{$root}/state/release-*") ?: [], 'the work folder is removed');

        // A release that leaves GhostParse unhealthy: the code it replaced goes back.
        $healthy = false;
        $run = $svc->install(5, $upload($make('1.2.0', 'bad3333')), 1);
        $threw = false;
        try {
            $agent->update($run);
        } catch (\ManageHost\Provisioning\ProvisioningException $e) {
            $threw = true;
        }
        assert_true($threw, 'the job fails');
        $done();
        $r = $db->first('SELECT * FROM email_update_runs WHERE id = ?', [$run]);
        assert_same('rolled_back', $r['status'], (string) $r['output']);
        assert_true(str_contains((string) file_get_contents("{$app}/RELEASE"), 'new2222'), 'previous release restored');

        // A package changed after upload is refused before anything runs.
        $healthy = true;
        $id = $upload($make('1.3.0', 'chg4444'));
        $db->query('UPDATE email_release_chunks SET data = ? WHERE release_id = ?', ['tampered', $id]);
        $run = $svc->install(5, $id, 1);
        assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $agent->update($run));
        assert_same('failed', $db->scalar('SELECT status FROM email_update_runs WHERE id = ?', [$run]));
        assert_true(str_contains((string) file_get_contents("{$app}/RELEASE"), 'new2222'), 'untouched');
    } finally {
        Config::set($old);
        exec('rm -rf ' . escapeshellarg($root));
    }
});

test('email and edge agents: heartbeats failing in a row (control\'s database restarted) are counted so the agent can restart', function () {
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db = new Database($pdo); // no servers table: every heartbeat fails, as on a dead connection
    $agents = [
        new EmailAgent($db, new System(), 5, es_exec(), static fn (): array => [200, '{"ok":true}'], sys_get_temp_dir() . '/mh-beat-email'),
        new \ManageHost\Edge\EdgeAgent($db, new System(), 5, es_exec(), sys_get_temp_dir() . '/mh-beat-edge'),
    ];
    foreach ($agents as $agent) {
        $now = 1_000_000;
        for ($i = 0; $i < $agent::BEAT_FAILURES_BEFORE_RESTART; $i++) {
            ob_start();
            $agent->tick($now += 5);
            ob_end_clean();
        }
        assert_same($agent::BEAT_FAILURES_BEFORE_RESTART, $agent->beatFailures, $agent::class . ' counts failed heartbeats');
    }
});
