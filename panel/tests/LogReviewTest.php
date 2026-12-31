<?php
declare(strict_types=1);

use ManageHost\Security\LogReview;

function lr_db(): \ManageHost\Core\Database
{
    $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    foreach ([
        'CREATE TABLE log_chunks (id INTEGER PRIMARY KEY, server_id INT, source TEXT, line_count INT, bytes INT, gz BLOB, sha256 TEXT, first_at TEXT, created_at TEXT, archive_id INT)',
        'CREATE TABLE log_review_counts (day TEXT, server_id INT, rule TEXT, subject_hash TEXT, subject TEXT, n INT, sample TEXT, PRIMARY KEY (day, server_id, rule, subject_hash))',
        'CREATE TABLE log_review_seen (rule TEXT, server_id INT, subject_hash TEXT, subject TEXT, first_at TEXT, last_at TEXT, learned INT, PRIMARY KEY (rule, server_id, subject_hash))',
        'CREATE TABLE log_reviews (id INTEGER PRIMARY KEY, day TEXT UNIQUE, verdict TEXT, attention INT, line_count INT, findings TEXT, totals TEXT, created_at TEXT, emailed_at TEXT, reviewed_by INT, reviewed_at TEXT, note TEXT)',
        'CREATE TABLE platform_watch (name TEXT PRIMARY KEY, value TEXT, updated_at TEXT)',
        'CREATE TABLE servers (id INTEGER PRIMARY KEY, name TEXT)',
        'CREATE TABLE sites (id INTEGER PRIMARY KEY, domain TEXT, system_user TEXT)',
    ] as $sql) {
        $pdo->exec($sql);
    }
    $db = new \ManageHost\Core\Database($pdo);
    $db->insert('servers', ['id' => 1, 'name' => 'web-1']);
    $db->insert('sites', ['id' => 1, 'domain' => 'shop.test', 'system_user' => 'shop']);
    return $db;
}

/** @param list<string> $lines */
function lr_chunk(\ManageHost\Core\Database $db, string $source, array $lines, string $at, int $server = 1): void
{
    $text = implode("\n", $lines) . "\n";
    $db->insert('log_chunks', ['server_id' => $server, 'source' => $source, 'line_count' => count($lines), 'bytes' => strlen($text), 'gz' => gzencode($text), 'sha256' => hash('sha256', $text), 'first_at' => $at, 'created_at' => $at]);
}

/** A review whose raised events are collected instead of recorded. */
function lr_review(\ManageHost\Core\Database $db, array &$raised): LogReview
{
    return new LogReview($db, static function (int $server, ?int $site, string $kind, string $severity, string $summary, ?string $detail, string $key) use (&$raised): bool {
        $raised[$key] = [$severity, $summary];
        return true;
    });
}

test('log review: lines are recognised by what they are', function () {
    $r = new LogReview(lr_db(), static fn () => true);
    assert_same([['ssh.login', 'deploy from 203.0.113.9']], $r->classify('auth', 'Dec 22 09:14:02 web-1 sshd[811]: Accepted publickey for deploy from 203.0.113.9 port 50122 ssh2: ED25519 SHA256:abc'));
    assert_same([['ssh.failed', '']], $r->classify('auth', 'Dec 22 09:14:02 web-1 sshd[812]: Failed password for invalid user admin from 198.51.100.4 port 4242 ssh2'));
    assert_same([['sudo', 'sam ran apt']], $r->classify('auth', 'Dec 22 09:20:00 web-1 sudo:      sam : TTY=pts/0 ; PWD=/home/sam ; USER=root ; COMMAND=/usr/bin/apt upgrade'));
    assert_same([['admin.group', 'mallory to sudo']], $r->classify('auth', "Dec 22 03:01:00 web-1 usermod[901]: add 'mallory' to group 'sudo'"));
    assert_same([['account.new', 'mallory']], $r->classify('auth', 'Dec 22 03:00:59 web-1 useradd[900]: new user: name=mallory, UID=1002, GID=1002, home=/home/mallory, shell=/bin/bash'));
    assert_same([['f2b.ban', 'sshd']], $r->classify('fail2ban', '2026-12-22 09:00:01,123 fail2ban.actions [700]: NOTICE  [sshd] Ban 198.51.100.4'));
    assert_same([['panel.failed', 'password']], $r->classify('panel-auth', '2026-12-22T09:00:00Z managehost-auth failure ip=198.51.100.4 kind=password user=admin@example.com'));
    assert_same([['nginx.crit', 'crit: SSL_do_handshake() failed (SSL: error:…:SSL routines::bad key share)']], $r->classify('nginx-error', '2026/12/22 09:00:00 [crit] 1234#1234: *5678 SSL_do_handshake() failed (SSL: error:0A00006C:SSL routines::bad key share), client: 1.2.3.4'));
    assert_same([['audit', 'mh-keys']], $r->classify('audit', 'type=SYSCALL msg=audit(1766400000.123:99): arch=c000003e syscall=257 success=yes exit=3 comm="cat" exe="/usr/bin/cat" key="mh-keys"'));
    assert_same([], $r->classify('audit', 'type=PATH msg=audit(1766400000.123:99): item=0 name="/etc/managehost/vault.key"'));
    // Our own check runs auditctl -l: listing the rules isn't reported, changing them is.
    $list = 'type=SYSCALL msg=audit(1798706979.371:549683): arch=c000003e syscall=59 success=yes exit=0 auid=4294967295 uid=0 tty=(none) comm="auditctl" exe="/usr/sbin/auditctl" subj=unconfined key="mh-audit-tools"' . "\n"
        . 'type=EXECVE msg=audit(1798706979.371:549683): argc=2 a0="auditctl" a1="-l"' . "\n"
        . 'type=SYSCALL msg=audit(1798706980.002:549690): arch=c000003e syscall=59 success=yes exit=0 auid=1000 uid=0 tty=pts0 comm="auditctl" exe="/usr/sbin/auditctl" key="mh-audit-tools"' . "\n"
        . 'type=EXECVE msg=audit(1798706980.002:549690): argc=2 a0="auditctl" a1="-D"' . "\n"
        . 'type=SYSCALL msg=audit(1798706981.002:549691): arch=c000003e syscall=59 success=yes exit=0 auid=1000 uid=0 comm="auditctl" exe="/usr/sbin/auditctl" key="mh-audit-tools"' . "\n"
        . 'type=EXECVE msg=audit(1798706981.002:549691): argc=3 a0="auditctl" a1="-e" a2="0"';
    $quiet = LogReview::readOnlyAudit($list);
    assert_same(['1798706979.371:549683' => true], $quiet);
    $lines = explode("\n", $list);
    assert_same([], $r->classify('audit', $lines[0], $quiet));
    assert_same([['audit', 'mh-audit-tools']], $r->classify('audit', $lines[2], $quiet));
    assert_same([['audit', 'mh-audit-tools']], $r->classify('audit', $lines[4], $quiet));
    assert_same([['audit', 'mh-audit-tools']], $r->classify('audit', $lines[0]), 'without its EXECVE record the run is still reported');
    // The platform's own programs, with no one logged in, aren't reported; a person, or another program, is.
    $sys = fn (string $auid, string $exe, string $key) => "type=SYSCALL msg=audit(1798706979.5:1): arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid=2 auid={$auid} uid=0 gid=0 tty=(none) ses=4294967295 comm=\"x\" exe=\"{$exe}\" subj=unconfined key=\"{$key}\"";
    assert_same([], $r->classify('audit', $sys('4294967295', '/usr/bin/php8.5', 'mh-keys')));
    assert_same([], $r->classify('audit', $sys('4294967295', '/usr/sbin/php-fpm8.5', 'mh-keys')));
    assert_same([['audit', 'mh-keys']], $r->classify('audit', $sys('1000', '/usr/bin/php8.5', 'mh-keys')), 'a person running php is reported');
    assert_same([['audit', 'mh-keys']], $r->classify('audit', $sys('4294967295', '/usr/bin/cat', 'mh-keys')), 'another program is reported');
    assert_same([], $r->classify('audit', $sys('4294967295', '/usr/sbin/chronyd', 'mh-time')));
    assert_same([], $r->classify('audit', $sys('4294967295', '/usr/bin/kmod', 'mh-modules')));
    assert_same([['audit', 'mh-modules']], $r->classify('audit', $sys('4294967295', '/usr/sbin/insmod', 'mh-modules')));
    assert_same([], $r->classify('audit', $sys('4294967295', '/usr/sbin/auditd', 'mh-audit-log')));
    assert_same([['audit', 'mh-sshd']], $r->classify('audit', $sys('1001', '/usr/bin/vim.basic', 'mh-sshd')));
    assert_same([], $r->classify('audit', 'type=CONFIG_CHANGE msg=audit(1798706979.5:2): auid=4294967295 ses=4294967295 subj=unconfined op=add_rule key="mh-audit-config" list=4 res=1'));
    assert_same([['audit', 'mh-audit-config']], $r->classify('audit', 'type=CONFIG_CHANGE msg=audit(1798706979.5:3): auid=1000 ses=3 subj=unconfined op=remove_rule key="mh-audit-config" list=4 res=1'));
    assert_same([['ids.alert', 'sev1: ET EXPLOIT Something Bad']], $r->classify('ids', '{"timestamp":"2026-12-22T09:00:00","event_type":"alert","alert":{"signature":"ET EXPLOIT Something Bad","severity":1}}'));
    assert_same([['http.req', 'shop.test'], ['http.5xx', 'shop.test']], $r->classify('site:shop.test:access', '1.2.3.4 - - [22/Dec/2026:09:00:00 +0000] "GET /checkout HTTP/2.0" 502 166 "-" "Mozilla/5.0" cf_ray=abc rt=0.010 urt=0.010'));
    assert_same([['http.req', 'shop.test']], $r->classify('site:shop.test:access', '1.2.3.4 - - [22/Dec/2026:09:00:00 +0000] "GET / HTTP/2.0" 200 5120 "-" "Mozilla/5.0" cf_ray=abc rt=0.010 urt=0.010'));
    assert_same([['php.fatal', "shop.test: Error: Call to undefined method App\\Cart::total()"]], $r->classify('site:shop.test:error', '2026/12/22 09:00:00 [error] 99#99: *1 FastCGI sent in stderr: "PHP message: PHP Fatal error:  Uncaught Error: Call to undefined method App\\Cart::total() in /home/shop/current/app/Cart.php:42'));
    assert_same('Order # failed for … after #s', LogReview::shape('Order 1234 failed for 9f86d081884c7d65 after 3.5s'));
});

test('log review: every line is counted once, and what can\'t wait is raised straight away', function () {
    $db = lr_db();
    $now = strtotime('2026-12-22 10:00:00 UTC');
    $raised = [];
    $db->insert('platform_watch', ['name' => 'log_review', 'value' => json_encode(['started' => $now - 10 * 86400, 'cursor' => 0]), 'updated_at' => '2026-12-12 10:00:00']);
    lr_chunk($db, 'auth', [
        'Dec 22 09:14:02 web-1 sshd[811]: Accepted publickey for deploy from 203.0.113.9 port 50122 ssh2',
        'Dec 22 09:15:02 web-1 sshd[812]: Accepted publickey for deploy from 203.0.113.9 port 50123 ssh2',
        'Dec 22 09:16:00 web-1 sshd[813]: Accepted publickey for root from 192.0.2.50 port 1 ssh2',
        "Dec 22 09:17:00 web-1 usermod[901]: add 'mallory' to group 'sudo'",
        'Dec 22 09:18:00 web-1 CRON[1]: pam_unix(cron:session): session opened for user root',
    ], '2026-12-22 09:20:00');
    $r = lr_review($db, $raised);
    assert_same(5, $r->tally($now));
    assert_same(0, $r->tally($now), 'nothing new: nothing counted twice');
    assert_same(1, LogReview::cursor($db));
    assert_same(2, (int) $db->scalar("SELECT n FROM log_review_counts WHERE rule = 'ssh.login' AND subject = 'deploy from 203.0.113.9'"));
    assert_same(5, (int) $db->scalar("SELECT n FROM log_review_counts WHERE rule = 'lines' AND subject = 'auth'"));
    $kinds = array_map(static fn ($v) => $v[0] . ': ' . $v[1], array_values($raised));
    sort($kinds);
    assert_same([
        'critical: Linux account added to an admin group: mallory to sudo',
        'critical: root signed in over SSH: root from 192.0.2.50',
        'warning: SSH sign-in from an address not seen before: deploy from 203.0.113.9',
    ], $kinds);

    // The same address again tomorrow: known, so quiet.
    $raised = [];
    lr_chunk($db, 'auth', ['Dec 23 09:14:02 web-1 sshd[811]: Accepted publickey for deploy from 203.0.113.9 port 50122 ssh2'], '2026-12-23 09:20:00');
    $r->tally($now + 86400);
    assert_same([], $raised);
});

test('log review: while it is still learning, new sign-ins are remembered but not raised (root always is)', function () {
    $db = lr_db();
    $now = strtotime('2026-12-22 10:00:00 UTC');
    $raised = [];
    lr_chunk($db, 'auth', [
        'Dec 22 09:14:02 web-1 sshd[811]: Accepted publickey for deploy from 203.0.113.9 port 50122 ssh2',
        'Dec 22 09:16:00 web-1 sshd[813]: Accepted publickey for root from 192.0.2.50 port 1 ssh2',
    ], '2026-12-22 09:20:00');
    lr_review($db, $raised)->tally($now);
    assert_same(['log:ssh.root:' . substr(sha1('root from 192.0.2.50'), 0, 16)], array_keys($raised));
    assert_same(2, (int) $db->scalar('SELECT COUNT(*) FROM log_review_seen WHERE learned = 1'));
});

test('log review: the day is compared with the week before it', function () {
    $db = lr_db();
    $now = strtotime('2026-12-23 07:30:00 UTC');
    $raised = [];
    $db->insert('platform_watch', ['name' => 'log_review', 'value' => json_encode(['started' => $now - 30 * 86400, 'cursor' => 0]), 'updated_at' => '2026-11-23 10:00:00']);
    $count = static function (string $day, string $rule, string $subject, int $n, ?string $sample = null) use ($db): void {
        $db->insert('log_review_counts', ['day' => $day, 'server_id' => 1, 'rule' => $rule, 'subject_hash' => sha1($subject), 'subject' => $subject, 'n' => $n, 'sample' => $sample]);
    };
    for ($d = 1; $d <= 7; $d++) {
        $day = gmdate('Y-m-d', strtotime('2026-12-22 UTC') - $d * 86400);
        $count($day, 'lines', 'auth', 400);
        $count($day, 'lines', 'audit', 900);
        $count($day, 'ssh.failed', '', 80);
        $count($day, 'http.5xx', 'shop.test', 5);
        $count($day, 'f2b.ban', 'sshd', 10);
    }
    $day = '2026-12-22';
    $count($day, 'lines', 'auth', 5000);                         // audit went quiet
    $count($day, 'ssh.failed', '', 4000, 'sshd[1]: Failed password for root from 198.51.100.4');
    $count($day, 'http.5xx', 'shop.test', 600, '"GET /checkout HTTP/2.0" 502');
    $count($day, 'f2b.ban', 'sshd', 12);                          // normal
    $count($day, 'audit', 'mh-modules', 2, 'key="mh-modules"');
    $count($day, 'account.new', 'shop', 1);                       // a site's own account
    $count($day, 'account.new', 'mallory', 1, 'useradd[900]: new user: name=mallory');
    $count($day, 'ssh.login', 'deploy from 203.0.113.9', 3);
    $db->insert('log_review_seen', ['rule' => 'sudo', 'server_id' => 1, 'subject_hash' => sha1('sam ran apt'), 'subject' => 'sam ran apt', 'first_at' => '2026-12-22 09:20:00', 'last_at' => '2026-12-22 09:20:00', 'learned' => 0]);
    $db->insert('log_review_seen', ['rule' => 'php.fatal', 'server_id' => 1, 'subject_hash' => sha1('shop.test: Error: boom'), 'subject' => 'shop.test: Error: boom', 'first_at' => '2026-12-22 11:00:00', 'last_at' => '2026-12-22 11:00:00', 'learned' => 0]);

    $r = lr_review($db, $raised);
    assert_same('2026-12-22', $r->due($now));
    $id = $r->review($day, $now);
    assert_same(null, $r->due($now), 'once a day');
    $row = $db->first('SELECT * FROM log_reviews WHERE id = ?', [$id]);
    $titles = array_column(json_decode($row['findings'], true), 'title');
    assert_same('attention', $row['verdict']);
    assert_same([
        'Failed SSH sign-ins on web-1: 4,000 (usually about 80)',
        'Kernel modules were loaded or removed on web-1',
        'Linux account added on web-1: mallory',
        'New sudo use on web-1: sam ran apt',
        'Server errors (5xx) on shop.test: 600 (usually about 5)',
        'The audit log went quiet on web-1',
        'New PHP fatal error on shop.test',
    ], $titles);
    assert_same(6, (int) $row['attention']);
    $totals = json_decode($row['totals'], true);
    assert_same([['server' => 'web-1', 'who' => 'deploy from 203.0.113.9', 'n' => 3]], $totals['logins']);
    assert_same(false, $totals['learning']);

    [$subject, $text] = LogReview::message($row);
    assert_same('Log review for Tue 22 Dec: 6 things to look at', $subject);
    assert_true(str_contains($text, '[WARNING] The audit log went quiet on web-1'));

    $r->acknowledge($id, 1, 'Sam patched the box; mallory removed.', $now);
    $r->acknowledge($id, 2, 'second click', $now + 60);
    $row = $db->first('SELECT reviewed_by, note FROM log_reviews WHERE id = ?', [$id]);
    assert_same(['reviewed_by' => 1, 'note' => 'Sam patched the box; mallory removed.'], ['reviewed_by' => (int) $row['reviewed_by'], 'note' => $row['note']]);
});

test('log review: a normal day is clear', function () {
    $db = lr_db();
    $now = strtotime('2026-12-23 07:30:00 UTC');
    $raised = [];
    $db->insert('platform_watch', ['name' => 'log_review', 'value' => json_encode(['started' => $now - 30 * 86400]), 'updated_at' => '2026-11-23 10:00:00']);
    foreach (['2026-12-19', '2026-12-20', '2026-12-21', '2026-12-22'] as $day) {
        foreach (['auth' => 400, 'audit' => 900] as $src => $n) {
            $db->insert('log_review_counts', ['day' => $day, 'server_id' => 1, 'rule' => 'lines', 'subject_hash' => sha1($src), 'subject' => $src, 'n' => $n]);
        }
        $db->insert('log_review_counts', ['day' => $day, 'server_id' => 1, 'rule' => 'ssh.failed', 'subject_hash' => sha1(''), 'subject' => '', 'n' => 90]);
    }
    $id = lr_review($db, $raised)->review('2026-12-22', $now);
    $row = $db->first('SELECT * FROM log_reviews WHERE id = ?', [$id]);
    assert_same(['clear', 0, 1300], [$row['verdict'], (int) $row['attention'], (int) $row['line_count']]);
    assert_same('Log review for Tue 22 Dec: nothing unusual', LogReview::message($row)[0]);
});
