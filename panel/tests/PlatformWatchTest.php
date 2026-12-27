<?php
declare(strict_types=1);

use ManageHost\Core\Config;
use ManageHost\Provisioning\Resources;
use ManageHost\Security\DomainWatch;

test('resources: failed units, inodes, open files and MySQL connections are read from what the tools print', function () {
    $failed = "● managehost-sentinel.service loaded failed failed ManageHost sentinel\nphp8.4-fpm.service          loaded failed failed The PHP 8.4 FastCGI Process Manager\ncloud-init-local.service loaded failed failed Cloud-init\n";
    assert_same(['cloud-init-local.service', 'managehost-sentinel.service', 'php8.4-fpm.service'], Resources::failedUnits($failed));
    $saved = Config::all();
    Config::set(Config::merge($saved, ['resources' => ['ignore_units' => ['cloud-init*']]]));
    assert_same(['managehost-sentinel.service', 'php8.4-fpm.service'], Resources::failedUnits($failed));
    Config::set($saved);
    assert_same([], Resources::failedUnits(''));

    $df = "Filesystem      Inodes  IUsed   IFree IUse% Mounted on\n/dev/vda1     6553600 5898240  655360   90% /\n/dev/vdb1     1000000  10000  990000    1% /srv\nnfs:/x              0      0       0     - /mnt/x\n";
    assert_same(['mount' => '/', 'pct' => 90], Resources::inodes($df));
    assert_same(['used' => 9000, 'max' => 10000, 'pct' => 90], Resources::fileNr("9100\t100\t10000\n"));
    assert_same(null, Resources::fileNr(''));

    $m = Resources::mysql(['max_connections' => 151, 'Threads_connected' => 140, 'Max_used_connections' => 151, 'Connection_errors_max_connections' => 7], ['refused_total' => 3]);
    assert_same([92, 4, 7], [$m['pct'], $m['refused'], $m['refused_total']]);
    assert_same(0, Resources::mysql(['max_connections' => 151, 'Threads_connected' => 1, 'Connection_errors_max_connections' => 0], ['refused_total' => 9])['refused'], 'MySQL restarted: the counter reset');
    assert_same(null, Resources::mysql(null, null));
});

test('resources: an out-of-memory kill is noticed from the kernel counter and named from the kernel log', function () {
    $log = fn (): string => "2026-12-20T10:01:02+0000 web1 kernel: Out of memory: Killed process 4312 (php-fpm8.4) total-vm:1200000kB, anon-rss:812000kB, file-rss:0kB, shmem-rss:0kB, UID:100012 pgtables:2000kB oom_score_adj:0\n";
    $first = Resources::oom(3, 1000, null, 2000, $log);
    assert_same(null, $first['oom_at'], 'the first reading only learns the counter');
    $same = Resources::oom(3, 1000, $first, 2060, $log);
    assert_same(null, $same['oom_at']);
    $kill = Resources::oom(4, 1000, $same, 2120, $log);
    assert_same(gmdate('Y-m-d H:i:s', 2120), $kill['oom_at']);
    assert_same('php-fpm8.4 (pid 4312, 793 MB, uid 100012)', $kill['oom_detail']);
    $rebooted = Resources::oom(0, 5000, $kill, 6000, $log);
    assert_same($kill['oom_at'], $rebooted['oom_at'], 'a reboot resets the counter without a false kill');
    assert_same(['oom_kill' => 4, 'pgfault' => 12], Resources::vmstat("oom_kill 4\npgfault 12\n"));
});

test('resources: a failed unit\'s alert says why, in its own words', function () {
    $log = "Starting audit-rules.service - Load Audit Rules...\nNo rules\nError sending add rule data request (No such file or directory)\nThere was an error in line 31 of /etc/audit/audit.rules\naudit-rules.service: Main process exited, code=exited, status=1/FAILURE\naudit-rules.service: Failed with result 'exit-code'.\nFailed to start audit-rules.service - Load Audit Rules.";
    assert_same("Error sending add rule data request (No such file or directory)\nThere was an error in line 31 of /etc/audit/audit.rules", Resources::why($log));
    assert_same("one\ntwo", Resources::why("Started x.service.\none\ntwo\n"), 'no errors: the last lines');
    assert_same('', Resources::why(''));
    [$row] = array_values(array_filter(Resources::problems(['failed' => ['audit-rules.service'], 'failed_why' => ['audit-rules.service' => Resources::why($log)]], 'control', 1_800_000_000), static fn ($p) => $p[0] === 'failed'));
    assert_true(str_contains($row[3], "audit-rules.service said:\nError sending add rule data request") && str_contains($row[3], 'reset-failed'), $row[3]);
    assert_same('warning', $row[1], 'not one of ours');
});

test('resources: what each reading raises, and how bad', function () {
    $now = 1_800_000_000;
    $p = Resources::problems([
        'failed' => ['managehost-sentinel.service'],
        'inodes' => ['mount' => '/', 'pct' => 96],
        'files' => ['used' => 8100, 'max' => 10000, 'pct' => 81],
        'mysql' => ['connected' => 151, 'max' => 151, 'pct' => 100, 'refused' => 2],
        'oom_at' => gmdate('Y-m-d H:i:s', $now - 600), 'oom_detail' => 'mysqld (pid 1)', 'oom_count' => 1,
    ], 'web1', $now);
    $by = [];
    foreach ($p as [$key, $sev, $subject]) {
        $by[explode(':', $key)[0]] = [$sev, $subject];
    }
    assert_same('critical', $by['failed'][0], 'one of ours');
    assert_same('managehost-sentinel.service has failed on web1', $by['failed'][1]);
    assert_same('critical', $by['inodes'][0]);
    assert_same('warning', $by['files'][0]);
    assert_true(str_contains($by['mysql'][1], 'refused 2 connection') && $by['mysql'][0] === 'critical');
    assert_same('web1 ran out of memory and killed a process', $by['oom'][1]);
    assert_same('warning', Resources::problems(['failed' => ['someapp.service']], 'web1', $now)[0][1], 'other units: warning');
    assert_same([], Resources::problems(['failed' => [], 'inodes' => ['mount' => '/', 'pct' => 40], 'oom_at' => gmdate('Y-m-d H:i:s', $now - 7200)], 'web1', $now), 'an old kill has cleared');
});

test('domain watch: RDAP gives expiry, registrar and nameservers; registered domains are found without the suffix list', function () {
    $r = DomainWatch::parseRdap([
        'events' => [['eventAction' => 'registration', 'eventDate' => '2015-03-01T00:00:00Z'], ['eventAction' => 'expiration', 'eventDate' => '2027-03-01T12:00:00Z']],
        'nameservers' => [['ldhName' => 'Uma.NS.Cloudflare.com.'], ['ldhName' => 'bob.ns.cloudflare.com']],
        'status' => ['client transfer prohibited', 'active'],
        'entities' => [['roles' => ['registrar'], 'handle' => '1068', 'vcardArray' => ['vcard', [['version', [], 'text', '4.0'], ['fn', [], 'text', 'NameCheap, Inc.']]]]],
    ]);
    assert_same('2027-03-01 12:00:00', $r['expires_at']);
    assert_same(['bob.ns.cloudflare.com', 'uma.ns.cloudflare.com'], $r['nameservers']);
    assert_same('NameCheap, Inc.', $r['registrar']);
    assert_same(['client transfer prohibited', 'active'], $r['statuses']);
    assert_same('IANA #9', DomainWatch::parseRdap(['entities' => [['roles' => ['registrar'], 'handle' => '9']]])['registrar']);

    assert_same('example.com', DomainWatch::registrable('shop.www.Example.com.'));
    assert_same('scouts.org.uk', DomainWatch::registrable('www.scouts.org.uk'));
    assert_same('example.co.uk', DomainWatch::registrable('example.co.uk'));
    assert_same('example.io', DomainWatch::registrable('api.example.io'));
    assert_same(null, DomainWatch::registrable('localhost'));
    assert_same(null, DomainWatch::registrable('203.0.113.9'));
});

test('domain watch: Cloudflare\'s own certificates are expected; anything else issued for a customer\'s names is not', function () {
    $cf = ['issuer' => ['friendly_name' => 'Google Trust Services WE1'], 'dns_names' => ['example.com', '*.example.com']];
    assert_true(DomainWatch::expected($cf, 'example.com'));
    assert_true(DomainWatch::expected(['issuer' => ['name' => 'C=US, O=Let\'s Encrypt, CN=E6'], 'dns_names' => ['*.example.com', 'example.com']], 'example.com'));
    assert_true(!DomainWatch::expected(['issuer' => ['friendly_name' => 'Let\'s Encrypt E6'], 'dns_names' => ['shop.example.com']], 'example.com'), 'a single name by HTTP validation');
    assert_true(!DomainWatch::expected(['issuer' => ['friendly_name' => 'ZeroSSL ECC Domain Secure Site CA'], 'dns_names' => ['example.com', '*.example.com']], 'example.com'));
    // A site on the WILDYE edge: its edges get Let's Encrypt certificates for its names themselves.
    $ours = ['example.com', 'www.example.com'];
    assert_true(DomainWatch::expected(['issuer' => ['friendly_name' => 'Let\'s Encrypt E6'], 'dns_names' => ['example.com']], 'example.com', $ours), 'the edge\'s own certificate');
    assert_true(!DomainWatch::expected(['issuer' => ['friendly_name' => 'Let\'s Encrypt E6'], 'dns_names' => ['example.com', 'admin.example.com']], 'example.com', $ours), 'not with a name the platform doesn\'t serve');
    assert_true(!DomainWatch::expected(['issuer' => ['friendly_name' => 'ZeroSSL ECC Domain Secure Site CA'], 'dns_names' => ['example.com']], 'example.com', $ours), 'not from another CA');
    $saved = Config::all();
    Config::set(Config::merge($saved, ['domains' => ['ct_ignore' => ['mail.example.com']]]));
    assert_true(DomainWatch::expected(['issuer' => ['friendly_name' => 'Let\'s Encrypt R11'], 'dns_names' => ['mail.example.com']], 'example.com'), 'a name the customer uses elsewhere');
    Config::set($saved);
});
