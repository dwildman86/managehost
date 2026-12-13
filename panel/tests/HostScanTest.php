<?php
declare(strict_types=1);

use ManageHost\Security\HostChecks;
use ManageHost\Security\Integrity;
use ManageHost\Security\Malware;

test('integrity: AIDE\'s report lists added, removed and changed files, not directories', function () {
    $report = <<<'TXT'
Start timestamp: 2026-12-11 07:29:43 +0000 (AIDE 0.18.6)
AIDE found differences between database and filesystem!!

Summary:
  Total number of entries:	75525
  Added entries:		1
  Removed entries:		1
  Changed entries:		2

---------------------------------------------------
Added entries:
---------------------------------------------------

f+++++++++++++++++: /usr/local/bin/evil

---------------------------------------------------
Removed entries:
---------------------------------------------------

f-----------------: /usr/sbin/old tool

---------------------------------------------------
Changed entries:
---------------------------------------------------

f > ... mc .H..   : /etc/chrony/chrony.conf
d = ... mc . ..   : /usr/local/bin

---------------------------------------------------
Detailed information about changes:
---------------------------------------------------

File: /etc/chrony/chrony.conf
 Size      : 2230                             | 2234
TXT;
    assert_same(['added' => ['/usr/local/bin/evil'], 'removed' => ['/usr/sbin/old tool'], 'changed' => ['/etc/chrony/chrony.conf']], Integrity::parseAide($report));
    assert_same(['added' => [], 'removed' => [], 'changed' => []], Integrity::parseAide("Start timestamp: x\nAIDE found NO differences between database and filesystem. Looks okay!!\n"));
});

test('integrity: dpkg --verify flags packaged programs whose checksum changed, not edited config files', function () {
    $out = "??5??????   /usr/bin/true\n??5?????? c /etc/chrony/chrony.conf\nmissing     /usr/share/doc/coreutils/NEWS.gz\n?????????   /usr/bin/x\n";
    assert_same(['/usr/bin/true'], Integrity::parseDpkgVerify($out));
    // Files that already failed at the baseline are reported only if they change again.
    $hash = static fn (string $p): string => ['/a' => 'h1', '/b' => 'h2-new', '/c' => 'h3'][$p];
    assert_same(['/b', '/c'], Integrity::newFailures(['/a', '/b', '/c'], ['/a' => 'h1', '/b' => 'h2'], $hash));
});

test('integrity: dpkg -S tells which paths a package owns', function () {
    $out = "coreutils: /usr/bin/true\nlibc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6\nlibc6:amd64, libc6:i386: /usr/share/doc/libc6\ndiversion by dash from: /bin/sh\n";
    assert_same(['/usr/bin/true', '/usr/lib/x86_64-linux-gnu/libc.so.6', '/usr/share/doc/libc6'], array_keys(Integrity::parseDpkgSearch($out)));
    assert_same('3 added, 1 packaged files failing dpkg --verify', Integrity::summary(['counts' => ['added' => 3, 'removed' => 0, 'changed' => 0, 'packages' => 1]]));
});

test('malware: clamscan findings, and which site they belong to', function () {
    $out = "/home/sites/shop_a1/current/public/x.php: Php.Webshell.Generic-1 FOUND\n/home/sites/blog: dir: OK\nLibClamAV Warning: something\n/home/sites/blog_b2/shared/up/eicar.txt: Win.Test.EICAR_HDB-1 FOUND\n";
    $found = Malware::parse($out);
    assert_same([['path' => '/home/sites/shop_a1/current/public/x.php', 'signature' => 'Php.Webshell.Generic-1'], ['path' => '/home/sites/blog_b2/shared/up/eicar.txt', 'signature' => 'Win.Test.EICAR_HDB-1']], $found);
    assert_same('shop_a1', Malware::siteOf($found[0]['path'], '/home/sites/'));
    assert_same(null, Malware::siteOf('/tmp/x', '/home/sites'));
});

test('host checks: integrity and malware states, including stale results', function () {
    $now = (int) strtotime('2026-12-11T12:00:00Z');
    assert_same(['integrity' => 'off', 'integrity_detail' => ''], HostChecks::integrity(false, $now));
    assert_same('none', HostChecks::integrity(null, $now)['integrity']);
    assert_same('clean', HostChecks::integrity(['status' => 'clean', 'checked_at' => '2026-12-11T03:00:00Z'], $now)['integrity']);
    assert_same('stale', HostChecks::integrity(['status' => 'clean', 'checked_at' => '2026-12-01T03:00:00Z'], $now)['integrity']);
    $changed = HostChecks::integrity(['status' => 'changed', 'checked_at' => '2026-12-01T03:00:00Z', 'changed' => ['/etc/a'], 'added' => ['/usr/local/bin/x'], 'counts' => ['added' => 1, 'removed' => 0, 'changed' => 1, 'packages' => 0]], $now);
    assert_same('changed', $changed['integrity'], 'changes stay reported even when old');
    assert_same('1 added, 1 changed: /etc/a, /usr/local/bin/x', $changed['integrity_detail']);

    $m = HostChecks::malware(['status' => 'found', 'checked_at' => '2026-12-11T03:00:00Z', 'found' => [['path' => '/home/sites/a/x.php', 'signature' => 'Php.Shell']]], 'current', $now);
    assert_same(['malware' => 'found', 'malware_detail' => '1 file(s): /home/sites/a/x.php (Php.Shell)', 'av_signatures' => 'current'], $m);
    assert_same('stale', HostChecks::malware(['status' => 'clean', 'checked_at' => '2026-12-01T03:00:00Z', 'found' => []], 'stale', $now)['malware']);
    assert_same('skipped', HostChecks::malware(['status' => 'skipped', 'checked_at' => '2026-12-11T03:00:00Z', 'error' => 'Only 800 MB'], 'current', $now)['malware']);
    assert_same('off', HostChecks::malware(false, 'off', $now)['malware']);
});

test('vulnerability scan: OVAL definitions that apply become ranked findings', function () {
    $xml = <<<'XML'
<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions>
  <definition id="oval:com.ubuntu.noble:def:1" class="patch"><metadata><title>USN-9000-1 -- OpenSSL vulnerabilities</title>
    <description>It was discovered that OpenSSL mishandled things. (CVE-2026-1)  Update Instructions:  Run `sudo pro fix USN-9000-1`</description>
    <advisory><severity>High</severity><cve priority="high" cvss_score="7.5">CVE-2026-1</cve><cve priority="medium" cvss_score="5.3">CVE-2026-2</cve></advisory></metadata>
    <criteria><criterion test_ref="t1" comment="openssl source package in noble, is affected and has been fixed (note: '3.0.13-0ubuntu3.5')." /></criteria></definition>
  <definition id="oval:com.ubuntu.noble:def:2" class="patch"><metadata><title>USN-9001-1 -- libheif vulnerability</title><description>DoS.</description>
    <advisory><severity>Medium</severity><cve cvss_score="6.5">CVE-2026-3</cve></advisory></metadata>
    <criteria><criterion test_ref="t2" comment="libheif source package in esm-apps/noble, is affected and has been fixed." /></criteria></definition>
  <definition id="oval:com.ubuntu.noble:def:3" class="patch"><metadata><title>USN-9002-1 -- not installed</title><advisory><severity>Critical</severity></advisory></metadata></definition>
</definitions></oval_definitions>
XML;
    $file = tempnam(sys_get_temp_dir(), 'oval');
    file_put_contents($file, $xml);
    $true = \ManageHost\Security\VulnScan::parseOscap("Definition oval:com.ubuntu.noble:def:3: false\nDefinition oval:com.ubuntu.noble:def:2: true\nDefinition oval:com.ubuntu.noble:def:1: true\nEvaluation done.\n");
    assert_same(['oval:com.ubuntu.noble:def:2', 'oval:com.ubuntu.noble:def:1'], array_keys($true));
    $found = \ManageHost\Security\VulnScan::ovalFindings($file, $true);
    unlink($file);
    assert_same(2, count($found));
    assert_same(['high', 'USN-9000-1', 'OpenSSL vulnerabilities (openssl)', 7.5], [$found[0]['severity'], $found[0]['ref'], $found[0]['title'], $found[0]['cvss']], 'high first');
    assert_true(str_contains($found[0]['detail'], 'CVE-2026-1, CVE-2026-2') && !str_contains($found[0]['detail'], 'pro fix'));
    assert_same('medium', $found[1]['severity']);
    assert_true(str_contains($found[1]['fix'], 'Ubuntu Pro'), 'ESM-only fixes say so');
    assert_same('low', \ManageHost\Security\VulnScan::ubuntuSeverity('Negligible'));
    assert_same('medium', \ManageHost\Security\VulnScan::ubuntuSeverity('Untriaged'));
});

test('vulnerability scan: composer audit findings', function () {
    $json = '{"advisories":{"guzzlehttp/guzzle":[{"advisoryId":"PKSA-1","packageName":"guzzlehttp/guzzle","affectedVersions":"<7.4.5","title":"Cookie leak","cve":"CVE-2022-31042","link":"https://example.test/a","severity":"high"},{"advisoryId":"PKSA-2","title":"Other","cve":null,"severity":null}]},"abandoned":[]}';
    $found = \ManageHost\Security\VulnScan::parseComposerAudit($json);
    assert_same(['high', 'CVE-2022-31042', 'Cookie leak (guzzlehttp/guzzle)'], [$found[0]['severity'], $found[0]['ref'], $found[0]['title']]);
    assert_same(['medium', 'PKSA-2'], [$found[1]['severity'], $found[1]['ref']], 'unknown severity counts as medium');
    assert_same([], \ManageHost\Security\VulnScan::parseComposerAudit('{"advisories":[]}'));
    assert_same(null, \ManageHost\Security\VulnScan::parseComposerAudit('Composer could not find a composer.json'));
});

test('vulnerability scan: nmap results judged against the ports the platform uses', function () {
    $xml = <<<'XML'
Starting Nmap
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/>
  <script id="ssl-enum-ciphers"><table key="TLSv1.2"></table><table key="TLSv1.3"></table><elem key="least strength">A</elem></script></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/>
  <script id="ssl-enum-ciphers"><table key="TLSv1.0"></table><table key="TLSv1.2"></table><elem key="least strength">C</elem></script></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis key-value store"/></port>
<port protocol="tcp" portid="25"><state state="filtered"/></port>
</ports></host></nmaprun>
XML;
    $parsed = \ManageHost\Security\VulnScan::parseNmap($xml);
    assert_same(['192.0.2.10'], array_keys($parsed));
    assert_same([22, 443, 8443, 6379], array_column($parsed['192.0.2.10'], 'port'), 'only open ports');
    $f = \ManageHost\Security\VulnScan::networkFindings($parsed['192.0.2.10'], [22, 80, 443, 3306]);
    $summary = array_map(static fn ($x) => "{$x['severity']} {$x['ref']}", $f);
    assert_same(['medium port 8443', 'high tls 8443', 'high port 6379'], $summary);
    assert_same([], \ManageHost\Security\VulnScan::parseNmap('nmap: failed'));
});

test('integrity: files the panel wrote or removed itself are explained; edited by anyone else, still reported', function () {
    $found = ['added' => ['/etc/managehost-waf/sites/new.test.conf', '/usr/local/bin/evil'],
        'removed' => ['/etc/managehost-redis/gone.conf', '/etc/ssh/sshd_config.d/x.conf'],
        'changed' => ['/etc/managehost-waf/sites/scouts.test.conf', '/etc/managehost-waf/sites/edited.test.conf', '/etc/managehost-waf/sites/chmod.test.conf', '/etc/nginx/nginx.conf']];
    $as = fn (string $c, int $mode = 0644) => ['sha256' => hash('sha256', $c), 'mode' => $mode, 'uid' => 0, 'gid' => 0];
    $managed = [
        '/etc/managehost-waf/sites/new.test.conf' => $as('new'),
        '/etc/managehost-waf/sites/scouts.test.conf' => $as('rules v2'),
        '/etc/managehost-waf/sites/edited.test.conf' => $as('rules'),
        '/etc/managehost-waf/sites/chmod.test.conf' => $as('rules'),
        '/etc/managehost-redis/gone.conf' => null,
    ];
    $now = [
        '/etc/managehost-waf/sites/new.test.conf' => $as('new'),
        '/etc/managehost-waf/sites/scouts.test.conf' => $as('rules v2'),
        '/etc/managehost-waf/sites/edited.test.conf' => $as('rules + SecRuleEngine Off'),
        '/etc/managehost-waf/sites/chmod.test.conf' => $as('rules', 0666),
        '/etc/nginx/nginx.conf' => $as('x'),
        '/usr/local/bin/evil' => $as('x'),
    ];
    $r = Integrity::explainManaged($found, $managed, fn (string $p) => $now[$p] ?? null);
    assert_same(3, $r['count'], 'new, scouts and the removed redis file are explained');
    assert_same(['added' => ['/usr/local/bin/evil'], 'removed' => ['/etc/ssh/sshd_config.d/x.conf'],
        'changed' => ['/etc/managehost-waf/sites/edited.test.conf', '/etc/managehost-waf/sites/chmod.test.conf', '/etc/nginx/nginx.conf']], $r['found']);
    // A removed file the panel wrote back (or someone recreated) is not "removed by the panel".
    $r = Integrity::explainManaged(['added' => [], 'changed' => [], 'removed' => ['/etc/managehost-redis/gone.conf']], $managed, fn () => $as('back'));
    assert_same(['/etc/managehost-redis/gone.conf'], $r['found']['removed']);
});

test('integrity: the record of what the panel wrote is kept under /etc only, where monitoring is set up, and starts again', function () {
    $dir = sys_get_temp_dir() . '/mh-integrity-' . bin2hex(random_bytes(4));
    $saved = \ManageHost\Core\Config::all();
    \ManageHost\Core\Config::set(\ManageHost\Core\Config::merge($saved, ['paths' => ['integrity' => $dir]]));
    try {
        Integrity::recordManaged('/etc/managehost-waf/sites/a.conf', 'x');
        assert_same([], Integrity::managed(), 'no state directory: nothing recorded');
        mkdir($dir, 0750, true);
        Integrity::recordManaged('/etc/managehost-waf/sites/a.conf', 'x', 0644);
        Integrity::recordManaged('/home/sites/b/public/index.php', 'x');
        Integrity::recordManaged('/etc/managehost-redis/r.conf', null);
        $m = Integrity::managed();
        assert_same(['/etc/managehost-waf/sites/a.conf', '/etc/managehost-redis/r.conf'], array_keys($m));
        assert_same([hash('sha256', 'x'), 0644], [$m['/etc/managehost-waf/sites/a.conf']['sha256'], $m['/etc/managehost-waf/sites/a.conf']['mode']]);
        assert_same(null, $m['/etc/managehost-redis/r.conf']);
        assert_same('600', decoct(fileperms("{$dir}/managed.json") & 0777));
    } finally {
        \ManageHost\Core\Config::set($saved);
        @unlink("{$dir}/managed.json");
        @rmdir($dir);
    }
});
