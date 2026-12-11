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
