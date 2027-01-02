<?php
declare(strict_types=1);

use ManageHost\Security\HostChecks;

test('checkup: sshd -T output tells whether passwords and root sign-in are allowed', function () {
    assert_same(['ssh_password' => 'no', 'ssh_root' => 'prohibit-password'], HostChecks::sshd("port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n"));
    assert_same(['ssh_password' => 'yes', 'ssh_root' => 'yes'], HostChecks::sshd("PasswordAuthentication yes\nPermitRootLogin yes"));
    // Keyboard-interactive asks for the same password through PAM.
    assert_same('yes', HostChecks::sshd("passwordauthentication no\nkbdinteractiveauthentication yes\npermitrootlogin no")['ssh_password']);
    assert_same(['ssh_password' => 'unknown', 'ssh_root' => 'unknown'], HostChecks::sshd(''));
});

test('host checks: ufw rules against listening ports (default deny, a rule for each open port)', function () {
    $ufw = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\nNew profiles: skip\n\n"
        . "To                         Action      From\n--                         ------      ----\n"
        . "OpenSSH                    ALLOW IN    Anywhere\nNginx Full                 ALLOW IN    Anywhere\n"
        . "3306/tcp                   ALLOW IN    10.0.0.5\n6000:6002/tcp              DENY IN     Anywhere\nOpenSSH (v6)               ALLOW IN    Anywhere (v6)\n";
    $ss = "tcp   LISTEN 0      4096         0.0.0.0:22        0.0.0.0:*\n"
        . "tcp   LISTEN 0      511          0.0.0.0:443       0.0.0.0:*\n"
        . "tcp   LISTEN 0      151        10.0.0.1:3306       0.0.0.0:*\n"
        . "tcp   LISTEN 0      511        127.0.0.1:6379      0.0.0.0:*\n"
        . "tcp   LISTEN 0      4096           [::1]:9000         [::]:*\n"
        . "tcp   LISTEN 0      10                 *:6001            *:*\n"
        . "tcp   LISTEN 0      128             [::]:9100         [::]:*\n"
        . "udp   UNCONN 0      0      10.0.0.1%eth0:68        0.0.0.0:*\n"
        . "udp   UNCONN 0      0          0.0.0.0:5353      0.0.0.0:*\n";
    assert_same(['firewall_default' => 'yes', 'firewall_ports' => 'unruled', 'firewall_ports_detail' => '5353/udp, 9100/tcp'], \ManageHost\Security\HostChecks::firewallRules($ufw, $ss));
    $open = str_replace('Default: deny (incoming)', 'Default: allow (incoming)', $ufw);
    assert_same('no', \ManageHost\Security\HostChecks::firewallRules($open, '')['firewall_default']);
    assert_same('yes', \ManageHost\Security\HostChecks::firewallRules($ufw, "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n")['firewall_ports']);
    assert_same('unknown', \ManageHost\Security\HostChecks::firewallRules("Status: inactive\n", $ss)['firewall_default']);
});

test('host checks: files anyone can write, or with no owner, are listed and counted', function () {
    $found = "w /srv/www/a/shared/x.php\no /opt/old/thing\nfind: '/proc/1': No such file or directory\nw /etc/oops.conf\n";
    $r = \ManageHost\Security\HostChecks::strayFiles($found);
    assert_same('found', $r['stray_files']);
    assert_same('2 writable by anyone (/srv/www/a/shared/x.php, /etc/oops.conf); 1 without an owner or group (/opt/old/thing)', $r['stray_files_detail']);
    assert_same(['stray_files' => 'none', 'stray_files_detail' => ''], \ManageHost\Security\HostChecks::strayFiles(''));
    assert_same('unknown', \ManageHost\Security\HostChecks::strayFiles(null)['stray_files']);
});

test('host checks: Suricata not installed (edge, email servers) reads as off, not stopped', function () {
    $run = static function (bool $notFound) {
        $system = new class ($notFound) extends \ManageHost\Provisioning\System {
            public function __construct(private readonly bool $notFound)
            {
                parent::__construct();
            }

            public function run(array $command, bool $check = true, ?string $stdinFile = null, ?array $env = null): array
            {
                if ($command === ['systemctl', 'is-active', 'suricata']) {
                    return [3, "inactive\n"];
                }
                if ($command[0] === 'systemctl' && $command[1] === 'show' && end($command) === 'suricata') {
                    return [0, $this->notFound ? "not-found\n" : "loaded\n"];
                }
                return [0, ''];
            }
        };
        return (new \ManageHost\Security\HostChecks($system))->collect()['ids'];
    };
    assert_same('off', $run(true), 'not installed');
    assert_same('no', $run(false), 'installed but stopped is still a warning');
});
