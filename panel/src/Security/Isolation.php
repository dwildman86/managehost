<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\System;

/**
 * An isolated server (Containment) on the server itself: no new outbound
 * connection except to the control server. Replies to visitors still go out
 * (they belong to connections that came in), so sites placed only here keep
 * answering until an administrator freezes them; but nothing on the server
 * can send data anywhere, fetch tools or reach the other servers.
 *
 * This only helps when the intruder isn't root (a web shell, a stolen site
 * login): root can remove it. What the control server does doesn't depend on
 * it: it locks the server's database account and takes it out of rotation.
 */
final class Isolation
{
    public const TABLE = 'managehost_isolate';

    public static function file(): string
    {
        return (string) Config::get('paths.isolation_rules', '/etc/managehost/isolate.nft');
    }

    /**
     * The nftables ruleset (pure; unit-tested).
     * @param list<string> $allow addresses that stay reachable (the control server's)
     */
    public static function ruleset(array $allow): string
    {
        $v4 = $v6 = [];
        foreach (array_unique($allow) as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $v4[] = $ip;
            } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $v6[] = $ip;
            }
        }
        $lines = [
            '# Managed by ManageHost: this server is isolated (Security checkup, Servers). Release it from the panel.',
            'table inet ' . self::TABLE . ' {}',
            'delete table inet ' . self::TABLE,
            'table inet ' . self::TABLE . ' {',
            '    chain out {',
            '        type filter hook output priority -10; policy drop;',
            '        oif "lo" accept',
            '        ct state established,related accept',
        ];
        if ($v4 !== []) {
            $lines[] = '        ip daddr { ' . implode(', ', $v4) . ' } accept';
        }
        if ($v6 !== []) {
            $lines[] = '        ip6 daddr { ' . implode(', ', $v6) . ' } accept';
        }
        $lines[] = '        counter log prefix "mh-isolated: " level warn limit rate 6/minute drop';
        $lines[] = '    }';
        $lines[] = '}';
        return implode("\n", $lines) . "\n";
    }

    /** The control server's addresses, as this server knows them. @return list<string> */
    public static function controlAddresses(Database $db): array
    {
        $out = [];
        foreach ($db->all('SELECT public_ipv4, public_ipv6, private_ip FROM egress_peers WHERE id = 1') as $r) {
            $out = [...$out, ...array_filter([(string) $r['public_ipv4'], (string) $r['public_ipv6'], (string) $r['private_ip']])];
        }
        $host = (string) Config::get('cluster.db_host', '');
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $out[] = $host;
        } elseif ($host !== '') {
            foreach ([...(array) @gethostbynamel($host)] as $ip) {
                $out[] = (string) $ip;
            }
        }
        return array_values(array_unique(array_filter($out)));
    }

    public static function apply(System $system, Database $db): void
    {
        $allow = self::controlAddresses($db);
        if ($allow === []) {
            throw new \RuntimeException('The control server\'s address is unknown here, so isolating would cut this server off for good');
        }
        $system->writeFile(self::file(), self::ruleset($allow), 0600, 'root', 'root');
        $system->run(['nft', '-f', self::file()]);
        $system->log('isolated: outbound connections now go only to the control server (' . implode(', ', $allow) . ')');
    }

    /** After a reboot: the rules file is still there, so the server stays isolated. */
    public static function reapply(System $system): void
    {
        if (is_file(self::file())) {
            $system->run(['nft', '-f', self::file()], false);
        }
    }

    public static function release(System $system): void
    {
        $system->run(['nft', 'delete', 'table', 'inet', self::TABLE], false);
        $system->removeFile(self::file());
        $system->log('released: outbound connections are no longer limited');
    }
}
