<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;

/**
 * On each server that hosts sites: who may reach the sites and how the
 * visitor's address is found.
 *
 *  - nginx takes the visitor's address from CF-Connecting-IP only when the
 *    request comes from Cloudflare or a WILDYE edge server (the edge sets that
 *    header itself and never passes on a visitor's own);
 *  - $mh_edge_key_ok is 1 when the request carries the edge's key
 *    (X-WFW-Key), so sites on the WILDYE firewall refuse anyone going round it
 *    (edge-key.conf, root only, as the key is a secret);
 *  - with ManageHost's server firewall on, ports 80 and 443 take Cloudflare
 *    and the edge servers only, unless a site here is set to "direct".
 */
final class EdgeTrust
{
    public static function keyConf(): string
    {
        return (string) Config::get('paths.edge_key_conf', '/etc/nginx/managehost/edge-key.conf');
    }

    public static function realipConf(): string
    {
        return (string) Config::get('paths.realip_conf', '/etc/nginx/managehost/cloudflare-realip.conf');
    }

    public static function stateFile(): string
    {
        return (string) Config::get('paths.edge_trust', '/etc/managehost/edge-trust.json');
    }

    public static function cloudflareFile(): string
    {
        return '/etc/managehost/cloudflare-ips.txt';
    }

    /**
     * Cloudflare's ranges: those mh cloudflare-ips saved, or else those the
     * current real-IP config already trusts (so they are never dropped).
     * @return list<string>
     */
    public static function cloudflareRanges(): array
    {
        $ranges = array_values(array_filter(array_map('trim', @file(self::cloudflareFile()) ?: []), [EdgeConfig::class, 'cidr']));
        if ($ranges === [] && preg_match_all('/^set_real_ip_from\s+([0-9a-f.:\/]+);(?!.*WILDYE)/mi', (string) @file_get_contents(self::realipConf()), $m)) {
            $ranges = array_values(array_filter($m[1], [EdgeConfig::class, 'cidr']));
        }
        return $ranges;
    }

    /** @return array{edges: list<string>, open: bool} what was last applied */
    public static function state(): array
    {
        $s = json_decode((string) @file_get_contents(self::stateFile()), true);
        return [
            'edges' => array_values(array_filter(array_map('strval', (array) ($s['edges'] ?? [])), [EdgeConfig::class, 'cidr'])),
            'open' => (bool) ($s['open'] ?? false),
        ];
    }

    /** Ports 80/443 open to everyone: a site here is direct (or moving to or from it). */
    public static function needsOpen(Database $db): bool
    {
        return (bool) $db->scalar("SELECT 1 FROM sites WHERE edge = 'direct' OR edge_target = 'direct' LIMIT 1");
    }

    /**
     * The server job (server.edge_trust): write the key, the trusted addresses
     * and the firewall, then reload nginx.
     * @param list<string> $edges
     */
    public static function apply(System $system, Database $db, string $sealedKey, array $edges): void
    {
        $key = Sealer::fromNode($sealedKey);
        if (!preg_match('/^[0-9a-f]{64}$/', $key)) {
            throw new ProvisioningException('The edge key is unreadable');
        }
        $edges = array_values(array_filter(array_map('strval', $edges), [EdgeConfig::class, 'cidr']));
        $open = self::needsOpen($db);
        $system->ensureDir(dirname(self::keyConf()), 0755, 'root', 'root');
        $system->writeFile(self::keyConf(), self::keyConfig($key), 0600, 'root', 'root');
        // The state file sits in /etc/managehost, which the panel's pool reads (group managehost):
        // only create the directory if it's missing, never change an existing one's owner or mode.
        if (!is_dir(dirname(self::stateFile()))) {
            $system->ensureDir(dirname(self::stateFile()), 0750, 'root', 'root');
        }
        $system->writeFile(self::stateFile(), json_encode(['edges' => $edges, 'open' => $open], JSON_THROW_ON_ERROR) . "\n", 0640, 'root', 'root');
        $ranges = self::cloudflareRanges();
        if ($ranges === []) {
            throw new ProvisioningException('Cloudflare\'s addresses aren\'t known on this server yet: run mh cloudflare-ips on it, then retry');
        }
        $system->writeFile(self::realipConf(), self::realipConfig($ranges, $edges, true), 0644, 'root', 'root');
        $system->run(['nginx', '-t', '-q']);
        $system->reloadService('nginx');
        $system->log('nginx trusts ' . count($edges) . ' edge address(es) and checks the edge key');
        if (self::ufwManaged($system)) {
            self::applyUfw($system, $ranges, $edges, $open);
        }
    }

    public static function keyConfig(string $key): string
    {
        if (!preg_match('/^[0-9a-f]{64}$/', $key)) {
            throw new \InvalidArgumentException('bad edge key');
        }
        return "# Managed by ManageHost. 1 when a request carries the WILDYE edge's key.\n"
            . "map \$http_x_wfw_key \$mh_edge_key_ok {\n    default 0;\n    \"{$key}\" 1;\n}\n";
    }

    /**
     * nginx's real_ip settings: the visitor's address comes from
     * CF-Connecting-IP when Cloudflare or an edge server sent the request.
     * @param list<string> $cloudflare
     * @param list<string> $edges
     */
    public static function realipConfig(array $cloudflare, array $edges, bool $withKey): string
    {
        $conf = "# Managed by ManageHost (mh cloudflare-ips, server.edge_trust). Cloudflare's ranges and the WILDYE edge servers.\n";
        foreach ($cloudflare as $r) {
            if (EdgeConfig::cidr($r)) {
                $conf .= "set_real_ip_from {$r};\n";
            }
        }
        foreach ($edges as $e) {
            if (EdgeConfig::cidr($e)) {
                $conf .= "set_real_ip_from {$e}; # WILDYE edge\n";
            }
        }
        $conf .= "real_ip_header CF-Connecting-IP;\n";
        if ($withKey) {
            $conf .= 'include ' . self::keyConf() . ";\n";
        } else {
            // No key yet: nothing carries it.
            $conf .= "map \$http_x_wfw_key \$mh_edge_key_ok { default 0; }\n";
        }
        return $conf;
    }

    /** The firewall's web rules, as ufw arguments. @param list<string> $cloudflare @param list<string> $edges @return list<list<string>> */
    public static function ufwRules(array $cloudflare, array $edges, bool $open, bool $ipv6 = true): array
    {
        if ($open) {
            return [['allow', 'proto', 'tcp', 'from', 'any', 'to', 'any', 'port', '80,443', 'comment', 'managehost-cf direct sites']];
        }
        $rules = [];
        foreach ([...$cloudflare, ...$edges] as $r) {
            if (!EdgeConfig::cidr($r) || (!$ipv6 && str_contains($r, ':'))) {
                continue;
            }
            $rules[] = ['allow', 'proto', 'tcp', 'from', $r, 'to', 'any', 'port', '80,443', 'comment', in_array($r, $edges, true) ? 'managehost-cf wildye edge' : 'managehost-cf'];
        }
        return $rules;
    }

    /** ManageHost manages the server firewall's web rules (installed with --firewall). */
    public static function ufwManaged(System $system): bool
    {
        if (!is_executable('/usr/sbin/ufw')) {
            return false;
        }
        [, $status] = $system->run(['ufw', 'status'], false);
        return str_contains($status, 'managehost-cf');
    }

    /** Replace ManageHost's web rules. @param list<string> $cloudflare @param list<string> $edges */
    public static function applyUfw(System $system, array $cloudflare, array $edges, bool $open): void
    {
        $rules = self::ufwRules($cloudflare, $edges, $open, $system->ipv6Available());
        if ($rules === []) {
            return; // never leave the sites unreachable because a list was empty
        }
        // The new rules first, then the old ones go: no moment with neither.
        foreach ($rules as $r) {
            $system->run(['ufw', ...$r], false);
        }
        [, $now] = $system->run(['ufw', 'status', 'numbered'], false);
        $wantedFrom = array_map(static fn ($r) => $r[4], $rules);
        $numbers = [];
        foreach (explode("\n", $now) as $line) {
            if (!str_contains($line, 'managehost-cf') || !preg_match('/^\[\s*(\d+)\]/', $line, $m)) {
                continue;
            }
            $from = preg_match('/ALLOW IN\s+(\S+)/', $line, $f) ? $f[1] : '';
            $from = $from === 'Anywhere' ? 'any' : $from;
            if (!in_array($from, $wantedFrom, true)) {
                $numbers[] = (int) $m[1];
            }
        }
        rsort($numbers);
        foreach ($numbers as $n) {
            $system->run(['ufw', '--force', 'delete', (string) $n], false);
        }
        $system->log($open ? 'firewall: ports 80/443 open to everyone (a site here is direct)' : 'firewall: ports 80/443 accept Cloudflare and the WILDYE edge servers only');
    }
}
