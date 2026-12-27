<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Provisioning\AppPresets;

/**
 * Sites whose DNS the customer keeps with their own provider. They point the
 * site's names at the WILDYE edge servers' addresses (A and AAAA records);
 * the edges get the public certificate themselves, and route to the site's
 * servers like any other site.
 *
 * The panel writes nothing to their DNS, so it checks it instead: public DNS
 * is looked up every 10 minutes and the site's Edge page says what to set.
 * When an edge is replaced, the old one keeps serving until no such domain
 * points at it, and the customers are told the new addresses.
 */
final class OwnDns
{
    public const FEATURE = 'origin_ca_pem';
    private const CHECK_EVERY = 600;

    /** @var (\Closure(string, string): list<string>)|null tests: addresses a name resolves to, by type (A or AAAA) */
    public static ?\Closure $resolve = null;

    /** Why a site on this domain can't keep its own DNS, or null. */
    public static function cannot(Database $db, string $domain, int $userId): ?string
    {
        if ((new EdgeNodes($db))->inService() === []) {
            return 'Keeping your own DNS needs the WILDYE edge, and no edge server is in service yet.';
        }
        $labels = explode('.', $domain);
        while (count($labels) >= 2) {
            $z = $db->first('SELECT name, user_id, dns_provider FROM zones WHERE name = ?', [implode('.', $labels)]);
            if ($z !== null && $z['dns_provider'] !== 'external') {
                return (int) $z['user_id'] === $userId
                    ? "We already host {$z['name']}'s DNS, so this site's records are written there: choose \"We host the DNS\"."
                    : "{$z['name']} is already on the platform under another account.";
            }
            array_shift($labels);
        }
        return null;
    }

    /** The zone row for a site on the customer's own DNS (one per domain). */
    public static function zone(Database $db, string $domain, int $userId): int
    {
        $z = $db->first('SELECT id, user_id, dns_provider FROM zones WHERE name = ?', [$domain]);
        if ($z !== null) {
            if ((int) $z['user_id'] !== $userId || $z['dns_provider'] !== 'external') {
                throw new \ManageHost\Core\ValidationException(['dns' => "{$domain} is already on the platform."]);
            }
            return (int) $z['id'];
        }
        return $db->insert('zones', [
            'user_id' => $userId, 'name' => $domain, 'cf_zone_id' => null, 'status' => 'active', 'dns_provider' => 'external',
            'name_servers' => '[]', 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /** Whether an edge can check servers holding the platform CA's certificates. @param array<string, mixed> $node */
    public static function edgeSupports(array $node): bool
    {
        $r = json_decode((string) ($node['report'] ?? ''), true);
        return is_array($r) && in_array(self::FEATURE, (array) ($r['features'] ?? []), true);
    }

    /** @param array<string, mixed> $site @return list<string> */
    public static function names(array $site): array
    {
        return (int) ($site['include_www'] ?? 0) ? [(string) $site['domain'], 'www.' . $site['domain']] : [(string) $site['domain']];
    }

    /**
     * The records the customer sets: every name, at every edge server in service.
     * @param array<string, mixed> $site
     * @return list<array{name: string, type: string, content: string}>
     */
    public static function records(Database $db, array $site): array
    {
        $out = [];
        $nodes = (new EdgeNodes($db))->inService();
        foreach (self::names($site) as $name) {
            foreach ($nodes as $n) {
                $out[] = ['name' => $name, 'type' => 'A', 'content' => (string) $n['ipv4']];
            }
            foreach ($nodes as $n) {
                if (!empty($n['ipv6'])) {
                    $out[] = ['name' => $name, 'type' => 'AAAA', 'content' => strtolower((string) $n['ipv6'])];
                }
            }
        }
        return $out;
    }

    /**
     * Look up the site's names in public DNS and record what's wrong, if anything.
     * @param array<string, mixed> $site
     * @return array{ok: bool, message: string, found: array<string, array{A: list<string>, AAAA: list<string>}>}
     */
    public function check(Database $db, array $site, ?int $now = null): array
    {
        $now ??= time();
        $current = [];
        $old = [];
        foreach ($db->all("SELECT name, ipv4, ipv6, status FROM edge_nodes WHERE provider_state IS NULL OR provider_state <> 'destroyed'") as $n) {
            foreach ([$n['ipv4'], $n['ipv6']] as $ip) {
                if (!empty($ip)) {
                    $key = self::norm((string) $ip);
                    if ($n['status'] === 'active') {
                        $current[$key] = (string) $n['name'];
                    } else {
                        $old[$key] = (string) $n['name'];
                    }
                }
            }
        }
        $problems = [];
        $advice = [];
        $found = [];
        foreach (self::names($site) as $name) {
            $a = self::lookup($name, 'A');
            $aaaa = self::lookup($name, 'AAAA');
            $found[$name] = ['A' => $a, 'AAAA' => $aaaa];
            if ($a === [] && $aaaa === []) {
                $problems[] = "{$name} doesn't resolve yet";
                continue;
            }
            foreach ([...$a, ...$aaaa] as $ip) {
                $k = self::norm($ip);
                if (isset($old[$k])) {
                    $problems[] = "{$name} still points at {$ip}, an edge server being replaced";
                } elseif (!isset($current[$k])) {
                    $problems[] = "{$name} points at {$ip}, which isn't a WILDYE edge server";
                }
            }
            $missing = array_diff(array_keys($current), array_map(self::norm(...), [...$a, ...$aaaa]));
            if ($missing !== [] && !array_filter($problems, static fn ($p) => str_starts_with($p, $name . ' '))) {
                $advice[] = "{$name} is missing " . implode(', ', $missing) . ': add it, so visitors still get through if one edge server fails';
            }
        }
        $ok = $problems === [];
        $message = $ok ? ($advice ? implode('. ', $advice) . '.' : 'Points at every WILDYE edge server.') : implode('. ', $problems) . '.';
        $db->update('sites', ['dns_check_at' => gmdate('Y-m-d H:i:s', $now), 'dns_check_ok' => $ok ? 1 : 0, 'dns_check_message' => mb_substr($message, 0, 500)], 'id = ?', [$site['id']]);
        return ['ok' => $ok, 'message' => $message, 'found' => $found];
    }

    /** Every 10 minutes, each site on its owner's DNS. @return list<string> */
    public function tick(Database $db, ?int $now = null): array
    {
        $now ??= time();
        $log = [];
        $due = $db->all(
            "SELECT s.* FROM sites s JOIN zones z ON z.id = s.zone_id WHERE z.dns_provider = 'external' AND s.status IN ('active','suspended')
               AND (s.dns_check_at IS NULL OR s.dns_check_at < ?) ORDER BY s.dns_check_at LIMIT 20",
            [gmdate('Y-m-d H:i:s', $now - self::CHECK_EVERY)],
        );
        foreach ($due as $site) {
            $before = $site['dns_check_ok'];
            $r = $this->check($db, $site, $now);
            if ($before !== null && (int) $before !== ($r['ok'] ? 1 : 0)) {
                $log[] = "{$site['domain']}: " . ($r['ok'] ? 'DNS points at the edge again' : 'DNS no longer points at the edge: ' . $r['message']);
            }
        }
        return $log;
    }

    /**
     * Domains on their owners' DNS that still resolve to this edge's addresses.
     * @param array<string, mixed> $node
     * @return list<array<string, mixed>> the sites
     */
    public function pointingAt(Database $db, array $node): array
    {
        $mine = array_map(self::norm(...), array_filter([(string) $node['ipv4'], (string) ($node['ipv6'] ?? '')]));
        $out = [];
        foreach ($db->all("SELECT s.* FROM sites s JOIN zones z ON z.id = s.zone_id WHERE z.dns_provider = 'external' AND s.status <> 'deleting'") as $site) {
            foreach (self::names($site) as $name) {
                if (array_intersect($mine, array_map(self::norm(...), [...self::lookup($name, 'A'), ...self::lookup($name, 'AAAA')])) !== []) {
                    $out[] = $site;
                    break;
                }
            }
        }
        return $out;
    }

    /**
     * An edge is being replaced or removed: tell each customer whose own DNS
     * points at it what to change.
     * @param array<string, mixed> $node
     * @param list<array<string, mixed>> $sites
     */
    public function tellCustomers(Database $db, array $node, array $sites): void
    {
        $notices = new \ManageHost\Security\AccountNotices($db);
        $byUser = [];
        foreach ($sites as $s) {
            $byUser[(int) $s['user_id']][] = $s;
        }
        foreach ($byUser as $userId => $list) {
            $lines = [];
            foreach ($list as $s) {
                $lines[] = "{$s['domain']}:";
                foreach (self::records($db, $s) as $r) {
                    $lines[] = "  {$r['name']}  {$r['type']}  {$r['content']}";
                }
            }
            $body = "We're replacing one of the WILDYE edge servers that your site's DNS points at ({$node['ipv4']}"
                . (!empty($node['ipv6']) ? ", {$node['ipv6']}" : '') . "). It keeps working until you change your records, "
                . "but please update them at your DNS provider so that they are exactly these:\n\n" . implode("\n", $lines)
                . "\n\nRemove any record pointing at the old addresses. Your site's Edge page in the control panel shows whether the change has reached public DNS.";
            $notices->queue($userId, 'own_dns_records', 'Update your DNS records for ' . implode(', ', array_column($list, 'domain')), $body);
        }
    }

    /** Sites that need the edge to verify a certificate from the platform's CA can't use a wildcard. @param array<string, mixed> $site */
    public static function wildcardRefused(array $site): ?string
    {
        return AppPresets::wildcardNames($site) !== []
            ? 'This app needs a wildcard certificate, which needs DNS we host. Keep it on DNS we host.'
            : null;
    }

    /** @return list<string> */
    private static function lookup(string $name, string $type): array
    {
        if (self::$resolve !== null) {
            return (self::$resolve)($name, $type);
        }
        $records = @dns_get_record($name, $type === 'A' ? DNS_A : DNS_AAAA) ?: [];
        $out = [];
        foreach ($records as $r) {
            $ip = $r['ip'] ?? $r['ipv6'] ?? null;
            if (is_string($ip) && $ip !== '') {
                $out[] = $ip;
            }
        }
        return array_values(array_unique($out));
    }

    private static function norm(string $ip): string
    {
        $bin = @inet_pton($ip);
        return $bin !== false ? (string) inet_ntop($bin) : strtolower($ip);
    }
}
