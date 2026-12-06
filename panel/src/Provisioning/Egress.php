<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Outbound allowlist ("egress lock"): which outside services a site's code may connect to.
 *
 * Everything a site runs (PHP-FPM, queue workers, its scheduler, SSH sessions) runs as the
 * site's own Linux user (uid 100000 + site id). On each server:
 *
 *  - nftables (table inet managehost_egress) sends that user's new outbound connections
 *    through a per-site chain: loopback, private networks and the platform's own servers
 *    are allowed, then the addresses of the site's allowed hosts; anything else is
 *    recorded and, in enforce mode, refused (TCP reset), so it fails at once, not after a
 *    timeout. Observe mode records without refusing.
 *  - The site user's DNS lookups are redirected to a small dnsmasq resolver
 *    (managehost-egress-dns). When it answers for an allowed host (or a subdomain of
 *    one), it adds the addresses to the site's nftables set; that is how the rules
 *    follow services whose addresses change (Stripe, Cloudflare...).
 *  - Builds and the site console run with the `mh-egress` group, which is exempt, so
 *    composer and npm keep working during deploys.
 *
 * The agent applies this once a minute (and on a `site.egress` job) and collects the
 * destinations that were refused or would have been into egress_events, named from the
 * resolver's log. The ruleset is also saved to /etc/managehost/egress.nft and loaded at
 * boot, before the network and PHP start, so an enforcing site is never briefly open.
 */
final class Egress
{
    public const TABLE = 'managehost_egress';
    public const GROUP = 'mh-egress';
    public const MAX_HOSTS = 100;
    public const MAX_EVENTS_PER_RUN = 500;

    /** Services the panel offers as ticks: key => [label, domains (subdomains included), what for]. */
    public const SERVICES = [
        'stripe' => ['Stripe', ['stripe.com'], 'payments and webhooks'],
        'truelayer' => ['TrueLayer', ['truelayer.com', 'truelayer-sandbox.com'], 'open banking payments (live and sandbox)'],
        'ghostparse' => ['GhostParse', ['ghostparse.com'], 'email'],
        'wordpress' => ['WordPress.org', ['wordpress.org', 'w.org'], 'update checks, translations and plugin and theme checksums'],
        'woocommerce' => ['WooCommerce.com', ['woocommerce.com', 'wordpress.com', 'wp.com'], 'WooCommerce extensions, the marketplace and its services'],
        'paypal' => ['PayPal', ['paypal.com', 'braintreegateway.com'], 'PayPal and Braintree payments'],
        'anthropic' => ['Anthropic (Claude)', ['anthropic.com'], 'Claude API'],
        'turnstile' => ['Cloudflare Turnstile', ['challenges.cloudflare.com'], 'checking Turnstile tokens'],
        'webpush' => ['Web push (VAPID)', ['fcm.googleapis.com', 'push.services.mozilla.com', 'push.apple.com', 'notify.windows.com'], 'push notifications to Chrome, Firefox, Safari and Edge'],
    ];

    /** Never allowed even though private-looking: cloud metadata services hand out credentials. */
    private const PRIVATE_V4 = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
    private const PRIVATE_V6 = ['fc00::/7'];

    public function __construct(private readonly Database $db, private readonly ?System $system = null)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('egress.enabled', true);
    }

    public static function dnsPort(): int
    {
        return (int) Config::get('egress.dns_port', 5354);
    }

    public static function rulesFile(): string
    {
        return (string) Config::get('paths.egress_rules', '/etc/managehost/egress.nft');
    }

    public static function dnsConfigFile(): string
    {
        return (string) Config::get('paths.egress_dns', '/etc/managehost/egress-dns.conf');
    }

    public static function dnsLog(): string
    {
        return rtrim((string) Config::get('paths.egress_logs', '/var/log/managehost-egress'), '/') . '/dns.log';
    }

    /** One host as typed (URL, *.wildcard, host:port...) to a bare lowercase domain, or null. */
    public static function normalizeHost(string $host): ?string
    {
        $h = strtolower(trim($host));
        $h = (string) preg_replace('#^[a-z][a-z0-9+.-]*://#', '', $h);
        $h = (string) preg_replace('#[/?\#].*$#', '', $h);
        $h = (string) preg_replace('#:\d+$#', '', $h);
        $h = rtrim((string) preg_replace('#^\*\.#', '', $h), '.');
        if ($h === '' || strlen($h) > 253 || filter_var($h, FILTER_VALIDATE_IP) !== false) {
            return null;
        }
        // At least two labels; letters, digits and hyphens only (punycode for others).
        return preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $h) ? $h : null;
    }

    /**
     * Parse a typed list (one per line, or separated by commas or spaces).
     * @return array{hosts: list<string>, bad: list<string>}
     */
    public static function parseHosts(string $text): array
    {
        $hosts = [];
        $bad = [];
        foreach (preg_split('/[\s,;]+/', $text) ?: [] as $item) {
            if ($item === '') {
                continue;
            }
            $h = self::normalizeHost($item);
            if ($h === null) {
                $bad[] = mb_substr($item, 0, 80);
            } else {
                $hosts[$h] = true;
            }
        }
        return ['hosts' => array_keys($hosts), 'bad' => $bad];
    }

    /** @return list<string> the services ticked for a site (known keys only) */
    public static function services(array $site): array
    {
        $keys = array_filter(array_map('trim', explode(',', (string) ($site['egress_services'] ?? ''))));
        return array_values(array_intersect(array_keys(self::SERVICES), $keys));
    }

    /** Every domain a site may reach (its services' and its own list), subdomains included. @return list<string> */
    public static function domains(array $site): array
    {
        $out = [];
        foreach (self::services($site) as $key) {
            foreach (self::SERVICES[$key][1] as $d) {
                $out[$d] = true;
            }
        }
        foreach (self::parseHosts((string) ($site['egress_hosts'] ?? ''))['hosts'] as $d) {
            $out[$d] = true;
        }
        $list = array_keys($out);
        sort($list);
        return array_slice($list, 0, self::MAX_HOSTS);
    }

    /** True when $domain is $allowed or a subdomain of it. */
    public static function covers(string $allowed, string $domain): bool
    {
        return $domain === $allowed || str_ends_with($domain, '.' . $allowed);
    }

    /**
     * The nftables ruleset.
     * @param list<array{id: int, uid: int, mode: string, pinned?: list<string>}> $sites  sites with egress on (observe or enforce)
     * @param list<string> $allow  extra addresses or CIDRs every site may reach (the platform's servers, config)
     * @param list<string> $flushAllowed  site ids whose allowed-address sets are emptied (their list changed)
     * @param array{sets?: list<string>, chains?: list<string>} $existing  what the live table has (stale parts are deleted)
     */
    public static function ruleset(array $sites, int $exemptGid, array $allow, int $dnsPort, array $flushAllowed = [], array $existing = []): string
    {
        $t = 'inet ' . self::TABLE;
        $v4 = self::PRIVATE_V4;
        $v6 = self::PRIVATE_V6;
        foreach ($allow as $a) {
            $a = trim((string) $a);
            $ip = explode('/', $a, 2)[0];
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && preg_match('#^[0-9.]+(/\d{1,2})?$#', $a)) {
                $v4[] = $a;
            } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && preg_match('#^[0-9a-f:]+(/\d{1,3})?$#i', $a)) {
                $v6[] = strtolower($a);
            }
        }
        $v4 = array_values(array_unique($v4));
        $v6 = array_values(array_unique($v6));

        $lines = ["# Managed by ManageHost: each site's outbound allowlist. Changes are overwritten.", "add table {$t}"];
        $wantSets = [];
        $wantChains = ['out', 'dns'];
        foreach ($sites as $s) {
            $id = (int) $s['id'];
            $wantSets[] = "a{$id}_4";
            $wantSets[] = "a{$id}_6";
            $wantSets[] = "d{$id}_4";
            $wantSets[] = "d{$id}_6";
            $wantChains[] = "site{$id}";
            // Filled by the resolver as allowed hosts are looked up; kept a week after the last fill.
            $lines[] = "add set {$t} a{$id}_4 { type ipv4_addr; flags timeout; timeout 7d; }";
            $lines[] = "add set {$t} a{$id}_6 { type ipv6_addr; flags timeout; timeout 7d; }";
            // Destinations refused (or, observing, that would have been), collected every minute.
            $lines[] = "add set {$t} d{$id}_4 { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 1h; size 4096; }";
            $lines[] = "add set {$t} d{$id}_6 { type ipv6_addr . inet_service; flags dynamic,timeout; timeout 1h; size 4096; }";
            if (in_array((string) $id, array_map('strval', $flushAllowed), true)) {
                $lines[] = "flush set {$t} a{$id}_4";
                $lines[] = "flush set {$t} a{$id}_6";
            }
        }
        $lines[] = "add chain {$t} out { type filter hook output priority 0; policy accept; }";
        $lines[] = "flush chain {$t} out";
        $lines[] = "add chain {$t} dns { type nat hook output priority -100; policy accept; }";
        $lines[] = "flush chain {$t} dns";
        foreach ($sites as $s) {
            $lines[] = "add chain {$t} site" . (int) $s['id'];
            $lines[] = "flush chain {$t} site" . (int) $s['id'];
        }
        // Stale parts (sites turned off or moved away): their chains are no longer jumped to after the flush above.
        foreach (array_diff($existing['chains'] ?? [], $wantChains) as $c) {
            if (preg_match('/^site\d+$/', (string) $c)) {
                $lines[] = "delete chain {$t} {$c}";
            }
        }
        foreach (array_diff($existing['sets'] ?? [], $wantSets) as $set) {
            if (preg_match('/^[ad]\d+_[46]$/', (string) $set)) {
                $lines[] = "delete set {$t} {$set}";
            }
        }

        if ($sites !== []) {
            $uids = implode(', ', array_map(static fn ($s) => (int) $s['uid'], $sites));
            $jumps = implode(', ', array_map(static fn ($s) => (int) $s['uid'] . ' : jump site' . (int) $s['id'], $sites));
            $lines[] = "add rule {$t} dns meta skgid != {$exemptGid} meta skuid { {$uids} } meta l4proto { tcp, udp } th dport 53 redirect to :{$dnsPort}";
            $lines[] = "add rule {$t} out ct state established,related accept";
            $lines[] = "add rule {$t} out ip daddr 127.0.0.0/8 accept";
            $lines[] = "add rule {$t} out ip6 daddr ::1 accept";
            $lines[] = "add rule {$t} out meta skgid {$exemptGid} accept";
            $lines[] = "add rule {$t} out meta skuid vmap { {$jumps} }";
            foreach ($sites as $s) {
                $id = (int) $s['id'];
                $c = "{$t} site{$id}";
                $lines[] = "add rule {$c} ip daddr { " . implode(', ', $v4) . ' } accept';
                $lines[] = "add rule {$c} ip6 daddr { " . implode(', ', $v6) . ' } accept';
                // Allowed names pinned in /etc/hosts are never looked up, so the resolver can't add them.
                $pinned4 = array_values(array_filter($s['pinned'] ?? [], static fn ($ip) => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false));
                $pinned6 = array_values(array_filter($s['pinned'] ?? [], static fn ($ip) => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false));
                if ($pinned4 !== []) {
                    $lines[] = "add rule {$c} ip daddr { " . implode(', ', $pinned4) . ' } accept';
                }
                if ($pinned6 !== []) {
                    $lines[] = "add rule {$c} ip6 daddr { " . implode(', ', array_map('strtolower', $pinned6)) . ' } accept';
                }
                $lines[] = "add rule {$c} ip daddr @a{$id}_4 accept";
                $lines[] = "add rule {$c} ip6 daddr @a{$id}_6 accept";
                $lines[] = "add rule {$c} meta nfproto ipv4 meta l4proto { tcp, udp } update @d{$id}_4 { ip daddr . th dport }";
                $lines[] = "add rule {$c} meta nfproto ipv6 meta l4proto { tcp, udp } update @d{$id}_6 { ip6 daddr . th dport }";
                if ($s['mode'] === 'enforce') {
                    $lines[] = "add rule {$c} meta l4proto tcp reject with tcp reset";
                    $lines[] = "add rule {$c} reject with icmpx admin-prohibited";
                }
            }
        }
        return implode("\n", $lines) . "\n";
    }

    /**
     * The resolver's configuration: one nftset line per allowed domain, naming every site
     * whose list covers it (dnsmasq uses the most specific matching line only).
     * @param list<array{id: int, domains: list<string>}> $sites
     * @param list<string> $upstreams
     */
    public static function dnsConfig(array $sites, array $upstreams, int $port, string $logFile): string
    {
        $lines = [
            '# Managed by ManageHost: resolver for sites with an outbound allowlist. Changes are overwritten.',
            "port={$port}",
            'listen-address=127.0.0.1',
            'listen-address=::1',
            'bind-dynamic',      // starts even where ::1 doesn't exist (IPv6 off)
            'no-resolv',
            'no-hosts',
            'no-poll',
            'cache-size=2000',
            'max-cache-ttl=3600',
            'log-queries',
            "log-facility={$logFile}",
        ];
        foreach ($upstreams as $u) {
            if (filter_var($u, FILTER_VALIDATE_IP)) {
                $lines[] = "server={$u}";
            }
        }
        $all = [];
        foreach ($sites as $s) {
            foreach ($s['domains'] as $d) {
                if (self::normalizeHost($d) === $d) {
                    $all[$d] = true;
                }
            }
        }
        $all = array_keys($all);
        sort($all);
        foreach ($all as $domain) {
            $targets = [];
            foreach ($sites as $s) {
                foreach ($s['domains'] as $d) {
                    if (self::covers($d, $domain)) {
                        $id = (int) $s['id'];
                        $targets[] = '4#inet#' . self::TABLE . "#a{$id}_4";
                        $targets[] = '6#inet#' . self::TABLE . "#a{$id}_6";
                        break;
                    }
                }
            }
            $lines[] = "nftset=/{$domain}/" . implode(',', $targets);
        }
        return implode("\n", $lines) . "\n";
    }

    /** Addresses /etc/hosts gives for any of the domains (or their subdomains). @return list<string> */
    public static function pinned(array $domains, string $hostsFile = '/etc/hosts'): array
    {
        $out = [];
        foreach (file(is_readable($hostsFile) ? $hostsFile : '/dev/null', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $parts = preg_split('/\s+/', trim((string) preg_replace('/#.*/', '', $line))) ?: [];
            $ip = array_shift($parts);
            if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false || str_starts_with($ip, '127.') || $ip === '::1') {
                continue;
            }
            foreach ($parts as $name) {
                foreach ($domains as $d) {
                    if (self::covers($d, strtolower(rtrim($name, '.')))) {
                        $out[$ip] = true;
                        continue 3;
                    }
                }
            }
        }
        return array_keys($out);
    }

    /** The upstream resolvers this server uses. @return list<string> */
    public static function upstreams(?string $resolvConf = null): array
    {
        $out = [];
        foreach ([$resolvConf ?? '/run/systemd/resolve/resolv.conf', '/etc/resolv.conf'] as $file) {
            foreach (file(is_readable($file) ? $file : '/dev/null', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
                if (preg_match('/^\s*nameserver\s+(\S+)/', $line, $m) && filter_var($m[1], FILTER_VALIDATE_IP)) {
                    $out[$m[1]] = true;
                }
            }
            if ($out !== []) {
                break;
            }
        }
        return $out === [] ? ['127.0.0.53'] : array_keys($out);
    }

    /**
     * Node side: the sites on this server with egress on, as rule input.
     * @return list<array{id: int, uid: int, mode: string, domains: list<string>, pinned: list<string>}>
     */
    public function sitesOn(int $serverId): array
    {
        if (!self::enabled()) {
            return [];
        }
        $out = [];
        $rows = $this->db->all(
            "SELECT s.* FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE p.status <> 'removing' ORDER BY s.id",
            [$serverId],
        );
        foreach ($rows as $s) {
            $mode = (string) ($s['egress_mode'] ?? 'off');
            if (!in_array($mode, ['observe', 'enforce'], true)) {
                continue;
            }
            $uid = NodeProvisioner::siteUid($s);
            if (posix_getpwuid($uid) === false) {
                continue; // not installed here yet
            }
            $domains = self::domains($s);
            $out[] = ['id' => (int) $s['id'], 'uid' => $uid, 'mode' => $mode, 'domains' => $domains, 'pinned' => self::pinned($domains)];
        }
        return $out;
    }

    /** Addresses every site may reach: ManageHost's own servers and egress.always_allow. @return list<string> */
    public function platformAddresses(): array
    {
        $out = array_map('strval', (array) Config::get('egress.always_allow', []));
        try {
            foreach ($this->db->all('SELECT public_ipv4, public_ipv6, private_ip FROM egress_peers') as $r) {
                foreach ($r as $ip) {
                    if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP)) {
                        $out[] = $ip;
                    }
                }
            }
        } catch (\Throwable) {
            // Older views: private networks are allowed regardless.
        }
        return array_values(array_unique($out));
    }

    /**
     * Node side: write and load the rules and the resolver's config when they changed.
     * Returns what it did, for the log (empty when nothing changed).
     */
    public function apply(int $serverId, ?string $statePath = null): string
    {
        $system = $this->system ?? new System();
        $statePath ??= rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/egress.json';
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];
        $sites = $this->sitesOn($serverId);
        $nft = '/usr/sbin/nft';
        if (!is_executable($nft)) {
            return $sites === [] ? '' : 'nftables is not installed: outbound allowlists are not applied';
        }
        $gid = posix_getgrnam(self::GROUP)['gid'] ?? null;
        if ($gid === null) {
            if ($sites === []) {
                return '';
            }
            $system->run(['groupadd', '--system', self::GROUP], false);
            $gid = posix_getgrnam(self::GROUP)['gid'] ?? null;
            if ($gid === null) {
                return 'could not create the ' . self::GROUP . ' group: outbound allowlists are not applied';
            }
        }

        [$code, $json] = $system->run([$nft, '-j', 'list', 'table', 'inet', self::TABLE], false);
        $live = $code === 0;
        $existing = ['sets' => [], 'chains' => []];
        foreach ($live ? (json_decode($json, true)['nftables'] ?? []) : [] as $item) {
            foreach (['set' => 'sets', 'chain' => 'chains'] as $k => $bucket) {
                if (isset($item[$k]['name'])) {
                    $existing[$bucket][] = (string) $item[$k]['name'];
                }
            }
        }

        if ($sites === []) {
            $did = '';
            if ($live) {
                $system->run([$nft, 'delete', 'table', 'inet', self::TABLE], false);
                $did = 'outbound allowlist rules removed (no site uses one)';
            }
            foreach ([self::rulesFile(), self::dnsConfigFile()] as $f) {
                if (is_file($f)) {
                    @unlink($f);
                }
            }
            if (($state['dns'] ?? '') !== '') {
                $system->run(['systemctl', 'stop', 'managehost-egress-dns.service'], false);
            }
            $this->saveState($statePath, []);
            return $did;
        }

        // A site whose list changed starts from an empty set (removed hosts stop working at once);
        // the resolver restarts with an empty cache, so the next lookups fill it again.
        $hashes = [];
        $flush = [];
        foreach ($sites as $s) {
            $hashes[$s['id']] = sha1(implode(',', $s['domains']));
            if (isset($state['lists'][$s['id']]) && $state['lists'][$s['id']] !== $hashes[$s['id']]) {
                $flush[] = (string) $s['id'];
            }
        }
        $allow = $this->platformAddresses();
        $boot = self::ruleset($sites, (int) $gid, $allow, self::dnsPort());
        $dns = self::dnsConfig($sites, self::upstreams(), self::dnsPort(), self::dnsLog());
        $changed = !$live || $boot !== (string) @file_get_contents(self::rulesFile()) || $flush !== [];
        $did = [];
        if ($changed) {
            $tmp = tempnam(sys_get_temp_dir(), 'mh-egress');
            file_put_contents($tmp, self::ruleset($sites, (int) $gid, $allow, self::dnsPort(), $flush, $existing));
            [$code, $out] = $system->run([$nft, '-f', $tmp], false);
            @unlink($tmp);
            if ($code !== 0) {
                return 'nftables rejected the outbound allowlist rules: ' . trim(mb_substr($out, 0, 500));
            }
            $system->writeFile(self::rulesFile(), $boot, 0640, 'root', 'root');
            $did[] = 'outbound allowlist rules loaded for ' . count($sites) . ' site(s)';
        }
        $dnsChanged = $dns !== (string) @file_get_contents(self::dnsConfigFile());
        if ($dnsChanged) {
            $system->writeFile(self::dnsConfigFile(), $dns, 0644, 'root', 'root');
        }
        if (!is_dir(dirname(self::dnsLog()))) {
            $system->ensureDir(dirname(self::dnsLog()), 0750, 'root', 'adm');
        }
        [$active] = $system->run(['systemctl', 'is-active', '--quiet', 'managehost-egress-dns.service'], false);
        if ($dnsChanged || $flush !== [] || $active !== 0) {
            $system->run(['systemctl', 'enable', 'managehost-egress-dns.service'], false);
            $system->run(['systemctl', 'restart', 'managehost-egress-dns.service'], false);
            $did[] = 'allowlist resolver ' . ($active !== 0 ? 'started' : 'restarted');
        }
        $this->saveState($statePath, ['lists' => $hashes, 'dns' => sha1($dns)] + $state);
        return implode('; ', $did);
    }

    /**
     * Node side, once a minute: record refused (or, observing, would-be refused) destinations.
     * @return int destinations recorded
     */
    public function collect(int $serverId, ?int $now = null, ?string $statePath = null): int
    {
        $system = $this->system ?? new System();
        $now ??= time();
        $sites = $this->sitesOn($serverId);
        if ($sites === [] || !is_executable('/usr/sbin/nft')) {
            return 0;
        }
        $statePath ??= rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/egress.json';
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];
        $names = self::readNames(self::dnsLog(), $state);

        $count = 0;
        foreach ($sites as $s) {
            $seen = [];
            foreach (['4', '6'] as $f) {
                $set = "d{$s['id']}_{$f}";
                [$code, $json] = $system->run(['/usr/sbin/nft', '-j', 'list', 'set', 'inet', self::TABLE, $set], false);
                if ($code !== 0) {
                    continue;
                }
                $system->run(['/usr/sbin/nft', 'flush', 'set', 'inet', self::TABLE, $set], false);
                $seen = array_merge($seen, self::parseSet($json));
            }
            foreach (array_slice($seen, 0, self::MAX_EVENTS_PER_RUN) as [$ip, $port]) {
                $this->record((int) $s['id'], $serverId, $names[$ip] ?? '', $ip, $port, (string) $s['mode'], $now);
                $count++;
            }
        }
        $this->saveState($statePath, $state);
        return $count;
    }

    /** @return list<array{0: string, 1: int}> [ip, port] from `nft -j list set` output */
    public static function parseSet(string $json): array
    {
        $out = [];
        foreach (json_decode($json, true)['nftables'] ?? [] as $item) {
            foreach ($item['set']['elem'] ?? [] as $e) {
                $val = $e['elem']['val'] ?? $e;
                $pair = $val['concat'] ?? null;
                if (is_array($pair) && count($pair) === 2 && is_string($pair[0]) && filter_var($pair[0], FILTER_VALIDATE_IP)) {
                    $out[] = [$pair[0], max(0, min(65535, (int) $pair[1]))];
                }
            }
        }
        return $out;
    }

    /**
     * Address => name from the resolver's log ("reply api.example.com is 1.2.3.4"), read from where
     * the last run stopped; the map is kept (capped) in the state so names outlive log rotation.
     * @return array<string, string>
     */
    public static function readNames(string $log, array &$state, int $maxBytes = 20_000_000): array
    {
        $names = is_array($state['names'] ?? null) ? $state['names'] : [];
        $size = @filesize($log);
        if ($size !== false) {
            $ino = (int) @fileinode($log);
            $offset = (int) ($state['offset'] ?? 0);
            if (($state['inode'] ?? 0) !== $ino || $offset > $size) {
                $offset = 0;
            }
            $offset = max($offset, $size - $maxBytes);
            $fh = @fopen($log, 'rb');
            if ($fh !== false) {
                fseek($fh, $offset);
                while (($line = fgets($fh)) !== false) {
                    if (!str_ends_with($line, "\n")) {
                        break; // half-written: read it next time
                    }
                    $offset += strlen($line);
                    if (preg_match('/ reply (\S+) is ([0-9a-fA-F:.]+)$/', rtrim($line), $m) && filter_var($m[2], FILTER_VALIDATE_IP)) {
                        $host = self::normalizeHost($m[1]);
                        if ($host !== null) {
                            unset($names[$m[2]]);
                            $names[$m[2]] = $host;
                        }
                    }
                }
                fclose($fh);
            }
            $state['inode'] = $ino;
            $state['offset'] = $offset;
        }
        if (count($names) > 5000) {
            $names = array_slice($names, -5000, null, true);
        }
        $state['names'] = $names;
        return $names;
    }

    private function record(int $siteId, int $serverId, string $host, string $ip, int $port, string $mode, int $now): void
    {
        $action = $mode === 'enforce' ? 'blocked' : 'observed';
        $at = gmdate('Y-m-d H:i:s', $now);
        $row = $this->db->first(
            'SELECT id, host FROM egress_events WHERE server_id = ? AND site_id = ? AND ip = ? AND port = ? AND action = ?',
            [$serverId, $siteId, $ip, $port, $action],
        );
        if ($row) {
            $this->db->query(
                'UPDATE egress_events SET hits = hits + 1, last_seen = ?, host = ?, mode = ? WHERE id = ?',
                [$at, $host !== '' ? $host : (string) $row['host'], $mode, $row['id']],
            );
            return;
        }
        $this->db->insert('egress_events', [
            'site_id' => $siteId, 'server_id' => $serverId, 'host' => $host, 'ip' => $ip, 'port' => $port,
            'mode' => $mode, 'action' => $action, 'hits' => 1, 'first_seen' => $at, 'last_seen' => $at,
        ]);
    }

    private function saveState(string $path, array $state): void
    {
        if (!is_dir(dirname($path))) {
            @mkdir(dirname($path), 0700, true);
        }
        @file_put_contents($path, json_encode($state));
    }

    /** Control side: the site's recent outside destinations, newest first, grouped across servers. */
    public static function overview(Database $db, int $siteId, int $days = 7): array
    {
        return $db->all(
            "SELECT host, ip, port, action, SUM(hits) AS hits, MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen, COUNT(DISTINCT server_id) AS servers
             FROM egress_events WHERE site_id = ? AND last_seen >= UTC_TIMESTAMP() - INTERVAL ? DAY
             GROUP BY host, ip, port, action ORDER BY MAX(last_seen) DESC LIMIT 100",
            [$siteId, $days],
        );
    }

    public static function prune(Database $db): void
    {
        $db->query('DELETE FROM egress_events WHERE last_seen < UTC_TIMESTAMP() - INTERVAL ? DAY', [max(1, (int) Config::get('egress.retention_days', 30))]);
    }

    /** The runuser options that put a build or console command in the exempt group. @return list<string> */
    public static function exemptRunuserArgs(string $user): array
    {
        return posix_getgrnam(self::GROUP) !== false ? ['-g', self::GROUP, '-G', $user] : [];
    }
}
