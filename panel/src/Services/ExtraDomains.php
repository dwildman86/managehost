<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Dns\Dns;
use ManageHost\Edge\EdgeNodes;
use ManageHost\Provisioning\AppPresets;

/**
 * A site's extra domains (docs/DOMAINS.md): other domains that send visitors to the site with a permanent
 * redirect (the default), or show the same site. The site's servers answer for each one once it is live.
 *
 * How visitors reach one depends on where the site is:
 *  - On the WILDYE firewall (route "edge"): the name points at the edge servers, which get its certificate
 *    from Let's Encrypt. A name on DNS we don't host must also carry a TXT record with a token
 *    (_wildye-verify.{name}), which proves its owner added it: pointing at the shared edge isn't proof.
 *  - On Cloudflare (route "cloudflare"): Cloudflare for SaaS (CustomHostnames), which checks ownership and
 *    issues the certificate itself.
 *
 * When we host the name's DNS (a zone of the same account), the panel writes its records itself. Otherwise
 * the Domains tab shows what to add, and the name is checked every couple of minutes until it is live.
 */
final class ExtraDomains
{
    public const EDGE_FEATURE = 'host_acme';
    public const TXT_LABEL = '_wildye-verify';
    public const MODES = ['redirect', 'serve'];
    private const CHECK_PENDING = 110;
    private const CHECK_LIVE = 86400;

    /** @var (\Closure(string, string): list<string>)|null tests: public DNS answers for a name, by type (A, AAAA or TXT) */
    public static ?\Closure $resolve = null;

    public function __construct(private readonly Database $db, private readonly Client $cf, private readonly ?JobQueue $jobs = null)
    {
    }

    private function saas(): CustomHostnames
    {
        return new CustomHostnames($this->db, $this->cf, $this->jobs);
    }

    /**
     * How a new extra domain would reach the site, or why it can't yet.
     * @param array<string, mixed> $site
     * @return array{route: ?string, why: ?string}
     */
    public function route(array $site): array
    {
        if (!empty($site['edge_target']) || $this->db->scalar("SELECT 1 FROM edge_rollouts WHERE site_id = ? AND status IN ('queued','switching','monitoring','ready') LIMIT 1", [$site['id']])) {
            return ['route' => null, 'why' => 'The site is moving between Cloudflare and the WILDYE firewall. Add extra domains once that has finished.'];
        }
        return match ((string) ($site['edge'] ?? 'cloudflare')) {
            'wildye' => ['route' => 'edge', 'why' => null],
            'cloudflare' => ['route' => 'cloudflare', 'why' => null],
            default => ['route' => null, 'why' => 'Extra domains need the site behind the WILDYE firewall or Cloudflare.'],
        };
    }

    /** example.com, from what someone typed (https://Example.com/ too). */
    public static function normalise(string $name): string
    {
        return CustomHostnames::normalise($name);
    }

    /**
     * The zone we host a name in, for the site's own account, or null when its DNS is elsewhere.
     * @param array<string, mixed> $site
     * @return array<string, mixed>|null
     */
    public function ourZone(array $site, string $name): ?array
    {
        $labels = explode('.', $name);
        while (count($labels) >= 2) {
            $z = $this->db->first('SELECT * FROM zones WHERE name = ?', [implode('.', $labels)]);
            if ($z !== null) {
                if ((int) ($z['user_id'] ?? 0) !== (int) ($site['user_id'] ?? 0)) {
                    throw new ValidationException(['hostname' => "{$z['name']} is on the platform under another account."]);
                }
                return ($z['dns_provider'] ?? 'cloudflare') === 'external' ? null : $z;
            }
            array_shift($labels);
        }
        return null;
    }

    /**
     * Add an extra domain (and its www. name, when asked). Names whose DNS we host get their records now.
     * @param array<string, mixed> $site
     * @return list<array<string, mixed>> the new rows
     */
    public function add(array $site, string $name, string $mode = 'redirect', bool $withWww = false, ?int $actor = null): array
    {
        $route = $this->route($site);
        if ($route['route'] === null) {
            throw new ValidationException(['hostname' => (string) $route['why']]);
        }
        if (!in_array($mode, self::MODES, true)) {
            throw new ValidationException(['mode' => 'Choose redirect or same site.']);
        }
        $h = self::normalise($name);
        $names = [$h];
        if ($withWww && !str_starts_with($h, 'www.')) {
            $names[] = 'www.' . $h;
        }
        foreach ($names as $n) {
            $this->validate($site, $n);
        }
        $rows = [];
        foreach ($names as $n) {
            $zone = $this->ourZone($site, $n);
            if ($route['route'] === 'cloudflare') {
                if ($zone !== null && ($zone['dns_provider'] ?? 'cloudflare') === 'cloudflare') {
                    throw new ValidationException(['hostname' => "{$zone['name']}'s DNS is on our Cloudflare account, where Cloudflare can't attach it to another site. Move its DNS to Katapult (DNS page), or put this site on the WILDYE firewall."]);
                }
                $row = $this->saas()->add($site, $n, null, $actor, $mode);
                if ($zone !== null) {
                    $this->db->update('site_hostnames', ['zone_id' => (int) $zone['id']], 'id = ?', [$row['id']]);
                    $row = $this->row((int) $row['id']);
                    $this->writeRecords($site, $row, $zone, self::decode($row['records']));
                }
            } else {
                $id = $this->db->insert('site_hostnames', [
                    'site_id' => (int) $site['id'],
                    'hostname' => $n,
                    'mode' => $mode,
                    'route' => 'edge',
                    'verify_token' => $zone === null ? bin2hex(random_bytes(16)) : null,
                    'zone_id' => $zone !== null ? (int) $zone['id'] : null,
                    'status' => 'pending',
                    'ssl_status' => 'edge',
                    'created_by' => $actor,
                    'created_at' => gmdate('Y-m-d H:i:s'),
                ]);
                $row = $this->row($id);
                $this->db->update('site_hostnames', ['records' => json_encode($this->edgeRecords($site, $row, $zone), JSON_THROW_ON_ERROR)], 'id = ?', [$id]);
                $row = $this->row($id);
                if ($zone !== null) {
                    try {
                        $this->check($row);
                    } catch (\Throwable $e) {
                        $this->db->update('site_hostnames', ['error' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$id]);
                    }
                    $row = $this->row($id);
                }
            }
            $rows[] = $row;
        }
        return $rows;
    }

    /** @param array<string, mixed> $site */
    private function validate(array $site, string $h): void
    {
        $domain = strtolower((string) $site['domain']);
        $error = null;
        if (strlen($h) > 253 || !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/', $h)) {
            $error = 'A domain name such as example.org.uk.';
        } elseif ($h === $domain || str_ends_with($h, '.' . $domain)) {
            $error = "{$h} is part of {$domain}, the site's own domain: it needs no extra domain.";
        } elseif ($this->db->scalar('SELECT 1 FROM sites WHERE domain = ? OR (include_www = 1 AND CONCAT(\'www.\', domain) = ?)', [$h, $h])) {
            $error = "{$h} is a site of its own on the platform.";
        } elseif ($this->db->scalar('SELECT 1 FROM site_hostnames WHERE hostname = ?', [$h])) {
            $error = "{$h} is already an extra domain.";
        } elseif ((int) $this->db->scalar('SELECT COUNT(*) FROM site_hostnames WHERE site_id = ?', [$site['id']]) >= (int) Config::get('extra_domains.max_per_site', 20)
            && AppPresets::of($site) !== AppPresets::DESK_CLOUD) {
            $error = 'This site has as many extra domains as it may (extra_domains.max_per_site).';
        }
        if ($error !== null) {
            throw new ValidationException(['hostname' => $error]);
        }
    }

    /**
     * What makes an edge-route name work: it points at the edge servers (a CNAME to the site's domain, where we
     * host the DNS and it isn't the zone's top), and, on DNS we don't host, the TXT record with its token.
     * @param array<string, mixed> $site
     * @param array<string, mixed> $row
     * @param array<string, mixed>|null $zone
     * @return list<array{type: string, name: string, value: string, purpose: string}>
     */
    public function edgeRecords(array $site, array $row, ?array $zone): array
    {
        $name = (string) $row['hostname'];
        $out = [];
        if ($zone !== null && strtolower((string) $zone['name']) !== $name) {
            $out[] = ['type' => 'CNAME', 'name' => $name, 'value' => strtolower((string) $site['domain']), 'purpose' => 'traffic'];
        } else {
            foreach ((new EdgeNodes($this->db))->inService() as $n) {
                $out[] = ['type' => 'A', 'name' => $name, 'value' => (string) $n['ipv4'], 'purpose' => 'traffic'];
            }
            foreach ((new EdgeNodes($this->db))->inService() as $n) {
                if (!empty($n['ipv6'])) {
                    $out[] = ['type' => 'AAAA', 'name' => $name, 'value' => strtolower((string) $n['ipv6']), 'purpose' => 'traffic'];
                }
            }
        }
        if ($zone === null && !empty($row['verify_token'])) {
            $out[] = ['type' => 'TXT', 'name' => self::TXT_LABEL . '.' . $name, 'value' => (string) $row['verify_token'], 'purpose' => 'ownership'];
        }
        return $out;
    }

    /**
     * Check one name. The first time it is live, the site's servers answer for it (and the edges, on their next
     * config). A live name that stops pointing at us stays live (a short DNS mistake shouldn't take it away), but
     * says what's wrong.
     * @param array<string, mixed> $row
     */
    public function check(array $row): string
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$row['site_id']]);
        if ($site === null) {
            return 'gone';
        }
        $zone = $row['zone_id'] ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$row['zone_id']]) : null;
        if (($row['route'] ?? 'cloudflare') === 'cloudflare') {
            $status = $this->saas()->check($row);
            if ($zone !== null && $status !== 'gone') {
                $fresh = $this->row((int) $row['id']);
                $this->writeRecords($site, $fresh, $zone, self::decode($fresh['records']));
            }
            return $status;
        }
        $records = $this->edgeRecords($site, $row, $zone);
        $problems = [];
        if ($zone !== null) {
            try {
                $this->writeRecords($site, $row, $zone, $records);
            } catch (\Throwable $e) {
                $problems[] = $e->getMessage();
            }
        }
        $name = (string) $row['hostname'];
        $owned = $zone !== null || in_array((string) $row['verify_token'], array_map(static fn ($t) => trim((string) $t, "\" \t"), self::lookup(self::TXT_LABEL . '.' . $name, 'TXT')), true);
        if (!$owned) {
            $problems[] = 'The TXT record ' . self::TXT_LABEL . ".{$name} isn't there yet";
        }
        $edges4 = [];
        $edges6 = [];
        foreach ((new EdgeNodes($this->db))->inService() as $n) {
            $edges4[] = self::norm((string) $n['ipv4']);
            if (!empty($n['ipv6'])) {
                $edges6[] = self::norm((string) $n['ipv6']);
            }
        }
        $a = array_map(self::norm(...), self::lookup($name, 'A'));
        $aaaa = array_map(self::norm(...), self::lookup($name, 'AAAA'));
        if ($a === []) {
            $problems[] = "{$name} doesn't point at the WILDYE edge servers yet";
        } else {
            foreach ([...array_diff($a, $edges4), ...array_diff($aaaa, $edges6)] as $ip) {
                $problems[] = "{$name} also points at {$ip}, which isn't a WILDYE edge server: remove that record";
            }
        }
        $live = $problems === [];
        $wasLive = $row['active_at'] !== null;
        $data = [
            'records' => json_encode($records, JSON_THROW_ON_ERROR),
            'status' => $live ? 'active' : ($wasLive ? 'moved' : 'pending'),
            'error' => $problems ? mb_substr(implode('. ', $problems) . '.', 0, 500) : null,
            'checked_at' => gmdate('Y-m-d H:i:s'),
        ];
        if ($live && !$wasLive) {
            $data['active_at'] = gmdate('Y-m-d H:i:s');
        }
        $this->db->update('site_hostnames', $data, 'id = ?', [$row['id']]);
        if ($live && !$wasLive) {
            $this->refreshVhosts((int) $site['id']);
        }
        return $data['status'];
    }

    /** Waiting names every couple of minutes (for two weeks), live ones once a day. @return int names checked */
    public function checkDue(?int $now = null): int
    {
        $now ??= time();
        $rows = $this->db->all(
            "SELECT * FROM site_hostnames WHERE route = 'edge' AND ((active_at IS NULL AND created_at > ? AND (checked_at IS NULL OR checked_at < ?))
                OR (active_at IS NOT NULL AND (checked_at IS NULL OR checked_at < ?))) ORDER BY checked_at LIMIT 50",
            [gmdate('Y-m-d H:i:s', $now - 14 * 86400), gmdate('Y-m-d H:i:s', $now - self::CHECK_PENDING), gmdate('Y-m-d H:i:s', $now - self::CHECK_LIVE)],
        );
        $n = 0;
        foreach ($rows as $row) {
            try {
                $this->check($row);
            } catch (\Throwable $e) {
                $this->db->update('site_hostnames', ['error' => mb_substr($e->getMessage(), 0, 500), 'checked_at' => gmdate('Y-m-d H:i:s', $now)], 'id = ?', [$row['id']]);
            }
            $n++;
        }
        if ($this->db->scalar("SELECT 1 FROM site_hostnames WHERE route = 'cloudflare' LIMIT 1")) {
            $n += $this->saas()->checkDue($now);
        }
        return $n;
    }

    /** Stop answering for a name, and take away the records we wrote for it. @param array<string, mixed> $row */
    public function remove(array $row): void
    {
        self::deleteRecords($this->db, $this->cf, $row);
        if (($row['route'] ?? 'cloudflare') === 'cloudflare') {
            $this->saas()->remove($row);
        } else {
            $this->db->query('DELETE FROM site_hostnames WHERE id = ?', [$row['id']]);
            if ($row['active_at'] !== null) {
                $this->refreshVhosts((int) $row['site_id']);
            }
        }
        if (($row['route'] ?? '') === 'cloudflare') {
            $this->saas()->dropFallbackIfUnused((int) $row['site_id']);
        }
    }

    /** The records we wrote for a name, in a zone we host (removing it, or the site). @param array<string, mixed> $row */
    public static function deleteRecords(Database $db, Client $cf, array $row): void
    {
        $ids = self::decode($row['record_ids'] ?? null);
        if (!$row['zone_id'] || $ids === []) {
            return;
        }
        $zone = $db->first('SELECT * FROM zones WHERE id = ?', [$row['zone_id']]);
        if ($zone === null) {
            return;
        }
        $dns = Dns::forZone($db, $cf, $zone);
        foreach ($ids as $id) {
            try {
                $dns->delete((string) $id);
            } catch (\Throwable) {
                // gone already
            }
        }
    }

    /** @return list<array<string, mixed>> */
    public function forSite(int $siteId): array
    {
        $rows = $this->db->all('SELECT h.*, z.name AS zone_name FROM site_hostnames h LEFT JOIN zones z ON z.id = h.zone_id WHERE h.site_id = ? ORDER BY h.hostname', [$siteId]);
        foreach ($rows as &$r) {
            $r['records'] = self::decode($r['records'] ?? null);
            $r['live'] = $r['active_at'] !== null;
            $r['ours'] = $r['zone_id'] !== null;
        }
        return $rows;
    }

    /** Live extra domains a site's edge serves (route "edge"). @return list<string> */
    public static function edgeHosts(Database $db, int $siteId): array
    {
        return array_map('strval', array_column($db->all("SELECT hostname FROM site_hostnames WHERE site_id = ? AND route = 'edge' AND active_at IS NOT NULL ORDER BY hostname", [$siteId]), 'hostname'));
    }

    /**
     * Why a site can't move to another edge while it has extra domains (each route needs its edge), or null.
     * Automatic failover doesn't come through here: it moves anyway, and the names follow it back.
     * @param array<string, mixed> $site
     */
    public static function blocksMove(Database $db, array $site, string $to): ?string
    {
        $wrong = match ($to) {
            'wildye' => 'cloudflare',
            'cloudflare' => 'edge',
            default => null,
        };
        $n = (int) $db->scalar('SELECT COUNT(*) FROM site_hostnames WHERE site_id = ?' . ($wrong !== null ? ' AND route = ?' : ''), $wrong !== null ? [$site['id'], $wrong] : [$site['id']]);
        if ($n === 0 || ($wrong === 'cloudflare' && AppPresets::of($site) === AppPresets::DESK_CLOUD)) {
            return null; // Desk cloud's own message (EdgeConfig::unsupported)
        }
        return "The site has {$n} extra domain" . ($n === 1 ? '' : 's') . ' set up for where it is now: remove '
            . ($n === 1 ? 'it' : 'them') . ' (Domains tab), move the site, then add ' . ($n === 1 ? 'it' : 'them') . ' again.';
    }

    /**
     * Write a name's records in a zone we host: exactly these, for the types we manage there. A record at the
     * name that we didn't write stops it (we never overwrite a customer's own record).
     * @param array<string, mixed> $site
     * @param array<string, mixed> $row
     * @param array<string, mixed> $zone
     * @param list<array<string, mixed>> $records
     */
    private function writeRecords(array $site, array $row, array $zone, array $records): void
    {
        $dns = Dns::forZone($this->db, $this->cf, $zone);
        $ours = array_map('strval', self::decode($row['record_ids'] ?? null));
        $keep = [];
        $comment = 'ManageHost: extra domain of ' . $site['domain'];
        $byName = [];
        foreach ($records as $r) {
            $byName[(string) $r['name']][] = $r;
        }
        foreach ($byName as $name => $want) {
            $existing = $dns->list(['name' => $name]);
            $types = array_values(array_unique(array_map(static fn ($r) => strtoupper((string) $r['type']), $want)));
            // A CNAME can't sit beside anything, and anything can't sit beside a CNAME.
            $clash = static fn (array $e): bool => in_array(strtoupper((string) $e['type']), $types, true)
                || (in_array('CNAME', $types, true) && in_array(strtoupper((string) $e['type']), ['A', 'AAAA', 'CNAME'], true))
                || (strtoupper((string) $e['type']) === 'CNAME' && array_intersect($types, ['A', 'AAAA']) !== []);
            foreach ($existing as $e) {
                if (!$clash($e)) {
                    continue;
                }
                $match = null;
                foreach ($want as $w) {
                    if (strtoupper((string) $w['type']) === strtoupper((string) $e['type']) && rtrim(strtolower(trim((string) $e['content'], '"')), '.') === rtrim(strtolower((string) $w['value']), '.')) {
                        $match = $w;
                    }
                }
                if ($match !== null) {
                    $keep[] = (string) $e['id'];
                } elseif (!in_array((string) $e['id'], $ours, true)) {
                    throw new ValidationException(['hostname' => "{$name} already has a {$e['type']} record ({$e['content']}) in {$zone['name']}'s DNS: remove it (DNS page) and check again."]);
                }
            }
            foreach ($want as $w) {
                $have = false;
                foreach ($existing as $e) {
                    if (in_array((string) $e['id'], $keep, true) && strtoupper((string) $e['type']) === strtoupper((string) $w['type'])
                        && rtrim(strtolower(trim((string) $e['content'], '"')), '.') === rtrim(strtolower((string) $w['value']), '.')) {
                        $have = true;
                    }
                }
                if (!$have) {
                    $keep[] = (string) $dns->create(['type' => $w['type'], 'name' => $name, 'content' => (string) $w['value'], 'proxied' => false, 'ttl' => Dns::defaultTtl(), 'comment' => $comment])['id'];
                }
            }
        }
        foreach (array_diff($ours, $keep) as $stale) {
            try {
                $dns->delete($stale);
            } catch (\Throwable) {
                // gone already
            }
        }
        $this->db->update('site_hostnames', ['record_ids' => json_encode(array_values(array_unique($keep)))], 'id = ?', [$row['id']]);
    }

    /** @return array<string, mixed> */
    private function row(int $id): array
    {
        return $this->db->first('SELECT * FROM site_hostnames WHERE id = ?', [$id]) ?? throw new \RuntimeException('extra domain gone');
    }

    /** @return list<mixed> */
    private static function decode(mixed $json): array
    {
        if (is_array($json)) {
            return array_values($json);
        }
        $v = json_decode((string) $json, true);
        return is_array($v) ? array_values($v) : [];
    }

    /** @return list<string> */
    private static function lookup(string $name, string $type): array
    {
        if (self::$resolve !== null) {
            return (self::$resolve)($name, $type);
        }
        $records = @dns_get_record($name, match ($type) { 'A' => DNS_A, 'AAAA' => DNS_AAAA, default => DNS_TXT }) ?: [];
        $out = [];
        foreach ($records as $r) {
            $v = $r['ip'] ?? $r['ipv6'] ?? $r['txt'] ?? null;
            if (is_string($v) && $v !== '') {
                $out[] = $v;
            }
        }
        return array_values(array_unique($out));
    }

    private static function norm(string $ip): string
    {
        $bin = @inet_pton($ip);
        return $bin !== false ? (string) inet_ntop($bin) : strtolower($ip);
    }

    private function refreshVhosts(int $siteId): void
    {
        if ($this->jobs !== null) {
            (new Placements($this->db))->fanOut($this->jobs, $siteId, 'site.vhost', [], null);
        }
    }
}
