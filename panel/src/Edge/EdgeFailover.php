<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/**
 * Keeps sites reachable when WILDYE edge servers fail.
 *
 * Every minute each edge in service is fetched through its own address, for a
 * few of the sites it serves. Any HTTP answer, even an error page, means the
 * edge is up: a failing site behind it is the site's problem, not the edge's.
 * No answer, several times in a row, means it's down:
 *
 *  - one edge down: its addresses leave DNS (sites whose DNS we host), so
 *    visitors are only sent to the edges that answer;
 *  - every edge down: sites whose DNS is at Cloudflare are put on Cloudflare's
 *    proxy straight away. Their servers already accept Cloudflare (its
 *    authenticated origin pulls), so nothing on them has to change first.
 *
 * Once every edge has answered for a while, sites put on Cloudflare go back
 * through the normal switch, which waits for the edges to load them. Sites whose
 * DNS the customer keeps can't fall back: they point at the edges' addresses.
 */
final class EdgeFailover
{
    /** @var (\Closure(list<array{key: string, host: string, ip: string}>, int): array<string, int>)|null tests: HTTP status per key, 0 for no answer */
    public static ?\Closure $probe = null;

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    /** @return array{enabled: bool, fail_after: int, failback_minutes: int, timeout: int} */
    public static function settings(): array
    {
        $c = EdgeNodes::config();
        return [
            'enabled' => (bool) ($c['fallback_enabled'] ?? true),
            'fail_after' => max(1, (int) ($c['fallback_fail_after'] ?? 3)),
            'failback_minutes' => max(1, (int) ($c['failback_minutes'] ?? 15)),
            'timeout' => max(2, (int) ($c['probe_timeout'] ?? 5)),
        ];
    }

    /** Edge servers in service that answer (not marked down). @return list<array<string, mixed>> */
    public static function serving(Database $db): array
    {
        $nodes = $db->all("SELECT * FROM edge_nodes WHERE status = 'active' ORDER BY name");
        // One being updated in place is out of DNS while it happens (EdgeUpdates), unless it's the only one.
        $updating = static fn ($n) => in_array($n['update_state'] ?? null, EdgeUpdates::OUT_OF_DNS, true);
        $kept = array_values(array_filter($nodes, static fn ($n) => !$updating($n)));
        $nodes = $kept !== [] ? $kept : $nodes;
        $up = array_values(array_filter($nodes, static fn ($n) => ($n['down_since'] ?? null) === null));
        // None answering: keep them all in DNS. Some visitors may still get through, and it's no worse.
        return $up !== [] ? $up : $nodes;
    }

    /**
     * Whether a site can be put on Cloudflare's proxy without anyone touching it:
     * its DNS is at Cloudflare, and its servers accept Cloudflare's client certificate.
     * @param array<string, mixed> $site @param array<string, mixed>|null $zone
     */
    public static function canFallBack(array $site, ?array $zone): bool
    {
        return $zone !== null
            && ($zone['dns_provider'] ?? 'cloudflare') === 'cloudflare'
            && ($zone['dns_target'] ?? null) === null
            && (int) ($zone['aop_enabled'] ?? 0) === 1
            && ($site['edge'] ?? '') === 'wildye'
            && ($site['edge_target'] ?? null) === null
            && ($site['dns_state'] ?? 'live') === 'live';
    }

    /** @return list<string> what happened */
    public function tick(?int $now = null): array
    {
        $now ??= time();
        $at = gmdate('Y-m-d H:i:s', $now);
        $s = self::settings();
        $log = [];
        $nodes = $this->db->all("SELECT * FROM edge_nodes WHERE status = 'active' ORDER BY id");
        $domains = $this->probeHosts();
        if ($nodes === [] || $domains === []) {
            return $this->failBack($now, $s, $log);
        }

        $checks = [];
        foreach ($nodes as $n) {
            foreach ($domains as $i => $host) {
                $checks[] = ['key' => "{$n['id']}|{$i}", 'host' => $host, 'ip' => (string) $n['ipv4']];
            }
        }
        $status = (self::$probe ?? self::fetchAll(...))($checks, $s['timeout']);

        $changed = false;
        foreach ($nodes as $n) {
            $answered = false;
            foreach (array_keys($domains) as $i) {
                if ((int) ($status["{$n['id']}|{$i}"] ?? 0) > 0) {
                    $answered = true;
                }
            }
            if ($answered) {
                $this->db->update('edge_nodes', [
                    'probe_failures' => 0, 'probe_checked_at' => $at, 'probe_error' => null,
                    'down_since' => null, 'up_since' => $n['up_since'] ?? $at,
                ], 'id = ?', [$n['id']]);
                if ($n['down_since'] !== null) {
                    $changed = true;
                    $log[] = "edge server {$n['name']} answers again";
                }
                continue;
            }
            $failures = (int) $n['probe_failures'] + 1;
            $down = $n['down_since'] ?? ($failures >= $s['fail_after'] ? $at : null);
            $this->db->update('edge_nodes', [
                'probe_failures' => min($failures, 65535), 'probe_checked_at' => $at, 'up_since' => null, 'down_since' => $down,
                'probe_error' => mb_substr("no answer from {$n['ipv4']} for " . implode(', ', $domains) . self::why($n, array_keys($domains)), 0, 500),
            ], 'id = ?', [$n['id']]);
            if ($n['down_since'] === null && $down !== null) {
                $changed = true;
                $log[] = "edge server {$n['name']} is down: no answer {$failures} times in a row";
            }
        }
        if ($changed) {
            // DNS of sites on the edge follows: only edges that answer.
            (new EdgeSwitch($this->db, $this->jobs, $this->system))->edgesChanged(null);
        }

        $up = (int) $this->db->scalar("SELECT COUNT(*) FROM edge_nodes WHERE status = 'active' AND down_since IS NULL");
        if ($up === 0) {
            if (!$s['enabled']) {
                return [...$log, 'every edge server is down; automatic fallback to Cloudflare is off'];
            }
            return [...$log, ...$this->fallBack($at)];
        }
        return $this->failBack($now, $s, $log);
    }

    /** Every edge is down: sites that can go onto Cloudflare's proxy do, now. @return list<string> */
    private function fallBack(string $at): array
    {
        $log = [];
        $sites = $this->db->all(
            "SELECT s.*, z.dns_provider, z.dns_target, z.aop_enabled FROM sites s JOIN zones z ON z.id = s.zone_id
              WHERE s.edge = 'wildye' AND s.edge_target IS NULL AND s.status IN ('active','suspended')
                AND s.id NOT IN (SELECT site_id FROM edge_rollouts WHERE status IN ('switching','monitoring'))"
        );
        foreach ($sites as $site) {
            if (!self::canFallBack($site, $site)) {
                continue;
            }
            $this->db->update('sites', ['edge' => 'cloudflare', 'edge_fallback_at' => $at, 'edge_message' => 'On Cloudflare: every WILDYE edge server stopped answering. It moves back once they have been healthy for a while.'], 'id = ? AND edge = ?', [$site['id'], 'wildye']);
            $this->jobs->dispatch('site.dns_sync', ['site_id' => (int) $site['id']], null, (int) $site['id']);
            $log[] = "{$site['domain']} put on Cloudflare";
        }
        return $log;
    }

    /**
     * Edges healthy again: sites the fallback moved go back, a few at a time,
     * through the normal switch (the edges load each one before DNS changes).
     * @param array{failback_minutes: int} $s @param list<string> $log @return list<string>
     */
    private function failBack(int $now, array $s, array $log): array
    {
        $back = $this->db->all("SELECT * FROM sites WHERE edge_fallback_at IS NOT NULL AND edge = 'cloudflare' AND edge_target IS NULL ORDER BY edge_fallback_at LIMIT 5");
        if ($back === []) {
            return $log;
        }
        $nodes = $this->db->all("SELECT down_since, up_since FROM edge_nodes WHERE status = 'active'");
        $since = $now - $s['failback_minutes'] * 60;
        $healthy = $nodes !== [] && array_filter($nodes, static fn ($n) => $n['down_since'] !== null || $n['up_since'] === null || strtotime($n['up_since'] . ' UTC') > $since) === [];
        if (!$healthy) {
            return $log;
        }
        $switch = new EdgeSwitch($this->db, $this->jobs, $this->system);
        foreach ($back as $site) {
            try {
                $switch->request($site, 'wildye', null);
                $this->db->update('sites', ['edge_fallback_at' => null], 'id = ?', [$site['id']]);
                $log[] = "{$site['domain']} going back to the WILDYE firewall";
            } catch (\Throwable $e) {
                $log[] = "{$site['domain']} can't go back yet: {$e->getMessage()}";
            }
        }
        return $log;
    }

    /** A few names the edges serve, to fetch through each one. @return list<string> */
    private function probeHosts(): array
    {
        $rows = $this->db->all(
            "SELECT domain FROM sites WHERE status = 'active' AND (edge = 'wildye' OR edge_fallback_at IS NOT NULL) AND domain NOT LIKE '*%' ORDER BY id LIMIT 3"
        );
        return array_values(array_map(static fn ($r) => (string) $r['domain'], $rows));
    }

    /**
     * Fetch https://host/ at each address, all at once.
     * @param list<array{key: string, host: string, ip: string}> $checks
     * @return array<string, int> HTTP status per key, 0 for no answer
     */
    /** @var array<string, string> the last check's error per key (curl's message), for probe_error */
    public static array $errors = [];

    /** @param array<string, mixed> $n @param list<int> $keys */
    private static function why(array $n, array $keys): string
    {
        $seen = [];
        foreach ($keys as $i) {
            $e = self::$errors["{$n['id']}|{$i}"] ?? '';
            if ($e !== '') {
                $seen[$e] = true;
            }
        }
        return $seen !== [] ? ': ' . implode('; ', array_keys($seen)) : '';
    }

    public static function fetchAll(array $checks, int $timeout = 5): array
    {
        self::$errors = [];
        $mh = curl_multi_init();
        $handles = [];
        foreach ($checks as $c) {
            $ch = curl_init("https://{$c['host']}/");
            curl_setopt_array($ch, [
                CURLOPT_RESOLVE => ["{$c['host']}:443:{$c['ip']}"],
                CURLOPT_NOBODY => false,
                CURLOPT_RANGE => '0-0',
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_CONNECTTIMEOUT => $timeout,
                CURLOPT_TIMEOUT => $timeout + 3,
                CURLOPT_USERAGENT => 'ManageHost edge check',
                // Whether the edge answers is the question here, not its certificate (renewals are watched separately).
                CURLOPT_SSL_VERIFYPEER => false,
                CURLOPT_SSL_VERIFYHOST => 0,
            ]);
            curl_multi_add_handle($mh, $ch);
            $handles[$c['key']] = $ch;
        }
        do {
            $status = curl_multi_exec($mh, $running);
            if ($running) {
                curl_multi_select($mh, 1.0);
            }
        } while ($running && $status === CURLM_OK);
        $results = [];
        while (($info = curl_multi_info_read($mh)) !== false) {
            $results[spl_object_id($info['handle'])] = (int) $info['result'];
        }
        $out = [];
        foreach ($handles as $key => $ch) {
            $out[$key] = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            if ($out[$key] === 0) {
                // Refused, timed out, or the TLS handshake failed (no certificate for the name, say).
                $code = $results[spl_object_id($ch)] ?? 0;
                self::$errors[$key] = mb_substr(curl_error($ch) ?: ($code ? curl_strerror($code) : 'no answer'), 0, 160);
            }
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
        }
        curl_multi_close($mh);
        return $out;
    }
}
