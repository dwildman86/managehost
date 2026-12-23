<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Security\Firewall;

/**
 * The behavioural probe monitor's server side (bin/mh-probe does the scoring).
 *
 * Every minute, on each server, the agent:
 *  - writes the monitor's settings (each site's mode and the addresses never
 *    to score: the allowlist, this server's own, Cloudflare's);
 *  - collects new alerts from the monitor's alert log into probe_alerts,
 *    through the node's restricted view;
 *  - for sites set to "enforce", throttles the address on that site on this
 *    server (nginx limit_req, 30 requests a minute) for a while.
 *
 * On the control server, alerts with the "ban" tier from enforcing sites ban
 * the address at Cloudflare's edge for an hour (blocked_ips, source "probe"),
 * through the same list as manual, fail2ban and WAF bans. Slow probing (many
 * refused requests over hours, never a real page) is banned for a week from
 * any watched site, observing ones included: it is unambiguous, and a
 * one-hour ban would not outlast it (probe.slow_ban, probe.slow_ban_minutes). Protected addresses
 * (allowlist, private, Cloudflare's, our own) are never throttled or banned.
 */
final class ProbeMonitor
{
    public const MAX_ALERTS_PER_SITE = 200;
    private const MAX_BYTES_PER_RUN = 10_000_000;

    public function __construct(private readonly Database $db, private readonly ?System $system = null)
    {
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('probe.enabled', true);
    }

    public static function logDir(): string
    {
        return rtrim((string) Config::get('paths.probe_logs', '/var/log/managehost-probe'), '/');
    }

    public static function requestsLog(): string
    {
        return self::logDir() . '/requests.jsonl';
    }

    public static function alertsLog(): string
    {
        return self::logDir() . '/alerts.jsonl';
    }

    public static function settingsFile(): string
    {
        return (string) Config::get('paths.probe_settings', '/etc/managehost/probe.json');
    }

    public static function throttleMap(): string
    {
        return (string) Config::get('paths.probe_throttle_map', '/etc/nginx/managehost/probe-throttle.map');
    }

    /**
     * Node side, once a minute.
     * @return array{alerts: int, throttled: int}
     */
    public function collect(int $serverId, ?int $now = null, ?string $statePath = null): array
    {
        $now ??= time();
        $statePath ??= rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/probe.json';
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];

        $sites = [];
        foreach ($this->db->all("SELECT s.id, s.domain, s.probe_mode FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? WHERE p.status = 'active'", [$serverId]) as $s) {
            $sites[strtolower((string) $s['domain'])] = ['id' => (int) $s['id'], 'mode' => (string) $s['probe_mode']];
        }
        $this->writeSettings($sites);

        $alerts = 0;
        $perSite = [];
        $throttle = is_array($state['throttle'] ?? null) ? $state['throttle'] : [];
        $ttl = max(1, (int) Config::get('probe.throttle_minutes', 15)) * 60;
        foreach ($this->read(self::alertsLog(), $state) as $line) {
            $a = json_decode($line, true);
            if (!is_array($a)) {
                continue;
            }
            $domain = strtolower((string) ($a['site'] ?? ''));
            $domain = isset($sites[$domain]) ? $domain : (string) preg_replace('/^www\./', '', $domain);
            $site = $sites[$domain] ?? null;
            $ip = (string) ($a['ip'] ?? '');
            $tier = (string) ($a['recommended_tier'] ?? '');
            if ($site === null || $site['mode'] === 'off' || !filter_var($ip, FILTER_VALIDATE_IP)) {
                continue;
            }
            if ($tier === 'notice') {
                // Refused a few times here: the control server adds these up across sites (Correlator).
                $ts = strtotime((string) ($a['ts'] ?? '')) ?: $now;
                $this->db->insert('probe_touches', ['server_id' => $serverId, 'site_id' => $site['id'], 'client_ip' => $ip, 'score' => min(99.0, max(0.0, (float) ($a['score'] ?? 0))), 'occurred_at' => gmdate('Y-m-d H:i:s', $ts)]);
                continue;
            }
            if (!in_array($tier, ['challenge_or_throttle', 'ban'], true)) {
                continue;
            }
            $perSite[$site['id']] = ($perSite[$site['id']] ?? 0) + 1;
            if ($perSite[$site['id']] > self::MAX_ALERTS_PER_SITE) {
                continue;
            }
            $action = 'observed';
            if ($site['mode'] === 'enforce') {
                $cidr = Firewall::normalize($ip);
                if ($cidr === null || Firewall::protectedReason($cidr) !== null) {
                    $action = 'protected';
                } else {
                    $action = 'throttled';
                    $throttle["{$domain}|{$ip}"] = $now + $ttl;
                }
            }
            $ts = strtotime((string) ($a['ts'] ?? '')) ?: $now;
            $reasons = array_slice(array_map(static fn ($r) => mb_substr((string) $r, 0, 80), (array) ($a['reasons'] ?? [])), 0, 10);
            $rules = implode(',', array_slice(array_filter(array_map('strval', (array) ($a['waf_rule_ids'] ?? [])), 'ctype_digit'), 0, 20));
            $this->db->query(
                'INSERT IGNORE INTO probe_alerts (site_id, server_id, occurred_at, alert_key, client_ip, score, tier, mode, action, events, unique_paths, reasons, waf_rule_ids)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$site['id'], $serverId, gmdate('Y-m-d H:i:s', $ts), sha1($line), $ip, min(999.99, max(0.0, (float) ($a['score'] ?? 0))), $tier,
                 $site['mode'] === 'enforce' ? 'enforce' : 'observe', $action, min(65535, max(0, (int) ($a['events'] ?? 0))), min(65535, max(0, (int) ($a['unique_paths'] ?? 0))),
                 json_encode($reasons, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), mb_substr($rules, 0, 255)],
            );
            $alerts++;
        }

        // Throttles end on their own, or straight away when the site stops enforcing.
        foreach ($throttle as $key => $until) {
            $domain = explode('|', (string) $key, 2)[0];
            if ((int) $until <= $now || ($sites[$domain]['mode'] ?? '') !== 'enforce') {
                unset($throttle[$key]);
            }
        }
        $state['throttle'] = $throttle;
        $this->writeThrottleMap($throttle);

        if (!is_dir(dirname($statePath))) {
            @mkdir(dirname($statePath), 0700, true);
        }
        file_put_contents($statePath, json_encode($state));
        return ['alerts' => $alerts, 'throttled' => count($throttle)];
    }

    /** @param array<string, array{id: int, mode: string}> $sites */
    private function writeSettings(array $sites): void
    {
        $allow = array_map('strval', (array) Config::get('firewall.allowlist', []));
        foreach (['server.ipv4', 'server.ipv6', 'server.private_ip'] as $key) {
            if ($ip = trim((string) Config::get($key, ''))) {
                $allow[] = $ip;
            }
        }
        foreach (@file('/etc/managehost/cloudflare-ips.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $range) {
            $allow[] = trim($range);
        }
        $json = json_encode([
            'sites' => array_map(static fn ($s) => $s['mode'], $sites),
            'allowlist' => array_values(array_unique(array_filter($allow))),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        $path = self::settingsFile();
        if (@file_get_contents($path) !== $json) {
            $this->writeFile($path, $json, 0644);
        }
    }

    /** @param array<string, int> $throttle "domain|ip" => until */
    private function writeThrottleMap(array $throttle): void
    {
        ksort($throttle);
        $lines = ["# Managed by ManageHost: addresses the probe monitor is throttling, per site.\n"];
        foreach (array_keys($throttle) as $key) {
            [$domain, $ip] = explode('|', (string) $key, 2) + [1 => ''];
            // Both parts are validated (a placed site's domain, an IP address), so they're safe to quote.
            if (!preg_match('/^[a-z0-9.-]+$/', $domain) || !filter_var($ip, FILTER_VALIDATE_IP)) {
                continue;
            }
            $lines[] = "\"{$domain}|{$ip}\" \"{$domain}|{$ip}\";\n";
        }
        $content = implode('', $lines);
        $path = self::throttleMap();
        $previous = @file_get_contents($path);
        if ($previous === $content || !is_dir(dirname($path))) {
            return;
        }
        $this->writeFile($path, $content, 0644);
        if ($this->system === null) {
            return;
        }
        try {
            $this->system->run(['nginx', '-t', '-q']);
            $this->system->reloadService('nginx');
        } catch (\Throwable $e) {
            $previous === false ? @unlink($path) : $this->writeFile($path, $previous, 0644);
            throw $e;
        }
    }

    private function writeFile(string $path, string $content, int $mode): void
    {
        if ($this->system !== null) {
            $this->system->writeFile($path, $content, $mode, 'root', 'root');
            return;
        }
        file_put_contents($path, $content);
        @chmod($path, $mode);
    }

    /**
     * New lines since the saved offset (offset + inode, so rotation is handled).
     * @param array<string, mixed> $state updated in place
     * @return list<string>
     */
    private function read(string $path, array &$state): array
    {
        $stat = @stat($path);
        if ($stat === false) {
            return [];
        }
        $offset = (int) ($state['offset'] ?? 0);
        if ((int) ($state['inode'] ?? 0) !== (int) $stat['ino'] || $stat['size'] < $offset) {
            $offset = 0;
        }
        $state['inode'] = (int) $stat['ino'];
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return [];
        }
        fseek($fh, $offset);
        $lines = [];
        $read = 0;
        while ($read < self::MAX_BYTES_PER_RUN && ($line = fgets($fh)) !== false) {
            if (!str_ends_with($line, "\n")) {
                break;   // a line still being written: next time
            }
            $read += strlen($line);
            $offset += strlen($line);
            if (($line = trim($line)) !== '') {
                $lines[] = $line;
            }
        }
        fclose($fh);
        $state['offset'] = $offset;
        return $lines;
    }

    /**
     * Control side, once a minute: ban the addresses behind "ban" alerts from
     * enforcing sites, at Cloudflare's edge.
     * @return list<string> banned addresses
     */
    public function enforce(Firewall $firewall, ?int $now = null): array
    {
        $now ??= time();
        $ttl = max(5, (int) Config::get('probe.ban_minutes', 60)) * 60;
        $slowTtl = max(5, (int) Config::get('probe.slow_ban_minutes', 10080)) * 60;
        $slowBan = (bool) Config::get('probe.slow_ban', true);
        $trapTtl = max(5, (int) Config::get('probe.trap_ban_minutes', 10080)) * 60;
        $trapBan = (bool) Config::get('probe.trap_ban', true);
        $rows = $this->db->all(
            "SELECT a.id, a.client_ip, a.score, a.mode, a.reasons, s.domain, s.probe_mode FROM probe_alerts a JOIN sites s ON s.id = a.site_id
             WHERE a.tier = 'ban' AND s.probe_mode <> 'off' AND a.action IN ('observed','throttled') AND a.occurred_at >= ?
             ORDER BY a.id LIMIT 200",
            [gmdate('Y-m-d H:i:s', $now - 15 * 60)],
        );
        $banned = [];
        foreach ($rows as $r) {
            $reasons = array_slice((array) json_decode((string) $r['reasons'], true), 0, 3);
            $first = (string) ($reasons[0] ?? '');
            $slow = str_starts_with($first, 'slow_repeat_probing');
            // Decoy paths and self-announced AI attack agents: unambiguous, so banned from any watched site.
            $trap = str_starts_with($first, 'trap_paths') || str_starts_with($first, 'ai_attack_agent_ua');
            if ($trap ? !$trapBan : ($slow ? !$slowBan : ($r['mode'] !== 'enforce' || $r['probe_mode'] !== 'enforce'))) {
                continue;
            }
            $why = match (true) {
                $trap => "AI attack agent caught by traps on {$r['domain']} (" . implode(', ', $reasons) . ')',
                $slow => "slow repeated probing of {$r['domain']} (" . implode(', ', $reasons) . ')',
                default => "probing {$r['domain']} (score {$r['score']}: " . implode(', ', $reasons) . ')',
            };
            try {
                $cidr = $firewall->ban((string) $r['client_ip'], $why, 'probe', $trap ? $trapTtl : ($slow ? $slowTtl : $ttl));
                $this->db->update('probe_alerts', ['action' => 'banned'], 'id = ?', [$r['id']]);
                $banned[$cidr] = true;
            } catch (\ManageHost\Core\ValidationException) {
                $this->db->update('probe_alerts', ['action' => 'protected'], 'id = ?', [$r['id']]);
            }
        }
        return array_keys($banned);
    }

    public static function prune(Database $db): void
    {
        $days = max(1, (int) Config::get('probe.retention_days', 30));
        $db->query('DELETE FROM probe_alerts WHERE occurred_at < ? LIMIT 50000', [gmdate('Y-m-d H:i:s', time() - $days * 86400)]);
        $db->query('DELETE FROM probe_touches WHERE occurred_at < ? LIMIT 50000', [gmdate('Y-m-d H:i:s', time() - 86400)]);
    }

    /**
     * A site's alerts for the panel.
     * @return array{alerts: list<array<string, mixed>>, totals: array<string, int>}
     */
    /** A monitor reason code ("endpoint_enumeration(12/13)") in plain English. */
    public static function describeReason(string $reason): string
    {
        if (!preg_match('/^([a-z_]+)(?:\((.*)\))?$/s', trim($reason), $m)) {
            return $reason;
        }
        $arg = $m[2] ?? '';
        $num = static fn (string $key) => preg_match('/(?:^|[,\s])' . $key . '=([0-9.]+)/', $arg, $x) ? $x[1] : null;
        return match ($m[1]) {
            'endpoint_enumeration' => preg_match('#^(\d+)/(\d+)$#', $arg, $x) ? "Mapping the site: {$x[1]} different pages in {$x[2]} requests" : 'Mapping the site',
            'iterative_mutation' => ($v = $num('variants')) !== null ? "Same page tried {$v} different ways" : 'Same page tried many ways',
            'high_error_probe_ratio' => $arg !== '' ? "Mostly refused: {$arg} of requests" : 'Mostly refused requests',
            'probe_to_discovery_shift' => 'Errors turning into hits',
            'ua_rotation' => ($v = $num('count')) !== null ? "{$v} different browser names" : 'Changing browser names',
            'waf_rule_hits' => ($v = $num('count')) !== null ? "{$v} firewall " . ((int) $v === 1 ? 'match' : 'matches') : 'Firewall matches',
            'automated_pacing' => preg_match('/^([0-9.]+)_rpm$/', $arg, $x) ? 'Machine-steady timing, ' . round((float) $x[1]) . ' a minute' : 'Machine-steady timing',
            'slow_repeat_probing' => ($e = $num('errors')) !== null && ($h = $num('hours')) !== null ? "Slow probing: {$e} refused requests over {$h} hours" : 'Slow probing over hours',
            'trap_paths' => preg_match('/^n=\d+:\s*(.+)$/s', $arg, $x) ? 'Asked for decoys: ' . $x[1] : 'Asked for decoys',
            'persisted_after_block' => ($n = $num('n')) !== null && ($sec = $num('seconds')) !== null ? "Carried on after being blocked: {$n} more refused requests in {$sec} seconds" : 'Carried on after being blocked',
            'probe_touch' => ($n = $num('paths')) !== null ? "{$n} refused pages" : 'Refused pages',
            'browser_imposter' => ($n = $num('paths')) !== null ? "Claims to be Chrome without Chrome's headers, refused on {$n} pages" : "Claims to be Chrome without Chrome's headers",
            'ai_attack_agent_ua' => $arg !== '' ? "Attack tool's browser name: {$arg}" : "An attack tool's browser name",
            default => ucfirst(str_replace('_', ' ', $m[1])) . ($arg !== '' ? " ({$arg})" : ''),
        };
    }

    public static function overview(Database $db, int $siteId): array
    {
        $since = gmdate('Y-m-d H:i:s', time() - 7 * 86400);
        $totals = $db->first(
            "SELECT COUNT(*) AS alerts, COUNT(DISTINCT client_ip) AS addresses, SUM(action = 'throttled') AS throttled, SUM(action = 'banned') AS banned
             FROM probe_alerts WHERE site_id = ? AND occurred_at >= ?",
            [$siteId, $since],
        ) ?? [];
        $alerts = $db->all('SELECT a.*, s.name AS server_name FROM probe_alerts a LEFT JOIN servers s ON s.id = a.server_id WHERE a.site_id = ? ORDER BY a.occurred_at DESC, a.id DESC LIMIT 50', [$siteId]);
        foreach ($alerts as &$a) {
            $a['reasons'] = (array) json_decode((string) $a['reasons'], true);
        }
        return ['alerts' => $alerts, 'totals' => array_map('intval', $totals + ['alerts' => 0, 'addresses' => 0, 'throttled' => 0, 'banned' => 0])];
    }
}
