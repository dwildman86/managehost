<?php
declare(strict_types=1);

namespace ManageHost\Reports;

use ManageHost\Core\Database;

/**
 * The NOC screen of the heads-up display: what an administrator on watch
 * works from. The incident queue with response clocks and who has taken
 * each alert, a service matrix of every server (web, edge and email), the
 * edge network, the email server, and a timeline of what happened in the
 * last six hours. Read every 15 seconds; each part is read on its own, so
 * a missing or slow table never blanks the rest. The judging is in pure
 * static functions, unit-tested.
 */
final class Noc
{
    /** Time to take an alert, by severity (seconds): the response clock turns amber at half, red when it runs out. */
    public const RESPOND_WITHIN = ['critical' => 900, 'warning' => 4 * 3600, 'info' => 24 * 3600];

    /** Matrix columns, in order. */
    public const COLUMNS = ['reach' => 'Reachable', 'services' => 'Services', 'firewall' => 'Firewall', 'ids' => 'IDS', 'time' => 'Clock', 'patches' => 'Patches'];

    public function __construct(private readonly Database $db)
    {
    }

    /** @return array<string, mixed> */
    public function snapshot(?int $now = null): array
    {
        $now ??= time();
        $parts = [
            'incidents' => fn () => $this->incidents($now),
            'matrix' => fn () => $this->matrix($now),
            'edges' => fn () => $this->edges($now),
            'email' => fn () => $this->email($now),
            'network' => fn () => $this->network($now),
            'timeline' => fn () => $this->timeline($now),
        ];
        $out = ['now' => $now, 'version' => MH_VERSION];
        foreach ($parts as $name => $read) {
            try {
                $out[$name] = $read();
            } catch (\Throwable $e) {
                $out[$name] = null;
                error_log("noc {$name}: " . $e->getMessage());
            }
        }
        $out['status'] = self::status($out);
        return $out;
    }

    /**
     * The NOC's one line: unacknowledged incidents first, then broken cells.
     * @param array<string, mixed> $s
     * @return array{level: string, headline: string}
     */
    public static function status(array $s): array
    {
        $open = (array) ($s['incidents']['list'] ?? []);
        $untaken = array_filter($open, static fn ($i) => $i['acked_by'] === null);
        $late = array_filter($untaken, static fn ($i) => $i['clock'] === 'late');
        $critical = array_filter($untaken, static fn ($i) => $i['severity'] === 'critical');
        $failing = 0;
        foreach ((array) ($s['matrix'] ?? []) as $row) {
            $failing += count(array_filter($row['cells'], static fn ($c) => $c['state'] === 'fail'));
        }
        if ($critical || $late) {
            $bits = array_filter([
                $critical ? count($critical) . ' critical not taken' : null,
                $late ? count($late) . ' past the response time' : null,
            ]);
            return ['level' => 'critical', 'headline' => ucfirst(implode(' · ', $bits))];
        }
        if ($failing) {
            return ['level' => 'critical', 'headline' => $failing . ' failing check' . ($failing === 1 ? '' : 's') . ' in the service matrix'];
        }
        $odd = array_filter((array) ($s['network']['servers'] ?? []), static fn ($n) => !empty($n['unusual']));
        if ($odd) {
            $first = reset($odd);
            return ['level' => 'warning', 'headline' => "Unusual traffic on {$first['name']}: {$first['unusual']}"];
        }
        if ($untaken) {
            return ['level' => 'warning', 'headline' => count($untaken) . ' alert' . (count($untaken) === 1 ? '' : 's') . ' waiting to be taken'];
        }
        if ($open) {
            return ['level' => 'warning', 'headline' => 'Every open alert is being handled'];
        }
        return ['level' => 'ok', 'headline' => 'Nothing to handle'];
    }

    /**
     * The response clock of an open alert: how long it has waited to be taken,
     * against the target for its severity.
     * @return array{clock: string, left: int}  clock: ok, due (past half), late (past the target) or taken
     */
    public static function clock(string $severity, int $age, bool $taken): array
    {
        $within = self::RESPOND_WITHIN[$severity] ?? self::RESPOND_WITHIN['warning'];
        if ($taken) {
            return ['clock' => 'taken', 'left' => 0];
        }
        return ['clock' => $age >= $within ? 'late' : ($age >= intdiv($within, 2) ? 'due' : 'ok'), 'left' => $within - $age];
    }

    /** @return array{list: list<array<string, mixed>>, resolved_1h: int} */
    private function incidents(int $now): array
    {
        $rows = $this->db->all(
            "SELECT a.id, a.kind, a.severity, a.subject, a.url, a.opened_at, a.acked_at, a.acked_by, a.ack_note, u.name AS acked_name
               FROM alerts a LEFT JOIN users u ON u.id = a.acked_by
              WHERE a.status = 'open' ORDER BY (a.acked_at IS NOT NULL), FIELD(a.severity, 'critical', 'warning', 'info'), a.opened_at LIMIT 40",
        );
        $list = [];
        foreach ($rows as $r) {
            $age = max(0, $now - (int) strtotime($r['opened_at'] . ' UTC'));
            $taken = $r['acked_at'] !== null;
            $list[] = [
                'id' => (int) $r['id'], 'kind' => (string) $r['kind'], 'severity' => (string) $r['severity'],
                'subject' => (string) $r['subject'], 'url' => (string) ($r['url'] ?: '/alerts'), 'age' => $age,
                'acked_by' => $taken ? (string) ($r['acked_name'] ?? 'someone') : null,
                'acked_ago' => $taken ? max(0, $now - (int) strtotime($r['acked_at'] . ' UTC')) : null,
                'note' => (string) ($r['ack_note'] ?? ''),
            ] + self::clock((string) $r['severity'], $age, $taken);
        }
        return [
            'list' => $list,
            'resolved_1h' => (int) $this->db->scalar("SELECT COUNT(*) FROM alerts WHERE status = 'resolved' AND resolved_at >= ?", [gmdate('Y-m-d H:i:s', $now - 3600)]),
        ];
    }

    /** @return list<array<string, mixed>> */
    private function matrix(int $now): array
    {
        $out = [];
        foreach ($this->db->all("SELECT * FROM servers WHERE status <> 'retired' ORDER BY FIELD(role, 'control') DESC, FIELD(kind, 'web', 'edge', 'email'), name LIMIT 60") as $s) {
            $out[] = self::row($s, $now);
        }
        return $out;
    }

    /**
     * One server's row of the matrix, from its servers row: the heartbeat,
     * resources (failed units), host checks (web servers) and the edge or
     * email agent's status. A cell is ok, warn, fail or na (not reported or
     * not applicable), with a short note.
     * @param array<string, mixed> $s
     * @return array{id: int, name: string, kind: string, cells: array<string, array{state: string, note: string}>}
     */
    public static function row(array $s, int $now): array
    {
        $kind = (string) ($s['kind'] ?? 'web');
        $json = static fn ($v): array => is_array($v) ? $v : (is_string($v) && $v !== '' ? (array) (json_decode($v, true) ?: []) : []);
        $host = $json($s['host_checks'] ?? null);
        $res = $json($s['resources'] ?? null);
        $agent = $json($kind === 'edge' ? ($s['edge_status'] ?? null) : ($kind === 'email' ? ($s['email_status'] ?? null) : null));
        $cell = static fn (string $state, string $note = ''): array => ['state' => $state, 'note' => $note];
        $na = $cell('na');

        $seen = !empty($s['last_seen_at']) ? $now - (int) strtotime($s['last_seen_at'] . ' UTC') : null;
        $reach = match (true) {
            !empty($s['isolated_at']) => $cell('fail', 'isolated'),
            ($s['status'] ?? '') === 'offline' || $seen === null => $cell('fail', $seen === null ? 'never seen' : 'offline'),
            $seen > 300 => $cell('fail', 'silent ' . self::ago($seen)),
            $seen > 150 => $cell('warn', 'late ' . self::ago($seen)),
            ($s['status'] ?? '') !== 'active' => $cell('warn', (string) $s['status']),
            default => $cell('ok', self::ago($seen)),
        };

        // Services: failed systemd units everywhere, plus what the agent checks.
        $down = array_values(array_map('strval', (array) ($res['failed'] ?? [])));
        foreach ((array) ($agent['services'] ?? []) as $unit => $state) {
            if ($state !== 'active' && !in_array($unit, $down, true)) {
                $down[] = "{$unit} ({$state})";
            }
        }
        $services = $down !== [] ? $cell('fail', implode(', ', array_slice($down, 0, 3)) . (count($down) > 3 ? ' +' . (count($down) - 3) : ''))
            : ($res === [] && $agent === [] ? $na : $cell('ok', $kind === 'web' ? 'no failed units' : 'all running'));
        if ($kind === 'email' && $agent !== [] && isset($agent['health']) && empty($agent['health']['ok'])) {
            $services = $cell('fail', 'GhostParse health check failing' . ($down ? '; ' . $services['note'] : ''));
        }

        $firewall = match ($kind) {
            'edge' => isset($agent['rules']) ? ($agent['rules'] ? $cell('ok', 'edge rules loaded') : $cell('fail', 'edge rules missing')) : $na,
            'email' => isset($agent['firewall']['active']) && $agent['firewall']['active'] !== null ? ($agent['firewall']['active'] ? $cell('ok', 'ufw on') : $cell('fail', 'ufw off')) : $na,
            default => match (true) {
                ($host['firewall'] ?? null) === 'no' || ($host['firewall_default'] ?? null) === 'no' => $cell('fail', ($host['firewall'] ?? '') === 'no' ? 'ufw off' : 'lets traffic in by default'),
                ($host['firewall'] ?? null) === 'yes' => ($host['fail2ban'] ?? null) === 'no' ? $cell('warn', 'fail2ban stopped') : $cell('ok', 'ufw on'),
                default => $na,
            },
        };
        $ids = match ($host['ids'] ?? null) {
            'yes' => $cell('ok', 'Suricata running'),
            'no' => $cell('warn', 'Suricata stopped'),
            default => $na,
        };
        $time = match ($host['time_sync'] ?? null) {
            'yes' => $cell('ok', 'synchronised'),
            'no' => $cell('warn', 'not synchronised'),
            default => $na,
        };
        $updates = (int) ($s['security_updates'] ?? 0);
        $reboot = !empty($s['reboot_required']);
        $patches = match (true) {
            $updates > 0 && $reboot => $cell('warn', "{$updates} waiting · reboot needed"),
            $updates > 0 => $cell('warn', "{$updates} waiting"),
            $reboot => $cell('warn', 'reboot needed'),
            ($s['status'] ?? '') === 'active' => $cell('ok', 'up to date'),
            default => $na,
        };
        return [
            'id' => (int) $s['id'], 'name' => (string) $s['name'],
            'kind' => $kind === 'web' ? ((string) ($s['role'] ?? '') === 'control' ? 'control' : 'web') : $kind,
            'cells' => ['reach' => $reach, 'services' => $services, 'firewall' => $firewall, 'ids' => $ids, 'time' => $time, 'patches' => $patches],
        ];
    }

    /** Each edge: its traffic over the last five minutes, from its own reports. @return list<array<string, mixed>> */
    private function edges(int $now): array
    {
        $from = gmdate('Y-m-d H:i:s', $now - 300);
        $m = [];
        foreach ($this->db->all(
            'SELECT node_id, SUM(requests) AS req, SUM(stopped) AS stopped, SUM(seconds) AS secs, MAX(p95_ms) AS p95,
                    SUM(errors_5xx) AS err, SUM(origin_errors) AS origin, MAX(cpu_percent) AS cpu, MAX(rx_bps) AS rx, MAX(tx_bps) AS tx
               FROM edge_node_metrics WHERE at >= ? GROUP BY node_id',
            [$from],
        ) as $r) {
            $m[(int) $r['node_id']] = $r;
        }
        $out = [];
        foreach ($this->db->all("SELECT id, name, status, version, last_seen_at, geo FROM edge_nodes WHERE status <> 'retired' ORDER BY name") as $e) {
            $r = $m[(int) $e['id']] ?? null;
            $secs = max(1, (int) ($r['secs'] ?? 0));
            $seen = $e['last_seen_at'] ? $now - (int) strtotime($e['last_seen_at'] . ' UTC') : null;
            $req = (int) ($r['req'] ?? 0);
            $out[] = [
                'name' => (string) $e['name'], 'status' => (string) $e['status'], 'version' => (string) ($e['version'] ?? ''), 'geo' => (string) ($e['geo'] ?? ''),
                'seen' => $seen,
                'state' => $e['status'] !== 'active' ? 'paused' : ($seen === null || $seen > 300 ? 'down' : ($seen > 120 ? 'late' : 'ok')),
                'rps' => $r ? round($req / $secs, 1) : null,
                'stopped_pct' => $req > 0 ? round(100 * (int) $r['stopped'] / $req, 1) : 0.0,
                'error_pct' => $req > 0 ? round(100 * ((int) $r['err'] + (int) $r['origin']) / $req, 2) : 0.0,
                'p95' => $r && $r['p95'] !== null ? (int) round((float) $r['p95']) : null,
                'cpu' => $r && $r['cpu'] !== null ? (int) round((float) $r['cpu']) : null,
                'mbps' => $r ? round(((int) $r['rx'] + (int) $r['tx']) * 8 / 1e6, 1) : null,
            ];
        }
        return $out;
    }

    /** A server's traffic this many times its usual (24-hour average), and over the floor, is flagged. */
    public const UNUSUAL_TIMES = 3;
    public const UNUSUAL_FLOOR_BPS = 20_000_000;

    /** Every server's traffic, in and out, for the last hour, from server_metrics. @return array<string, mixed> */
    private function network(int $now): array
    {
        $rows = $this->db->all(
            'SELECT m.server_id, UNIX_TIMESTAMP(m.minute) AS t, m.rx_bps, m.tx_bps, m.rx_pps, m.tx_pps FROM server_metrics m
              WHERE m.minute >= ? AND m.rx_bps IS NOT NULL ORDER BY m.minute',
            [gmdate('Y-m-d H:i:00', $now - 3600)],
        );
        $usual = [];
        foreach ($this->db->all(
            'SELECT server_id, AVG(rx_bps) AS rx, AVG(tx_bps) AS tx FROM server_metrics WHERE minute >= ? AND minute < ? AND rx_bps IS NOT NULL GROUP BY server_id',
            [gmdate('Y-m-d H:i:s', $now - 86400), gmdate('Y-m-d H:i:s', $now - 3600)],
        ) as $u) {
            $usual[(int) $u['server_id']] = ['rx' => (float) $u['rx'], 'tx' => (float) $u['tx']];
        }
        $servers = [];
        foreach ($this->db->all("SELECT id, name, kind, role FROM servers WHERE status <> 'retired' ORDER BY FIELD(role, 'control') DESC, FIELD(kind, 'web', 'edge', 'email'), name") as $s) {
            $servers[(int) $s['id']] = ['name' => (string) $s['name'], 'kind' => $s['kind'] === 'web' ? ($s['role'] === 'control' ? 'control' : 'web') : (string) $s['kind']];
        }
        return self::traffic($rows, $usual, $servers, $now);
    }

    /**
     * The network panel from per-minute rows: a 60-point series in and out for
     * the whole platform and for each server, the latest rates, the hour's peak,
     * and a flag when a server runs well above its usual.
     * @param list<array<string, mixed>> $rows server_id, t (unix minute), rx_bps, tx_bps, rx_pps, tx_pps
     * @param array<int, array{rx: float, tx: float}> $usual
     * @param array<int, array{name: string, kind: string}> $servers
     * @return array<string, mixed>
     */
    public static function traffic(array $rows, array $usual, array $servers, int $now): array
    {
        $end = intdiv($now, 60) * 60;
        $start = $end - 59 * 60;
        $blank = array_fill(0, 60, null);
        $per = [];
        foreach ($rows as $r) {
            $id = (int) $r['server_id'];
            $i = intdiv((int) $r['t'] - $start, 60);
            if ($i < 0 || $i > 59 || !isset($servers[$id])) {
                continue;
            }
            $per[$id] ??= ['in' => $blank, 'out' => $blank, 'pps' => $blank];
            $per[$id]['in'][$i] = (int) $r['rx_bps'];
            $per[$id]['out'][$i] = (int) $r['tx_bps'];
            $per[$id]['pps'][$i] = (int) $r['rx_pps'] + (int) $r['tx_pps'];
        }
        $total = ['in' => $blank, 'out' => $blank];
        $list = [];
        foreach ($servers as $id => $s) {
            $p = $per[$id] ?? null;
            $last = null;
            if ($p !== null) {
                for ($i = 59; $i >= 57; $i--) {
                    if ($p['in'][$i] !== null) {
                        $last = $i;
                        break;
                    }
                }
                for ($i = 0; $i < 60; $i++) {
                    if ($p['in'][$i] !== null) {
                        $total['in'][$i] = ($total['in'][$i] ?? 0) + $p['in'][$i];
                        $total['out'][$i] = ($total['out'][$i] ?? 0) + $p['out'][$i];
                    }
                }
            }
            $in = $last !== null ? $p['in'][$last] : null;
            $out = $last !== null ? $p['out'][$last] : null;
            $flag = null;
            foreach (['in' => ['rx', $in], 'out' => ['tx', $out]] as $dir => [$k, $v]) {
                $u = $usual[$id][$k] ?? null;
                if ($v !== null && $u !== null && $u > 0 && $v >= self::UNUSUAL_FLOOR_BPS && $v >= self::UNUSUAL_TIMES * $u) {
                    $flag = ($flag ? $flag . '; ' : '') . ucfirst($dir) . ' ' . round($v / $u, 1) . '× usual';
                }
            }
            $list[] = [
                'id' => $id, 'name' => $s['name'], 'kind' => $s['kind'],
                'in' => $in, 'out' => $out, 'pps' => $last !== null ? $p['pps'][$last] : null,
                'peak_in' => $p ? max(array_map('intval', array_filter($p['in'], 'is_int')) ?: [0]) : null,
                'peak_out' => $p ? max(array_map('intval', array_filter($p['out'], 'is_int')) ?: [0]) : null,
                'usual_in' => isset($usual[$id]) ? (int) round($usual[$id]['rx']) : null,
                'usual_out' => isset($usual[$id]) ? (int) round($usual[$id]['tx']) : null,
                'series_in' => $p['in'] ?? $blank, 'series_out' => $p['out'] ?? $blank,
                'unusual' => $flag,
            ];
        }
        $latest = null;
        for ($i = 59; $i >= 57; $i--) {
            if ($total['in'][$i] !== null) {
                $latest = $i;
                break;
            }
        }
        return [
            'start' => $start,
            'in' => $total['in'], 'out' => $total['out'],
            'now_in' => $latest !== null ? $total['in'][$latest] : null,
            'now_out' => $latest !== null ? $total['out'][$latest] : null,
            'peak_in' => max(array_filter($total['in'], 'is_int') ?: [0]),
            'peak_out' => max(array_filter($total['out'], 'is_int') ?: [0]),
            'servers' => $list,
        ];
    }

    /** The email server(s): GhostParse's health, the mail queue and the release. @return list<array<string, mixed>> */
    private function email(int $now): array
    {
        $out = [];
        foreach ($this->db->all("SELECT id, name, status, email_status, email_status_at FROM servers WHERE kind = 'email' AND status <> 'retired' ORDER BY name") as $s) {
            $st = $s['email_status'] ? (array) (json_decode((string) $s['email_status'], true) ?: []) : [];
            $down = array_keys(array_filter((array) ($st['services'] ?? []), static fn ($v) => $v !== 'active'));
            $out[] = [
                'id' => (int) $s['id'], 'name' => (string) $s['name'],
                'checked' => $s['email_status_at'] ? $now - (int) strtotime($s['email_status_at'] . ' UTC') : null,
                'health' => isset($st['health']) ? (bool) ($st['health']['ok'] ?? false) : null,
                'health_ms' => isset($st['health']['ms']) ? (int) $st['health']['ms'] : null,
                'queue' => isset($st['queue']['total']) ? (int) $st['queue']['total'] : null,
                'deferred' => isset($st['queue']['deferred']) ? (int) $st['queue']['deferred'] : null,
                'release' => is_array($st['release'] ?? null) ? (string) ($st['release']['version'] ?? $st['release']['tag'] ?? '') : (string) ($st['release'] ?? ''),
                'down' => $down,
            ];
        }
        return $out;
    }

    /** What happened in the last six hours, newest first. @return list<array{at: int, ago: int, kind: string, tone: string, text: string, url: string}> */
    private function timeline(int $now): array
    {
        $from = gmdate('Y-m-d H:i:s', $now - 6 * 3600);
        $items = [];
        $add = static function (string $at, string $kind, string $tone, string $text, string $url) use (&$items, $now): void {
            $t = (int) strtotime($at . ' UTC');
            $items[] = ['at' => $t, 'ago' => max(0, $now - $t), 'kind' => $kind, 'tone' => $tone, 'text' => mb_substr($text, 0, 200), 'url' => $url];
        };
        $try = static function (callable $read): void {
            try {
                $read();
            } catch (\PDOException) {
                // A table from a later release: leave that source out.
            }
        };
        $try(function () use ($from, $add): void {
            foreach ($this->db->all('SELECT severity, subject, url, opened_at FROM alerts WHERE opened_at >= ? ORDER BY opened_at DESC LIMIT 40', [$from]) as $r) {
                $add($r['opened_at'], 'alert', $r['severity'] === 'critical' ? 'critical' : ($r['severity'] === 'warning' ? 'warning' : 'info'), 'Alert: ' . $r['subject'], (string) ($r['url'] ?: '/alerts'));
            }
            foreach ($this->db->all("SELECT subject, url, resolved_at FROM alerts WHERE status = 'resolved' AND resolved_at >= ? ORDER BY resolved_at DESC LIMIT 40", [$from]) as $r) {
                $add($r['resolved_at'], 'resolved', 'ok', 'Resolved: ' . $r['subject'], (string) ($r['url'] ?: '/alerts'));
            }
            foreach ($this->db->all('SELECT a.subject, a.acked_at, u.name FROM alerts a LEFT JOIN users u ON u.id = a.acked_by WHERE a.acked_at >= ? ORDER BY a.acked_at DESC LIMIT 40', [$from]) as $r) {
                $add($r['acked_at'], 'taken', 'info', ($r['name'] ?? 'Someone') . ' took: ' . $r['subject'], '/hud/noc');
            }
        });
        $try(function () use ($from, $add): void {
            foreach ($this->db->all('SELECT d.kind, d.status, d.started_at, d.commit_message, s.domain, s.id FROM deployments d JOIN sites s ON s.id = d.site_id WHERE d.started_at >= ? ORDER BY d.id DESC LIMIT 30', [$from]) as $r) {
                $add($r['started_at'], 'deploy', $r['status'] === 'failed' ? 'warning' : 'info', ucfirst((string) $r['kind']) . " of {$r['domain']}: {$r['status']}" . ($r['commit_message'] ? ' · ' . mb_substr((string) $r['commit_message'], 0, 60) : ''), '/sites/' . $r['id']);
            }
        });
        $try(function () use ($from, $add): void {
            foreach ($this->db->all('SELECT e.action, e.message, e.created_at, z.name FROM attack_mode_events e JOIN zones z ON z.id = e.zone_id WHERE e.created_at >= ? ORDER BY e.id DESC LIMIT 20', [$from]) as $r) {
                $add($r['created_at'], 'attack', $r['action'] === 'on' || $r['action'] === 'detected' ? 'critical' : 'info', "Under Attack mode {$r['action']} for {$r['name']}", '/dns');
            }
        });
        $try(function () use ($from, $add): void {
            foreach ($this->db->all('SELECT e.kind, e.message, e.created_at, c.name FROM db_cluster_events e JOIN db_clusters c ON c.id = e.cluster_id WHERE e.created_at >= ? ORDER BY e.id DESC LIMIT 20', [$from]) as $r) {
                $add($r['created_at'], 'database', in_array($r['kind'], ['failover', 'fenced', 'degraded', 'error'], true) ? 'critical' : 'info', "Database {$r['name']}: {$r['kind']} · " . $r['message'], '/databases');
            }
        });
        $try(function () use ($from, $add): void {
            foreach ($this->db->all("SELECT summary, occurred_at FROM security_events WHERE severity = 'critical' AND occurred_at >= ? ORDER BY id DESC LIMIT 20", [$from]) as $r) {
                $add($r['occurred_at'], 'security', 'critical', 'Security: ' . $r['summary'], '/security/events');
            }
        });
        $try(function () use ($from, $add): void {
            foreach ($this->db->all("SELECT type, finished_at FROM jobs WHERE status = 'failed' AND finished_at >= ? AND type NOT IN ('site.log_tail','autoscale.evaluate') ORDER BY id DESC LIMIT 20", [$from]) as $r) {
                $add($r['finished_at'], 'job', 'warning', "Job failed: {$r['type']}", '/jobs');
            }
        });
        usort($items, static fn ($a, $b) => $b['at'] <=> $a['at']);
        return array_slice($items, 0, 60);
    }

    public static function ago(int $seconds): string
    {
        return match (true) {
            $seconds < 60 => "{$seconds}s ago",
            $seconds < 3600 => intdiv($seconds, 60) . 'm ago',
            $seconds < 86400 => intdiv($seconds, 3600) . 'h ago',
            default => intdiv($seconds, 86400) . 'd ago',
        };
    }
}
