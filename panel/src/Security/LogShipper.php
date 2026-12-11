<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\Egress;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\ProbeMonitor;
use ManageHost\Provisioning\Waf;

/**
 * Logs off the server, as they are written (PCI DSS 10.3.3). Every few
 * seconds the sentinel reads what's new in this server's security logs and
 * appends it, compressed, to the control server's log_chunks table. A server
 * can only add chunks (its database view has no SELECT, UPDATE or DELETE),
 * so someone who takes it over can't erase what was already sent. The
 * control server packs them into hourly archives in the backup bucket
 * (LogArchive).
 */
final class LogShipper
{
    /** Read at most this much of one log per round (the next round carries on). */
    public const MAX_READ = 4 * 1024 * 1024;
    /** A chunk with no lines this often, so a server that stops sending is noticed. */
    public const HEARTBEAT_SECONDS = 300;

    private readonly string $stateFile;
    /** @var (callable(): array<string, string>)|null */
    private $sources;

    /**
     * @param bool $panelAudit also send the panel's audit_log rows (the control server)
     * @param (callable(): array<string, string>)|null $sources source name => file (tests)
     */
    public function __construct(private readonly Database $db, private readonly int $serverId, private readonly bool $panelAudit = false, ?string $stateFile = null, ?callable $sources = null)
    {
        $this->stateFile = $stateFile ?? '/var/lib/managehost/log-shipper.json';
        $this->sources = $sources;
    }

    public static function enabled(): bool
    {
        return (bool) Config::get('logs.ship', true);
    }

    /**
     * The logs a server sends: its own security logs and, for each site
     * placed here, the site's web request and error logs.
     * @return array<string, string> source name => file
     */
    public function sources(): array
    {
        if ($this->sources !== null) {
            return ($this->sources)();
        }
        $out = [
            'audit' => '/var/log/audit/audit.log',
            'auth' => '/var/log/auth.log',
            'fail2ban' => '/var/log/fail2ban.log',
            'nginx-error' => '/var/log/nginx/error.log',
            'waf' => Waf::auditLog(),
            'probe-alerts' => ProbeMonitor::alertsLog(),
            'egress' => Egress::dnsLog(),
            'ids' => Ids::EVE,
            'panel-auth' => (string) Config::get('app.auth_log', '/var/log/managehost/panel-auth.log'),
        ];
        if (Config::get('logs.site_logs', true)) {
            foreach ($this->db->all('SELECT s.domain, s.system_user FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ? ORDER BY s.id', [$this->serverId]) as $s) {
                if (!preg_match('/^[a-z][a-z0-9_-]{0,31}$/', (string) $s['system_user'])) {
                    continue;
                }
                $logs = Paths::siteHome((string) $s['system_user']) . '/logs';
                $out["site:{$s['domain']}:access"] = "{$logs}/access.log";
                $out["site:{$s['domain']}:error"] = "{$logs}/error.log";
            }
        }
        return $out;
    }

    /** Send what's new. Returns how many chunks were sent. */
    public function ship(?int $now = null): int
    {
        $now ??= time();
        $state = $this->state();
        $first = !isset($state['files']);
        $files = (array) ($state['files'] ?? []);
        $sent = 0;
        foreach ($this->sources() as $source => $path) {
            $st = @stat($path);
            if ($st === false || !is_file($path) || is_link($path)) {
                continue;
            }
            $known = $files[$path] ?? null;
            if ($known === null) {
                // On the very first run, start at the end: logs from before ManageHost
                // shipped them aren't news. A log that turns up later is sent from its start.
                $files[$path] = ['ino' => (int) $st['ino'], 'off' => $first ? (int) $st['size'] : 0];
            } elseif ((int) $known['ino'] !== (int) $st['ino'] || (int) $known['off'] > (int) $st['size']) {
                $files[$path] = ['ino' => (int) $st['ino'], 'off' => 0]; // rotated or truncated (copytruncate)
            }
            $off = (int) $files[$path]['off'];
            if ((int) $st['size'] <= $off) {
                continue;
            }
            $text = $this->read($path, $off);
            if ($text === '') {
                continue;
            }
            $this->send($source, $text, $now);
            $files[$path]['off'] = $off + strlen($text);
            $sent++;
            // Saved after each chunk: a crash sends a chunk twice at worst, never skips one.
            $state['files'] = $files;
            $this->save($state);
        }
        if ($this->panelAudit) {
            $sent += $this->shipPanelAudit($state, $first, $now);
        }
        // Forget logs that are gone (a site moved off this server).
        $live = array_flip(array_values($this->sources()));
        $state['files'] = array_intersect_key($files, $live);
        if ($sent === 0 && $now - (int) ($state['last_sent'] ?? 0) >= self::HEARTBEAT_SECONDS) {
            $this->send('heartbeat', '', $now);
            $sent++;
        }
        if ($sent > 0) {
            $state['last_sent'] = $now;
        }
        $this->save($state);
        return $sent;
    }

    /**
     * Whole lines from $off, at most MAX_READ bytes (one longer line is sent in pieces).
     */
    private function read(string $path, int $off): string
    {
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return '';
        }
        try {
            fseek($fh, $off);
            $text = (string) fread($fh, self::MAX_READ);
        } finally {
            fclose($fh);
        }
        $cut = strrpos($text, "\n");
        if ($cut === false) {
            return strlen($text) >= self::MAX_READ ? $text : ''; // wait for the line to finish
        }
        return substr($text, 0, $cut + 1);
    }

    /** The panel's own audit trail (control server): new rows, as JSON lines. @param array<string, mixed> $state */
    private function shipPanelAudit(array &$state, bool $first, int $now): int
    {
        $last = (int) ($state['audit_log_id'] ?? 0);
        if ($first || !isset($state['audit_log_id'])) {
            $last = (int) $this->db->scalar('SELECT COALESCE(MAX(id), 0) FROM audit_log');
            $state['audit_log_id'] = $last;
            return 0;
        }
        $sent = 0;
        do {
            $rows = $this->db->all('SELECT * FROM audit_log WHERE id > ? ORDER BY id LIMIT 5000', [$last]);
            if ($rows === []) {
                break;
            }
            $text = '';
            foreach ($rows as $r) {
                $text .= json_encode($r, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
            }
            $this->send('panel-audit', $text, $now);
            $last = (int) end($rows)['id'];
            $state['audit_log_id'] = $last;
            $this->save($state);
            $sent++;
        } while (count($rows) === 5000);
        return $sent;
    }

    private function send(string $source, string $text, int $now): void
    {
        $this->db->insert('log_chunks', [
            'server_id' => $this->serverId,
            'source' => mb_substr($source, 0, 120),
            'line_count' => substr_count($text, "\n"),
            'bytes' => strlen($text),
            'gz' => (string) gzencode($text, 6),
            'sha256' => hash('sha256', $text),
            'first_at' => gmdate('Y-m-d H:i:s', $now),
        ]);
    }

    /** @return array<string, mixed> */
    private function state(): array
    {
        $raw = @file_get_contents($this->stateFile);
        $state = $raw !== false ? json_decode($raw, true) : null;
        return is_array($state) ? $state : [];
    }

    /** @param array<string, mixed> $state */
    private function save(array $state): void
    {
        $dir = dirname($this->stateFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $tmp = $this->stateFile . '.tmp';
        file_put_contents($tmp, json_encode($state, JSON_UNESCAPED_SLASHES));
        @chmod($tmp, 0600);
        rename($tmp, $this->stateFile);
    }
}
