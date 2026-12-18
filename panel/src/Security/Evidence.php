<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\DeferJob;
use ManageHost\Provisioning\Paths;
use ManageHost\Provisioning\System;

/**
 * Step 3 of the incident runbook ("keep the evidence"), run from the panel
 * instead of typed over SSH.
 *
 * Each server holding the site records what is running and what is on disk
 * (processes, connections, crontabs, timers, sign-ins, every file of the site
 * with its times and owner, checksums of recent files, copies of files that
 * look planted, audit records, the site's logs, the intrusion detector's,
 * the firewall's and nginx's), with a checksum of everything, into
 * /root/incidents/<incident>/server-<id> on that server. It then sends the
 * archive to the control server in pieces through its restricted database
 * account (insert only), so nothing needs SSH between servers.
 *
 * The control server adds the panel's side (security events, the audit log,
 * and the logs each server sent off as they were written) and builds one
 * archive with a manifest, kept in /root/incidents and offered for download
 * to administrators.
 *
 * Nothing is cleaned, restored or changed on the site: this only reads.
 */
final class Evidence
{
    private const CHUNK = 4 * 1024 * 1024;
    /** File names inside upload and shared folders that are code or server configuration, not data. */
    public const SUSPICIOUS = '/\.(?:php\d?|phtml|pht|phar|phps|inc|cgi|pl|py|sh|so)$|(?:^|\/)\.htaccess$|(?:^|\/)\.user\.ini$/i';
    /** Folders where tools keep files of their own: Laravel's compiled views and cache, Composer's cache. */
    private const EXPECTED = '#/storage/framework/(?:views|cache)/|^/tmp/\.cache/composer/#';

    public function __construct(private readonly Database $db, private readonly System $system)
    {
    }

    public static function root(): string
    {
        return rtrim((string) Config::get('paths.incidents', '/root/incidents'), '/');
    }

    public static function maxUploadBytes(): int
    {
        return max(1, (int) Config::get('incidents.max_upload_mb', 500)) * 1024 * 1024;
    }

    /** A safe folder name for an incident: INC-2026-12-18-shop.example.com. */
    public static function folder(string $name): string
    {
        if (!preg_match('/^INC-\d{4}-\d{2}-\d{2}-[a-z0-9.-]{1,100}(?:-\d+)?$/D', $name)) {
            throw new \InvalidArgumentException('bad incident name');
        }
        return self::root() . '/' . $name;
    }

    // ------------------------------------------------------------------ servers

    /**
     * On a server holding the site: collect, archive, send. Problems with single
     * items are written into the evidence (errors.txt) rather than stopping it.
     * @param array<string, mixed> $payload incident name, site id, since (UTC)
     */
    public function collectOnServer(int $serverId, array $payload): void
    {
        $part = $this->db->first('SELECT * FROM incident_parts WHERE incident_id = ? AND server_id = ?', [(int) $payload['incident_id'], $serverId]);
        if ($part === null || $part['status'] === 'done') {
            return;
        }
        $this->db->update('incident_parts', ['status' => 'running'], 'id = ?', [$part['id']]);
        try {
            $site = $this->db->first('SELECT id, domain, system_user FROM sites WHERE id = ?', [(int) $payload['site_id']]) ?? throw new \RuntimeException('The site is not on this server');
            $since = strtotime((string) $payload['since'] . ' UTC') ?: time() - 172800;
            $dir = self::folder((string) $payload['name']) . "/server-{$serverId}";
            $this->system->ensureDir(dirname($dir), 0700, 'root', 'root');
            $this->system->ensureDir($dir, 0700, 'root', 'root');
            $summary = $this->collect($dir, $site, $since);
            $archive = "{$dir}.tar.gz";
            $this->system->run(['tar', '--xattrs', '--acls', '-czpf', $archive, '-C', dirname($dir), basename($dir)]);
            chmod($archive, 0600);
            $size = (int) filesize($archive);
            $sha = (string) hash_file('sha256', $archive);
            $summary['kept_at'] = $archive;
            if ($size <= self::maxUploadBytes()) {
                $this->send((int) $part['id'], $serverId, $archive);
                $summary['sent'] = true;
            } else {
                $summary['sent'] = false; // too big to send through the database: it stays here
            }
            $this->db->update('incident_parts', [
                'status' => 'done', 'summary' => json_encode($summary, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
                'size' => $size, 'sha256' => $sha, 'finished_at' => gmdate('Y-m-d H:i:s'),
            ], 'id = ?', [$part['id']]);
            $this->system->log("evidence for {$site['domain']}: {$archive} (" . round($size / 1048576, 1) . ' MB, sha256 ' . $sha . ')');
        } catch (\Throwable $e) {
            $this->db->update('incident_parts', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000), 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$part['id']]);
            throw $e;
        }
    }

    /**
     * The runbook's commands, in its order: what's running first (it's gone after a reboot), then files, then logs.
     * @param array<string, mixed> $site
     * @return array<string, mixed>
     */
    private function collect(string $dir, array $site, int $since): array
    {
        $errors = [];
        $save = function (string $file, array $command) use ($dir, &$errors): void {
            [$code, $out] = $this->system->run($command, false);
            file_put_contents("{$dir}/{$file}", $out);
            if ($code !== 0 && trim($out) === '') {
                $errors[] = "{$file}: " . implode(' ', $command) . " exited {$code}";
            }
        };
        $save('ps.txt', ['ps', 'auxfww']);
        $save('connections.txt', ['ss', '-tanpu']);
        $crontabs = '';
        foreach (file('/etc/passwd', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $user = explode(':', $line)[0];
            if ($user === '' || !preg_match('/^[a-z_][a-z0-9_.-]*\$?$/i', $user)) {
                continue;
            }
            [$code, $out] = $this->system->run(['crontab', '-l', '-u', $user], false);
            if ($code === 0 && trim($out) !== '') {
                $crontabs .= implode("\n", array_map(static fn ($l) => "{$user}: {$l}", explode("\n", rtrim($out)))) . "\n";
            }
        }
        file_put_contents("{$dir}/crontabs.txt", $crontabs);
        $save('timers.txt', ['systemctl', 'list-timers', '--all', '--no-pager']);
        $save('logins.txt', ['last', '-F', '-w']);
        $save('failed-logins.txt', ['lastb', '-F', '-w']);

        // The site's files: every file with its times, owner and size; checksums of recent ones.
        $home = Paths::siteHome((string) $site['system_user']);
        $files = [];
        $suspicious = [];
        $recent = [];
        $recentSince = min($since, time() - 7 * 86400);
        $releases = [];
        if (is_dir($home)) {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($home, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::SELF_FIRST);
            $it->setMaxDepth(40);
            foreach ($it as $path => $info) {
                /** @var \SplFileInfo $info */
                if ($info->isLink() || !$info->isFile()) {
                    continue;
                }
                $rel = substr((string) $path, strlen($home));
                $owner = function_exists('posix_getpwuid') ? (posix_getpwuid((int) $info->getOwner())['name'] ?? (string) $info->getOwner()) : (string) $info->getOwner();
                $files[] = gmdate('Y-m-d H:i:s', (int) $info->getMTime()) . "\t" . gmdate('Y-m-d H:i:s', (int) $info->getCTime()) . "\t{$owner}\t{$info->getSize()}\t{$path}";
                if (max((int) $info->getMTime(), (int) $info->getCTime()) >= $recentSince) {
                    $recent[] = $path;
                }
                $built = null;
                if (preg_match('#^/releases/([^/]+)/#', $rel, $rm)) {
                    $built = $releases[$rm[1]] ??= (int) @filectime("{$home}/releases/{$rm[1]}");
                }
                $why = self::suspicious($rel, (int) $info->getCTime(), $since, $built);
                if ($why !== null && count($suspicious) < 500) {
                    $suspicious[] = ['path' => (string) $path, 'size' => (int) $info->getSize(), 'changed' => gmdate('Y-m-d H:i:s', max((int) $info->getMTime(), (int) $info->getCTime())), 'why' => $why];
                }
            }
        } else {
            $errors[] = "{$home}: not found";
        }
        sort($files);
        file_put_contents("{$dir}/files.tsv", "modified (UTC)\tchanged (UTC)\towner\tsize\tpath\n" . implode("\n", $files) . "\n");
        $sums = '';
        foreach (array_slice($recent, 0, 50000) as $path) {
            $h = @hash_file('sha256', $path);
            $sums .= ($h ?: 'unreadable') . "  {$path}\n";
        }
        file_put_contents("{$dir}/recent-files.sha256", $sums);
        file_put_contents("{$dir}/suspicious.tsv", "changed (UTC)\tsize\twhy\tpath\n" . implode("\n", array_map(static fn ($s) => "{$s['changed']}\t{$s['size']}\t{$s['why']}\t{$s['path']}", $suspicious)) . "\n");

        // Copies of anything planted, owners and times kept (up to 100 MB).
        $copy = [];
        $total = 0;
        foreach ($suspicious as $s) {
            if ($total + $s['size'] > 100 * 1048576) {
                $errors[] = 'planted.tar.gz: stopped at 100 MB; the rest are listed in suspicious.tsv';
                break;
            }
            $copy[] = ltrim($s['path'], '/');
            $total += $s['size'];
        }
        if ($copy !== []) {
            $list = "{$dir}/.planted-list";
            file_put_contents($list, implode("\0", $copy));
            [$code, $out] = $this->system->run(['tar', '--xattrs', '--acls', '-czpf', "{$dir}/planted.tar.gz", '-C', '/', '--null', '-T', $list], false);
            if ($code !== 0) {
                $errors[] = 'planted.tar.gz: ' . mb_substr(trim($out), 0, 500);
            }
            unlink($list);
        }

        // Audit records, the site's own logs, the intrusion detector, the firewall and nginx.
        $save('ausearch.txt', ['ausearch', '-i', '--start', gmdate('m/d/Y', $since), '00:00:00']);
        $logs = [];
        if (is_dir("{$home}/logs")) {
            $logs[] = ltrim("{$home}/logs", '/');
        }
        foreach (array_merge(glob('/var/log/suricata/managehost-alerts.json*') ?: [], glob(dirname(\ManageHost\Provisioning\Waf::auditLog()) . '/*') ?: [], glob('/var/log/nginx/*') ?: []) as $f) {
            if (is_file($f) && !is_link($f) && filemtime($f) >= $since - 86400) {
                $logs[] = ltrim($f, '/');
            }
        }
        if ($logs !== []) {
            [$code, $out] = $this->system->run(['tar', '-czpf', "{$dir}/logs.tar.gz", '-C', '/', '--ignore-failed-read', ...$logs], false);
            if ($code > 1) {
                $errors[] = 'logs.tar.gz: ' . mb_substr(trim($out), 0, 500);
            }
        }
        file_put_contents("{$dir}/collected.txt", 'Collected ' . gmdate('Y-m-d H:i:s') . " UTC on " . php_uname('n') . " for {$site['domain']}, window from " . gmdate('Y-m-d H:i', $since) . " UTC.\n");
        if ($errors !== []) {
            file_put_contents("{$dir}/errors.txt", implode("\n", $errors) . "\n");
        }
        self::manifest($dir);
        return ['files' => count($files), 'recent' => count($recent), 'suspicious' => array_slice($suspicious, 0, 200), 'suspicious_total' => count($suspicious), 'errors' => $errors];
    }

    /**
     * Why a file in the site's folder looks planted, or null: code or server configuration where the app keeps
     * data (uploads, shared folders), or code that changed inside the window.
     */
    public static function suspicious(string $rel, int $changed, int $since, ?int $releaseBuilt = null): ?string
    {
        $rel = '/' . ltrim($rel, '/');
        if (preg_match(self::EXPECTED, $rel) || str_starts_with($rel, '/logs/')) {
            return null;
        }
        $code = preg_match(self::SUSPICIOUS, $rel) === 1;
        if (!$code) {
            return null;
        }
        if (preg_match('#^/(?:shared|network)/|/(?:shared|uploads?)/#i', $rel)) {
            // network/ is where shared/ lives when the site's files are on network storage.
            return preg_match('#^/(?:shared|network)/|/shared/#', $rel) ? 'code in shared/ (survives deploys)' : 'code in an uploads folder';
        }
        if ($releaseBuilt !== null) {
            // A deploy writes its whole release at once: code that arrived later was put there by something else.
            return $releaseBuilt > 0 && $changed > $releaseBuilt + 900 && $changed >= $since ? 'code added to a release after it was built' : null;
        }
        return $changed >= $since ? 'code changed in the window' : null;
    }

    /** Send an archive to the control server in pieces, through the node's insert-only view. */
    private function send(int $partId, int $serverId, string $archive): void
    {
        $fh = fopen($archive, 'rb') ?: throw new \RuntimeException("Could not read {$archive}");
        $seq = 0;
        while (!feof($fh)) {
            $data = (string) fread($fh, self::CHUNK);
            if ($data === '') {
                break;
            }
            $this->db->insert('incident_chunks', ['part_id' => $partId, 'server_id' => $serverId, 'seq' => $seq++, 'data' => $data]);
        }
        fclose($fh);
    }

    /** MANIFEST.sha256: a checksum of every file collected, so later copies can be checked. */
    public static function manifest(string $dir): void
    {
        $lines = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $path => $info) {
            /** @var \SplFileInfo $info */
            if ($info->isFile() && $info->getFilename() !== 'MANIFEST.sha256') {
                $rel = substr((string) $path, strlen($dir) + 1);
                $lines[$rel] = hash_file('sha256', (string) $path) . '  ./' . $rel;
            }
        }
        ksort($lines, SORT_STRING);
        file_put_contents("{$dir}/MANIFEST.sha256", implode("\n", $lines) . "\n");
    }

    // ------------------------------------------------------------------ control

    /**
     * Control: the panel's side, then wait for the servers, then one archive. Deferred while servers are still
     * collecting (up to an hour).
     */
    public function assemble(int $incidentId, ?LogArchive $logs = null): void
    {
        $incident = $this->db->first('SELECT i.*, s.domain FROM incidents i JOIN sites s ON s.id = i.site_id WHERE i.id = ?', [$incidentId]);
        if ($incident === null) {
            return;
        }
        $base = self::folder((string) $incident['name']);
        $this->system->ensureDir(self::root(), 0700, 'root', 'root');
        $this->system->ensureDir($base, 0700, 'root', 'root');
        $since = strtotime((string) $incident['first_alert_at'] . ' UTC') - 48 * 3600;

        $panel = $this->db->first('SELECT * FROM incident_parts WHERE incident_id = ? AND server_id = 0', [$incidentId]);
        if ($panel !== null && $panel['status'] !== 'done') {
            $this->collectPanel("{$base}/control", $incident, $since, $logs);
            $this->db->update('incident_parts', ['status' => 'done', 'finished_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$panel['id']]);
        }

        $parts = $this->db->all('SELECT * FROM incident_parts WHERE incident_id = ? AND server_id > 0', [$incidentId]);
        $waiting = array_filter($parts, static fn ($p) => in_array($p['status'], ['queued', 'running'], true));
        if ($waiting !== [] && strtotime((string) $incident['created_at'] . ' UTC') > time() - 3600) {
            throw new DeferJob(15, 'waiting for ' . count($waiting) . ' server(s) to finish collecting');
        }
        $notes = [];
        foreach ($parts as $p) {
            $sid = (int) $p['server_id'];
            $summary = (array) json_decode((string) $p['summary'], true);
            if ($p['status'] !== 'done') {
                $notes[] = "server {$sid}: " . ($p['status'] === 'failed' ? 'failed: ' . $p['error'] : 'did not finish within an hour');
                continue;
            }
            if (empty($summary['sent'])) {
                $notes[] = "server {$sid}: too large to send (" . round((int) $p['size'] / 1048576) . " MB); kept on that server at {$summary['kept_at']} (sha256 {$p['sha256']})";
                continue;
            }
            $file = "{$base}/server-{$sid}.tar.gz";
            $out = fopen($file, 'wb') ?: throw new \RuntimeException("Could not write {$file}");
            $last = -1;
            while (true) {
                $chunk = $this->db->first('SELECT seq, data FROM incident_chunks WHERE part_id = ? AND seq > ? ORDER BY seq LIMIT 1', [$p['id'], $last]);
                if ($chunk === null) {
                    break;
                }
                fwrite($out, (string) $chunk['data']);
                $last = (int) $chunk['seq'];
            }
            fclose($out);
            chmod($file, 0600);
            if (!hash_equals((string) $p['sha256'], (string) hash_file('sha256', $file))) {
                $notes[] = "server {$sid}: the copy received doesn't match the server's checksum; the original is kept there at {$summary['kept_at']}";
            } else {
                $this->db->query('DELETE FROM incident_chunks WHERE part_id = ?', [$p['id']]);
                $notes[] = "server {$sid}: received (sha256 {$p['sha256']}); also kept on that server at {$summary['kept_at']}";
            }
        }
        file_put_contents("{$base}/README.txt", "Evidence for {$incident['name']} ({$incident['domain']}).\n"
            . 'First alert ' . $incident['first_alert_at'] . ' UTC; collected from ' . gmdate('Y-m-d H:i', $since) . " UTC.\nBuilt " . gmdate('Y-m-d H:i:s') . " UTC.\n\n"
            . "control/       the panel's records: security events, audit log, logs each server sent off as they were written\n"
            . "server-N.tar.gz  what each server holding the site recorded (see its MANIFEST.sha256)\n\n"
            . implode("\n", $notes) . "\n\nDon't open planted files in a browser, run them or upload them to public scanners.\n");
        self::manifest($base);

        // One archive, for the panel to offer and for copying off the platform.
        $bundle = self::root() . "/{$incident['name']}.tar.gz";
        $this->system->run(['tar', '-czpf', $bundle, '-C', self::root(), (string) $incident['name']]);
        chmod($bundle, 0600);
        $download = self::downloadPath($incidentId);
        $this->system->ensureDir(dirname($download), 0700, null, null);
        @chown(dirname($download), (int) fileowner(dirname($download, 2)));
        @chgrp(dirname($download), (int) filegroup(dirname($download, 2)));
        copy($bundle, $download);
        chmod($download, 0600);
        @chown($download, (int) fileowner(dirname($download, 2)));
        @chgrp($download, (int) filegroup(dirname($download, 2)));
        $this->db->update('incidents', [
            'evidence_status' => 'ready', 'evidence_path' => $bundle, 'evidence_size' => (int) filesize($bundle),
            'evidence_sha256' => (string) hash_file('sha256', $bundle), 'evidence_error' => null,
        ], 'id = ?', [$incidentId]);
        $this->db->insert('incident_log', ['incident_id' => $incidentId, 'at' => gmdate('Y-m-d H:i:s'), 'user_id' => null, 'kind' => 'evidence',
            'text' => "Evidence collected: {$bundle} (" . round((int) filesize($bundle) / 1048576, 1) . ' MB, sha256 ' . hash_file('sha256', $bundle) . '). ' . implode('; ', $notes)]);
    }

    /** Where the panel's web process reads the archive from (beside prepared backup downloads). */
    public static function downloadPath(int $incidentId): string
    {
        return \ManageHost\Backup\BackupDownloads::dir() . "/incidents/{$incidentId}.tar.gz";
    }

    /** @param array<string, mixed> $incident */
    private function collectPanel(string $dir, array $incident, int $since, ?LogArchive $logs): void
    {
        $this->system->ensureDir($dir, 0700, 'root', 'root');
        $from = gmdate('Y-m-d H:i:s', $since);
        self::tsv("{$dir}/security-events.tsv", $this->db->all('SELECT * FROM security_events WHERE occurred_at >= ? ORDER BY occurred_at', [$from]));
        self::tsv("{$dir}/audit-log.tsv", $this->db->all('SELECT * FROM audit_log WHERE created_at >= ? ORDER BY id', [$from]));
        self::tsv("{$dir}/waf-events.tsv", $this->db->all('SELECT * FROM waf_events WHERE site_id = ? AND occurred_at >= ? ORDER BY id', [$incident['site_id'], $from]));
        self::tsv("{$dir}/deployments.tsv", $this->db->all('SELECT * FROM deployments WHERE site_id = ? AND started_at >= ? ORDER BY id', [$incident['site_id'], $from]));
        if ($logs !== null) {
            $servers = array_map('intval', array_column($this->db->all('SELECT DISTINCT server_id FROM site_placements WHERE site_id = ?', [$incident['site_id']]), 'server_id'));
            foreach ($servers as $sid) {
                foreach (["server-{$sid}-logs.txt" => null, "server-{$sid}-site-logs.txt" => "site:{$incident['domain']}:*"] as $file => $source) {
                    $fh = fopen("{$dir}/{$file}", 'wb');
                    try {
                        $logs->fetch($sid, $since, time(), $source, static function (string $s, string $line) use ($fh): void {
                            fwrite($fh, "{$s}\t{$line}\n");
                        });
                    } catch (\Throwable $e) {
                        fwrite($fh, "# could not fetch: {$e->getMessage()}\n");
                    }
                    fclose($fh);
                }
            }
        }
        self::manifest($dir);
    }

    /** @param list<array<string, mixed>> $rows */
    private static function tsv(string $file, array $rows): void
    {
        $fh = fopen($file, 'wb');
        if ($rows !== []) {
            fwrite($fh, implode("\t", array_keys($rows[0])) . "\n");
        }
        foreach ($rows as $r) {
            fwrite($fh, implode("\t", array_map(static fn ($v) => str_replace(["\t", "\n", "\r"], [' ', '\\n', ''], (string) $v), $r)) . "\n");
        }
        fclose($fh);
    }
}
