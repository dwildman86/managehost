<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Content-Security-Policy violation reports for checkout pages.
 *
 * Browsers POST them to the site itself (/.well-known/mh-csp-report). nginx
 * logs each body as one JSON line (log_format managehost_csp) and answers 204;
 * the worker on each server reads new lines here and records them through its
 * restricted view. Both report formats are understood: the older
 * application/csp-report and the Reporting API's application/reports+json.
 */
final class CspReports
{
    public const MAX_PER_SITE = 200;
    private const MAX_BYTES_PER_RUN = 20_000_000;

    public function __construct(private readonly Database $db)
    {
    }

    public static function log(): string
    {
        return (string) Config::get('paths.csp_log', '/var/log/managehost/csp-reports.log');
    }

    /** nginx has the log format and the local sink (installer, nginx-managehost.conf). */
    public static function ready(): bool
    {
        $conf = (string) Config::get('paths.nginx_http_conf', '/etc/nginx/conf.d/managehost.conf');
        return str_contains((string) @file_get_contents($conf), 'managehost_csp');
    }

    public function collect(int $serverId, ?string $logPath = null, ?string $statePath = null): int
    {
        $logPath ??= self::log();
        $statePath ??= rtrim((string) Config::get('paths.metrics_state', '/var/lib/managehost-agent/metrics'), '/') . '/csp.json';
        clearstatcache(true, $logPath);
        $stat = is_link($logPath) ? false : @stat($logPath);
        if ($stat === false) {
            return 0;
        }
        $state = json_decode((string) @file_get_contents($statePath), true) ?: [];
        $offset = (int) ($state['offset'] ?? 0);
        if (($state['inode'] ?? null) !== $stat['ino'] || $offset > $stat['size']) {
            $offset = 0; // a new or rotated file: reports are rare, read it all
        }
        $sites = [];
        foreach ($this->db->all("SELECT s.id, s.domain FROM sites s JOIN site_placements p ON p.site_id = s.id AND p.server_id = ?", [$serverId]) as $s) {
            $sites[strtolower((string) $s['domain'])] = (int) $s['id'];
        }
        $fh = @fopen($logPath, 'rb');
        if ($fh === false) {
            return 0;
        }
        fseek($fh, $offset);
        $read = 0;
        $stored = 0;
        $perSite = [];
        while (($line = fgets($fh)) !== false && str_ends_with($line, "\n")) {
            $read += strlen($line);
            $entry = json_decode($line, true);
            $siteId = is_array($entry) ? ($sites[strtolower((string) ($entry['site'] ?? ''))] ?? null) : null;
            if ($siteId !== null) {
                foreach (self::parse((string) ($entry['body'] ?? '')) as $r) {
                    $perSite[$siteId] = ($perSite[$siteId] ?? 0) + 1;
                    if ($perSite[$siteId] > self::MAX_PER_SITE) {
                        break;
                    }
                    $this->db->insert('csp_reports', [
                        'site_id' => $siteId, 'server_id' => $serverId,
                        'received_at' => gmdate('Y-m-d H:i:s', (int) ($entry['ts'] ?? time())),
                        'client_ip' => mb_substr((string) ($entry['ip'] ?? ''), 0, 45),
                        'user_agent' => mb_substr((string) ($entry['ua'] ?? ''), 0, 255),
                    ] + $r);
                    $stored++;
                }
            }
            if ($read >= self::MAX_BYTES_PER_RUN) {
                break;
            }
        }
        fclose($fh);
        if (!is_dir(dirname($statePath))) {
            @mkdir(dirname($statePath), 0700, true);
        }
        file_put_contents($statePath, json_encode(['inode' => $stat['ino'], 'offset' => $offset + $read]));
        return $stored;
    }

    /**
     * The violations in one request body.
     * @return list<array{document_uri: string, directive: string, blocked_uri: string, source_file: string, line_number: ?int, sample: string, disposition: string}>
     */
    public static function parse(string $body): array
    {
        $doc = json_decode($body, true);
        if (!is_array($doc)) {
            return [];
        }
        $items = [];
        if (isset($doc['csp-report']) && is_array($doc['csp-report'])) {
            $r = $doc['csp-report'];
            $items[] = [$r['document-uri'] ?? '', $r['effective-directive'] ?? $r['violated-directive'] ?? '', $r['blocked-uri'] ?? '',
                $r['source-file'] ?? '', $r['line-number'] ?? null, $r['script-sample'] ?? '', $r['disposition'] ?? ''];
        } elseif (array_is_list($doc)) {
            foreach (array_slice($doc, 0, 20) as $r) {
                if (!is_array($r) || ($r['type'] ?? '') !== 'csp-violation' || !is_array($r['body'] ?? null)) {
                    continue;
                }
                $b = $r['body'];
                $items[] = [$b['documentURL'] ?? $r['url'] ?? '', $b['effectiveDirective'] ?? '', $b['blockedURL'] ?? '',
                    $b['sourceFile'] ?? '', $b['lineNumber'] ?? null, $b['sample'] ?? '', $b['disposition'] ?? ''];
            }
        }
        $str = static fn (mixed $v, int $n): string => is_scalar($v) ? mb_substr((string) $v, 0, $n) : '';
        return array_map(static fn (array $i): array => [
            'document_uri' => $str($i[0], 512), 'directive' => $str($i[1], 64), 'blocked_uri' => $str($i[2], 512),
            'source_file' => $str($i[3], 512), 'line_number' => is_numeric($i[4]) ? max(0, (int) $i[4]) : null,
            'sample' => $str($i[5], 255), 'disposition' => $str($i[6], 16),
        ], $items);
    }
}
