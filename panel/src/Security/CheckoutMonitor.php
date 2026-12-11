<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Checkout monitoring: the evidence an SAQ A merchant needs for PCI DSS 6.4.3
 * and 11.6.1 (their site can't be used to attack the payment page).
 *
 * For each page that links to or frames the payment page, the control server
 * fetches it as a visitor would (through Cloudflare) and records:
 *
 *  - every script: external ones are downloaded and hashed; inline ones are
 *    hashed after blanking long token-like strings (nonces change per visit);
 *  - the security headers;
 *  - where payment iframes, forms and links point.
 *
 * An administrator approves a check as the page's baseline (the authorised
 * scripts, 6.4.3). Later checks are compared with it; any change, or a payment
 * target that isn't the processor, raises an alert (11.6.1).
 *
 * The approved scripts also make a Content-Security-Policy for those pages,
 * sent by nginx in report-only or enforcing mode, with violations reported to
 * the site itself (/.well-known/mh-csp-report) and collected by CspReports.
 */
final class CheckoutMonitor
{
    public const REPORT_PATH = '/.well-known/mh-csp-report';

    /** Payment processors and the hosts payment may go to (*. = any subdomain). */
    public const PROCESSORS = [
        'stripe' => ['label' => 'Stripe', 'hosts' => ['stripe.com', '*.stripe.com', '*.stripe.network']],
        'paypal' => ['label' => 'PayPal', 'hosts' => ['paypal.com', '*.paypal.com', '*.paypalobjects.com']],
        'square' => ['label' => 'Square', 'hosts' => ['*.squareup.com', '*.squarecdn.com', '*.square.site', 'square.link']],
        'gocardless' => ['label' => 'GoCardless', 'hosts' => ['gocardless.com', '*.gocardless.com']],
        'other' => ['label' => 'Another processor (list its hosts)', 'hosts' => []],
    ];

    /** Response headers that are recorded and compared. */
    public const HEADERS = ['content-security-policy', 'content-security-policy-report-only', 'strict-transport-security',
        'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy'];

    private const MAX_PAGE_BYTES = 3_000_000;
    private const MAX_SCRIPT_BYTES = 5_000_000;
    private const MAX_SCRIPTS = 80;

    /** @var \Closure(string, int): array{status: int, headers: array<string, string>, body: string} */
    private \Closure $fetch;

    /** @param (\Closure(string, int): array{status: int, headers: array<string, string>, body: string})|null $fetch */
    public function __construct(private readonly Database $db, private readonly ?JobQueue $queue = null, ?\Closure $fetch = null)
    {
        $this->fetch = $fetch ?? self::httpGet(...);
    }

    public static function checkHours(): int
    {
        return max(1, (int) Config::get('checkout.check_hours', 24));
    }

    // ------------------------------------------------------------ pages

    /** @return array<string, mixed> the new page */
    public function addPage(array $site, string $path, string $processor, string $extraHosts, ?int $userId): array
    {
        $path = self::normalisePath($path);
        if (!isset(self::PROCESSORS[$processor])) {
            throw new ProvisioningException('Choose the payment processor.');
        }
        $hosts = self::parseHosts($extraHosts);
        if ($processor === 'other' && $hosts === []) {
            throw new ProvisioningException('List the hosts payment goes to for this processor.');
        }
        if ($this->db->scalar('SELECT 1 FROM checkout_pages WHERE site_id = ? AND path = ?', [$site['id'], $path])) {
            throw new ProvisioningException("{$path} is already monitored.");
        }
        $id = $this->db->insert('checkout_pages', [
            'site_id' => (int) $site['id'], 'path' => $path, 'processor' => $processor,
            'extra_hosts' => $hosts ? implode("\n", $hosts) : null, 'status' => 'new',
            'created_by' => $userId, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->queueCheck($id, 'manual', $userId);
        return (array) $this->db->first('SELECT * FROM checkout_pages WHERE id = ?', [$id]);
    }

    public function removePage(array $page, ?int $userId): void
    {
        $this->db->query('DELETE FROM checkout_checks WHERE page_id = ?', [$page['id']]);
        $this->db->query('DELETE FROM checkout_pages WHERE id = ?', [$page['id']]);
        $this->applyCsp((int) $page['site_id'], $userId);
    }

    public function setCspMode(array $site, string $mode, ?int $userId): void
    {
        if (!in_array($mode, ['off', 'report', 'enforce'], true)) {
            throw new ProvisioningException('Choose off, report only or enforce.');
        }
        if ($mode === 'enforce' && !$this->db->scalar('SELECT 1 FROM checkout_pages WHERE site_id = ? AND baseline_id IS NOT NULL', [$site['id']])) {
            throw new ProvisioningException('Approve a baseline for at least one checkout page before enforcing the policy.');
        }
        $this->db->update('sites', ['checkout_csp_mode' => $mode], 'id = ?', [$site['id']]);
        $this->applyCsp((int) $site['id'], $userId, true);
    }

    /** Queue a check of one page on the control server (once at a time). */
    public function queueCheck(int $pageId, string $trigger, ?int $userId): ?int
    {
        if ($this->queue === null) {
            return null;
        }
        $busy = $this->db->scalar(
            "SELECT 1 FROM jobs WHERE type = 'checkout.check' AND status IN ('queued','running') AND JSON_EXTRACT(payload, '$.page_id') = CAST(? AS UNSIGNED) LIMIT 1",
            [$pageId],
        );
        if ($busy) {
            return null;
        }
        $siteId = (int) $this->db->scalar('SELECT site_id FROM checkout_pages WHERE id = ?', [$pageId]);
        return $this->queue->dispatch('checkout.check', ['page_id' => $pageId, 'trigger' => $trigger], $userId, $siteId ?: null);
    }

    /** Control maintenance: queue the pages whose last check is older than checkout.check_hours. */
    public function queueDue(int $limit = 20): int
    {
        $due = $this->db->all(
            "SELECT p.id FROM checkout_pages p JOIN sites s ON s.id = p.site_id
              WHERE s.status = 'active' AND (p.last_checked_at IS NULL OR p.last_checked_at < UTC_TIMESTAMP() - INTERVAL ? HOUR)
              ORDER BY p.last_checked_at IS NOT NULL, p.last_checked_at LIMIT {$limit}",
            [self::checkHours()],
        );
        $n = 0;
        foreach ($due as $p) {
            if ($this->queueCheck((int) $p['id'], 'scheduled', null) !== null) {
                $n++;
            }
        }
        return $n;
    }

    // ------------------------------------------------------------ checks

    /** Fetch the page, record what's on it and compare it with the baseline. Returns a one-line summary. */
    public function check(int $pageId, string $trigger = 'scheduled'): string
    {
        $page = $this->db->first('SELECT p.*, s.domain FROM checkout_pages p JOIN sites s ON s.id = p.site_id WHERE p.id = ?', [$pageId]);
        if ($page === null) {
            return 'page no longer monitored';
        }
        $url = 'https://' . $page['domain'] . $page['path'];
        $now = gmdate('Y-m-d H:i:s');
        $row = ['page_id' => $pageId, 'checked_at' => $now, 'trigger_type' => $trigger === 'manual' ? 'manual' : 'scheduled'];
        try {
            $response = ($this->fetch)($url, self::MAX_PAGE_BYTES);
        } catch (\Throwable $e) {
            return $this->record($page, $row + ['result' => 'error', 'error' => mb_substr("Could not fetch {$url}: {$e->getMessage()}", 0, 1000)], []);
        }
        $row['http_status'] = $response['status'];
        if ($response['status'] !== 200) {
            return $this->record($page, $row + ['result' => 'error', 'error' => "{$url} answered HTTP {$response['status']}" . (isset($response['headers']['location']) ? " (to {$response['headers']['location']})" : '')], []);
        }

        $found = self::parse($response['body'], $url);
        $scripts = [];
        foreach (array_slice($found['scripts'], 0, self::MAX_SCRIPTS) as $s) {
            if ($s['kind'] === 'external') {
                try {
                    $r = ($this->fetch)($s['src'], self::MAX_SCRIPT_BYTES);
                    $s += $r['status'] === 200
                        ? ['sha256' => hash('sha256', $r['body']), 'bytes' => strlen($r['body'])]
                        : ['sha256' => null, 'bytes' => null, 'error' => "HTTP {$r['status']}"];
                } catch (\Throwable $e) {
                    $s += ['sha256' => null, 'bytes' => null, 'error' => mb_substr($e->getMessage(), 0, 200)];
                }
            }
            $scripts[] = $s;
        }
        $headers = [];
        foreach (self::HEADERS as $h) {
            if (isset($response['headers'][$h])) {
                $headers[$h] = $response['headers'][$h];
            }
        }
        $allowed = self::allowedHosts($page);
        $siteHosts = [strtolower((string) $page['domain']), 'www.' . strtolower((string) $page['domain'])];
        $targets = [];
        foreach ($found['targets'] as $t) {
            $t['allowed'] = in_array($t['host'], $siteHosts, true) || self::hostAllowed($t['host'], $allowed);
            $targets[] = $t;
        }
        $row += [
            'scripts' => json_encode($scripts, JSON_UNESCAPED_SLASHES),
            'headers' => json_encode((object) $headers, JSON_UNESCAPED_SLASHES),
            'targets' => json_encode($targets, JSON_UNESCAPED_SLASHES),
        ];

        $bad = array_values(array_filter($targets, static fn ($t) => !$t['allowed']));
        $baseline = $page['baseline_id'] ? $this->db->first('SELECT * FROM checkout_checks WHERE id = ?', [$page['baseline_id']]) : null;
        $changes = $baseline !== null ? self::diff($baseline, $scripts, $headers, $targets) : [];
        $result = match (true) {
            $bad !== [] => 'target',
            $baseline === null => 'review',
            $changes !== [] => 'changed',
            default => 'ok',
        };
        $detail = [];
        foreach ($bad as $t) {
            $detail[] = "payment {$t['kind']} points to {$t['host']}, which isn't " . self::PROCESSORS[$page['processor']]['label'];
        }
        return $this->record($page, $row + ['result' => $result, 'changes' => $changes ? json_encode($changes, JSON_UNESCAPED_SLASHES) : null], [...$detail, ...$changes]);
    }

    /** @param list<string> $detail */
    private function record(array $page, array $row, array $detail): string
    {
        $checkId = $this->db->insert('checkout_checks', $row);
        $summary = match ($row['result']) {
            'ok' => 'matches the approved baseline',
            'review' => 'recorded; waiting for an administrator to approve it as the baseline',
            'error' => (string) $row['error'],
            default => implode('; ', array_slice($detail, 0, 8)),
        };
        $this->db->update('checkout_pages', [
            'status' => $row['result'], 'status_detail' => mb_substr($summary, 0, 4000),
            'last_check_id' => $checkId, 'last_checked_at' => $row['checked_at'],
        ], 'id = ?', [$page['id']]);
        return "{$page['domain']}{$page['path']}: {$summary}";
    }

    /** Approve a check as its page's baseline: its scripts are the authorised ones. */
    public function approve(int $checkId, int $userId): void
    {
        $check = $this->db->first('SELECT c.*, p.site_id FROM checkout_checks c JOIN checkout_pages p ON p.id = c.page_id WHERE c.id = ?', [$checkId]);
        if ($check === null || $check['result'] === 'error') {
            throw new ProvisioningException('Only a completed check can be approved.');
        }
        foreach (json_decode((string) $check['targets'], true) ?: [] as $t) {
            if (empty($t['allowed'])) {
                throw new ProvisioningException("This check sends payment to {$t['host']}. Add the host to the page if it really is your processor, check again, then approve.");
            }
        }
        $this->db->update('checkout_checks', ['approved_by' => $userId, 'approved_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$checkId]);
        $last = (int) $this->db->scalar('SELECT last_check_id FROM checkout_pages WHERE id = ?', [$check['page_id']]);
        $this->db->update('checkout_pages', ['baseline_id' => $checkId] + ($last === $checkId ? ['status' => 'ok', 'status_detail' => 'matches the approved baseline'] : []), 'id = ?', [$check['page_id']]);
        $this->applyCsp((int) $check['site_id'], $userId);
    }

    // ------------------------------------------------------------ parsing and comparing

    /**
     * Scripts and payment targets in a page.
     * @return array{scripts: list<array<string, mixed>>, targets: list<array{kind: string, url: string, host: string}>}
     */
    public static function parse(string $html, string $pageUrl): array
    {
        $doc = new \DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $doc->loadHTML('<?xml encoding="utf-8"?>' . $html, LIBXML_NONET | LIBXML_NOWARNING | LIBXML_NOERROR);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        $base = $pageUrl;
        foreach ($doc->getElementsByTagName('base') as $b) {
            if ($b->getAttribute('href') !== '') {
                $base = self::resolve($b->getAttribute('href'), $pageUrl) ?? $pageUrl;
                break;
            }
        }
        $scripts = [];
        $seen = [];
        foreach ($doc->getElementsByTagName('script') as $s) {
            $type = strtolower(trim($s->getAttribute('type')));
            if ($type !== '' && !in_array($type, ['text/javascript', 'module', 'application/javascript', 'text/ecmascript'], true)) {
                continue; // JSON-LD, templates: not run
            }
            if ($s->hasAttribute('src')) {
                $src = self::resolve($s->getAttribute('src'), $base);
                if ($src === null || isset($seen[$src])) {
                    continue;
                }
                $seen[$src] = true;
                $scripts[] = ['kind' => 'external', 'src' => $src, 'integrity' => $s->getAttribute('integrity') ?: null];
            } else {
                $code = trim($s->textContent);
                if ($code === '') {
                    continue;
                }
                $hash = hash('sha256', self::normaliseInline($code));
                if (isset($seen[$hash])) {
                    continue;
                }
                $seen[$hash] = true;
                $scripts[] = ['kind' => 'inline', 'src' => 'inline: ' . mb_substr(preg_replace('/\s+/', ' ', $code), 0, 80), 'sha256' => $hash, 'bytes' => strlen($code)];
            }
        }
        foreach ($doc->getElementsByTagName('link') as $l) {
            $rel = strtolower($l->getAttribute('rel'));
            if ($rel === 'modulepreload' || ($rel === 'preload' && strtolower($l->getAttribute('as')) === 'script')) {
                $src = self::resolve($l->getAttribute('href'), $base);
                if ($src !== null && !isset($seen[$src])) {
                    $seen[$src] = true;
                    $scripts[] = ['kind' => 'external', 'src' => $src, 'integrity' => $l->getAttribute('integrity') ?: null];
                }
            }
        }

        $targets = [];
        $pageHost = strtolower((string) parse_url($pageUrl, PHP_URL_HOST));
        $add = static function (string $kind, ?string $url) use (&$targets): void {
            $host = $url !== null ? strtolower((string) parse_url($url, PHP_URL_HOST)) : '';
            if ($host === '') {
                return;
            }
            $key = $kind . ' ' . $url;
            $targets[$key] = ['kind' => $kind, 'url' => mb_substr($url, 0, 500), 'host' => $host];
        };
        foreach ($doc->getElementsByTagName('iframe') as $f) {
            $add('iframe', self::resolve($f->getAttribute('src') ?: $f->getAttribute('data-src'), $base));
        }
        foreach ($doc->getElementsByTagName('form') as $f) {
            $action = self::resolve($f->getAttribute('action') ?: $pageUrl, $base);
            // Forms that post back to the site (a basket, a search) aren't payment targets.
            if ($action !== null && strtolower((string) parse_url($action, PHP_URL_HOST)) !== $pageHost) {
                $add('form', $action);
            }
        }
        foreach ($doc->getElementsByTagName('a') as $a) {
            $href = self::resolve($a->getAttribute('href'), $base);
            if ($href === null || strtolower((string) parse_url($href, PHP_URL_HOST)) === $pageHost) {
                continue;
            }
            if (preg_match('/pay|checkout|card|billing|order/i', $href . ' ' . $a->textContent)) {
                $add('link', $href);
            }
        }
        return ['scripts' => $scripts, 'targets' => array_values($targets)];
    }

    /** Inline scripts carry per-visit nonces and tokens: blank long token-like strings before hashing. */
    public static function normaliseInline(string $code): string
    {
        $code = preg_replace('/(["\'])[A-Za-z0-9_\-+\/=.:]{8,}\1/', '$1~$1', $code) ?? $code;
        $code = preg_replace('/\b\d{9,}\b/', '0', $code) ?? $code; // timestamps
        return preg_replace('/\s+/', ' ', $code) ?? $code;
    }

    /**
     * What differs from the baseline, in words.
     * @param list<array<string, mixed>> $scripts
     * @param array<string, string> $headers
     * @param list<array<string, mixed>> $targets
     * @return list<string>
     */
    public static function diff(array $baseline, array $scripts, array $headers, array $targets): array
    {
        $out = [];
        $before = [];
        foreach (json_decode((string) $baseline['scripts'], true) ?: [] as $s) {
            $before[$s['kind'] === 'inline' ? 'inline:' . $s['sha256'] : $s['src']] = $s;
        }
        $after = [];
        foreach ($scripts as $s) {
            $after[$s['kind'] === 'inline' ? 'inline:' . $s['sha256'] : $s['src']] = $s;
        }
        $newInline = 0;
        $goneInline = 0;
        foreach ($after as $key => $s) {
            if (!isset($before[$key])) {
                if ($s['kind'] === 'inline') {
                    $newInline++;
                } else {
                    $out[] = "new script {$s['src']}";
                }
            } elseif ($s['kind'] === 'external' && ($before[$key]['sha256'] ?? null) !== ($s['sha256'] ?? null)) {
                $out[] = $s['sha256'] === null ? "script {$s['src']} could not be fetched (" . ($s['error'] ?? 'error') . ')' : "script {$s['src']} changed";
            }
        }
        foreach ($before as $key => $s) {
            if (!isset($after[$key])) {
                if ($s['kind'] === 'inline') {
                    $goneInline++;
                } else {
                    $out[] = "script removed: {$s['src']}";
                }
            }
        }
        if ($newInline > 0) {
            $out[] = "{$newInline} new or changed inline script" . ($newInline > 1 ? 's' : '');
        }
        if ($goneInline > 0 && $newInline === 0) {
            $out[] = "{$goneInline} inline script" . ($goneInline > 1 ? 's' : '') . ' removed';
        }
        $oldHeaders = json_decode((string) $baseline['headers'], true) ?: [];
        foreach (self::HEADERS as $h) {
            $a = $oldHeaders[$h] ?? null;
            $b = $headers[$h] ?? null;
            if ($a !== $b) {
                $out[] = $b === null ? "header {$h} no longer sent" : ($a === null ? "header {$h} now sent" : "header {$h} changed");
            }
        }
        $key = static fn (array $t): string => $t['kind'] . ' ' . $t['host'] . (string) parse_url($t['url'], PHP_URL_PATH);
        $oldTargets = array_map($key, json_decode((string) $baseline['targets'], true) ?: []);
        $newTargets = array_map($key, $targets);
        foreach (array_diff($newTargets, $oldTargets) as $t) {
            $out[] = "new payment target: {$t}";
        }
        foreach (array_diff($oldTargets, $newTargets) as $t) {
            $out[] = "payment target gone: {$t}";
        }
        return array_values(array_unique($out));
    }

    // ------------------------------------------------------------ Content-Security-Policy

    /**
     * The policy for a site's checkout pages, from their approved baselines.
     * @return array{paths: list<string>, policy: string}|null
     */
    public function compileCsp(int $siteId): ?array
    {
        $pages = $this->db->all('SELECT p.*, c.scripts, c.targets FROM checkout_pages p LEFT JOIN checkout_checks c ON c.id = p.baseline_id WHERE p.site_id = ? ORDER BY p.path', [$siteId]);
        if ($pages === []) {
            return null;
        }
        $script = ["'self'"];
        $frame = ["'self'"];
        $form = ["'self'"];
        $inline = false;
        foreach ($pages as $p) {
            foreach (self::allowedHosts($p) as $h) {
                $source = 'https://' . $h;
                $script[] = $source;
                $frame[] = $source;
                $form[] = $source;
            }
            foreach (json_decode((string) $p['scripts'], true) ?: [] as $s) {
                if ($s['kind'] === 'inline') {
                    $inline = true;
                } elseif (($origin = self::origin($s['src'])) !== null) {
                    $script[] = $origin;
                }
            }
            foreach (json_decode((string) $p['targets'], true) ?: [] as $t) {
                if (!empty($t['allowed']) && ($origin = self::origin($t['url'])) !== null) {
                    if ($t['kind'] === 'iframe') {
                        $frame[] = $origin;
                    } else {
                        $form[] = $origin;
                    }
                }
            }
        }
        if ($inline) {
            $script[] = "'unsafe-inline'";
        }
        $clean = static fn (array $l): string => implode(' ', array_values(array_unique(array_filter($l, static fn ($s) => preg_match('#^(?:\'[a-z-]+\'|https://[a-z0-9.*:-]+)$#', $s) === 1))));
        $policy = "script-src {$clean($script)}; frame-src {$clean($frame)}; form-action {$clean($form)}; object-src 'none'; base-uri 'self'; "
            . 'report-uri ' . self::REPORT_PATH . '; report-to mh-csp';
        return ['paths' => array_column($pages, 'path'), 'policy' => $policy];
    }

    /** Store the compiled policy on the site and rewrite its vhost when the header changes. */
    public function applyCsp(int $siteId, ?int $userId, bool $force = false): bool
    {
        $site = $this->db->first('SELECT id, checkout_csp, checkout_csp_mode FROM sites WHERE id = ?', [$siteId]);
        if ($site === null) {
            return false;
        }
        $compiled = $this->compileCsp($siteId);
        $json = $compiled === null ? null : json_encode($compiled, JSON_UNESCAPED_SLASHES);
        if ($json === $site['checkout_csp'] && !$force) {
            return false;
        }
        $this->db->update('sites', ['checkout_csp' => $json], 'id = ?', [$siteId]);
        if ($this->queue !== null && ($site['checkout_csp_mode'] !== 'off' || $force)) {
            (new Placements($this->db))->fanOut($this->queue, $siteId, 'site.vhost', [], $userId);
        }
        return true;
    }

    /** Characters a compiled policy may contain: nothing that can end an nginx string or directive. */
    public const SAFE_POLICY = "#^[A-Za-z0-9 :;/.*'_-]+$#";

    /**
     * What the vhost template needs (null: no header). The template only takes values without
     * quotes or spaces, so the policy travels base64-encoded and is checked again there.
     * @return array{header: string, paths: list<string>, policy: string}|null
     */
    public static function vhostCsp(array $site): ?array
    {
        $mode = (string) ($site['checkout_csp_mode'] ?? 'off');
        $compiled = json_decode((string) ($site['checkout_csp'] ?? ''), true);
        if ($mode === 'off' || !is_array($compiled) || !is_string($compiled['policy'] ?? null) || !preg_match(self::SAFE_POLICY, $compiled['policy'])) {
            return null;
        }
        $paths = array_values(array_filter((array) ($compiled['paths'] ?? []), static fn ($p) => is_string($p) && self::safePath($p)));
        if ($paths === []) {
            return null;
        }
        return ['header' => $mode === 'enforce' ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only', 'paths' => $paths, 'policy' => base64_encode($compiled['policy'])];
    }

    public static function safePath(string $path): bool
    {
        return strlen($path) <= 255 && preg_match('#^/[A-Za-z0-9._~/%-]*$#', $path) === 1 && !str_contains($path, '..');
    }

    /** The exact-match regex nginx uses for a checkout path on $request_uri (with or without a trailing slash or query). */
    public static function pathRegex(string $path): string
    {
        return '^' . str_replace('.', '\\.', rtrim($path, '/')) . '/?(?:\\?.*)?$';
    }

    // ------------------------------------------------------------ helpers

    /** @return list<string> host patterns payment may go to for this page */
    public static function allowedHosts(array $page): array
    {
        return array_values(array_unique([...(self::PROCESSORS[$page['processor']]['hosts'] ?? []), ...self::parseHosts((string) ($page['extra_hosts'] ?? ''))]));
    }

    /** @param list<string> $patterns */
    public static function hostAllowed(string $host, array $patterns): bool
    {
        $host = strtolower($host);
        foreach ($patterns as $p) {
            if (str_starts_with($p, '*.') ? str_ends_with($host, substr($p, 1)) : $host === $p) {
                return true;
            }
        }
        return false;
    }

    /** @return list<string> */
    public static function parseHosts(string $text): array
    {
        $out = [];
        foreach (preg_split('/[\s,]+/', strtolower($text)) ?: [] as $h) {
            $h = trim(preg_replace('#^https?://#', '', $h) ?? '', '/');
            if ($h === '') {
                continue;
            }
            if (!preg_match('/^(\*\.)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/', $h)) {
                throw new ProvisioningException("{$h} isn't a host name (use pay.example.com or *.example.com).");
            }
            $out[] = $h;
        }
        return array_values(array_unique($out));
    }

    public static function normalisePath(string $path): string
    {
        $path = trim($path);
        if (preg_match('#^https?://[^/]+(/.*)?$#i', $path, $m)) {
            $path = $m[1] ?? '/';
        }
        $path = '/' . ltrim($path, '/');
        $path = explode('?', $path, 2)[0];
        if (!self::safePath($path)) {
            throw new ProvisioningException('Enter the page\'s path, such as /checkout (letters, numbers, - _ . / only).');
        }
        return $path;
    }

    private static function origin(string $url): ?string
    {
        $p = parse_url($url);
        if (($p['scheme'] ?? '') !== 'https' || empty($p['host'])) {
            return null;
        }
        return 'https://' . strtolower($p['host']) . (isset($p['port']) ? ':' . (int) $p['port'] : '');
    }

    public static function resolve(string $ref, string $base): ?string
    {
        $ref = trim($ref);
        if ($ref === '' || preg_match('#^(?:javascript|data|mailto|tel|blob|about):#i', $ref) || str_starts_with($ref, '#')) {
            return null;
        }
        $b = parse_url($base);
        if (!isset($b['scheme'], $b['host'])) {
            return null;
        }
        $origin = $b['scheme'] . '://' . $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');
        if (preg_match('#^[a-z][a-z0-9+.-]*:#i', $ref)) {
            $url = $ref;
        } elseif (str_starts_with($ref, '//')) {
            $url = $b['scheme'] . ':' . $ref;
        } elseif (str_starts_with($ref, '/')) {
            $url = $origin . $ref;
        } else {
            $dir = preg_replace('#/[^/]*$#', '/', $b['path'] ?? '/') ?: '/';
            $url = $origin . $dir . $ref;
        }
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        return in_array($scheme, ['http', 'https'], true) ? $url : null;
    }

    /**
     * GET over HTTPS as a browser would, never to a private or local address (a page's
     * script tags are attacker-controlled input), without following redirects.
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    public static function httpGet(string $url, int $maxBytes): array
    {
        $p = parse_url($url);
        if (($p['scheme'] ?? '') !== 'https' || empty($p['host'])) {
            throw new \RuntimeException('only https:// addresses are fetched');
        }
        $host = $p['host'];
        $port = (int) ($p['port'] ?? 443);
        $ips = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : array_merge(gethostbynamel($host) ?: [], array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6'));
        $ip = null;
        foreach ($ips as $candidate) {
            if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                $ip = $candidate;
                break;
            }
        }
        if ($ip === null) {
            throw new \RuntimeException("{$host} doesn't resolve to a public address");
        }
        $headers = [];
        $body = '';
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RESOLVE => ["{$host}:{$port}:" . (str_contains($ip, ':') ? "[{$ip}]" : $ip)],
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT => 20,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_ENCODING => '',
            CURLOPT_USERAGENT => 'Mozilla/5.0 (compatible; ManageHost checkout monitor)',
            CURLOPT_HTTPHEADER => ['Accept: text/html,application/xhtml+xml,*/*;q=0.8'],
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$headers): int {
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $headers[strtolower(trim($k))] = trim($v);
                } elseif (str_starts_with($line, 'HTTP/')) {
                    $headers = [];
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body, $maxBytes): int {
                $body .= $chunk;
                return strlen($body) > $maxBytes ? 0 : strlen($chunk);
            },
        ]);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($ok === false) {
            $error = strlen($body) > $maxBytes ? 'larger than ' . intdiv($maxBytes, 1_000_000) . ' MB' : curl_error($ch);
            throw new \RuntimeException($error);
        }
        return ['status' => $status, 'headers' => $headers, 'body' => $body];
    }

    /** Control maintenance: checks are kept 400 days (12 months of evidence), baselines for good. */
    public static function prune(Database $db): void
    {
        $db->query('DELETE c FROM checkout_checks c LEFT JOIN checkout_pages p ON p.baseline_id = c.id
                     WHERE c.checked_at < UTC_TIMESTAMP() - INTERVAL 400 DAY AND p.id IS NULL LIMIT 10000');
        $db->query('DELETE FROM csp_reports WHERE received_at < UTC_TIMESTAMP() - INTERVAL 90 DAY LIMIT 50000');
    }
}
