<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\Egress;
use ManageHost\Services\WafService;

/** The site's web application firewall: what it has seen (everyone), settings and exclusions (administrators). */
final class WafController extends Controller
{
    private function service(): WafService
    {
        return new WafService($this->db(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $ip = $request->string('ip');
        $rule = $request->string('rule');
        return $this->view('sites/waf', [
            'title' => "{$site['domain']} · Firewall",
            'site' => $site,
            'servers' => $this->db()->all('SELECT s.name, s.waf_available FROM site_placements p JOIN servers s ON s.id = p.server_id WHERE p.site_id = ? ORDER BY s.id', [$site['id']]),
            'overview' => $this->service()->overview($site),
            'events' => $this->service()->events($site, $ip, $rule),
            'filterIp' => filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '',
            'filterRule' => ctype_digit($rule) ? $rule : '',
            'exclusions' => $this->db()->all('SELECT x.*, u.name AS user_name FROM waf_exclusions x LEFT JOIN users u ON u.id = x.created_by WHERE x.site_id = ? ORDER BY x.id', [$site['id']]),
            'prefill' => ['rule_ids' => mb_substr($request->string('ex_rule'), 0, 32), 'path_prefix' => mb_substr($request->string('ex_path'), 0, 255)],
            'pending' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'site.vhost' AND status IN ('queued','running') LIMIT 1", [$site['id']]),
            'probe' => \ManageHost\Provisioning\ProbeMonitor::overview($this->db(), (int) $site['id']),
            'egress' => \ManageHost\Provisioning\Egress::overview($this->db(), (int) $site['id']),
        ]);
    }

    public function settings(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('waf_mode');
        $this->service()->saveSettings($site, $mode, $request->int('waf_paranoia', 1), $request->int('waf_threshold', 5), $request->bool('waf_autoban'), Auth::id());
        Auth::audit('site.waf_settings', "{$site['domain']} {$mode} PL{$request->int('waf_paranoia', 1)}");
        $message = match ($mode) {
            'block' => 'Firewall set to block. Applying on every server.',
            'detect' => 'Firewall set to detect only: requests are logged, never blocked.',
            default => 'Firewall turned off for this site.',
        };
        return $this->redirect("/sites/{$site['id']}/waf", $message);
    }

    /** Admin: lock the site to the PHP files it shipped with (on), refresh the list, or unlock it (off). */
    public function phpLock(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $action = $request->string('php_lock');
        if (!in_array($action, ['on', 'off', 'refresh'], true)) {
            return $this->redirect("/sites/{$site['id']}/waf#php-lock", 'Choose on, off or refresh.', 'error');
        }
        $this->db()->update('sites', ['php_lock' => $action === 'off' ? 0 : 1], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.vhost', $action === 'off' ? [] : ['php_refresh' => $action === 'refresh' || !$site['deploy_repo']], Auth::id());
        Auth::audit('site.php_lock', "{$site['domain']} {$action}");
        $message = match ($action) {
            'on' => 'PHP lock on: only the PHP files this site shipped with will run. Applying on every server.',
            'refresh' => 'Refreshing the list of PHP files allowed to run, on every server.',
            default => 'PHP lock off: any PHP file in the site can run again.',
        };
        return $this->redirect("/sites/{$site['id']}/waf#php-lock", $message);
    }

    /** Admin: make the site's releases read-only to it (git deploys), or not. */
    public function codeLock(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        if (empty($site['deploy_repo'])) {
            return $this->redirect("/sites/{$site['id']}/waf#code-lock", 'The code lock is for sites deployed from git.', 'error');
        }
        $on = $request->string('code_lock') === '1';
        $this->db()->update('sites', ['code_lock' => $on ? 1 : 0], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.code_lock', [], Auth::id());
        Auth::audit('site.code_lock', "{$site['domain']} " . ($on ? 'on' : 'off'));
        return $this->redirect("/sites/{$site['id']}/waf#code-lock", $on
            ? 'Code lock on: the site\'s releases become read-only to it, on every server.'
            : 'Code lock off: the site can change its own files again.');
    }

    /** Admin: serve the site's *.map files, or not (the default). */
    public function sourceMaps(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $on = $request->string('source_maps') === '1';
        $this->db()->update('sites', ['source_maps' => $on ? 1 : 0], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.vhost', [], Auth::id());
        Auth::audit('site.source_maps', "{$site['domain']} " . ($on ? 'served' : 'not served'));
        return $this->redirect("/sites/{$site['id']}/waf#source-maps", $on ? 'Source maps will be served, on every server.' : 'Source maps will no longer be served, on every server.');
    }

    /** The site's outbound allowlist: mode, services and other hosts. */
    public function egress(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('egress_mode');
        if (!in_array($mode, ['off', 'observe', 'enforce'], true)) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'Choose off, observe or enforce.', 'error');
        }
        $services = array_values(array_intersect(array_keys(Egress::SERVICES), array_map('strval', array_filter((array) $request->input('egress_services', []), 'is_scalar'))));
        $parsed = Egress::parseHosts(mb_substr($request->string('egress_hosts'), 0, 10000));
        if ($parsed['bad'] !== []) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'Not a host name: ' . implode(', ', array_slice($parsed['bad'], 0, 5)) . '. Enter names such as api.example.com, without addresses.', 'error');
        }
        if (count($parsed['hosts']) > Egress::MAX_HOSTS) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'At most ' . Egress::MAX_HOSTS . ' hosts.', 'error');
        }
        $note = $mode === 'enforce' && $services === [] && $parsed['hosts'] === [] ? ' The list is empty, so the site can reach only this platform\'s servers.' : '';
        $this->save($site, $mode, $services, $parsed['hosts']);
        Auth::audit('site.egress', "{$site['domain']} {$mode} " . implode(',', array_merge($services, $parsed['hosts'])));
        $message = match ($mode) {
            'enforce' => 'Outbound allowlist enforced: connections to anything else are refused. Applying on every server within a minute.',
            'observe' => 'Observing outbound connections: anything outside the list is recorded, nothing is refused.',
            default => 'Outbound allowlist off: the site can connect anywhere.',
        };
        return $this->redirect("/sites/{$site['id']}/waf#egress", $message . $note);
    }

    /** Add one recorded destination to the site's list. */
    public function egressAllow(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $host = Egress::normalizeHost($request->string('host'));
        if ($host === null) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'Not a host name.', 'error');
        }
        $hosts = Egress::parseHosts((string) ($site['egress_hosts'] ?? ''))['hosts'];
        if (!in_array($host, Egress::domains($site), true) && !array_filter(Egress::domains($site), static fn ($d) => Egress::covers($d, $host))) {
            $hosts[] = $host;
        }
        $this->save($site, (string) $site['egress_mode'], Egress::services($site), array_slice($hosts, 0, Egress::MAX_HOSTS));
        Auth::audit('site.egress_allow', "{$site['domain']} {$host}");
        return $this->redirect("/sites/{$site['id']}/waf#egress", "{$host} added to the list. Applying on every server.");
    }

    /** @param list<string> $services @param list<string> $hosts */
    private function save(array $site, string $mode, array $services, array $hosts): void
    {
        $this->db()->update('sites', ['egress_mode' => $mode, 'egress_services' => implode(',', $services), 'egress_hosts' => $hosts === [] ? null : implode("\n", $hosts)], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.egress', [], Auth::id());
    }

    /** The behavioural probe monitor's mode for the site: off, observe or enforce. */
    public function probe(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('probe_mode');
        if (!in_array($mode, ['off', 'observe', 'enforce'], true)) {
            return $this->redirect("/sites/{$site['id']}/waf#probe", 'Choose off, observe or enforce.', 'error');
        }
        $this->db()->update('sites', ['probe_mode' => $mode], 'id = ?', [$site['id']]);
        Auth::audit('site.probe_mode', "{$site['domain']} {$mode}");
        $message = match ($mode) {
            'enforce' => 'Probe monitor set to enforce: probing addresses are throttled on this site, and the worst banned at the edge. Takes effect within a minute.',
            'observe' => 'Probe monitor set to observe: alerts are recorded, nothing is blocked.',
            default => 'Probe monitor turned off for this site.',
        };
        return $this->redirect("/sites/{$site['id']}/waf#probe", $message);
    }

    public function addExclusion(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->addExclusion($site, $request->string('rule_ids'), $request->string('path_prefix'), $request->string('target'), $request->string('note'), Auth::id());
        Auth::audit('site.waf_exclusion_add', "{$site['domain']} {$request->string('rule_ids')} {$request->string('path_prefix')} {$request->string('target')}");
        return $this->redirect("/sites/{$site['id']}/waf#exclusions", 'Exclusion added. Applying on every server.');
    }

    public function deleteExclusion(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->deleteExclusion($site, (int) $request->param('exclusion'), Auth::id());
        Auth::audit('site.waf_exclusion_delete', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/waf#exclusions", 'Exclusion removed.');
    }

    // ==================== WAF Tuning UI API (v0.50.0) ====================

    /**
     * Display the rule browser page.
     * GET /sites/{id}/waf/rules-browser
     */
    public function rulesBrowser(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));

        return $this->view('sites/waf-rules-browser', [
            'title' => "{$site['domain']} · WAF Rules",
            'site' => $site,
            'user' => Auth::user(),
        ]);
    }

    /**
     * Get rule catalog with optional filtering.
     * GET /sites/{id}/waf/rules?category=sqli&search=sql
     */
    public function ruleCatalog(Request $request): Response
    {
        Access::site((int) $request->param('id')); // Verify access

        $search = $request->string('search');
        $category = $request->string('category');
        $severity = $request->string('severity');

        // Validate and sanitize inputs
        $search = mb_substr(trim($search), 0, 100);
        $category = in_array($category, array_keys(\ManageHost\Waf\RuleCatalog::getCategories()), true) ? $category : '';
        $severity = in_array($severity, ['critical', 'high', 'medium', 'low'], true) ? $severity : '';

        $rules = \ManageHost\Waf\RuleCatalog::search($search, $category, $severity);

        return Response::json([
            'rules' => $rules,
            'total' => count($rules),
        ]);
    }

    /**
     * Get single rule details.
     * GET /sites/{id}/waf/rules/{rule}
     */
    public function ruleDetail(Request $request): Response
    {
        Access::site((int) $request->param('id'));

        $ruleId = $request->param('rule');
        $rule = \ManageHost\Waf\RuleCatalog::get($ruleId);

        if (!$rule) {
            return Response::json(['error' => 'Rule not found'], 404);
        }

        return Response::json($rule);
    }

    /**
     * Get available rule categories.
     * GET /sites/{id}/waf/categories
     */
    public function ruleCategories(Request $request): Response
    {
        Access::site((int) $request->param('id'));

        $categories = \ManageHost\Waf\RuleCatalog::getCategories();
        $counts = \ManageHost\Waf\RuleCatalog::getCategoryCounts();

        // Add counts to categories
        foreach ($categories as &$cat) {
            $cat['count'] = $counts[$cat['name']] ?? 0;
        }

        return Response::json(['categories' => array_values($categories)]);
    }

    /**
     * Test a request against WAF rules.
     * POST /sites/{id}/waf/test
     */
    public function testRequest(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));

        // Validate request data
        $testRequest = [
            'method' => $request->string('method', 'GET'),
            'uri' => $request->string('uri', '/'),
            'headers' => (array) $request->input('headers', []),
            'body' => $request->string('body', ''),
            'args' => (array) $request->input('args', []),
        ];

        // Validate and limit sizes
        if (strlen($testRequest['body']) > 100000) {
            return Response::json(['error' => 'Request body too large (max 100KB)'], 400);
        }

        $testParanoia = $request->int('test_paranoia', (int) $site['waf_paranoia']);
        if ($testParanoia < 1 || $testParanoia > 4) {
            $testParanoia = (int) $site['waf_paranoia'];
        }

        $config = [
            'paranoia' => $testParanoia,
            'threshold' => (int) $site['waf_threshold'],
        ];

        $result = \ManageHost\Waf\WafTester::simulate($testRequest, $config);

        // Log test for audit
        $this->db()->insert('waf_tests', [
            'site_id' => $site['id'],
            'tested_by' => Auth::id(),
            'request_data' => json_encode($testRequest),
            'result' => json_encode($result),
            'test_paranoia' => $testParanoia,
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);

        Auth::audit('site.waf_test', "{$site['domain']} test request");

        return Response::json($result);
    }

    /**
     * Get threshold analysis data.
     * GET /sites/{id}/waf/threshold-analysis?days=7
     */
    public function thresholdAnalysis(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));

        $days = $request->int('days', 7);
        if ($days < 1 || $days > 30) {
            $days = 7;
        }

        $analysis = \ManageHost\Waf\ThresholdAnalyzer::analyze((int) $site['id'], $days);

        return Response::json($analysis);
    }

    /**
     * Update WAF threshold.
     * POST /sites/{id}/waf/threshold
     */
    public function updateThreshold(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));

        $threshold = $request->int('threshold', 5);
        if ($threshold < 2 || $threshold > 100) {
            return Response::json(['error' => 'Threshold must be between 2 and 100'], 400);
        }

        $this->service()->saveSettings(
            $site,
            (string) $site['waf_mode'],
            (int) $site['waf_paranoia'],
            $threshold,
            (bool) $site['waf_autoban'],
            Auth::id()
        );

        // Clear threshold cache
        \ManageHost\Waf\ThresholdAnalyzer::clearCache((int) $site['id']);

        Auth::audit('site.waf_threshold', "{$site['domain']} threshold {$threshold}");

        return Response::json(['success' => true, 'threshold' => $threshold]);
    }

    /**
     * Get exclusion recommendations.
     * GET /sites/{id}/waf/recommendations
     */
    public function recommendations(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));

        // Generate fresh recommendations if none pending
        $pending = \ManageHost\Waf\ExclusionRecommender::getPending((int) $site['id']);

        if (empty($pending)) {
            $recommendations = \ManageHost\Waf\ExclusionRecommender::recommend((int) $site['id']);
            $pending = \ManageHost\Waf\ExclusionRecommender::getPending((int) $site['id']);
        }

        return Response::json(['recommendations' => $pending]);
    }

    /**
     * Apply a recommendation.
     * POST /sites/{id}/waf/recommendations/{rec}/apply
     */
    public function applyRecommendation(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $recId = (int) $request->param('rec');

        // Verify recommendation belongs to this site
        $rec = $this->db()->first(
            'SELECT * FROM waf_recommendations WHERE id = ? AND site_id = ?',
            [$recId, $site['id']]
        );

        if (!$rec || $rec['status'] !== 'pending') {
            return Response::json(['error' => 'Recommendation not found or already processed'], 404);
        }

        $suggested = json_decode((string) $rec['suggested_exclusion'], true) ?: [];

        if (empty($suggested)) {
            return Response::json(['error' => 'Invalid recommendation data'], 400);
        }

        // Apply the exclusion
        if ($rec['recommendation_type'] === 'path_exclusion' || $rec['recommendation_type'] === 'field_exclusion') {
            $ruleIds = $suggested['rule_ids'] ?? '';
            $path = $suggested['path_prefix'] ?? '';
            $target = $suggested['field_target'] ?? '';
            $note = "Auto-recommended: " . ($suggested['reason'] ?? 'Based on traffic analysis');

            $this->service()->addExclusion($site, $ruleIds, $path, $target, $note, Auth::id());
        } elseif ($rec['recommendation_type'] === 'threshold') {
            $newThreshold = $suggested['suggested_threshold'] ?? null;
            if ($newThreshold) {
                $this->service()->saveSettings(
                    $site,
                    (string) $site['waf_mode'],
                    (int) $site['waf_paranoia'],
                    $newThreshold,
                    (bool) $site['waf_autoban'],
                    Auth::id()
                );
                \ManageHost\Waf\ThresholdAnalyzer::clearCache((int) $site['id']);
            }
        }

        \ManageHost\Waf\ExclusionRecommender::markApplied($recId);

        Auth::audit('site.waf_recommendation_apply', "{$site['domain']} rec {$recId}");

        return Response::json(['success' => true, 'message' => 'Recommendation applied']);
    }

    /**
     * Dismiss a recommendation.
     * POST /sites/{id}/waf/recommendations/{rec}/dismiss
     */
    public function dismissRecommendation(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $recId = (int) $request->param('rec');

        // Verify recommendation belongs to this site
        $rec = $this->db()->first(
            'SELECT id FROM waf_recommendations WHERE id = ? AND site_id = ?',
            [$recId, $site['id']]
        );

        if (!$rec) {
            return Response::json(['error' => 'Recommendation not found'], 404);
        }

        \ManageHost\Waf\ExclusionRecommender::markDismissed($recId);

        Auth::audit('site.waf_recommendation_dismiss', "{$site['domain']} rec {$recId}");

        return Response::json(['success' => true, 'message' => 'Recommendation dismissed']);
    }

    /**
     * Preview generated ModSecurity exclusion directive.
     * POST /sites/{id}/waf/exclusion-preview
     */
    public function exclusionPreview(Request $request): Response
    {
        Access::site((int) $request->param('id'));

        $rules = $request->input('rules', []);
        $path = $request->string('path', '');
        $field = $request->string('field', '');

        // Validate rules array
        if (!is_array($rules)) {
            $rules = [];
        }
        $rules = array_map('strval', array_slice($rules, 0, 8));

        // Validate path
        if ($path !== '' && !\ManageHost\Provisioning\Waf::validPath($path)) {
            return Response::json(['error' => 'Invalid path format'], 400);
        }

        // Validate field
        if ($field !== '' && !\ManageHost\Provisioning\Waf::validTarget($field)) {
            return Response::json(['error' => 'Invalid field format'], 400);
        }

        $preview = \ManageHost\Provisioning\Waf::renderExclusionPreview($rules, $path, $field);

        return Response::json(['preview' => $preview]);
    }
}
