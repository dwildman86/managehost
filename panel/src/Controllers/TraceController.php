<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Apm\Traces;
use ManageHost\Apm\Tracing;
use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;

/** A site's OpenTelemetry traces: for administrators and the site's owner; settings for administrators. */
final class TraceController extends Controller
{
    public function index(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $range = array_key_exists($request->string('range'), Traces::RANGES) ? $request->string('range') : '24h';
        $filters = [
            'range' => $range,
            'only' => in_array($request->string('only'), ['errors', 'slow'], true) ? $request->string('only') : '',
            'kind' => in_array($request->string('kind'), Tracing::KINDS, true) ? $request->string('kind') : '',
            'route' => mb_substr($request->string('route'), 0, 255),
            'q' => mb_substr($request->string('q'), 0, 200),
        ];
        $page = max(1, min(100, $request->int('page', 1)));
        $traces = new Traces($this->db());
        $rows = $traces->list((int) $site['id'], $filters, $page);
        return $this->view('sites/traces', [
            'title' => "{$site['domain']} · Traces",
            'site' => $site,
            'filters' => $filters,
            'page' => $page,
            'more' => count($rows) > Traces::PAGE,
            'rows' => array_slice($rows, 0, Traces::PAGE),
            'summary' => $traces->summary((int) $site['id'], $range),
            'routes' => $traces->routes((int) $site['id'], $range),
            'pending' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type IN ('site.vhost','site.app_sync','site.app_services') AND status IN ('queued','running') LIMIT 1", [$site['id']]),
            'canEdit' => Auth::isAdmin(),
            'setupProblem' => $this->setupProblem((int) $site['id']),
        ]);
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $found = (new Traces($this->db()))->find((int) $site['id'], strtolower((string) $request->param('trace')));
        if ($found === null) {
            throw new HttpException(404, 'Trace not found. Traces are kept for ' . (int) \ManageHost\Core\Config::get('tracing.retention_days', 7) . ' days.');
        }
        $deployment = $found['trace']['deployment_id']
            ? $this->db()->first('SELECT id, commit_sha, commit_message, branch, finished_at FROM deployments WHERE id = ? AND site_id = ?', [$found['trace']['deployment_id'], $site['id']])
            : null;
        $servers = [];
        foreach ($found['servers'] as $id) {
            $servers[$id] = (string) ($this->db()->scalar('SELECT name FROM servers WHERE id = ?', [$id]) ?? "server {$id}");
        }
        return $this->view('sites/trace', [
            'title' => "{$site['domain']} · Trace",
            'site' => $site,
            'found' => $found,
            'deployment' => $deployment,
            'servers' => $servers,
        ]);
    }

    public function settings(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $in = [
            'enabled' => $request->bool('tracing_enabled'),
            'sample' => $request->int('tracing_sample', 100),
            'keep' => $request->int('tracing_keep', 10),
            'slow_ms' => $request->int('tracing_slow_ms', 1000),
        ];
        try {
            $changed = (new \ManageHost\Services\TracingService($this->db(), $this->jobs()))->save($site, $in, Auth::id());
        } catch (ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}/traces#settings", implode(' ', $e->errors), 'error');
        }
        Auth::audit('site.tracing', $site['domain'] . ($in['enabled'] ? " on, record {$in['sample']}%, keep {$in['keep']}%, slow {$in['slow_ms']} ms" : ' off'));
        $message = match (true) {
            !$changed => 'Tracing settings saved.',
            $in['enabled'] => 'Tracing is on. The site\'s PHP, workers and scheduler are being given the OpenTelemetry settings now.',
            default => 'Tracing is off. The site\'s PHP, workers and scheduler stop exporting traces in a moment.',
        };
        return $this->redirect("/sites/{$site['id']}/traces#settings", $message);
    }

    /** An open error that says the app can't send traces (see Tracing::setupAdvice), with its advice. */
    private function setupProblem(int $siteId): ?array
    {
        $rows = $this->db()->all("SELECT id, message FROM site_errors WHERE site_id = ? AND status = 'open' AND message LIKE '%PSR-1%' ORDER BY last_seen DESC LIMIT 5", [$siteId]);
        foreach ($rows as $r) {
            if ($advice = Tracing::setupAdvice((string) $r['message'])) {
                return ['id' => (int) $r['id'], 'advice' => $advice];
            }
        }
        return null;
    }
}
