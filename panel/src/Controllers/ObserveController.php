<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\LogReader;
use ManageHost\Services\MetricsService;
use ManageHost\Services\Placements;

/** Logs and metrics, for administrators and the site's owner alike. */
final class ObserveController extends Controller
{
    public function metrics(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $range = array_key_exists($request->string('range'), MetricsService::RANGES) ? $request->string('range') : '24h';
        return $this->view('sites/metrics', [
            'title' => "{$site['domain']} · Metrics",
            'site' => $site,
            'range' => $range,
            'm' => (new MetricsService($this->db()))->site((int) $site['id'], $range),
            'endpoints' => (new \ManageHost\Apm\Endpoints($this->db()))->site((int) $site['id'], $range),
            'slow' => (new \ManageHost\Apm\SlowQueries($this->db()))->top((int) $site['id'], \ManageHost\Apm\Endpoints::RANGES[$range]),
        ]);
    }

    public function logs(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $file = $request->string('file', 'access.log');
        $workers = array_column($this->db()->all('SELECT name FROM site_workers WHERE site_id = ? ORDER BY name', [$site['id']]), 'name');
        $files = LogReader::FILES;
        foreach ($workers as $w) {
            $files["worker-{$w}.log"] = "Worker: {$w}";
        }
        if (!isset($files[$file]) && !LogReader::validFile($file)) {
            $file = 'access.log';
        }
        $servers = (new Placements($this->db()))->forSite((int) $site['id']);
        $serverIds = array_map('intval', array_column($servers, 'server_id'));
        $serverId = in_array($request->int('server'), $serverIds, true) ? $request->int('server') : ($serverIds[0] ?? 1);
        $lines = in_array($request->int('lines'), [100, 200, 500, 1000, 2000], true) ? $request->int('lines') : 200;
        $filter = mb_substr($request->string('q'), 0, 200);

        $job = null;
        if ($request->int('job') > 0) {
            $job = \ManageHost\Services\JobQueue::withLog($this->db(), $this->db()->first("SELECT * FROM jobs WHERE id = ? AND site_id = ? AND type = 'site.log_tail'", [$request->int('job'), $site['id']]));
        }
        if ($job === null) {
            $id = $this->jobs()->dispatch('site.log_tail', ['site_id' => (int) $site['id'], 'file' => $file, 'lines' => $lines, 'filter' => $filter], null, (int) $site['id'], null, $serverId);
            return Response::redirect("/sites/{$site['id']}/logs?" . http_build_query(['file' => $file, 'server' => $serverId, 'lines' => $lines, 'q' => $filter, 'job' => $id]));
        }
        return $this->view('sites/logs', [
            'title' => "{$site['domain']} · Logs",
            'site' => $site,
            'files' => $files,
            'file' => $file,
            'servers' => $servers,
            'serverId' => $serverId,
            'lines' => $lines,
            'filter' => $filter,
            'job' => $job,
        ]);
    }
}
