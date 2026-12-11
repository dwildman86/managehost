<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;

final class JobController extends Controller
{
    public function index(Request $request): Response
    {
        [$where, $params] = $this->scope();
        return $this->view('jobs/index', [
            'title' => 'Activity',
            'jobs' => $this->db()->all(
                "SELECT j.*, s.domain FROM jobs j LEFT JOIN sites s ON s.id = j.site_id WHERE j.type NOT IN ('site.log_tail', 'autoscale.evaluate') AND {$where} ORDER BY j.id DESC LIMIT 100",
                $params,
            ),
        ]);
    }

    public function show(Request $request): Response
    {
        $job = $this->find((int) $request->param('id'));
        return $this->view('jobs/show', ['title' => "Job #{$job['id']}", 'job' => $job]);
    }

    public function status(Request $request): Response
    {
        $job = $this->find((int) $request->param('id'));
        return Response::json(['id' => (int) $job['id'], 'status' => $job['status'], 'log' => (string) $job['log']]);
    }

    /** @return array<string, mixed> */
    private function find(int $id): array
    {
        [$where, $params] = $this->scope();
        $job = $this->db()->first("SELECT j.*, s.domain FROM jobs j LEFT JOIN sites s ON s.id = j.site_id WHERE j.id = ? AND {$where}", [$id, ...$params]);
        return \ManageHost\Services\JobQueue::withLog($this->db(), $job) ?? throw new HttpException(404);
    }

    /** Customers see jobs they started and jobs on their own sites. @return array{string, list<int>} */
    private function scope(): array
    {
        if (Auth::isAdmin()) {
            return ['1 = 1', []];
        }
        return ['(j.created_by = ? OR s.user_id = ?)', [Auth::id(), Auth::accountId()]];
    }
}
