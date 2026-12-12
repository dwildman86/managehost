<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Apm\Errors;
use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;

/** A site's application errors, grouped into issues: for administrators and the site's owner alike. */
final class ErrorController extends Controller
{
    private function errors(): Errors
    {
        return new Errors($this->db());
    }

    public function index(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $status = in_array($request->string('status'), Errors::STATUSES, true) ? $request->string('status') : 'open';
        $now = time();
        return $this->view('sites/errors', [
            'title' => "{$site['domain']} · Errors",
            'site' => $site,
            'status' => $status,
            'issues' => $this->errors()->issues((int) $site['id'], $status, $now),
            'counts' => $this->errors()->counts((int) $site['id'], $now),
            'tracking' => $this->errors()->trackingSince(),
        ]);
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $issue = $this->issue((int) $site['id'], (int) $request->param('issue'));
        $now = time();
        return $this->view('sites/error', [
            'title' => "{$site['domain']} · Error",
            'site' => $site,
            'issue' => $issue,
            'hourly' => $this->errors()->hourly((int) $issue['id'], $now),
            'now' => $now,
            'deploy' => $issue['first_deployment_id'] ? $this->db()->first('SELECT id, commit_sha, commit_message, branch, finished_at, status FROM deployments WHERE id = ?', [$issue['first_deployment_id']]) : null,
            // Releases that went live after it first happened: candidates for what fixed or changed it.
            'since' => $this->db()->all(
                "SELECT id, commit_sha, commit_message, finished_at, status FROM deployments WHERE site_id = ? AND finished_at > ? AND status IN ('active', 'superseded') ORDER BY finished_at DESC LIMIT 5",
                [$site['id'], $issue['first_seen']],
            ),
        ]);
    }

    public function status(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $issue = $this->issue((int) $site['id'], (int) $request->param('issue'));
        $status = $request->string('status');
        if (!$this->errors()->setStatus((int) $site['id'], (int) $issue['id'], $status, time())) {
            throw new HttpException(400, 'Unknown status');
        }
        Auth::audit('site.error_' . $status, "{$site['domain']}: " . mb_substr((string) $issue['message'], 0, 150));
        $message = match ($status) {
            'resolved' => 'Marked resolved. If it happens again it reopens, and you get an alert.',
            'ignored' => 'Ignored. It is still counted, but never alerted on.',
            default => 'Reopened.',
        };
        $back = $request->string('back') === 'list' ? "/sites/{$site['id']}/errors" : "/sites/{$site['id']}/errors/{$issue['id']}";
        return $this->redirect($back, $message);
    }

    /** @return array<string, mixed> */
    private function issue(int $siteId, int $id): array
    {
        $issue = $this->db()->first('SELECT * FROM site_errors WHERE id = ? AND site_id = ?', [$id, $siteId]);
        if ($issue === null) {
            throw new HttpException(404, 'No such error');
        }
        return $issue;
    }
}
