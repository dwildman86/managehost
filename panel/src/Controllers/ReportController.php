<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Mail\MailException;
use ManageHost\Reports\ValueReport;

/**
 * Monthly reports. Customers (and their team) see their own; administrators
 * see every customer's, can make one for any month and send it again.
 */
final class ReportController extends Controller
{
    public function index(Request $request): Response
    {
        $db = $this->db();
        $months = [];
        for ($i = 0; $i < 12; $i++) {
            $months[] = ValueReport::previousPeriod(gmmktime(0, 0, 0, (int) gmdate('n') - $i + 1, 1, (int) gmdate('Y')));
        }
        if (Auth::isAdmin()) {
            return $this->view('reports/admin', [
                'title' => 'Monthly reports',
                'months' => $months,
                'customers' => $db->all(
                    "SELECT u.id, COALESCE(NULLIF(u.company, ''), u.name) AS name, u.email,
                            (SELECT COUNT(*) FROM sites s WHERE s.user_id = u.id AND s.status IN ('active','suspended')) AS sites,
                            r.period, r.emailed_at, r.email_error
                       FROM users u
                       LEFT JOIN value_reports r ON r.id = (SELECT MAX(x.id) FROM value_reports x WHERE x.account_id = u.id)
                      WHERE u.role = 'customer' AND u.is_active = 1 ORDER BY name",
                ),
            ]);
        }
        $account = Auth::accountId();
        return $this->view('reports/index', [
            'title' => 'Monthly reports',
            'reports' => $db->all('SELECT period, created_at, emailed_at FROM value_reports WHERE account_id = ? ORDER BY period DESC', [$account]),
            'emails' => (bool) $db->scalar('SELECT report_emails FROM users WHERE id = ?', [(int) $this->user()['id']]),
        ]);
    }

    public function show(Request $request): Response
    {
        $period = (string) $request->param('period');
        $account = $this->whose($request);
        try {
            ValueReport::bounds($period);
        } catch (\InvalidArgumentException) {
            throw new HttpException(404);
        }
        $report = (new ValueReport($this->db()))->find($account, $period) ?? throw new HttpException(404, 'There is no report for that month yet.');
        return $this->view('reports/show', ['title' => 'Report · ' . ValueReport::label($period), 'report' => $report, 'r' => $report['data'], 'admin' => Auth::isAdmin()]);
    }

    /** Whether the signed-in person gets the report by email. */
    public function emails(Request $request): Response
    {
        $on = $request->bool('report_emails');
        $this->db()->update('users', ['report_emails' => $on ? 1 : 0], 'id = ?', [(int) $this->user()['id']]);
        Auth::audit('reports.emails', $on ? 'on' : 'off');
        return $this->redirect('/reports', $on ? "You'll get the report by email on the 1st of each month." : "You won't get the report by email. It's still here each month.");
    }

    /** Administrators: make (or remake) a customer's report for a month, and optionally email it. */
    public function make(Request $request): Response
    {
        $account = (int) $request->string('account');
        $period = $request->string('period');
        $customer = $this->db()->first("SELECT id FROM users WHERE id = ? AND role = 'customer'", [$account]) ?? throw new HttpException(404);
        try {
            [, $end] = ValueReport::bounds($period);
        } catch (\InvalidArgumentException) {
            return $this->redirect('/reports', 'Choose a month.', 'error');
        }
        if ($end > time() + 86400 * 31) {
            return $this->redirect('/reports', 'That month hasn\'t started yet.', 'error');
        }
        $reports = new ValueReport($this->db());
        $id = $reports->generate((int) $customer['id'], $period, true);
        Auth::audit('reports.make', "account #{$customer['id']} {$period}");
        if ($request->bool('send')) {
            try {
                $sent = $reports->send($id);
            } catch (MailException $e) {
                return $this->redirect("/reports/{$period}?account={$customer['id']}", "Report made, but the email failed: {$e->getMessage()}", 'error');
            }
            Auth::audit('reports.send', "account #{$customer['id']} {$period} to {$sent}");
            return $this->redirect("/reports/{$period}?account={$customer['id']}", $sent > 0 ? "Report made and on its way by email to {$sent} " . ($sent === 1 ? 'person' : 'people') . '.' : 'Report made. Nobody on the account wants it by email.');
        }
        return $this->redirect("/reports/{$period}?account={$customer['id']}", 'Report made.');
    }

    /** Whose reports: the signed-in customer's own, or for an administrator the ?account one. */
    private function whose(Request $request): int
    {
        if (Auth::isAdmin()) {
            $id = (int) $request->string('account');
            return $id > 0 ? $id : throw new HttpException(404, 'Open a report from the list.');
        }
        return Auth::accountId();
    }
}
