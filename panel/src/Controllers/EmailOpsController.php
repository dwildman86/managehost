<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Email\EmailAccounts;
use ManageHost\Email\GhostParseClient;
use ManageHost\Email\GhostParseException;

/**
 * Email ops: GhostParse's operator console, for admins (docs/EMAIL.md). Platform health, accounts (link one to a
 * customer, suspend, pause sending, delete), clearing out unused accounts, sign-ups, errors, deliverability, status
 * page incidents, protection and the operator log.
 */
final class EmailOpsController extends Controller
{
    public function overview(Request $request): Response
    {
        if (!GhostParseClient::configured()) {
            return $this->view('email-ops/overview', ['title' => 'Email ops', 'configured' => false]);
        }
        [$overview, $signups] = [$this->ops('GET', 'overview'), $this->ops('GET', 'signups')];
        return $this->view('email-ops/overview', ['title' => 'Email ops', 'configured' => true, 'overview' => $overview, 'signups' => $signups,
            'linked' => (int) $this->db()->scalar('SELECT COUNT(*) FROM users WHERE ghostparse_account_id IS NOT NULL')]);
    }

    public function signups(Request $request): Response
    {
        $open = $request->bool('open');
        $message = trim($request->string('message'));
        $this->guard(fn () => $this->ops('POST', 'signups', ['open' => $open, 'message' => $open || $message === '' ? null : mb_substr($message, 0, 500)]));
        Auth::audit('email_ops.signups', $open ? 'opened' : 'paused');
        return $this->redirect('/admin/email', $open ? 'GhostParse sign-ups are open.' : 'GhostParse sign-ups are paused.');
    }

    // ------------------------------------------------------------ accounts

    public function accounts(Request $request): Response
    {
        $q = mb_substr(trim($request->string('q')), 0, 100);
        $filter = in_array($request->string('filter'), ['paying', 'suspended', 'webhook_failing', 'resellers', 'new'], true) ? $request->string('filter') : '';
        $list = $this->ops('GET', 'accounts?' . http_build_query(array_filter(['q' => $q, 'filter' => $filter])))['accounts'] ?? [];
        return $this->view('email-ops/accounts', ['title' => 'Accounts · Email ops', 'accounts' => $list, 'q' => $q, 'filter' => $filter, 'links' => $this->links()]);
    }

    public function show(Request $request): Response
    {
        $id = $this->id($request);
        $account = $this->guard(fn () => $this->ops('GET', "accounts/{$id}"));
        return $this->view('email-ops/account', [
            'title' => "{$account['name']} · Email ops",
            'account' => $account,
            'linked' => $this->db()->first('SELECT id, name, company FROM users WHERE ghostparse_account_id = ?', [$id]),
            'customers' => $this->db()->all("SELECT id, name, company, ghostparse_account_id FROM users WHERE role = 'customer' ORDER BY COALESCE(NULLIF(company, ''), name)"),
            'subs' => (int) ($account['sub_accounts'] ?? 0) > 0 ? $this->optional(fn () => $this->ops('GET', 'accounts?' . http_build_query(['parent' => $id]))['accounts'] ?? []) : null,
            'phone' => $this->optional(fn () => $this->ops('GET', "accounts/{$id}/phone")),
            // Where it could move to: the resellers, except itself.
            'parents' => empty($account['sub_account_of']) && (int) ($account['sub_accounts'] ?? 0) === 0 && empty($account['reseller'])
                ? array_values(array_filter($this->guard(fn () => $this->ops('GET', 'accounts?filter=resellers'))['accounts'] ?? [],
                    fn ($a) => (string) ($a['account_id'] ?? $a['id'] ?? '') !== $id))
                : [],
        ]);
    }

    /** Put the account under a reseller (or back on its own). Its email, keys and DNS don't change. */
    public function parent(Request $request): Response
    {
        $id = $this->id($request);
        $to = trim($request->string('parent_id'));
        if ($to !== '' && !preg_match('/^[\w-]{1,64}$/', $to)) {
            throw new ValidationException(['parent_id' => 'Choose an account.']);
        }
        $r = $this->guard(fn () => $this->ops('POST', "accounts/{$id}/parent", ['parent_id' => $to === '' ? null : $to]), 'parent_id');
        Auth::audit('email_ops.move', $id . ' → ' . ($to === '' ? 'own account' : $to));
        $msg = empty($r['moved']) ? 'Nothing to change.' : ($to === ''
            ? 'It\'s on its own again. Its email, DNS and API keys are as they were.'
            : 'Moved. Its email, DNS and API keys are as they were; it now runs on its parent\'s plan.');
        return $this->redirect("/admin/email/accounts/{$id}", $msg);
    }

    /** Help one of the account's people sign in: unlock after failed attempts, reset two-step, resend the verification email. */
    public function person(Request $request): Response
    {
        $id = $this->id($request);
        $userId = (string) $request->param('user');
        $action = (string) $request->param('action');
        $done = ['unlock' => 'Unlocked: they can sign in again.', 'reset-2fa' => 'Two-step sign-in reset: they set it up again next time they sign in.', 'resend-verification' => 'Verification email sent again.'];
        if (!preg_match('/^[\w-]{1,64}$/', $userId) || !isset($done[$action])) {
            throw new HttpException(404, 'Not found.');
        }
        $this->guard(fn () => $this->ops('POST', "accounts/{$id}/users/{$userId}/{$action}", []), 'users');
        Auth::audit('email_ops.user_' . str_replace('-', '_', $action), "{$id}/{$userId}");
        return $this->redirect("/admin/email/accounts/{$id}#people", $done[$action]);
    }

    /** The operator turns a customer's SIP trunk off (abuse, a provider complaining) or back on. */
    public function trunk(Request $request): Response
    {
        $id = $this->id($request);
        $trunk = (string) $request->param('trunk');
        if (!preg_match('/^[\w-]{1,64}$/', $trunk)) {
            throw new HttpException(404, 'Not found.');
        }
        $on = $request->string('enabled') === '1';
        $this->guard(fn () => $this->ops('POST', "sip-trunks/{$trunk}/enabled", ['enabled' => $on]), 'phone');
        Auth::audit($on ? 'email_ops.trunk_on' : 'email_ops.trunk_off', "{$id}/{$trunk}");
        return $this->redirect("/admin/email/accounts/{$id}#phone", $on ? 'Trunk on.' : 'Trunk off: no calls in or out on it until it\'s turned on.');
    }

    /** A read that may fail without taking the page down with it. */
    private function optional(callable $fn): mixed
    {
        try {
            return $fn();
        } catch (HttpException) {
            return null;
        }
    }

    /** Reseller features: an account that looks after other accounts (sub-accounts). */
    public function reseller(Request $request): Response
    {
        $id = $this->id($request);
        $on = $request->string('enabled') === '1';
        $this->guard(fn () => $this->ops('POST', "accounts/{$id}/reseller", ['enabled' => $on]), 'reseller');
        Auth::audit($on ? 'email_ops.reseller_on' : 'email_ops.reseller_off', $id);
        return $this->redirect("/admin/email/accounts/{$id}", $on ? 'Reseller features are on: other accounts can be moved under it.' : 'Reseller features are off.');
    }

    public function link(Request $request): Response
    {
        $id = $this->id($request);
        $account = $this->guard(fn () => $this->ops('GET', "accounts/{$id}"));
        $customerId = $request->int('customer_id');
        $current = $this->db()->first('SELECT id FROM users WHERE ghostparse_account_id = ?', [$id]);
        if ($customerId > 0) {
            $customer = $this->db()->first("SELECT * FROM users WHERE id = ? AND role = 'customer'", [$customerId]);
            if ($customer === null) {
                throw new ValidationException(['customer_id' => 'Choose a customer.']);
            }
            $this->db()->transaction(function () use ($current, $customerId, $id): void {
                if ($current !== null && (int) $current['id'] !== $customerId) {
                    EmailAccounts::link($this->db(), (int) $current['id'], null);
                }
                try {
                    EmailAccounts::link($this->db(), $customerId, $id);
                } catch (\InvalidArgumentException $e) {
                    throw new ValidationException(['customer_id' => $e->getMessage()]);
                }
            });
            Auth::audit('email_ops.link', "{$account['name']} ({$id}) to customer #{$customerId}");
            return $this->redirect("/admin/email/accounts/{$id}", "Linked: {$customer['name']} manages this account under Email now.");
        }
        if ($current !== null) {
            EmailAccounts::link($this->db(), (int) $current['id'], null);
        }
        Auth::audit('email_ops.unlink', "{$account['name']} ({$id})");
        return $this->redirect("/admin/email/accounts/{$id}", 'Unlinked.');
    }

    public function suspend(Request $request): Response
    {
        $id = $this->id($request);
        $reason = trim($request->string('reason'));
        if ($reason === '') {
            throw new ValidationException(['reason' => 'Say why: it\'s recorded on the account.']);
        }
        $this->guard(fn () => $this->ops('POST', "accounts/{$id}/suspend", ['reason' => mb_substr($reason, 0, 300)]), 'reason');
        Auth::audit('email_ops.suspend', "{$id}: {$reason}");
        return $this->redirect("/admin/email/accounts/{$id}", 'Suspended: it can\'t send, receive or sign in.', 'warning');
    }

    /** Hand the account's billing to ManageHost (calls and large meetings charged here), or back. */
    public function billing(Request $request): Response
    {
        $id = $this->id($request);
        $on = $request->string('on') === '1';
        $r = $this->guard(fn () => $this->ops('POST', "accounts/{$id}/managehost-billing", ['on' => $on]));
        Auth::audit($on ? 'email_ops.billing_managehost' : 'email_ops.billing_ghostparse', $id);
        return $this->redirect("/admin/email/accounts/{$id}", $on
            ? 'ManageHost bills it now' . (!empty($r['cancelled_subscription']) ? ': its GhostParse subscription was cancelled and invoiced.' : '.')
            : 'Handed back to GhostParse\'s own billing.');
    }

    public function unsuspend(Request $request): Response
    {
        $id = $this->id($request);
        $this->guard(fn () => $this->ops('POST', "accounts/{$id}/unsuspend"));
        Auth::audit('email_ops.unsuspend', $id);
        return $this->redirect("/admin/email/accounts/{$id}", 'Unsuspended.');
    }

    public function sending(Request $request): Response
    {
        $id = $this->id($request);
        $paused = $request->bool('paused');
        $this->guard(fn () => $this->ops('POST', "accounts/{$id}/sending", ['paused' => $paused, 'reason' => mb_substr(trim($request->string('reason')), 0, 300)]), 'reason');
        Auth::audit('email_ops.sending', "{$id}: " . ($paused ? 'paused' : 'resumed'));
        return $this->redirect("/admin/email/accounts/{$id}", $paused ? 'Sending paused. Receiving carries on.' : 'Sending resumed.');
    }

    public function delete(Request $request): Response
    {
        $id = $this->id($request);
        $done = $this->guard(fn () => $this->ops('POST', "accounts/{$id}/delete", ['confirm' => $request->string('confirm')]), 'confirm');
        $this->db()->query('UPDATE users SET ghostparse_account_id = NULL WHERE ghostparse_account_id = ?', [$id]);
        Auth::audit('email_ops.delete', "{$done['deleted']['name']} ({$id})");
        return $this->redirect('/admin/email/accounts', "{$done['deleted']['name']} deleted, with its domains, keys and logs.");
    }

    // ------------------------------------------------------------ clean-up

    public function cleanup(Request $request): Response
    {
        $links = $this->links();
        $q = mb_substr(trim($request->string('q')), 0, 100);
        $found = $q !== '' ? ($this->ops('GET', 'accounts?' . http_build_query(['q' => $q]))['accounts'] ?? []) : [];
        $keep = array_values(array_unique(array_filter(array_map('strval', (array) ($request->query['keep'] ?? [])), fn ($k) => preg_match('/^[\w-]{1,64}$/', $k))));
        $preview = $request->bool('preview') && $keep !== [];
        $plan = $preview ? $this->guard(fn () => $this->ops('GET', 'cleanup?keep=' . rawurlencode(implode(',', $keep))), 'keep') : null;
        return $this->view('email-ops/cleanup', ['title' => 'Clean up · Email ops', 'found' => $found, 'q' => $q, 'links' => $links,
            'keep' => $keep !== [] ? $keep : array_map('strval', array_keys($links)), 'plan' => $plan]);
    }

    public function runCleanup(Request $request): Response
    {
        $keep = array_values(array_filter(array_map('strval', (array) ($request->post['keep'] ?? [])), fn ($k) => preg_match('/^[\w-]{1,64}$/', $k)));
        if ($keep === []) {
            throw new ValidationException(['keep' => 'Choose the accounts to keep.']);
        }
        $expect = $request->int('expect', -1);
        if ($request->string('confirm') !== 'delete ' . $expect) {
            throw new ValidationException(['confirm' => "Type delete {$expect} to confirm."]);
        }
        $done = $this->guard(fn () => $this->ops('POST', 'cleanup', ['keep' => $keep, 'expect' => $expect]), 'confirm');
        // Links to accounts that no longer exist go too.
        $this->db()->query('UPDATE users SET ghostparse_account_id = NULL WHERE ghostparse_account_id IS NOT NULL AND ghostparse_account_id NOT IN (' . implode(',', array_fill(0, count($keep), '?')) . ')', $keep);
        Auth::audit('email_ops.cleanup', "kept " . implode(', ', $keep) . "; deleted {$done['deleted']}, failed " . count($done['failed']));
        $failed = $done['failed'] ?? [];
        return $this->redirect('/admin/email/accounts', "{$done['deleted']} account" . ((int) $done['deleted'] === 1 ? '' : 's') . ' deleted.'
            . ($failed ? ' ' . count($failed) . ' couldn\'t be: ' . implode('; ', array_map(fn ($f) => "{$f['name']} ({$f['error']})", array_slice($failed, 0, 5))) : ''), $failed ? 'warning' : 'success');
    }

    // ------------------------------------------------------------ platform

    public function errors(Request $request): Response
    {
        $status = $request->string('status') === 'resolved' ? 'resolved' : 'open';
        $data = $this->ops('GET', 'errors?status=' . $status);
        return $this->view('email-ops/errors', ['title' => 'Errors · Email ops', 'items' => $data['errors'] ?? [], 'summary' => $data['summary'] ?? [], 'status' => $status]);
    }

    public function resolveError(Request $request): Response
    {
        $id = $this->id($request);
        $this->guard(fn () => $this->ops('POST', $id === 'all' ? 'errors/resolve-all' : "errors/{$id}/resolve"));
        return $this->redirect('/admin/email/errors', $id === 'all' ? 'All marked resolved.' : 'Marked resolved.');
    }

    public function deliverability(Request $request): Response
    {
        return $this->view('email-ops/deliverability', ['title' => 'Deliverability · Email ops', 'report' => $this->ops('GET', 'deliverability')]);
    }

    public function incidents(Request $request): Response
    {
        return $this->view('email-ops/incidents', ['title' => 'Status page · Email ops', 'status' => $this->ops('GET', 'incidents')]);
    }

    public function openIncident(Request $request): Response
    {
        $in = ['title' => trim($request->string('title')), 'impact' => $request->string('impact'), 'message' => trim($request->string('message')),
            'components' => array_values(array_map('strval', (array) ($request->post['components'] ?? [])))];
        if (mb_strlen($in['title']) < 3 || $in['message'] === '' || $in['components'] === []) {
            throw new ValidationException(['title' => 'Give it a title, a message and what it affects.']);
        }
        $this->guard(fn () => $this->ops('POST', 'incidents', $in), 'title');
        Auth::audit('email_ops.incident_open', $in['title']);
        return $this->redirect('/admin/email/incidents', 'Posted on the status page.');
    }

    public function updateIncident(Request $request): Response
    {
        $id = $this->id($request);
        $in = ['status' => $request->string('status'), 'message' => trim($request->string('message'))];
        if ($in['message'] === '') {
            throw new ValidationException(['update_' . $id => 'Write what\'s changed.']);
        }
        $this->guard(fn () => $this->ops('POST', "incidents/{$id}", $in), 'update_' . $id);
        Auth::audit('email_ops.incident_update', "{$id}: {$in['status']}");
        return $this->redirect('/admin/email/incidents', 'Status page updated.');
    }

    public function protection(Request $request): Response
    {
        return $this->view('email-ops/protection', ['title' => 'Protection · Email ops',
            'protection' => $this->ops('GET', 'protection'), 'threats' => $this->ops('GET', 'threats'), 'firewall' => $this->ops('GET', 'firewall')]);
    }

    public function log(Request $request): Response
    {
        return $this->view('email-ops/log', ['title' => 'Operator log · Email ops', 'entries' => $this->ops('GET', 'log')['entries'] ?? []]);
    }

    // ------------------------------------------------------------ helpers

    /** @return array<string, array<string, mixed>> GhostParse account id => the ManageHost customer it's linked to */
    private function links(): array
    {
        $out = [];
        foreach ($this->db()->all('SELECT id, name, company, ghostparse_account_id FROM users WHERE ghostparse_account_id IS NOT NULL') as $u) {
            $out[(string) $u['ghostparse_account_id']] = $u;
        }
        return $out;
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    private function ops(string $method, string $path, ?array $body = null): array
    {
        $user = Auth::user() ?? [];
        try {
            return GhostParseClient::fromConfig(trim((string) ($user['name'] ?? 'admin')) . ' (WILDYE admin)')->ops($method, $path, $body);
        } catch (GhostParseException $e) {
            if ($method !== 'GET') {
                throw $e;
            }
            error_log('[managehost] email ops: GhostParse ' . $e->status() . ': ' . $e->getMessage());
            // 503, not 502: Cloudflare covers a 502 with its own page, hiding the reason.
            throw new HttpException($e->status() === 404 ? 404 : 503, $e->status() === 404 ? 'Not found.' : 'GhostParse didn\'t answer: ' . $e->getMessage());
        }
    }

    /** GhostParse's reasons as a form error on $field. */
    private function guard(callable $fn, string $field = 'ops'): mixed
    {
        try {
            return $fn();
        } catch (GhostParseException $e) {
            throw new ValidationException([$field => $e->status() === 0 ? 'GhostParse didn\'t answer just now. Nothing has changed.' : $e->getMessage()]);
        }
    }

    private function id(Request $request): string
    {
        $id = (string) $request->param('id');
        if (!preg_match('/^[\w-]{1,64}$/', $id)) {
            throw new HttpException(404, 'Not found.');
        }
        return $id;
    }
}
