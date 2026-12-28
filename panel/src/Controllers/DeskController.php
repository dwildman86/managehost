<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Billing\Billing;
use ManageHost\Billing\Catalogue;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\ValidationException;
use ManageHost\Desk\DeskCloudException;
use ManageHost\Desk\HostedDesk;

/**
 * Hosted Desk: customers buy, change and cancel their Desk organisations (run by desk-cloud, billed on their
 * subscription); admins see every customer's and can buy one for a customer.
 */
final class DeskController extends Controller
{
    private function desk(): HostedDesk
    {
        return new HostedDesk($this->db());
    }

    public function index(Request $request): Response
    {
        $admin = Auth::isAdmin();
        $account = $admin ? null : $this->account();
        $orgs = $admin
            ? $this->db()->all("SELECT d.*, COALESCE(NULLIF(u.company, ''), u.name) AS customer FROM desk_orgs d JOIN users u ON u.id = d.user_id ORDER BY d.state = 'closed', d.id DESC")
            : $this->desk()->forUser((int) $account['id']);
        return $this->view('desk/index', [
            'title' => 'Desk',
            'orgs' => $orgs,
            'account' => $account,
            'admin' => $admin,
            'enabled' => HostedDesk::enabled(),
            'cannot' => $account !== null ? HostedDesk::cannotBuy($account) : null,
            'customers' => $admin ? $this->db()->all("SELECT id, name, company FROM users WHERE role = 'customer' AND is_active = 1 ORDER BY COALESCE(NULLIF(company, ''), name)") : [],
            'preselect' => $request->int('customer'),
        ]);
    }

    public function store(Request $request): Response
    {
        if (!$request->bool('understand')) {
            throw new ValidationException(['understand' => 'Tick the box to confirm Desk is for business use, and that its email works only in Desk.']);
        }
        $customer = $this->customerFor($request->int('user_id'));
        $in = $this->planFields($request) + [
            'slug' => $request->string('slug'), 'name' => $request->string('name'),
            'owner_email' => $request->string('owner_email'), 'owner_name' => $request->string('owner_name'),
        ];
        try {
            $made = $this->desk()->create($customer, $in, Auth::id(), Auth::isAdmin() && $request->bool('reviewed'));
        } catch (DeskCloudException $e) {
            throw new ValidationException(['desk' => 'Desk couldn\'t be set up just now: ' . $e->getMessage() . '. Nothing has been charged; please try again in a minute.']);
        }
        $org = $made['org'];
        Auth::audit('desk.create', "{$org['slug']} for customer #{$customer['id']}: {$org['plan']}, {$org['seats']} people");
        if ($made['password'] !== null) {
            Session::put('desk_password', [$org['slug'], $made['password']]);
        }
        $message = $org['status'] === 'ready'
            ? 'Your Desk is ready.' . ($made['billing'] ? ' ' . $made['billing'] : '')
            : 'Your Desk was made, but setting it up stopped part way. We\'ve been told; press Carry on to try again.';
        return $this->redirect('/desk/' . $org['slug'], $message, $org['status'] === 'ready' ? 'success' : 'warning');
    }

    public function show(Request $request): Response
    {
        $org = $this->org($request);
        $live = $this->desk()->refresh($org);
        $org = $this->desk()->find((string) $org['slug']) ?? $org;
        $password = Session::get('desk_password');
        if (is_array($password) && $password[0] === $org['slug']) {
            Session::forget('desk_password');
        } else {
            $password = null;
        }
        $owner = $this->db()->first('SELECT * FROM users WHERE id = ?', [$org['user_id']]) ?? [];
        return $this->view('desk/show', [
            'title' => "{$org['name']} · Desk",
            'org' => $org,
            'live' => $live,
            'password' => $password[1] ?? null,
            'customer' => $owner,
            'cannot' => HostedDesk::cannotBuy($owner),
            'billing' => Billing::enabled(),
        ]);
    }

    public function plan(Request $request): Response
    {
        $org = $this->org($request);
        $this->guard(fn () => $this->desk()->change($org, $this->planFields($request)));
        $fresh = $this->desk()->find((string) $org['slug']) ?? $org;
        Auth::audit('desk.plan', "{$org['slug']}: {$fresh['plan']}, {$fresh['seats']} people, +{$fresh['storage_units']} storage");
        return $this->redirect("/desk/{$org['slug']}", 'Saved: ' . Catalogue::DESK_PLANS[$fresh['plan']]['name'] . ' for ' . $fresh['seats'] . ' ' . ((int) $fresh['seats'] === 1 ? 'person' : 'people') . '. Billing is updated for the rest of the month.');
    }

    public function close(Request $request): Response
    {
        $org = $this->org($request);
        if ($request->string('confirm') !== $org['slug']) {
            throw new ValidationException(['confirm' => "Type {$org['slug']} to cancel it."]);
        }
        $this->guard(fn () => $this->desk()->close($org));
        Auth::audit('desk.close', (string) $org['slug']);
        return $this->redirect("/desk/{$org['slug']}", 'Cancelled. It\'s read-only now and no longer billed; everything can still be read and downloaded for 30 days.');
    }

    public function reopen(Request $request): Response
    {
        $org = $this->org($request);
        $owner = $this->db()->first('SELECT * FROM users WHERE id = ?', [$org['user_id']]) ?? [];
        $this->guard(fn () => $this->desk()->reopen($owner, $org));
        Auth::audit('desk.reopen', (string) $org['slug']);
        return $this->redirect("/desk/{$org['slug']}", 'Reopened, and billed again from today.');
    }

    public function retry(Request $request): Response
    {
        $org = $this->org($request);
        $done = null;
        $this->guard(function () use ($org, &$done) {
            $done = $this->desk()->retry($org);
        });
        if (!empty($done['password'])) {
            Session::put('desk_password', [$org['slug'], $done['password']]);
        }
        Auth::audit('desk.retry', (string) $org['slug']);
        $ready = ($done['org']['status'] ?? '') === 'ready';
        return $this->redirect("/desk/{$org['slug']}", $ready ? 'Your Desk is ready.' : 'It stopped again. We\'ve been told and will look at it.', $ready ? 'success' : 'warning');
    }

    // ------------------------------------------------------------ helpers

    /** desk-cloud's answers as form errors; anything else as a message to try again. */
    private function guard(callable $fn): void
    {
        try {
            $fn();
        } catch (DeskCloudException $e) {
            throw new ValidationException(['desk' => $e->status() === 422 ? $e->getMessage() : 'Desk didn\'t answer just now. Nothing has changed; please try again in a minute.']);
        }
    }

    /** @return array<string, mixed> */
    private function planFields(Request $request): array
    {
        return ['plan' => $request->string('plan'), 'seats' => $request->int('seats'), 'storage_units' => $request->int('storage_units')];
    }

    /** The customer a new Desk is for: the signed-in account, or the one an admin chose. @return array<string, mixed> */
    private function customerFor(int $chosen): array
    {
        if (!Auth::isAdmin()) {
            return $this->account();
        }
        $c = $this->db()->first("SELECT * FROM users WHERE id = ? AND role = 'customer'", [$chosen]);
        if ($c === null) {
            throw new ValidationException(['user_id' => 'Choose the customer it\'s for.']);
        }
        return $c;
    }

    /** One of the signed-in account's Desks (any, for admins). @return array<string, mixed> */
    private function org(Request $request): array
    {
        $org = $this->desk()->find((string) $request->param('slug'));
        if ($org === null || (!Auth::isAdmin() && (int) $org['user_id'] !== Auth::accountId())) {
            throw new HttpException(404, 'No such Desk.');
        }
        return $org;
    }
}
