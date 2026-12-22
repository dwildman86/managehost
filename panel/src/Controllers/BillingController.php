<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Billing\Billing;
use ManageHost\Billing\Catalogue;
use ManageHost\Billing\StripeClient;
use ManageHost\Billing\StripeException;
use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Config;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;

/** Billing: the customer's own page, admins' controls on a customer, and Stripe's webhook. */
final class BillingController extends Controller
{
    private function billing(): Billing
    {
        return new Billing($this->db());
    }

    /** @return array<string, mixed> the signed-in customer, with billing switched on */
    private function customer(): array
    {
        if (!Billing::enabled()) {
            throw new HttpException(404);
        }
        $user = $this->db()->first('SELECT * FROM users WHERE id = ?', [Auth::accountId()]) ?? throw new HttpException(403);
        if ($user['role'] !== 'customer') {
            throw new HttpException(404, 'Billing is per customer: open a customer to see theirs.');
        }
        return $user;
    }

    // ------------------------------------------------------------ customer

    public function show(Request $request): Response
    {
        $user = $this->customer();
        $billing = $this->billing();
        $sites = $billing->sites((int) $user['id']);
        $invoices = [];
        $error = null;
        try {
            $invoices = $billing->invoices($user);
        } catch (StripeException $e) {
            $error = 'Invoices can\'t be shown right now. Please try again shortly.';
        }
        $q = $billing->quantities($user, $sites);
        return $this->view('billing/index', [
            'title' => 'Billing',
            'account' => $user,
            'sites' => $sites,
            'quantities' => $q,
            'monthly' => Catalogue::monthly($q),
            'extras' => $billing->extras((int) $user['id']),
            'minutes' => $billing->monthMinutes((int) $user['id']),
            'calls' => \ManageHost\Billing\CallsUsage::applies($this->db(), (int) $user['id']) ? \ManageHost\Billing\CallsUsage::month($this->db(), (int) $user['id']) : null,
            'invoices' => $invoices,
            'invoice_error' => $error,
            'checkout_done' => $request->string('checkout') === 'done',
        ]);
    }

    /** The price and proration of switching one add-on, before the customer confirms. */
    public function previewAddon(Request $request): Response
    {
        $user = $this->customer();
        $site = Access::site($request->int('site'));
        $addon = $request->string('addon');
        $on = $request->bool('on');
        if (!isset(Catalogue::ADDONS[$addon]) || !Catalogue::ADDONS[$addon]['site']) {
            throw new HttpException(404);
        }
        $why = $on ? Catalogue::unavailable($addon, (string) $user['billing_plan'], $site) : null;
        $preview = null;
        $error = null;
        if ($why === null && !empty($user['billing_plan'])) {
            try {
                $preview = $this->billing()->preview($user, $site, $addon, $on);
            } catch (StripeException $e) {
                $error = 'The price can\'t be worked out right now. Please try again shortly.';
            }
        }
        return $this->view('billing/preview', [
            'title' => ($on ? 'Add ' : 'Remove ') . Catalogue::ADDONS[$addon]['name'],
            'account' => $user, 'site' => $site, 'addon' => $addon, 'on' => $on,
            'why' => $why, 'preview' => $preview, 'error' => $error,
        ]);
    }

    public function setAddon(Request $request): Response
    {
        $user = $this->customer();
        $site = Access::site($request->int('site'));
        $addon = $request->string('addon');
        $on = $request->bool('on');
        $name = Catalogue::ADDONS[$addon]['name'] ?? throw new HttpException(404);
        try {
            $warning = $this->billing()->setSiteAddon($user, $site, $addon, $on);
        } catch (ValidationException $e) {
            return $this->redirect('/billing', implode(' ', $e->errors), 'error');
        }
        Auth::audit('billing.addon', "{$site['domain']} {$addon} " . ($on ? 'on' : 'off'));
        if ($warning !== null) {
            return $this->redirect('/billing', "{$name} " . ($on ? 'switched on' : 'switched off') . '. Your subscription will be updated shortly; the change shows on your next invoice.', 'warning');
        }
        return $this->redirect('/billing', "{$name} " . ($on ? 'is on for ' : 'is off for ') . $site['domain'] . '. The change is prorated on your next invoice.');
    }

    public function checkout(Request $request): Response
    {
        $user = $this->customer();
        try {
            return Response::redirect($this->billing()->checkoutUrl($user));
        } catch (ValidationException $e) {
            return $this->redirect('/billing', implode(' ', $e->errors), 'error');
        } catch (StripeException $e) {
            return $this->redirect('/billing', 'Payment setup isn\'t available right now. Please try again shortly.', 'error');
        }
    }

    public function portal(Request $request): Response
    {
        $user = $this->customer();
        try {
            return Response::redirect($this->billing()->portalUrl($user));
        } catch (ValidationException $e) {
            return $this->redirect('/billing', implode(' ', $e->errors), 'error');
        } catch (StripeException $e) {
            return $this->redirect('/billing', 'The billing portal isn\'t available right now. Please try again shortly.', 'error');
        }
    }

    // ------------------------------------------------------------ admin, on a customer

    private function customerAccount(Request $request): array
    {
        return $this->db()->first("SELECT * FROM users WHERE id = ? AND role = 'customer'", [(int) $request->param('id')]) ?? throw new HttpException(404);
    }

    private function done(array $account, string $message, string $type = 'success'): Response
    {
        return $this->redirect("/customers/{$account['id']}#billing", $message, $type);
    }

    /** Run a Stripe action for an admin, turning failures into a message. */
    private function attempt(array $account, callable $fn, string $ok): Response
    {
        if (!Billing::enabled()) {
            return $this->done($account, 'Billing is off: set billing.enabled and billing.stripe.secret_key in /etc/managehost/config.php.', 'error');
        }
        try {
            $fn();
        } catch (ValidationException $e) {
            return $this->done($account, implode(' ', $e->errors), 'error');
        } catch (StripeException $e) {
            return $this->done($account, $e->getMessage(), 'error');
        }
        return $this->done($account, $ok);
    }

    public function plan(Request $request): Response
    {
        $account = $this->customerAccount($request);
        $plan = $request->string('plan');
        Auth::audit('billing.plan', ($account['company'] ?: $account['name']) . " {$plan}");
        return $this->attempt($account, fn () => $this->billing()->setPlan($account, $plan), 'Plan set to ' . (Catalogue::PLANS[$plan]['name'] ?? $plan) . '.' . (empty($account['stripe_subscription_id']) ? ' The customer can now set up payment on their Billing page.' : ' Their subscription has been updated, prorated.'));
    }

    public function extras(Request $request): Response
    {
        $account = $this->customerAccount($request);
        $q = [];
        foreach (Catalogue::ADDONS as $addon => $def) {
            if (!$def['site']) {
                $q[$addon] = $request->int("qty_{$addon}");
            }
        }
        $this->billing()->setExtras((int) $account['id'], $q);
        Auth::audit('billing.extras', ($account['company'] ?: $account['name']) . ' ' . json_encode(array_filter($q)));
        $warning = $this->billing()->afterChange((int) $account['id']);
        return $this->done($account, $warning ?? 'Extras saved.', $warning ? 'warning' : 'success');
    }

    public function adopt(Request $request): Response
    {
        $account = $this->customerAccount($request);
        $sub = trim($request->string('subscription'));
        Auth::audit('billing.adopt', ($account['company'] ?: $account['name']) . " {$sub}");
        return $this->attempt($account, fn () => $this->billing()->adopt($account, $sub), 'Subscription linked. Press "Update subscription" to bring its items in line with the panel.');
    }

    public function sync(Request $request): Response
    {
        $account = $this->customerAccount($request);
        $changed = false;
        $response = $this->attempt($account, function () use ($account, &$changed) {
            $changed = $this->billing()->sync($account);
        }, 'Subscription checked.');
        return $changed ? $this->done($account, 'Subscription updated to match the panel, prorated.') : $response;
    }

    public function cancel(Request $request): Response
    {
        $account = $this->customerAccount($request);
        Auth::audit('billing.cancel', ($account['company'] ?: $account['name']) . ($request->bool('override') ? ' (term ended early)' : ''));
        return $this->attempt($account, fn () => $this->billing()->cancel($account, $request->bool('override')), 'The subscription ends at the end of the current period. Sites are not touched: suspend or remove them yourself if they should go.');
    }

    public function resume(Request $request): Response
    {
        $account = $this->customerAccount($request);
        Auth::audit('billing.resume', $account['company'] ?: $account['name']);
        $this->billing()->resume($account);
        return $this->done($account, 'Paused add-ons are back on.');
    }

    /** A sign-up whose first payment we've had some other way (or who we trust): open it without waiting. */
    public function open(Request $request): Response
    {
        $account = $this->customerAccount($request);
        if (($account['signup_status'] ?? null) !== 'awaiting_payment') {
            return $this->done($account, 'This account is already open.', 'error');
        }
        (new \ManageHost\Billing\Signup($this->db()))->open($account);
        Auth::audit('billing.signup_open', $account['company'] ?: $account['name']);
        return $this->done($account, 'Account opened. They can add sites now.');
    }

    // ------------------------------------------------------------ Stripe webhook

    public function webhook(Request $request): Response
    {
        $secret = (string) Config::get('billing.stripe.webhook_secret', '');
        if ($secret === '' || !Config::get('billing.enabled', false)) {
            return Response::json(['error' => 'billing is not enabled'], 404);
        }
        $payload = (string) file_get_contents('php://input', false, null, 0, 1024 * 1024 + 1);
        if (strlen($payload) > 1024 * 1024) {
            return Response::json(['error' => 'too large'], 413);
        }
        if (!StripeClient::verifySignature($payload, (string) ($request->server['HTTP_STRIPE_SIGNATURE'] ?? ''), $secret)) {
            return Response::json(['error' => 'bad signature'], 400);
        }
        $event = json_decode($payload, true);
        if (!is_array($event)) {
            return Response::json(['error' => 'bad payload'], 400);
        }
        try {
            $new = $this->billing()->handleEvent($event);
        } catch (\Throwable $e) {
            error_log('stripe webhook: ' . $e->getMessage());
            return Response::json(['error' => 'not processed'], 500); // Stripe retries
        }
        return Response::json(['received' => true, 'duplicate' => !$new]);
    }

    /** A card GhostParse blocked (or unblocked), signed with billing.blocklist.secret. */
    public function blockedCards(Request $request): Response
    {
        $body = (string) file_get_contents('php://input', false, null, 0, 4097);
        if (strlen($body) > 4096) {
            return Response::json(['error' => 'too large'], 413);
        }
        [$status, $reply] = \ManageHost\Billing\CardBlocklist::fromConfig($this->db())->receive($body, (string) ($request->server['HTTP_X_BLOCKLIST_SIGNATURE'] ?? ''));
        return Response::json($reply, $status);
    }
}
