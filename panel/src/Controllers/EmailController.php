<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\ValidationException;
use ManageHost\Email\GhostParseClient;
use ManageHost\Email\GhostParseException;

/**
 * Email: a customer's GhostParse account, managed here (GhostParse keeps sending, receiving, DNS and the API).
 * Domains with their DNS records and addresses, API keys, where received mail goes, the delivery log and DMARC
 * reports. Admins manage a customer's by choosing them (?customer=ID, kept for the session).
 */
class EmailController extends Controller
{
    public function index(Request $request): Response
    {
        $ctx = $this->context($request);
        if ($ctx['account'] === null) {
            return $this->view('email/index', $ctx + ['title' => 'Email', 'domains' => [], 'keys' => [], 'error' => null]);
        }
        $error = null;
        $domains = $keys = [];
        try {
            $domains = $this->gp($ctx)['domains'] ?? [];
            $keys = $this->call($ctx, 'GET', 'api-keys')['api_keys'] ?? [];
        } catch (GhostParseException $e) {
            $error = $this->unreachable($e);
        }
        return $this->view('email/index', $ctx + ['title' => 'Email', 'domains' => $domains, 'keys' => $keys, 'error' => $error]);
    }

    public function addDomain(Request $request): Response
    {
        $ctx = $this->required($request);
        $name = strtolower(trim($request->string('name')));
        if (!preg_match('/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $name)) {
            throw new ValidationException(['name' => 'Enter a domain name, like example.com or mail.example.com.']);
        }
        $made = $this->guard(fn () => $this->call($ctx, 'POST', 'domains', ['name' => $name, 'inbound_enabled' => $request->bool('inbound'), 'addresses' => []]), 'name');
        Auth::audit('email.domain_add', "{$name} ({$ctx['label']})");
        return $this->redirect('/email/domains/' . rawurlencode((string) $made['id']), "{$name} added. Add the DNS records below, then check them.");
    }

    public function domain(Request $request): Response
    {
        $ctx = $this->required($request);
        $domain = $this->guard(fn () => $this->call($ctx, 'GET', 'domains/' . $this->id($request)));
        return $this->view('email/domain', $ctx + ['title' => "{$domain['name']} · Email", 'domain' => $domain]);
    }

    public function verify(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $this->guard(fn () => $this->call($ctx, 'POST', "domains/{$id}/verify"));
        $domain = $this->call($ctx, 'GET', "domains/{$id}");
        $missing = array_values(array_filter($domain['records'] ?? [], fn ($r) => empty($r['verified']) && empty($r['optional']) && ($r['kind'] !== 'mx' || !empty($domain['inbound_enabled']))));
        return $this->redirect("/email/domains/{$id}", $missing === [] ? 'Every record checks out.' : count($missing) . ' record' . (count($missing) === 1 ? '' : 's') . ' still to add, or not seen yet. DNS can take a few minutes, up to a day, to show changes.', $missing === [] ? 'success' : 'warning');
    }

    public function receiving(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $on = $request->bool('inbound');
        $this->guard(fn () => $this->call($ctx, 'PATCH', "domains/{$id}", ['inbound_enabled' => $on]));
        Auth::audit('email.domain_receiving', "{$id}: " . ($on ? 'on' : 'off') . " ({$ctx['label']})");
        return $this->redirect("/email/domains/{$id}", $on ? 'Receiving is on: add the MX record if it isn\'t there yet.' : 'Receiving is off. Sending carries on.');
    }

    public function addAddress(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $local = strtolower(trim($request->string('local_part')));
        if (!preg_match('/^[a-z0-9._+*-]{1,64}$/', $local)) {
            throw new ValidationException(['local_part' => 'Enter the part before the @: letters, digits, dots, hyphens, + and _ (or * for any).']);
        }
        $send = $request->bool('can_send');
        $receive = $request->bool('can_receive');
        if (!$send && !$receive) {
            throw new ValidationException(['local_part' => 'Choose whether it sends, receives, or both.']);
        }
        $in = ['local_part' => $local, 'can_send' => $send, 'can_receive' => $receive];
        $this->guard(fn () => $this->call($ctx, 'POST', "domains/{$id}/addresses", $in), 'local_part');
        Auth::audit('email.address_add', "{$local} on {$id} ({$ctx['label']})");
        return $this->redirect("/email/domains/{$id}", "Address {$local} added.");
    }

    public function updateAddress(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $address = $this->id($request, 'address');
        $send = $request->bool('can_send');
        $receive = $request->bool('can_receive');
        if (!$send && !$receive) {
            throw new ValidationException(['address' => 'An address sends, receives, or both. To stop both, remove it.']);
        }
        $this->guard(fn () => $this->call($ctx, 'PATCH', "domains/{$id}/addresses/{$address}", ['can_send' => $send, 'can_receive' => $receive]), 'address');
        Auth::audit('email.address_update', "{$address} on {$id} ({$ctx['label']})");
        return $this->redirect("/email/domains/{$id}", 'Address updated.');
    }

    public function removeAddress(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $address = $this->id($request, 'address');
        $this->guard(fn () => $this->call($ctx, 'DELETE', "domains/{$id}/addresses/{$address}"), 'address');
        Auth::audit('email.address_remove', "{$address} on {$id} ({$ctx['label']})");
        return $this->redirect("/email/domains/{$id}", 'Address removed.');
    }

    public function removeDomain(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $domain = $this->guard(fn () => $this->call($ctx, 'GET', "domains/{$id}"));
        if (strtolower(trim($request->string('confirm'))) !== $domain['name']) {
            throw new ValidationException(['confirm' => "Type {$domain['name']} to remove it."]);
        }
        $this->guard(fn () => $this->call($ctx, 'DELETE', "domains/{$id}"), 'confirm');
        Auth::audit('email.domain_remove', "{$domain['name']} ({$ctx['label']})");
        return $this->redirect('/email', "{$domain['name']} removed: mail for it is no longer sent or received.");
    }

    // ------------------------------------------------------------ API keys

    public function keys(Request $request): Response
    {
        $ctx = $this->required($request);
        $keys = $this->guard(fn () => $this->call($ctx, 'GET', 'api-keys'))['api_keys'] ?? [];
        $shown = Session::get('email_new_key');
        Session::forget('email_new_key');
        // Administrators may give a reseller account's key the "accounts" permission (desk-cloud's reseller key).
        $reseller = false;
        if ($ctx['admin']) {
            try {
                $reseller = !empty($this->call($ctx, 'GET', 'me')['reseller']);
            } catch (\Throwable) {
                // Not known: the option isn't offered.
            }
        }
        return $this->view('email/keys', $ctx + ['title' => 'API keys · Email', 'keys' => $keys, 'newKey' => is_array($shown) ? $shown : null, 'reseller' => $reseller]);
    }

    public function createKey(Request $request): Response
    {
        $ctx = $this->required($request);
        $name = trim($request->string('name'));
        if ($name === '' || mb_strlen($name) > 60) {
            throw new ValidationException(['name' => 'Name the key (up to 60 characters) after what uses it, e.g. "WordPress at example.com".']);
        }
        $scopes = array_values(array_intersect(self::keyScopes($ctx['admin']), (array) ($request->post['scopes'] ?? [])));
        if ($scopes === []) {
            throw new ValidationException(['scopes' => 'Choose what the key may do.']);
        }
        $made = $this->guard(fn () => $this->call($ctx, 'POST', 'api-keys', ['name' => $name, 'scopes' => $scopes]), in_array('accounts', $scopes, true) ? 'scopes' : 'name');
        Session::put('email_new_key', ['name' => $made['name'], 'key' => $made['key']]);
        Auth::audit('email.key_create', "{$made['prefix']} \"{$name}\" ({$ctx['label']})");
        return $this->redirect('/email/keys', 'Key made. Copy it now: it isn\'t shown again.');
    }

    /**
     * What a key made here may be given. "accounts" (create sub-accounts and act for them) only by an administrator;
     * GhostParse also refuses it on an account without reseller features.
     * @return list<string>
     */
    public static function keyScopes(bool $admin): array
    {
        return $admin ? ['send', 'domains', 'accounts'] : ['send', 'domains'];
    }

    public function revokeKey(Request $request): Response
    {
        $ctx = $this->required($request);
        $id = $this->id($request);
        $this->guard(fn () => $this->call($ctx, 'DELETE', "api-keys/{$id}"), 'key');
        Auth::audit('email.key_revoke', "{$id} ({$ctx['label']})");
        return $this->redirect('/email/keys', 'Key revoked: anything using it stops working now.');
    }

    // ------------------------------------------------------------ receiving

    public function inbound(Request $request): Response
    {
        $ctx = $this->required($request);
        $settings = $this->guard(fn () => $this->call($ctx, 'GET', 'settings'));
        return $this->view('email/inbound', $ctx + ['title' => 'Receiving · Email', 'settings' => $settings]);
    }

    public function saveInbound(Request $request): Response
    {
        $ctx = $this->required($request);
        $in = [];
        foreach (['webhook_url', 'backup_webhook_url'] as $field) {
            $url = trim($request->string($field));
            if ($url !== '' && (!filter_var($url, FILTER_VALIDATE_URL) || !str_starts_with($url, 'https://'))) {
                throw new ValidationException([$field => 'Enter an https:// address, or leave it empty.']);
            }
            $in[$field] = $url === '' ? null : $url;
        }
        foreach (['reject_viruses', 'reject_risky_attachments', 'enforce_dmarc', 'reject_bulk_inbound', 'drop_auto_replies'] as $flag) {
            $in[$flag] = $request->bool($flag);
        }
        $threshold = $request->int('spam_threshold');
        if ($threshold < 1 || $threshold > 20) {
            throw new ValidationException(['spam_threshold' => 'Between 1 (strict) and 20 (lenient).']);
        }
        $in['spam_threshold'] = $threshold;
        $this->guard(fn () => $this->call($ctx, 'PATCH', 'settings', $in), 'webhook_url');
        Auth::audit('email.receiving', "settings saved ({$ctx['label']})");
        return $this->redirect('/email/receiving', 'Saved.');
    }

    // ------------------------------------------------------------ logs and reports

    public function deliveries(Request $request): Response
    {
        $ctx = $this->required($request);
        $q = array_filter(['status' => $request->string('status'), 'before' => (string) $request->int('before') ?: '', 'limit' => '50'], fn ($v) => $v !== '');
        if (isset($q['status']) && !in_array($q['status'], ['delivered', 'failed', 'deferred', 'rejected', 'dropped'], true)) {
            unset($q['status']);
        }
        $log = $this->guard(fn () => $this->call($ctx, 'GET', 'deliveries?' . http_build_query($q)));
        return $this->view('email/deliveries', $ctx + ['title' => 'Delivery log · Email', 'deliveries' => $log['deliveries'] ?? [], 'next' => $log['next_before'] ?? null, 'status' => $q['status'] ?? '']);
    }

    public function dmarc(Request $request): Response
    {
        $ctx = $this->required($request);
        $report = $this->guard(fn () => $this->call($ctx, 'GET', 'dmarc'));
        return $this->view('email/dmarc', $ctx + ['title' => 'DMARC · Email', 'report' => $report]);
    }

    // ------------------------------------------------------------ helpers

    /**
     * Whose email this is: the signed-in customer's, or for an admin the customer they chose (?customer=ID, kept
     * for the session).
     * @return array{customer: array<string, mixed>|null, account: string|null, admin: bool, label: string, customers: list<array<string, mixed>>, configured: bool}
     */
    protected function context(Request $request): array
    {
        $admin = Auth::isAdmin();
        if ($admin) {
            if (($chosen = $request->int('customer')) > 0) {
                Session::put('email_customer', $chosen);
            }
            $id = (int) Session::get('email_customer', 0);
            $customer = $id > 0 ? $this->db()->first("SELECT * FROM users WHERE id = ? AND role = 'customer'", [$id]) : null;
        } else {
            $customer = $this->account();
        }
        $account = $customer !== null && !empty($customer['ghostparse_account_id']) ? (string) $customer['ghostparse_account_id'] : null;
        return [
            'customer' => $customer,
            'account' => GhostParseClient::configured() ? $account : null,
            'admin' => $admin,
            'label' => $customer !== null ? ((string) ($customer['company'] ?: $customer['name']) . ' #' . $customer['id']) : '',
            'customers' => $admin ? $this->db()->all("SELECT id, name, company, ghostparse_account_id FROM users WHERE role = 'customer' AND ghostparse_account_id IS NOT NULL ORDER BY COALESCE(NULLIF(company, ''), name)") : [],
            'configured' => GhostParseClient::configured(),
        ];
    }

    /** @return array<string, mixed> the context, when there's an account to work on (else 404) */
    protected function required(Request $request): array
    {
        $ctx = $this->context($request);
        if ($ctx['account'] === null) {
            throw new HttpException(404, 'Email isn\'t set up for this account yet.');
        }
        $this->noteReceiving($ctx);
        return $ctx;
    }

    /**
     * The Receiving tab (an account-wide webhook) only shows for accounts that already have one: Desk sets a webhook on
     * each address itself, and parsing isn't offered any more. Looked up at most every five minutes per account, and
     * remembered in the session for email/_nav.
     *
     * @param array<string, mixed> $ctx
     */
    private function noteReceiving(array $ctx): void
    {
        $key = 'email_receiving:' . $ctx['account'];
        $seen = Session::get($key);
        if (is_array($seen) && ($seen['at'] ?? 0) > time() - 300) {
            return;
        }
        try {
            $settings = $this->call($ctx, 'GET', 'settings');
        } catch (\Throwable) {
            return;
        }
        Session::put($key, ['on' => self::receivingInUse($settings), 'at' => time()]);
    }

    /** Whether an account uses an account-wide webhook (or its backup). @param array<string, mixed> $settings */
    public static function receivingInUse(array $settings): bool
    {
        return trim((string) ($settings['webhook_url'] ?? '')) !== '' || trim((string) ($settings['backup_webhook_url'] ?? '')) !== '';
    }

    /** For email/_nav: whether to show the Receiving tab. */
    public static function showReceiving(?string $account): bool
    {
        $seen = $account !== null ? Session::get('email_receiving:' . $account) : null;
        return is_array($seen) && !empty($seen['on']);
    }

    /** @param array<string, mixed> $ctx @return array<string, mixed> */
    private function gp(array $ctx): array
    {
        return $this->call($ctx, 'GET', 'domains');
    }

    /**
     * @param array<string, mixed> $ctx
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    protected function call(array $ctx, string $method, string $path, ?array $body = null): array
    {
        $user = Auth::user() ?? [];
        $who = trim((string) ($user['name'] ?? '')) . ' (' . (Auth::isAdmin() ? 'WILDYE admin' : 'customer #' . Auth::accountId()) . ')';
        return GhostParseClient::fromConfig($who)->account((string) $ctx['account'], $method, $path, $body);
    }

    /** GhostParse's own reasons as a form error on $field; no answer, or an unexpected one, as a page error. */
    protected function guard(callable $fn, string $field = 'email'): mixed
    {
        try {
            return $fn();
        } catch (GhostParseException $e) {
            if ($e->status() === 404) {
                throw new HttpException(404, 'Not found.');
            }
            if (in_array($e->status(), [400, 409, 422], true)) {
                throw new ValidationException([$field => $e->getMessage()]);
            }
            throw new ValidationException(['email' => $this->unreachable($e)]);
        }
    }

    protected function unreachable(GhostParseException $e): string
    {
        error_log('[managehost] email: GhostParse ' . $e->status() . ': ' . $e->getMessage());
        return $e->status() === 403 ? $e->getMessage() : 'Email didn\'t answer just now. Nothing has changed; please try again in a minute.';
    }

    protected function id(Request $request, string $param = 'id'): string
    {
        $id = (string) $request->param($param);
        if (!preg_match('/^[\w-]{1,64}$/', $id)) {
            throw new HttpException(404, 'Not found.');
        }
        return $id;
    }
}
