<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Core\Validator;

/**
 * Accounts. The panel is run by admins ("Team"); customers are records the
 * team manages sites for. A customer can optionally be given portal access
 * to sign in and self-serve (the role and its restrictions are kept for that).
 */
final class UserController extends Controller
{
    /** Team: the administrators. */
    public function index(Request $request): Response
    {
        return $this->view('users/index', [
            'title' => 'Team',
            'users' => $this->db()->all("SELECT u.*, (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count FROM users u WHERE u.role = 'admin' ORDER BY u.name"),
        ]);
    }

    public function customers(Request $request): Response
    {
        return $this->view('customers/index', [
            'title' => 'Customers',
            'waitingSignups' => (int) $this->db()->scalar('SELECT COUNT(*) FROM signups WHERE confirmed_at IS NOT NULL AND decision IS NULL'),
            'customers' => $this->db()->all(
                "SELECT u.*, (SELECT COUNT(*) FROM sites s WHERE s.user_id = u.id) AS site_count,
                        (SELECT COUNT(*) FROM `databases` d WHERE d.user_id = u.id) AS db_count
                   FROM users u WHERE u.role = 'customer' ORDER BY COALESCE(u.company, u.name), u.name",
            ),
        ]);
    }

    public function customer(Request $request): Response
    {
        $customer = $this->db()->first("SELECT * FROM users WHERE id = ? AND role = 'customer'", [(int) $request->param('id')]) ?? throw new HttpException(404);
        $id = (int) $customer['id'];
        return $this->view('customers/show', [
            'title' => $customer['company'] ?: $customer['name'],
            'customer' => $customer,
            'sites' => $this->db()->all('SELECT * FROM sites WHERE user_id = ? ORDER BY domain', [$id]),
            'databases' => $this->db()->all('SELECT d.*, s.domain FROM `databases` d LEFT JOIN sites s ON s.id = d.site_id WHERE d.user_id = ? ORDER BY d.name', [$id]),
            'zones' => $this->db()->all('SELECT * FROM zones WHERE user_id = ? ORDER BY name', [$id]),
            'activity' => $this->db()->all("SELECT j.*, s.domain FROM jobs j JOIN sites s ON s.id = j.site_id WHERE s.user_id = ? AND j.type <> 'site.log_tail' ORDER BY j.id DESC LIMIT 10", [$id]),
            'billing' => $this->billingSummary($customer),
            'desks' => \ManageHost\Desk\HostedDesk::enabled() ? $this->db()->all('SELECT * FROM desk_orgs WHERE user_id = ? ORDER BY state = \'closed\', id DESC', [$id]) : null,
            'members' => $this->db()->all("SELECT u.*, u.totp_secret IS NOT NULL AS has_totp, (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count FROM users u WHERE u.account_id = ? AND u.role = 'member' ORDER BY u.name", [$id]),
        ]);
    }

    /** Add a person who signs in to work on this customer's sites (their own email, password and two-factor). */
    public function addMember(Request $request): Response
    {
        $customer = $this->db()->first("SELECT * FROM users WHERE id = ? AND role = 'customer'", [(int) $request->param('id')]) ?? throw new HttpException(404);
        $data = $this->validated($request, true, null, true);
        $id = $this->db()->insert('users', [...$data, 'company' => null, 'notes' => null, 'account_id' => (int) $customer['id'], 'created_at' => gmdate('Y-m-d H:i:s')]);
        Auth::audit('customer.member_add', "{$data['email']} → " . ($customer['company'] ?: $customer['name']) . " (#{$id})");
        if ($holder = (new \ManageHost\Security\AccountNotices($this->db()))->holder((int) $customer['id'])) {
            \ManageHost\Security\AccountNotices::tell((int) $holder['id'], 'member', "{$data['name']} can now sign in to your account", "{$data['name']} ({$data['email']}) was added to your account by " . \ManageHost\Security\AccountWatch::actor() . ' and can now sign in to work on your sites.');
        }
        return $this->redirect("/customers/{$customer['id']}#people", "{$data['name']} can now sign in. Send them the panel address; they'll be asked to set up two-factor if that's required for customers.");
    }

    public function removeMember(Request $request): Response
    {
        $member = $this->db()->first("SELECT * FROM users WHERE id = ? AND account_id = ? AND role = 'member'", [(int) $request->param('member'), (int) $request->param('id')]) ?? throw new HttpException(404);
        $this->db()->query('DELETE FROM users WHERE id = ?', [$member['id']]); // their sessions end with the row
        Auth::audit('customer.member_remove', "{$member['email']} (account #{$member['account_id']})");
        if ($holder = (new \ManageHost\Security\AccountNotices($this->db()))->holder((int) $member['account_id'])) {
            \ManageHost\Security\AccountNotices::tell((int) $holder['id'], 'member', "{$member['name']} can no longer sign in to your account", "{$member['name']} ({$member['email']}) was removed from your account by " . \ManageHost\Security\AccountWatch::actor() . '.');
        }
        return $this->redirect("/customers/{$member['account_id']}#people", "{$member['name']} can no longer sign in.");
    }

    /** @param array<string, mixed> $customer @return array<string, mixed> */
    private function billingSummary(array $customer): array
    {
        $billing = new \ManageHost\Billing\Billing($this->db());
        $q = $billing->quantities($customer);
        return [
            'enabled' => \ManageHost\Billing\Billing::enabled(),
            'quantities' => $q,
            'monthly' => \ManageHost\Billing\Catalogue::monthly($q),
            'extras' => $billing->extras((int) $customer['id']),
            'minutes' => array_sum($billing->monthMinutes((int) $customer['id'])),
            'events' => $this->db()->all('SELECT * FROM billing_events WHERE user_id = ? ORDER BY received_at DESC LIMIT 8', [$customer['id']]),
            'fraud' => $this->db()->all('SELECT * FROM billing_fraud_events WHERE user_id = ? ORDER BY id DESC LIMIT 5', [$customer['id']]),
        ];
    }

    public function store(Request $request): Response
    {
        $data = $this->validated($request, true);
        $id = $this->db()->insert('users', [...$data, 'created_at' => gmdate('Y-m-d H:i:s')]);
        Auth::audit($data['role'] === 'admin' ? 'user.create' : 'customer.create', $data['email']);
        if ($data['role'] === 'admin') {
            \ManageHost\Security\AccountWatch::event(\ManageHost\Security\AccountWatch::KIND_ACCOUNT, 'critical', "New administrator {$data['email']} added by " . (Auth::user()['email'] ?? 'someone'), 'Administrators can do anything in the panel. If nobody on the team expected this, switch the account off from Team and check the audit log.', 'admin-added:' . $id);
        }
        return $data['role'] === 'admin'
            ? $this->redirect('/users', "Admin account created for {$data['email']}.")
            : $this->redirect("/customers/{$id}", "Customer {$data['name']} added.");
    }

    public function edit(Request $request): Response
    {
        $account = $this->db()->first('SELECT * FROM users WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        return $this->view('users/edit', ['title' => 'Edit ' . ($account['company'] ?: $account['name']), 'account' => $account]);
    }

    public function update(Request $request): Response
    {
        $id = (int) $request->param('id');
        $existing = $this->db()->first('SELECT * FROM users WHERE id = ?', [$id]) ?? throw new HttpException(404);
        $data = $this->validated($request, false, $existing);
        if ($id === Auth::id() && ($data['role'] !== 'admin' || $data['is_active'] === 0)) {
            throw new ValidationException(['role' => 'You cannot demote or deactivate your own account.']);
        }
        if ($request->bool('reset_2fa')) {
            $data['totp_secret'] = null;
            $data['totp_last_step'] = null;
            $this->db()->query('DELETE FROM passkeys WHERE user_id = ?', [$id]);
        }
        $this->db()->update('users', $data, 'id = ?', [$id]);
        $limitsChanged = false;
        foreach (['site_php_workers', 'site_memory_mb', 'site_disk_gb', 'site_db_connections'] as $k) {
            $limitsChanged = $limitsChanged || (array_key_exists($k, $data) && $data[$k] !== ($existing[$k] === null ? null : (int) $existing[$k]));
        }
        if ($limitsChanged) {
            // Their sites' PHP pools, slices and database users pick up the new limits.
            foreach ($this->db()->all('SELECT id FROM sites WHERE user_id = ?', [$id]) as $s) {
                (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $s['id'], 'site.vhost', [], Auth::id());
            }
        }
        if (isset($data['password_hash']) || array_key_exists('totp_secret', $data)) {
            Auth::endOtherSessions($id); // a reset password or second factor signs them out everywhere
        }
        Auth::audit('user.update', "#{$id}");
        $by = Auth::user()['email'] ?? 'someone';
        if ($data['role'] === 'admin' && $existing['role'] !== 'admin') {
            \ManageHost\Security\AccountWatch::event(\ManageHost\Security\AccountWatch::KIND_ACCOUNT, 'critical', "{$data['email']} was made an administrator by {$by}", 'Administrators can do anything in the panel. If nobody on the team expected this, change the role back from Team and check the audit log.', 'admin-added:' . $id . ':' . time());
        }
        if ($request->bool('reset_2fa') && $existing['role'] === 'admin') {
            \ManageHost\Security\AccountWatch::event(\ManageHost\Security\AccountWatch::KIND_ACCOUNT, 'critical', "Two-factor authentication was removed from administrator {$data['email']} by {$by}", 'Their authenticator app and passkeys were removed; they\'ll be asked to set up a second factor at their next sign-in.', 'admin-2fa-reset:' . $id . ':' . time());
        }
        if ($id !== Auth::id() && (isset($data['password_hash']) || $request->bool('reset_2fa') || $data['email'] !== $existing['email'])) {
            $changed = array_filter([
                isset($data['password_hash']) ? 'your password was reset' : null,
                $request->bool('reset_2fa') ? 'your authenticator app and passkeys were removed' : null,
                $data['email'] !== $existing['email'] ? "your sign-in email changed to {$data['email']}" : null,
            ]);
            $text = ucfirst(implode(', ', $changed)) . ' by ' . \ManageHost\Security\AccountWatch::actor() . '.';
            \ManageHost\Security\AccountNotices::tell($id, 'account', 'Your account was changed', $text);
            if ($data['email'] !== $existing['email']) {
                // The old address hears about it too: it may be the only one the real person still reads.
                \ManageHost\Security\AccountNotices::tell($id, 'account_old_email', 'Your account was changed', $text, null, (string) $existing['email']);
            }
        }
        if ($data['role'] === 'member') {
            return $this->redirect("/customers/{$existing['account_id']}#people", "{$data['name']} updated.");
        }
        return $data['role'] === 'admin' ? $this->redirect('/users', 'Account updated.') : $this->redirect("/customers/{$id}", 'Customer updated.');
    }

    /**
     * @param array<string, mixed>|null $existing
     * @return array<string, mixed>
     */
    /**
     * A customer's own per-site limits (SiteLimits), where the form has them: blank is the default.
     * @return array<string, int|null>
     */
    private static function siteLimits(Request $request): array
    {
        $out = [];
        foreach (['site_php_workers' => [1, 200], 'site_memory_mb' => [0, 65536], 'site_disk_gb' => [0, 10000], 'site_db_connections' => [0, 1000]] as $key => [$min, $max]) {
            if (!array_key_exists($key, $request->post)) {
                continue;
            }
            $value = trim((string) $request->post[$key]);
            $out[$key] = $value === '' || !ctype_digit($value) ? null : max($min, min($max, (int) $value));
        }
        return $out;
    }

    private function validated(Request $request, bool $creating, ?array $existing = null, bool $asMember = false): array
    {
        $errors = [];
        $email = Validator::email($request->string('email'));
        if ($email === null) {
            $errors['email'] = 'Enter a valid email address.';
        } elseif ($this->db()->scalar('SELECT 1 FROM users WHERE email = ? AND id <> ?', [$email, $existing['id'] ?? 0])) {
            $errors['email'] = 'Another account already uses this email.';
        }
        $name = $request->string('name');
        if ($name === '' || mb_strlen($name) > 120) {
            $errors['name'] = 'Enter a name.';
        }
        $member = ($existing['role'] ?? null) === 'member' || $asMember;
        $role = $member ? 'member' : $request->string('role', 'customer');
        if (!in_array($role, ['admin', 'customer', 'member'], true)) {
            $errors['role'] = 'Choose a role.';
        }
        // Admins and members always sign in (that's what a member is for); customers only with portal access.
        $portal = $role === 'admin' || $role === 'member' || $request->bool('portal_access');
        $password = (string) ($request->post['password'] ?? '');
        $hasLogin = $existing !== null && (int) $existing['portal_access'] === 1 && !str_starts_with((string) $existing['password_hash'], '!');
        if ($portal && !$hasLogin && $password === '') {
            $errors['password'] = 'Set a password so this account can sign in.';
        } elseif ($password !== '' && strlen($password) < 12) {
            $errors['password'] = 'Use at least 12 characters.';
        } elseif ($password !== '' && ($breached = \ManageHost\Security\BreachedPasswords::refuse($password)) !== null) {
            $errors['password'] = $breached;
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $data = [
            'name' => $name,
            'company' => mb_substr($request->string('company'), 0, 190) ?: null,
            'email' => $email,
            'phone' => mb_substr($request->string('phone'), 0, 50) ?: null,
            'notes' => mb_substr($request->string('notes'), 0, 5000) ?: null,
            'role' => $role,
            'portal_access' => $portal ? 1 : 0,
            'view_only' => $role !== 'admin' && $request->bool('view_only') ? 1 : 0,
            // A member works within their account's limits.
            'max_sites' => $member ? 0 : max(0, min(1000, $request->int('max_sites', 5))),
            'max_databases' => $member ? 0 : max(0, min(1000, $request->int('max_databases', 10))),
            ...($role === 'customer' && !$member ? self::siteLimits($request) : []),
            ...($role === 'customer' && !$member && array_key_exists('billing_hold_form', $request->post) ? ['billing_hold' => $request->bool('billing_hold') ? 1 : 0] : []),
            'is_active' => $creating ? 1 : ($request->bool('is_active') ? 1 : 0),
        ];
        if ($password !== '') {
            $data['password_hash'] = Auth::hash($password);
        } elseif ($creating) {
            // No-login customer record: a hash nothing can ever match.
            $data['password_hash'] = '!' . bin2hex(random_bytes(16));
        }
        return $data;
    }
}
