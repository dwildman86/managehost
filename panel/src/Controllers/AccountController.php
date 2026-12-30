<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\Totp;
use ManageHost\Core\ValidationException;

final class AccountController extends Controller
{
    public function show(Request $request): Response
    {
        $user = $this->user();
        $pending = null;
        if (!$user['has_totp']) {
            $pending = Session::get('_totp_pending');
            if (!is_string($pending)) {
                $pending = Totp::generateSecret();
                Session::put('_totp_pending', $pending);
            }
        }
        return $this->view('account', [
            'title' => 'Account',
            'passkeys' => $this->db()->all('SELECT * FROM passkeys WHERE user_id = ? ORDER BY id', [$user['id']]),
            'devices' => (new \ManageHost\Security\SignIns($this->db()))->devices((int) $user['id']),
            'thisDevice' => preg_match('/^[a-f0-9]{64}$/', (string) ($_COOKIE[\ManageHost\Security\SignIns::COOKIE] ?? '')) ? hash('sha256', (string) $_COOKIE[\ManageHost\Security\SignIns::COOKIE]) : '',
            'notices' => (new \ManageHost\Security\AccountNotices($this->db()))->recent((int) $user['id'], 8),
            'pushDevices' => ($user['role'] ?? '') === 'admin' ? $this->db()->all('SELECT * FROM push_subscriptions WHERE user_id = ? ORDER BY id', [$user['id']]) : [],
            'vapidKey' => ($user['role'] ?? '') === 'admin' && \ManageHost\Alerts\WebPush::enabled() ? \ManageHost\Alerts\WebPush::publicKey() : null,
            'mustSetup' => Auth::needs2faSetup(),
            'required' => Auth::requires2fa($user),
            'totpSecret' => $pending,
            'totpUri' => $pending ? Totp::uri($pending, $user['email'], (string) config('app.name', 'ManageHost')) : null,
            'serverLogin' => ($user['role'] ?? '') === 'admin' ? [
                'name' => $this->db()->scalar('SELECT unix_user FROM users WHERE id = ?', [$user['id']]),
                'keys' => (new \ManageHost\Security\ServerLogins($this->db()))->keys((int) $user['id']),
                'servers' => (new \ManageHost\Security\ServerLogins($this->db()))->status(),
            ] : null,
        ]);
    }

    public function password(Request $request): Response
    {
        $current = (string) ($request->post['current_password'] ?? '');
        $new = (string) ($request->post['password'] ?? '');
        $hash = (string) $this->db()->scalar('SELECT password_hash FROM users WHERE id = ?', [Auth::id()]);
        if (!password_verify($current, $hash)) {
            throw new ValidationException(['current_password' => 'Your current password is incorrect.']);
        }
        if (strlen($new) < 12) {
            throw new ValidationException(['password' => 'Use at least 12 characters.']);
        }
        if ($new !== ($request->post['password_confirmation'] ?? null)) {
            throw new ValidationException(['password' => 'The two new passwords do not match.']);
        }
        if (($breached = \ManageHost\Security\BreachedPasswords::refuse($new)) !== null) {
            throw new ValidationException(['password' => $breached]);
        }
        $this->db()->update('users', ['password_hash' => Auth::hash($new), 'password_breached_at' => null, 'password_checked_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [Auth::id()]);
        Session::regenerate();
        Auth::endOtherSessions(Auth::id());
        Auth::audit('account.password');
        \ManageHost\Security\AccountNotices::tell(Auth::id(), 'password', 'Your password was changed', 'The password for your account was changed, and every other session was signed out.');
        return $this->redirect('/account', 'Password changed. Any other sessions on this account have been signed out.');
    }

    /** Forget a browser: the next sign-in from it is emailed as new. */
    public function forgetDevice(Request $request): Response
    {
        $this->db()->query('DELETE FROM user_devices WHERE id = ? AND user_id = ?', [(int) $request->param('id'), Auth::id()]);
        Auth::audit('account.device_forgotten', '#' . (int) $request->param('id'));
        return $this->redirect('/account#devices', 'Browser forgotten. Signing in from it again will be emailed to you as a new sign-in.');
    }

    /** An administrator's own Linux login on every server: a username and SSH keys. */
    public function serverLogin(Request $request): Response
    {
        $user = $this->user();
        $logins = new \ManageHost\Security\ServerLogins($this->db());
        $logins->save($user, $request->string('unix_user'), (string) ($request->post['ssh_keys'] ?? ''), $this->jobs(), (int) $user['id']);
        $count = count($logins->keys((int) $user['id']));
        Auth::audit('account.server_login', $request->string('unix_user') . " ({$count} key" . ($count === 1 ? '' : 's') . ')');
        \ManageHost\Security\AccountNotices::tell((int) $user['id'], 'server_login', 'Your login on the servers was changed',
            "Your Linux login on every server was set to \"{$request->string('unix_user')}\" with {$count} SSH key" . ($count === 1 ? '' : 's') . '. If this wasn\'t you, remove it on your Account page and tell another administrator.');
        Session::flash('success', 'Saved. Every server gets your login within a minute or two: the list below shows how each one went.');
        return Response::redirect('/account#server-login');
    }

    public function removeServerLogin(Request $request): Response
    {
        $user = $this->user();
        (new \ManageHost\Security\ServerLogins($this->db()))->remove($user, $this->jobs(), (int) $user['id']);
        Auth::audit('account.server_login_remove', (string) ($user['unix_user'] ?? ''));
        \ManageHost\Security\AccountNotices::tell((int) $user['id'], 'server_login', 'Your login on the servers was removed',
            'Your Linux login was removed from every server: it is locked and its keys taken away. If this wasn\'t you, tell another administrator.');
        Session::flash('success', 'Your login is being removed from every server.');
        return Response::redirect('/account#server-login');
    }

    /** Sign out every other browser (the one in use carries on). */
    public function endSessions(Request $request): Response
    {
        Auth::endOtherSessions(Auth::id());
        Auth::audit('account.sessions_ended');
        return $this->redirect('/account#devices', 'Every other session has been signed out.');
    }

    /** Administrators choose whether platform alerts are emailed to them. */
    public function alerts(Request $request): Response
    {
        if (($this->user()['role'] ?? '') !== 'admin') {
            throw new \ManageHost\Core\HttpException(403);
        }
        $on = $request->bool('alert_emails');
        $this->db()->update('users', ['alert_emails' => $on ? 1 : 0], 'id = ?', [Auth::id()]);
        Auth::audit('account.alert_emails', $on ? 'on' : 'off');
        return $this->redirect('/account', $on ? 'Platform alerts will be emailed to you.' : 'You will no longer get alert emails.');
    }

    public function enableTwoFactor(Request $request): Response
    {
        $secret = Session::get('_totp_pending');
        if (!is_string($secret) || !Totp::verify($secret, $request->string('code'))) {
            throw new ValidationException(['code' => 'That code did not match. Make sure your device clock is correct.']);
        }
        $this->db()->update('users', ['totp_secret' => $secret, 'totp_last_step' => null], 'id = ?', [Auth::id()]);
        Auth::endOtherSessions(Auth::id());
        Session::forget('_totp_pending');
        Auth::forget();
        Auth::audit('account.2fa_enabled');
        \ManageHost\Security\AccountNotices::tell(Auth::id(), '2fa', 'Two-factor authentication was turned on', 'An authenticator app was set up for your account. Signing in now needs a code from it (or a passkey).');
        return $this->redirect('/account', 'Two-factor authentication is on.');
    }

    public function disableTwoFactor(Request $request): Response
    {
        $hash = (string) $this->db()->scalar('SELECT password_hash FROM users WHERE id = ?', [Auth::id()]);
        if (!password_verify((string) ($request->post['current_password'] ?? ''), $hash)) {
            throw new ValidationException(['disable_password' => 'Your password is incorrect.']);
        }
        $user = $this->user();
        if (Auth::requires2fa($user) && (int) $user['passkey_count'] === 0) {
            throw new ValidationException(['disable_password' => 'Two-factor authentication is required for your account. Add a passkey before removing the authenticator app.']);
        }
        $this->db()->update('users', ['totp_secret' => null, 'totp_last_step' => null], 'id = ?', [Auth::id()]);
        Auth::endOtherSessions(Auth::id());
        Auth::audit('account.2fa_disabled');
        \ManageHost\Security\AccountNotices::tell(Auth::id(), '2fa', 'Two-factor authentication was turned off', 'The authenticator app was removed from your account.' . ((int) $user['passkey_count'] > 0 ? ' Your passkeys still work.' : ' Signing in now needs only your password.'));
        if ($user['role'] === 'admin' && (int) $user['passkey_count'] === 0) {
            \ManageHost\Security\AccountWatch::event(\ManageHost\Security\AccountWatch::KIND_ACCOUNT, 'critical', "Administrator {$user['email']} turned off two-factor authentication", 'Their account now signs in with a password alone. If they didn\'t mean to, or say it wasn\'t them, reset their password and second factor from Team.', 'admin-2fa-off:' . $user['id'] . ':' . time());
        }
        return $this->redirect('/account', 'Two-factor authentication is off.', 'warning');
    }
}
