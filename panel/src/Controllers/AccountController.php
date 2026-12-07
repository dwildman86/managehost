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
            'mustSetup' => Auth::needs2faSetup(),
            'required' => Auth::requires2fa($user),
            'totpSecret' => $pending,
            'totpUri' => $pending ? Totp::uri($pending, $user['email'], (string) config('app.name', 'ManageHost')) : null,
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
        $this->db()->update('users', ['password_hash' => Auth::hash($new)], 'id = ?', [Auth::id()]);
        Session::regenerate();
        Auth::endOtherSessions(Auth::id());
        Auth::audit('account.password');
        return $this->redirect('/account', 'Password changed. Any other sessions on this account have been signed out.');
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
        return $this->redirect('/account', 'Two-factor authentication is off.', 'warning');
    }
}
