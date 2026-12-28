<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\ValidationException;
use ManageHost\Core\View;

final class AuthController extends Controller
{
    public function showLogin(Request $request): Response
    {
        if (Auth::check()) {
            return Response::redirect('/');
        }
        return Response::html(View::render('auth/login', [
            'title' => 'Sign in',
            'signup' => \ManageHost\Billing\Signup::enabled(),
            'human' => \ManageHost\Security\HumanCheck::issue($this->db(), 'login', $request->ip()),
        ], 'layouts/guest'));
    }

    public function login(Request $request): Response
    {
        $email = strtolower($request->string('email'));
        $password = (string) ($request->post['password'] ?? '');
        // A decoy sign-in planted beside a site's files: report it, then fail like any wrong password.
        if (str_starts_with($email, 'ops-') && (new \ManageHost\Security\Canaries($this->db()))->trip('panel', $email, $request->ip(), 'a panel sign-in')) {
            throw new ValidationException(['email' => 'Those credentials do not match an active account.']);
        }
        if (Auth::tooManyAttempts($email, $request->ip())) {
            throw new HttpException(429);
        }
        // The browser check (HumanCheck): no answer, or a wrong or reused one, and the password isn't tried.
        if (!\ManageHost\Security\HumanCheck::verify($this->db(), 'login', $request->string('hc_salt'), $request->string('hc_nonce'))) {
            throw new ValidationException(['human' => "The browser check didn't finish. Wait for it, then sign in again."]);
        }
        $user = Auth::attempt($email, $password, $request->ip());
        // With customers let in from anywhere, an admin outside the gate fails like a wrong password.
        if ($user !== null && !\ManageHost\Security\PanelGate::staffMaySignIn($user, $request->ip(), $request->server)) {
            $this->db()->insert('login_attempts', ['email' => $email, 'ip' => $request->ip(), 'attempted_at' => gmdate('Y-m-d H:i:s')]);
            Auth::logFailure($request->ip(), 'password', $email);
            $user = null;
        }
        if ($user === null) {
            throw new ValidationException(['email' => 'Those credentials do not match an active account.']);
        }
        \ManageHost\Security\BreachedPasswords::checkAtSignIn($this->db(), $user, $password);
        $passkeys = (int) $this->db()->scalar('SELECT COUNT(*) FROM passkeys WHERE user_id = ?', [$user['id']]);
        $needs2fa = $user['totp_secret'] !== null || $passkeys > 0;
        Auth::login($user, $needs2fa);
        if ($needs2fa) {
            return Response::redirect('/login/2fa');
        }
        Auth::audit('auth.login', '', $request->ip());
        \ManageHost\Security\SignIns::signedIn($user, 'password', $request->ip());
        return Response::redirect('/');
    }

    public function showTwoFactor(Request $request): Response
    {
        if (!Session::get('2fa_pending')) {
            return Response::redirect('/login');
        }
        $userId = (int) Session::get('user_id');
        return Response::html(View::render('auth/two-factor', [
            'title' => 'Two-factor authentication',
            'hasTotp' => (bool) $this->db()->scalar('SELECT totp_secret IS NOT NULL FROM users WHERE id = ?', [$userId]),
            'hasPasskey' => (bool) $this->db()->scalar('SELECT COUNT(*) FROM passkeys WHERE user_id = ?', [$userId]),
        ], 'layouts/guest'));
    }

    public function verifyTwoFactor(Request $request): Response
    {
        $userId = Session::get('user_id');
        if (!Session::get('2fa_pending') || !is_int($userId)) {
            return Response::redirect('/login');
        }
        if (Auth::tooManyAttempts('2fa:' . $userId, $request->ip())) {
            Auth::logout();
            throw new HttpException(429);
        }
        $secret = (string) $this->db()->scalar('SELECT totp_secret FROM users WHERE id = ?', [$userId]);
        if ($secret === '' || !Auth::useTotp($userId, $secret, $request->string('code'))) {
            $this->db()->insert('login_attempts', ['email' => '2fa:' . $userId, 'ip' => $request->ip(), 'attempted_at' => gmdate('Y-m-d H:i:s')]);
            Auth::logFailure($request->ip(), '2fa', 'user' . $userId);
            throw new ValidationException(['code' => 'That code is not valid, or was already used. Wait for the next code in your authenticator app and try again.']);
        }
        Auth::complete2fa();
        Auth::audit('auth.login', 'with 2FA', $request->ip());
        \ManageHost\Security\SignIns::signedIn($this->db()->first('SELECT * FROM users WHERE id = ?', [$userId]) ?? ['id' => $userId], 'password and authenticator code', $request->ip());
        return Response::redirect('/');
    }

    public function logout(Request $request): Response
    {
        Auth::audit('auth.logout', '', $request->ip());
        Auth::logout();
        return Response::redirect('/login');
    }
}
