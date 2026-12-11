<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\ValidationException;
use ManageHost\Core\WebAuthn;
use ManageHost\Core\WebAuthnException;

/**
 * "Confirm it's you" before a dangerous action (routes marked 'confirm'):
 * a passkey or an authenticator code, or the password for the few accounts
 * with neither. Good for security.confirm_minutes; someone holding only a
 * stolen session cookie can't get past it.
 */
final class ConfirmController extends Controller
{
    private const CHALLENGE_TTL = 300;

    public function show(Request $request): Response
    {
        $user = Auth::user() ?? throw new HttpException(403);
        return $this->view('auth/confirm', [
            'title' => 'Confirm it\'s you',
            'hasTotp' => (bool) $user['has_totp'],
            'hasPasskey' => (int) $user['passkey_count'] > 0,
            'minutes' => max(1, (int) \ManageHost\Core\Config::get('security.confirm_minutes', 10)),
            'cancel' => (string) Session::get('_confirm_back', '/'),
        ]);
    }

    public function verify(Request $request): Response
    {
        $user = Auth::user() ?? throw new HttpException(403);
        $id = (int) $user['id'];
        $key = 'confirm:' . $id;
        if (Auth::tooManyAttempts($key, $request->ip())) {
            Auth::logout();
            throw new HttpException(429);
        }
        if ($user['has_totp']) {
            $secret = (string) $this->db()->scalar('SELECT totp_secret FROM users WHERE id = ?', [$id]);
            $ok = Auth::useTotp($id, $secret, $request->string('code'));
            $field = 'code';
            $message = 'That code is not valid, or was already used. Wait for the next code and try again.';
        } elseif ((int) $user['passkey_count'] > 0) {
            throw new ValidationException(['code' => 'Use your passkey.']);
        } else {
            $hash = (string) $this->db()->scalar('SELECT password_hash FROM users WHERE id = ?', [$id]);
            $ok = password_verify((string) ($request->post['password'] ?? ''), $hash);
            $field = 'password';
            $message = 'That password is not right.';
        }
        if (!$ok) {
            $this->db()->insert('login_attempts', ['email' => $key, 'ip' => $request->ip(), 'attempted_at' => gmdate('Y-m-d H:i:s')]);
            Auth::logFailure($request->ip(), 'confirm', 'user' . $id);
            throw new ValidationException([$field => $message]);
        }
        return $this->done($request, $field === 'code' ? 'authenticator code' : 'password');
    }

    public function passkeyOptions(Request $request): Response
    {
        $user = Auth::user() ?? throw new HttpException(403);
        $allow = array_column($this->db()->all('SELECT credential_id FROM passkeys WHERE user_id = ?', [$user['id']]), 'credential_id');
        $challenge = WebAuthn::challenge();
        Session::put('_wa_confirm', ['challenge' => $challenge, 'at' => time()]);
        return Response::json(WebAuthn::fromConfig()->requestOptions($challenge, $allow));
    }

    public function passkey(Request $request): Response
    {
        $user = Auth::user() ?? throw new HttpException(403);
        $key = 'confirm:' . $user['id'];
        if (Auth::tooManyAttempts($key, $request->ip())) {
            return Response::json(['error' => 'Too many attempts. Please wait and try again.'], 429);
        }
        $state = Session::get('_wa_confirm');
        Session::forget('_wa_confirm');
        if (!is_array($state) || time() - (int) $state['at'] > self::CHALLENGE_TTL) {
            return Response::json(['error' => 'The passkey request expired. Please try again.'], 419);
        }
        $data = json_decode((string) ($request->server['MH_RAW_BODY'] ?? file_get_contents('php://input')), true);
        $credential = (array) ((is_array($data) ? $data : [])['credential'] ?? []);
        $credentialId = (string) ($credential['id'] ?? '');
        $passkey = $credentialId !== '' ? $this->db()->first('SELECT * FROM passkeys WHERE credential_hash = ? AND user_id = ?', [hash('sha256', $credentialId), $user['id']]) : null;
        try {
            if ($passkey === null) {
                throw new WebAuthnException('Use a passkey for this account.');
            }
            $result = WebAuthn::fromConfig()->verifyAssertion($credential, (string) $state['challenge'], $passkey['public_key'], (int) $passkey['algorithm'], (int) $passkey['sign_count']);
        } catch (WebAuthnException $e) {
            $this->db()->insert('login_attempts', ['email' => $key, 'ip' => $request->ip(), 'attempted_at' => gmdate('Y-m-d H:i:s')]);
            Auth::logFailure($request->ip(), 'confirm', 'user' . $user['id']);
            return Response::json(['error' => $e->getMessage()], 422);
        }
        $this->db()->update('passkeys', ['sign_count' => $result['sign_count'], 'last_used_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$passkey['id']]);
        Auth::confirmed();
        Auth::audit('auth.confirm', "passkey ({$passkey['name']})", $request->ip());
        return Response::json(['ok' => true, 'redirect' => $this->back()]);
    }

    private function done(Request $request, string $how): Response
    {
        Auth::confirmed();
        Auth::audit('auth.confirm', $how, $request->ip());
        return Response::redirect($this->back());
    }

    private function back(): string
    {
        $back = (string) Session::get('_confirm_back', '/');
        Session::forget('_confirm_back');
        return str_starts_with($back, '/') && !str_starts_with($back, '//') && !str_starts_with($back, '/confirm') ? $back : '/';
    }
}
