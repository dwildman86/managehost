<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\WebAuthn;
use ManageHost\Core\WebAuthnException;

/**
 * Passkeys: registration (Account page), passwordless sign-in, and use as the
 * second factor after a password. Challenges live in the session, expire after
 * five minutes and are single-use.
 */
final class PasskeyController extends Controller
{
    private const CHALLENGE_TTL = 300;
    public const MAX_PER_USER = 10;

    // ------------------------------------------------------------ registration

    public function registerOptions(Request $request): Response
    {
        $user = $this->user();
        $handle = (string) $this->db()->scalar('SELECT webauthn_handle FROM users WHERE id = ?', [$user['id']]);
        if ($handle === '') {
            $handle = WebAuthn::b64u(random_bytes(32)); // opaque, never the email or numeric ID
            $this->db()->update('users', ['webauthn_handle' => $handle], 'id = ?', [$user['id']]);
        }
        $existing = array_column($this->db()->all('SELECT credential_id FROM passkeys WHERE user_id = ?', [$user['id']]), 'credential_id');
        if (count($existing) >= self::MAX_PER_USER) {
            return Response::json(['error' => 'You already have ' . self::MAX_PER_USER . ' passkeys. Remove one first.'], 422);
        }
        $challenge = WebAuthn::challenge();
        Session::put('_wa_register', ['challenge' => $challenge, 'at' => time()]);
        $options = WebAuthn::fromConfig()->creationOptions($challenge, WebAuthn::unb64u($handle), $user['email'], $user['name'], $existing);
        return Response::json($options);
    }

    public function register(Request $request): Response
    {
        $user = $this->user();
        $challenge = $this->takeChallenge('_wa_register');
        $payload = $this->json($request);
        try {
            $cred = WebAuthn::fromConfig()->verifyRegistration((array) ($payload['credential'] ?? []), $challenge);
        } catch (WebAuthnException $e) {
            return Response::json(['error' => $e->getMessage()], 422);
        }
        $hash = hash('sha256', $cred['credential_id']);
        if ($this->db()->scalar('SELECT 1 FROM passkeys WHERE credential_hash = ?', [$hash])) {
            return Response::json(['error' => 'This passkey is already registered.'], 422);
        }
        $name = trim((string) ($payload['name'] ?? '')) ?: 'Passkey';
        $this->db()->insert('passkeys', [
            'user_id' => $user['id'],
            'name' => mb_substr($name, 0, 100),
            'credential_id' => $cred['credential_id'],
            'credential_hash' => $hash,
            'public_key' => $cred['public_key'],
            'algorithm' => $cred['algorithm'],
            'sign_count' => $cred['sign_count'],
            'backup_eligible' => $cred['backup_eligible'] ? 1 : 0,
            'aaguid' => $cred['aaguid'],
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        Auth::forget();
        Auth::audit('account.passkey_added', $name);
        \ManageHost\Security\AccountNotices::tell((int) $user['id'], 'passkey', 'A passkey was added to your account', "A passkey named “{$name}” was added. It can now be used to sign in.");
        Session::flash('success', "Passkey “{$name}” added. You can now sign in with it.");
        return Response::json(['ok' => true, 'redirect' => '/account?passkey=added#passkeys']);
    }

    public function delete(Request $request): Response
    {
        $user = $this->user();
        $passkey = $this->db()->first('SELECT * FROM passkeys WHERE id = ? AND user_id = ?', [(int) $request->param('id'), $user['id']]) ?? throw new HttpException(404);
        $remaining = (int) $user['passkey_count'] - 1;
        if (Auth::requires2fa($user) && $remaining === 0 && !$user['has_totp']) {
            return $this->redirect('/account#security', 'This is your only second factor and two-factor authentication is required for your account. Add another passkey or an authenticator app first.', 'error');
        }
        $this->db()->query('DELETE FROM passkeys WHERE id = ?', [$passkey['id']]);
        Auth::endOtherSessions((int) $user['id']);
        Auth::audit('account.passkey_removed', $passkey['name']);
        \ManageHost\Security\AccountNotices::tell((int) $user['id'], 'passkey', 'A passkey was removed from your account', "The passkey named “{$passkey['name']}” was removed, and other sessions were signed out.");
        if ($user['role'] === 'admin' && $remaining === 0 && !$user['has_totp']) {
            \ManageHost\Security\AccountWatch::event(\ManageHost\Security\AccountWatch::KIND_ACCOUNT, 'critical', "Administrator {$user['email']} removed their last second factor", 'Their account now signs in with a password alone.', 'admin-2fa-off:' . $user['id'] . ':' . time());
        }
        return $this->redirect('/account#security', "Passkey “{$passkey['name']}” removed.");
    }

    // ------------------------------------------------------------ sign-in

    /** Discoverable (passwordless) options, or — after a password — this user's passkeys. */
    public function loginOptions(Request $request): Response
    {
        $allow = [];
        $pendingUser = $this->pendingUserId();
        if ($pendingUser !== null) {
            $allow = array_column($this->db()->all('SELECT credential_id FROM passkeys WHERE user_id = ?', [$pendingUser]), 'credential_id');
        }
        $challenge = WebAuthn::challenge();
        Session::put('_wa_login', ['challenge' => $challenge, 'at' => time()]);
        return Response::json(WebAuthn::fromConfig()->requestOptions($challenge, $allow));
    }

    public function login(Request $request): Response
    {
        $ip = $request->ip();
        if (Auth::tooManyAttempts('passkey', $ip)) {
            return Response::json(['error' => 'Too many attempts. Please wait and try again.'], 429);
        }
        $challenge = $this->takeChallenge('_wa_login');
        $credential = (array) ($this->json($request)['credential'] ?? []);
        $credentialId = (string) ($credential['id'] ?? '');
        $passkey = $credentialId !== '' ? $this->db()->first('SELECT * FROM passkeys WHERE credential_hash = ?', [hash('sha256', $credentialId)]) : null;

        try {
            if ($passkey === null) {
                throw new WebAuthnException('This passkey is not registered with this panel.');
            }
            $result = WebAuthn::fromConfig()->verifyAssertion($credential, $challenge, $passkey['public_key'], (int) $passkey['algorithm'], (int) $passkey['sign_count']);
            $user = $this->db()->first("SELECT * FROM users WHERE id = ? AND is_active = 1 AND (role = 'admin' OR portal_access = 1) AND (account_id IS NULL OR EXISTS (SELECT 1 FROM users a WHERE a.id = users.account_id AND a.is_active = 1))", [$passkey['user_id']]);
            if ($user === null || !\ManageHost\Security\PanelGate::staffMaySignIn($user, $ip, $request->server)) {
                throw new WebAuthnException('This account cannot sign in.');
            }
            if ($result['user_handle'] !== null && WebAuthn::b64u($result['user_handle']) !== (string) $user['webauthn_handle']) {
                throw new WebAuthnException('Passkey does not belong to this account.');
            }
            $pending = $this->pendingUserId();
            if ($pending !== null && $pending !== (int) $user['id']) {
                throw new WebAuthnException('Use a passkey for the account you signed in with.');
            }
        } catch (WebAuthnException $e) {
            $this->db()->insert('login_attempts', ['email' => 'passkey', 'ip' => $ip, 'attempted_at' => gmdate('Y-m-d H:i:s')]);
            Auth::logFailure($ip, 'passkey', 'user' . ($passkey['user_id'] ?? '?'));
            return Response::json(['error' => $e->getMessage()], 422);
        }

        $this->db()->update('passkeys', ['sign_count' => $result['sign_count'], 'last_used_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$passkey['id']]);
        // A passkey with user verification is itself two factors (device + biometric/PIN).
        if ($pending !== null) {
            Auth::complete2fa();
            Auth::audit('auth.login', "password + passkey ({$passkey['name']})", $ip);
            \ManageHost\Security\SignIns::signedIn($user, "password and passkey ({$passkey['name']})", $ip);
        } else {
            Auth::login($user, false);
            Auth::audit('auth.login', "passkey ({$passkey['name']})", $ip);
            \ManageHost\Security\SignIns::signedIn($user, "passkey ({$passkey['name']})", $ip);
        }
        return Response::json(['ok' => true, 'redirect' => '/']);
    }

    // ------------------------------------------------------------ helpers

    private function pendingUserId(): ?int
    {
        $id = Session::get('user_id');
        return Session::get('2fa_pending') && is_int($id) ? $id : null;
    }

    private function takeChallenge(string $key): string
    {
        $state = Session::get($key);
        Session::forget($key);
        if (!is_array($state) || time() - (int) $state['at'] > self::CHALLENGE_TTL) {
            throw new HttpException(419, 'The passkey request expired. Please try again.');
        }
        return (string) $state['challenge'];
    }

    /** @return array<string, mixed> */
    private function json(Request $request): array
    {
        $data = json_decode((string) ($request->server['MH_RAW_BODY'] ?? file_get_contents('php://input')), true);
        return is_array($data) ? $data : [];
    }
}
