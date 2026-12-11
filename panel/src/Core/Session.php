<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class Session
{
    public static function start(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        session_name('mh_session');
        // Without cookies (the update's health check renders a page from the CLI) PHP 8.5 warns on these.
        if (ini_get('session.use_cookies')) {
            session_set_cookie_params([
                'lifetime' => 0,
                'path' => '/',
                'secure' => (bool) Config::get('app.secure_cookies', true),
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        }
        ini_set('session.use_strict_mode', '1');
        ini_set('session.gc_maxlifetime', (string) Config::get('app.session_lifetime', 7200));
        session_start();

        // Idle timeout.
        $now = time();
        $last = $_SESSION['_last_seen'] ?? $now;
        if ($now - $last > (int) Config::get('app.session_lifetime', 7200)) {
            $_SESSION = [];
            session_regenerate_id(true);
        }
        $_SESSION['_last_seen'] = $now;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        return $_SESSION[$key] ?? $default;
    }

    public static function put(string $key, mixed $value): void
    {
        $_SESSION[$key] = $value;
    }

    public static function forget(string $key): void
    {
        unset($_SESSION[$key]);
    }

    public static function regenerate(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }

    public static function destroy(): void
    {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
    }

    /** Flash a message for the next request. */
    public static function flash(string $type, string $message): void
    {
        $_SESSION['_flash'][] = ['type' => $type, 'message' => $message];
    }

    /** @return list<array{type: string, message: string}> */
    public static function pullFlash(): array
    {
        $flash = $_SESSION['_flash'] ?? [];
        unset($_SESSION['_flash']);
        return $flash;
    }

    /** @param array<string, mixed> $input @param array<string, string> $errors */
    public static function flashInput(array $input, array $errors): void
    {
        unset($input['_csrf'], $input['password'], $input['password_confirmation']);
        $_SESSION['_old'] = $input;
        $_SESSION['_errors'] = $errors;
    }

    /** @return array{0: array<string, mixed>, 1: array<string, string>} */
    public static function pullInput(): array
    {
        $old = $_SESSION['_old'] ?? [];
        $errors = $_SESSION['_errors'] ?? [];
        unset($_SESSION['_old'], $_SESSION['_errors']);
        return [$old, $errors];
    }
}
