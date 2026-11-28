<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class Csrf
{
    public static function token(): string
    {
        $token = Session::get('_csrf');
        if (!is_string($token)) {
            $token = bin2hex(random_bytes(32));
            Session::put('_csrf', $token);
        }
        return $token;
    }

    public static function verify(Request $request): void
    {
        $sent = $request->post['_csrf'] ?? ($request->server['HTTP_X_CSRF_TOKEN'] ?? '');
        $expected = Session::get('_csrf');
        if (!is_string($sent) || !is_string($expected) || !hash_equals($expected, $sent)) {
            throw new HttpException(419);
        }
    }
}
