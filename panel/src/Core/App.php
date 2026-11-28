<?php
declare(strict_types=1);

namespace ManageHost\Core;

use ManageHost\Controllers;

final class App
{
    public static function routes(): Router
    {
        $r = new Router();
        $guest = ['auth' => false];
        $admin = ['admin' => true];

        $r->get('/login', [Controllers\AuthController::class, 'showLogin'], $guest);
        $r->post('/login', [Controllers\AuthController::class, 'login'], $guest);
        $r->get('/login/2fa', [Controllers\AuthController::class, 'showTwoFactor'], ['auth' => false]);
        $r->post('/login/2fa', [Controllers\AuthController::class, 'verifyTwoFactor'], ['auth' => false]);
        $r->post('/logout', [Controllers\AuthController::class, 'logout']);

        $r->get('/', [Controllers\DashboardController::class, 'index']);

        $r->get('/sites', [Controllers\SiteController::class, 'index']);
        $r->get('/sites/new', [Controllers\SiteController::class, 'create']);
        $r->post('/sites', [Controllers\SiteController::class, 'store']);
        $r->get('/sites/{id}', [Controllers\SiteController::class, 'show']);
        $r->post('/sites/{id}/php', [Controllers\SiteController::class, 'php']);
        $r->post('/sites/{id}/action', [Controllers\SiteController::class, 'action']);
        $r->post('/sites/{id}/delete', [Controllers\SiteController::class, 'destroy']);

        $r->get('/databases', [Controllers\DatabaseController::class, 'index']);
        $r->post('/databases', [Controllers\DatabaseController::class, 'store']);
        $r->post('/databases/{id}/password', [Controllers\DatabaseController::class, 'password']);
        $r->post('/databases/{id}/delete', [Controllers\DatabaseController::class, 'destroy']);

        $r->get('/dns', [Controllers\DnsController::class, 'index']);
        $r->get('/dns/{id}', [Controllers\DnsController::class, 'show']);
        $r->post('/dns/{id}/records', [Controllers\DnsController::class, 'store']);
        $r->post('/dns/{id}/records/{record}/proxy', [Controllers\DnsController::class, 'toggleProxy']);
        $r->post('/dns/{id}/records/{record}/delete', [Controllers\DnsController::class, 'destroy']);
        $r->post('/dns/{id}/refresh', [Controllers\DnsController::class, 'refresh']);
        $r->post('/dns/{id}/purge', [Controllers\DnsController::class, 'purge']);

        $r->get('/jobs', [Controllers\JobController::class, 'index']);
        $r->get('/jobs/{id}', [Controllers\JobController::class, 'show']);
        $r->get('/jobs/{id}/status', [Controllers\JobController::class, 'status']);

        $r->get('/account', [Controllers\AccountController::class, 'show']);
        $r->post('/account/password', [Controllers\AccountController::class, 'password']);
        $r->post('/account/2fa/enable', [Controllers\AccountController::class, 'enableTwoFactor']);
        $r->post('/account/2fa/disable', [Controllers\AccountController::class, 'disableTwoFactor']);

        $r->get('/users', [Controllers\UserController::class, 'index'], $admin);
        $r->post('/users', [Controllers\UserController::class, 'store'], $admin);
        $r->get('/users/{id}', [Controllers\UserController::class, 'edit'], $admin);
        $r->post('/users/{id}', [Controllers\UserController::class, 'update'], $admin);

        $r->get('/settings', [Controllers\SettingsController::class, 'show'], $admin);
        $r->post('/settings/verify', [Controllers\SettingsController::class, 'verify'], $admin);
        $r->get('/audit', [Controllers\SettingsController::class, 'audit'], $admin);

        return $r;
    }

    public static function handle(Request $request): Response
    {
        try {
            [$handler, $opts] = self::routes()->match($request);
            Session::start();

            if ($request->method === 'POST') {
                Csrf::verify($request);
            }
            if (($opts['auth'] ?? true) && !Auth::check()) {
                return $request->wantsJson() ? Response::json(['error' => 'unauthenticated'], 401) : Response::redirect('/login');
            }
            if (($opts['admin'] ?? false) && !Auth::isAdmin()) {
                throw new HttpException(403);
            }

            [$class, $method] = $handler;
            $response = (new $class())->{$method}($request);
            return $response instanceof Response ? $response : Response::html((string) $response);
        } catch (ValidationException $e) {
            Session::flashInput($request->post, $e->errors);
            return Response::redirect(self::back($request));
        } catch (HttpException $e) {
            return self::error($e->status, $e->getMessage(), $request);
        } catch (\Throwable $e) {
            error_log('[managehost] ' . $e::class . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
            $message = Config::get('app.debug', false) ? $e->getMessage() : 'An unexpected error occurred. It has been logged.';
            return self::error(500, $message, $request);
        }
    }

    public static function back(Request $request): string
    {
        $referer = (string) ($request->server['HTTP_REFERER'] ?? '');
        $path = parse_url($referer, PHP_URL_PATH);
        $host = parse_url($referer, PHP_URL_HOST);
        $port = parse_url($referer, PHP_URL_PORT);
        $origin = $host === null ? null : $host . ($port ? ":{$port}" : '');
        // Only redirect back within the panel.
        if (is_string($path) && str_starts_with($path, '/') && !str_starts_with($path, '//') && ($origin === null || $origin === ($request->server['HTTP_HOST'] ?? ''))) {
            return $path;
        }
        return '/';
    }

    private static function error(int $status, string $message, Request $request): Response
    {
        if ($request->wantsJson()) {
            return Response::json(['error' => $message], $status);
        }
        $layout = Auth::check() ? 'layouts/app' : 'layouts/guest';
        return Response::html(View::render('error', ['status' => $status, 'message' => $message, 'title' => "Error {$status}"], $layout), $status);
    }

    public static function sendSecurityHeaders(): void
    {
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: same-origin');
        header('X-Frame-Options: DENY');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        header('Cache-Control: no-store');
    }
}
