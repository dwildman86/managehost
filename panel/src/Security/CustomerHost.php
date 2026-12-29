<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;
use ManageHost\Core\Validator;

/**
 * The customers' own address for the panel (panel.customer_host, e.g.
 * my.example.com). It's served by the same panel, outside Cloudflare Access
 * and the address allowlist, but answers only customer pages: admin pages,
 * admin accounts and the routes other systems call get a bare 404 there.
 * Admins keep the panel's own address behind the gate. Links in emails to
 * customers, and Stripe's return addresses, use it when it's set.
 */
final class CustomerHost
{
    public static function host(): string
    {
        $host = strtolower(trim((string) Config::get('panel.customer_host', '')));
        if ($host === '' || Validator::domain($host) === null || $host === strtolower((string) Config::get('app.panel_domain', ''))) {
            return '';
        }
        return $host;
    }

    /** @param array<string, mixed> $server */
    public static function is(array $server): bool
    {
        $host = self::host();
        if ($host === '') {
            return false;
        }
        $asked = strtolower((string) ($server['HTTP_HOST'] ?? $server['SERVER_NAME'] ?? ''));
        return preg_replace('/:\d+$/', '', $asked) === $host;
    }

    /** A link for customers: their own address when there is one, otherwise the panel's. */
    public static function url(string $path): string
    {
        $host = self::host() ?: (string) Config::get('app.panel_domain', 'localhost');
        return 'https://' . $host . $path;
    }
}
