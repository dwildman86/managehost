<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Config;

/**
 * Who may reach the panel at all (panel.allowed_ips). Anywhere else gets a
 * bare 404 for every page, sign-in included, so an attack agent finds
 * nothing to probe. The routes other systems call stay open: deploy and
 * Stripe webhooks (signed), new servers enrolling (single-use tokens), SQL
 * file downloads (token and address), and the decoy-credential addresses.
 * Empty (the default): open to everyone, and the security checkup says so.
 */
final class PanelGate
{
    /** @return list<string> */
    public static function allowed(): array
    {
        return array_values(array_filter(array_map(static fn ($v) => trim((string) $v), (array) Config::get('panel.allowed_ips', []))));
    }

    public static function enabled(): bool
    {
        return self::allowed() !== [];
    }

    /**
     * The whole gate: the address list, then Cloudflare Access when it's set
     * up (the server itself is let through for its own health checks).
     * @param array<string, mixed> $server
     */
    public static function admits(string $ip, array $server): bool
    {
        if (!self::allows($ip)) {
            return false;
        }
        if (!CloudflareAccess::enabled() || in_array($ip, ['127.0.0.1', '::1'], true)) {
            return true;
        }
        return CloudflareAccess::identity($server) !== null;
    }

    /**
     * Customers may sign up and sign in from anywhere (panel.customers_anywhere):
     * outside the gate the panel answers everything but admin pages and admin
     * accounts, which still get a bare 404.
     */
    public static function customersAnywhere(): bool
    {
        return (bool) Config::get('panel.customers_anywhere', false);
    }

    /**
     * May this account sign in from here? Customers always (they only got
     * this far if the gate let them); admins only from inside the gate.
     * @param array<string, mixed> $user
     * @param array<string, mixed> $server
     */
    public static function staffMaySignIn(array $user, string $ip, array $server): bool
    {
        if (($user['role'] ?? '') !== 'admin') {
            return true;
        }
        // Never on the customers' own address, whatever the gate says.
        return !CustomerHost::is($server) && self::admits($ip, $server);
    }

    public static function allows(string $ip): bool
    {
        $list = self::allowed();
        if ($list === []) {
            return true;
        }
        // The server itself (health checks after an update).
        $list = [...$list, '127.0.0.1', '::1', ...array_filter([Config::get('server.ipv4'), Config::get('server.ipv6')])];
        foreach ($list as $range) {
            if (Firewall::contains((string) $range, $ip)) {
                return true;
            }
        }
        return false;
    }
}
