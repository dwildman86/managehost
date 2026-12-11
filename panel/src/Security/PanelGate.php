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
