<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;
use ManageHost\Provisioning\System;

/**
 * Certificates the edges serve for a site instead of getting their own: a wildcard (Desk cloud's
 * *.domain) can only come from a DNS check, which the panel does. Kept on the control server,
 * readable by the panel (it sends them in each edge's config, to edges that can load them).
 */
final class EdgeCerts
{
    /** The edge feature that says a build loads cert_pem/key_pem (older builds refuse unknown fields). */
    public const FEATURE = 'cert_pem';

    public static function dir(): string
    {
        return rtrim((string) Config::get('paths.edge_certs', '/var/lib/managehost/edge-certs'), '/');
    }

    public static function path(int $siteId): string
    {
        return self::dir() . "/site-{$siteId}.json";
    }

    /** The worker (root) keeps a site's certificate for the edges. @param array{certificate: string, private_key: string} $m */
    public static function save(System $system, int $siteId, array $m): void
    {
        if (!is_dir(self::dir())) {
            $system->ensureDir(self::dir(), 0750, 'root', 'managehost');
        }
        $system->writeFile(self::path($siteId), json_encode(['certificate' => $m['certificate'], 'private_key' => $m['private_key']], JSON_THROW_ON_ERROR), 0640, 'root', 'managehost');
    }

    public static function forget(int $siteId): void
    {
        @unlink(self::path($siteId));
    }

    /** @return array{certificate: string, private_key: string}|null */
    public static function load(int $siteId): ?array
    {
        $raw = @file_get_contents(self::path($siteId));
        $m = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($m) || !str_contains((string) ($m['certificate'] ?? ''), 'BEGIN CERTIFICATE') || (string) ($m['private_key'] ?? '') === '') {
            return null;
        }
        return ['certificate' => (string) $m['certificate'], 'private_key' => (string) $m['private_key']];
    }

    /** Whether an edge's last report says its build loads certificates sent in the config. @param array<string, mixed> $node */
    public static function supported(array $node): bool
    {
        $r = json_decode((string) ($node['report'] ?? ''), true);
        return is_array($r) && in_array(self::FEATURE, (array) ($r['features'] ?? []), true);
    }
}
