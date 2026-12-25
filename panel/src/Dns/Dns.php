<?php
declare(strict_types=1);

namespace ManageHost\Dns;

use ManageHost\Cloud\KatapultClient;
use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;

/** The provider to write a zone's records to. */
final class Dns
{
    private static ?KatapultClient $katapult = null;

    /** Tests: the Katapult client to use. */
    public static function useKatapult(?KatapultClient $client): void
    {
        self::$katapult = $client;
    }

    public static function katapult(): KatapultClient
    {
        return self::$katapult ?? KatapultClient::fromConfig();
    }

    public static function organization(): string
    {
        $org = (string) Config::get('katapult.organization', '');
        if ($org === '') {
            throw new \ManageHost\Cloud\KatapultException('Set katapult.organization (the organisation sub-domain) to use Katapult DNS');
        }
        return $org;
    }

    public static function defaultTtl(): int
    {
        return max(60, (int) Config::get('dns.katapult_default_ttl', 300));
    }

    /**
     * @param Client|\Closure(): Client $cf the client, or how to make it (only needed for Cloudflare)
     * @param array<string, mixed> $zone a zones row
     */
    public static function at(Client|\Closure $cf, array $zone, string $provider): DnsProvider
    {
        return $provider === 'katapult'
            ? new KatapultDns(self::katapult(), strtolower((string) $zone['name']), self::defaultTtl())
            : new CloudflareDns($cf instanceof Client ? $cf : $cf(), (string) $zone['cf_zone_id']);
    }

    /**
     * Where the zone's records are written: the provider answering it, and
     * during a move the new one as well.
     * @param Client|\Closure(): Client $cf
     * @param array<string, mixed> $zone
     */
    public static function forZone(Database $db, Client|\Closure $cf, array $zone): DnsProvider
    {
        $now = self::at($cf, $zone, (string) ($zone['dns_provider'] ?? 'cloudflare'));
        $target = $zone['dns_target'] ?? null;
        if ($target === null || $target === ($zone['dns_provider'] ?? 'cloudflare')) {
            return $now;
        }
        return new MirroredDns($now, self::at($cf, $zone, (string) $target), static function (string $error) use ($db, $zone): void {
            $db->update('zones', ['dns_message' => mb_substr("Not copied yet, retried shortly: {$error}", 0, 500)], 'id = ?', [$zone['id']]);
        });
    }
}
