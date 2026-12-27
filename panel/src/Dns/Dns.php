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

    /**
     * Katapult for DNS. katapult.dns_token (a token with only the dns scope) may sit in config.php, which the
     * panel's pages can read; the full token (katapult.api_token, in root-only secrets.php) is only for the worker.
     */
    public static function katapult(): KatapultClient
    {
        if (self::$katapult !== null) {
            return self::$katapult;
        }
        $token = (string) Config::get('katapult.dns_token', '');
        if ($token === '') {
            if ((string) Config::get('katapult.api_token', '') === '' && !Config::secretKnown('katapult.api_token')) {
                throw new \ManageHost\Cloud\KatapultException('The panel can\'t read Katapult DNS: its token is in secrets.php, which the panel\'s pages can\'t read. Make a Katapult API token with only the dns scope and set it as katapult.dns_token in /etc/managehost/config.php.');
            }
            return KatapultClient::fromConfig();
        }
        return new KatapultClient($token, rtrim((string) Config::get('katapult.api_url', 'https://api.katapult.io/core/v1'), '/'));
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
        if ($provider === 'external') {
            throw new \ManageHost\Provisioning\ProvisioningException("{$zone['name']}'s DNS is with the customer's own provider: the panel doesn't write records there.");
        }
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
