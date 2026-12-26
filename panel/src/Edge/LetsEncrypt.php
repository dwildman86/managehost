<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Provisioning\System;

/**
 * Let's Encrypt certificates for sites' servers (sites on the WILDYE firewall
 * or direct, which browsers or the edge reach without Cloudflare's Origin CA).
 * The control server proves the names through the zone's DNS, at Cloudflare
 * or Katapult (DNS-01), then sends the certificate to each server like an Origin CA one.
 */
final class LetsEncrypt
{
    /** Renew this long before expiry (Let's Encrypt certificates last 90 days or less). */
    public const RENEW_DAYS = 30;

    public function __construct(private readonly Client $cf, private readonly System $system, private ?Acme $acme = null)
    {
    }

    public static function accountKeyPath(): string
    {
        return (string) Config::get('paths.acme_key', '/etc/managehost/acme-account.key');
    }

    /**
     * @param list<string> $hostnames
     * @return array{id: string, expires_on: string, certificate: string, private_key: string}
     */
    public function issueMaterial(array $hostnames, \ManageHost\Dns\DnsProvider $dns): array
    {
        $hostnames = self::withoutCovered($hostnames);
        $this->system->log("requesting a Let's Encrypt certificate for " . implode(', ', $hostnames));
        $ids = [];
        $m = $this->acme()->issue(
            $hostnames,
            function (string $name, string $value) use ($dns, &$ids): void {
                $ids["{$name}\0{$value}"] = (string) $dns->create([
                    'type' => 'TXT', 'name' => $name, 'content' => $value, 'ttl' => 60, 'comment' => 'ManageHost certificate check (removed after)',
                ])['id'];
            },
            function (string $name, string $value) use ($dns, &$ids): void {
                if (isset($ids["{$name}\0{$value}"])) {
                    $dns->delete($ids["{$name}\0{$value}"]);
                }
            },
        );
        $this->system->log("Let's Encrypt certificate issued, valid until " . substr($m['expires_on'], 0, 10));
        return ['id' => '', 'expires_on' => $m['expires_on'], 'certificate' => $m['certificate'], 'private_key' => $m['private_key']];
    }

    /**
     * Names a wildcard in the same list already covers (www.example.com beside *.example.com) are left out:
     * Let's Encrypt refuses an order that has both.
     * @param list<string> $hostnames
     * @return list<string>
     */
    public static function withoutCovered(array $hostnames): array
    {
        $names = array_values(array_unique(array_map(static fn ($h) => strtolower(rtrim((string) $h, '.')), $hostnames)));
        return array_values(array_filter($names, static function (string $h) use ($names): bool {
            $dot = strpos($h, '.');
            return str_starts_with($h, '*.') || $dot === false || !in_array('*' . substr($h, $dot), $names, true);
        }));
    }

    private function acme(): Acme
    {
        if ($this->acme === null) {
            $c = EdgeNodes::config();
            $path = self::accountKeyPath();
            if (!is_file($path)) {
                if (!is_dir(dirname($path))) { // /etc/managehost: the panel's pool reads it, so never change it
                    $this->system->ensureDir(dirname($path), 0750, 'root', 'root');
                }
                $this->system->writeFile($path, Acme::newAccountKey(), 0600, 'root', 'root');
            }
            $this->acme = new Acme(
                (string) (($c['acme_directory'] ?? '') ?: Acme::LETS_ENCRYPT),
                (string) file_get_contents($path),
                (string) $c['acme_email'],
                ($c['acme_ca_file'] ?? '') !== '' ? (string) $c['acme_ca_file'] : null,
                null,
                fn (string $l) => $this->system->log($l),
                (int) ($c['acme_dns_wait'] ?? 10),
            );
        }
        return $this->acme;
    }
}
