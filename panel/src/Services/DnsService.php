<?php
declare(strict_types=1);

namespace ManageHost\Services;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\ValidationException;
use ManageHost\Core\Validator;
use ManageHost\Dns\DnsProvider;

/**
 * DNS management runs directly from the panel (no root needed): it only
 * talks to the DNS provider's API (Cloudflare or Katapult). Ownership
 * checks happen in the controller.
 */
final class DnsService
{
    public const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS'];
    public const PROXIABLE = ['A', 'AAAA', 'CNAME'];

    public function __construct(private readonly ?Client $cf = null)
    {
    }

    /** @return list<array<string, mixed>> */
    public function records(DnsProvider $dns): array
    {
        $records = $dns->list();
        if ($dns->provider() !== 'cloudflare') {
            // Only Cloudflare's DNS can proxy.
            $records = array_map(static fn ($r) => ['proxiable' => false] + $r, $records);
        }
        usort($records, static fn ($a, $b) => [$a['type'], $a['name']] <=> [$b['type'], $b['name']]);
        return $records;
    }

    /**
     * Validate form input and build a Cloudflare record payload.
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function buildRecord(string $zoneName, array $input): array
    {
        $errors = [];
        $type = strtoupper((string) ($input['type'] ?? ''));
        if (!in_array($type, self::TYPES, true)) {
            $errors['type'] = 'Choose a record type.';
        }
        $name = Validator::recordName((string) ($input['name'] ?? ''), $zoneName);
        if ($name === null) {
            $errors['name'] = 'Enter a valid name, such as "@", "www" or "mail".';
        }
        $content = trim((string) ($input['content'] ?? ''));
        $ttl = (int) ($input['ttl'] ?? 1);
        if ($ttl !== 1 && ($ttl < 60 || $ttl > 86400)) {
            $errors['ttl'] = 'TTL must be Auto or between 60 and 86400 seconds.';
        }
        $proxied = in_array($type, self::PROXIABLE, true) && !empty($input['proxied']);

        $record = ['type' => $type, 'name' => (string) $name, 'ttl' => $ttl];

        switch ($type) {
            case 'A':
                Validator::ipv4($content) || $errors['content'] = 'Enter an IPv4 address.';
                break;
            case 'AAAA':
                Validator::ipv6($content) || $errors['content'] = 'Enter an IPv6 address.';
                break;
            case 'CNAME':
            case 'NS':
                Validator::domain($content) !== null || $errors['content'] = 'Enter a hostname.';
                $content = (string) Validator::domain($content);
                break;
            case 'MX':
                Validator::domain($content) !== null || $errors['content'] = 'Enter the mail server hostname.';
                $content = (string) Validator::domain($content);
                $priority = (int) ($input['priority'] ?? 10);
                ($priority >= 0 && $priority <= 65535) || $errors['priority'] = 'Priority must be 0–65535.';
                $record['priority'] = $priority;
                break;
            case 'TXT':
                ($content !== '' && strlen($content) <= 4096) || $errors['content'] = 'TXT content must be 1–4096 characters.';
                break;
            case 'SRV':
                // Accept "priority weight port target" in the content field.
                if (!preg_match('/^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)$/', $content, $m) || Validator::domain($m[4]) === null) {
                    $errors['content'] = 'Enter SRV data as "priority weight port target".';
                } else {
                    $record['data'] = ['priority' => (int) $m[1], 'weight' => (int) $m[2], 'port' => (int) $m[3], 'target' => $m[4]];
                }
                break;
            case 'CAA':
                if (!preg_match('/^(\d+)\s+(issue|issuewild|iodef)\s+"?([^"]+)"?$/', $content, $m)) {
                    $errors['content'] = 'Enter CAA data as: 0 issue "letsencrypt.org".';
                } else {
                    $record['data'] = ['flags' => (int) $m[1], 'tag' => $m[2], 'value' => $m[3]];
                }
                break;
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        if (!isset($record['data'])) {
            $record['content'] = $content;
        }
        if (in_array($type, self::PROXIABLE, true)) {
            $record['proxied'] = $proxied;
        }
        $comment = trim((string) ($input['comment'] ?? ''));
        if ($comment !== '') {
            $record['comment'] = mb_substr($comment, 0, 100);
        }
        return $record;
    }

    /** @param array<string, mixed> $record */
    public function create(DnsProvider $dns, array $record): void
    {
        $dns->create($record);
    }

    public function delete(DnsProvider $dns, string $recordId): void
    {
        $dns->delete($recordId);
    }

    /** @param array<string, mixed> $record */
    public function update(DnsProvider $dns, string $recordId, array $record): void
    {
        $dns->update($recordId, $record);
    }
}
