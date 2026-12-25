<?php
declare(strict_types=1);

namespace ManageHost\Dns;

use ManageHost\Cloudflare\Client;

final class CloudflareDns implements DnsProvider
{
    public function __construct(private readonly Client $cf, private readonly string $cfZoneId)
    {
    }

    public function provider(): string
    {
        return 'cloudflare';
    }

    public function list(array $filter = []): array
    {
        return $this->cf->listDnsRecords($this->cfZoneId, $filter);
    }

    public function create(array $record): array
    {
        return $this->cf->createDnsRecord($this->cfZoneId, self::data($record));
    }

    public function update(string $id, array $record): array
    {
        return $this->cf->updateDnsRecord($this->cfZoneId, $id, self::data($record));
    }

    public function delete(string $id): void
    {
        $this->cf->deleteDnsRecord($this->cfZoneId, $id);
    }

    public function upsert(array $record): string
    {
        return $this->cf->upsertDnsRecord($this->cfZoneId, self::data($record));
    }

    /**
     * Cloudflare takes SRV and CAA records as fields (data), not content.
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public static function data(array $record): array
    {
        $type = strtoupper((string) ($record['type'] ?? ''));
        if (isset($record['data']) || !isset($record['content']) || !in_array($type, ['SRV', 'CAA'], true)) {
            return $record;
        }
        $f = KatapultDns::content($type, (string) $record['content']);
        $record['data'] = $type === 'SRV'
            ? ['priority' => (int) ($record['priority'] ?? 0), 'weight' => $f['weight'], 'port' => $f['port'], 'target' => $f['target']]
            : ['flags' => $f['flag'], 'tag' => $f['tag'], 'value' => $f['value']];
        unset($record['content'], $record['priority']);
        return $record;
    }
}
