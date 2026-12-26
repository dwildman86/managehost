<?php
declare(strict_types=1);

namespace ManageHost\Cloud;

use ManageHost\Core\Config;

/**
 * Minimal client for the Katapult (Krystal Cloud) Core API v1: just what the
 * platform needs to create and remove its own pool servers.
 *
 * API token scopes: virtual_machines (includes power actions), virtual_machine_packages:read,
 * disk_templates:read, tasks:read, trash_objects:purge (only with
 * katapult.purge_trash), file_storage_volumes (only with
 * katapult.file_storage_volume), security_groups (only with
 * katapult.security_groups) and address_lists (only with
 * katapult.address_lists) and dns (only for zones whose DNS Katapult
 * answers, docs/DNS-KATAPULT.md). Restrict the token to the control server's
 * IP address.
 */
final class KatapultClient
{
    /** @var callable|null fn(string $method, string $url, array $headers, ?string $body): array{int, string} */
    private $transport;

    public function __construct(
        private readonly string $apiToken,
        private readonly string $baseUrl = 'https://api.katapult.io/core/v1',
        ?callable $transport = null,
    ) {
        $this->transport = $transport;
    }

    public static function fromConfig(?callable $transport = null): self
    {
        $token = (string) Config::get('katapult.api_token', '');
        if ($token === '') {
            throw new KatapultException('Katapult is not configured: set katapult.api_token in /etc/managehost/secrets.php');
        }
        return new self($token, rtrim((string) Config::get('katapult.api_url', 'https://api.katapult.io/core/v1'), '/'), $transport);
    }

    /** @return list<array<string, mixed>> */
    public function packages(string $organization): array
    {
        return $this->paged('/virtual_machine_packages', ['organization[sub_domain]' => $organization], 'virtual_machine_packages');
    }

    /** @return list<array<string, mixed>> */
    public function diskTemplates(string $organization): array
    {
        return $this->paged("/organizations/_/disk_templates", ['organization[sub_domain]' => $organization, 'include_universal' => 'true'], 'disk_templates');
    }

    /**
     * Build a virtual machine in the background.
     * @param array<string, mixed> $spec data_center, package, disk_template, hostname, cloud_init, annotations
     * @return array<string, mixed> {task, virtual_machine_build: {id, state}, hostname}
     */
    public function build(string $organization, array $spec): array
    {
        return $this->request('POST', '/organizations/_/virtual_machines/build', null, ['organization' => ['sub_domain' => $organization]] + $spec);
    }

    /** @return array<string, mixed> {id, state, virtual_machine: {id, ...}|null} */
    public function vmBuild(string $buildId): array
    {
        return (array) ($this->request('GET', '/virtual_machines/builds/_', ['virtual_machine_build[id]' => $buildId])['virtual_machine_build'] ?? []);
    }

    /** @return array<string, mixed> */
    public function vm(string $vmId): array
    {
        return (array) ($this->request('GET', '/virtual_machines/_', ['virtual_machine[id]' => $vmId])['virtual_machine'] ?? []);
    }

    /** Move the VM to Katapult's trash. @return ?string the trash object id */
    public function deleteVm(string $vmId): ?string
    {
        $res = $this->request('DELETE', '/virtual_machines/_', null, ['virtual_machine' => ['id' => $vmId]]);
        return isset($res['trash_object']['id']) ? (string) $res['trash_object']['id'] : null;
    }

    /** Graceful shutdown (ACPI): the OS stops its services cleanly. */
    public function shutdownVm(string $vmId): void
    {
        $this->request('POST', '/virtual_machines/_/shutdown', null, ['virtual_machine' => ['id' => $vmId]]);
    }

    /** Hard stop (power off), when a shutdown doesn't finish. */
    public function stopVm(string $vmId): void
    {
        $this->request('POST', '/virtual_machines/_/stop', null, ['virtual_machine' => ['id' => $vmId]]);
    }

    public function startVm(string $vmId): void
    {
        $this->request('POST', '/virtual_machines/_/start', null, ['virtual_machine' => ['id' => $vmId]]);
    }

    public function purgeTrash(string $trashId): void
    {
        $this->request('DELETE', '/trash_objects/_', null, ['trash_object' => ['id' => $trashId]]);
    }

    /** @return array<string, mixed> */
    public function fileStorageVolume(string $id): array
    {
        return (array) ($this->request('GET', '/file_storage_volumes/_', ['file_storage_volume[id]' => $id])['file_storage_volume'] ?? []);
    }

    /** @param list<string> $associations */
    public function setFileStorageAssociations(string $id, string $name, array $associations): void
    {
        $this->request('PATCH', '/file_storage_volumes/_', null, [
            'file_storage_volume' => ['id' => $id],
            'properties' => ['name' => $name, 'associations' => array_values(array_unique($associations))],
        ]);
    }

    /** @return array<string, mixed> {id, name, allow_all_inbound, allow_all_outbound, associations} */
    public function securityGroup(string $id): array
    {
        return (array) ($this->request('GET', '/security_groups/_', ['security_group[id]' => $id])['security_group'] ?? []);
    }

    /**
     * Replace the list of VMs (or VM groups or tags) a security group applies
     * to. Send the whole list: read it first and add or remove one entry.
     * @param list<string> $associations
     */
    public function setSecurityGroupAssociations(string $id, array $associations): void
    {
        $this->request('PATCH', '/security_groups/_', null, [
            'security_group' => ['id' => $id],
            'properties' => ['associations' => array_values(array_unique($associations))],
        ]);
    }

    /** @return list<array<string, mixed>> {id, address, name} */
    public function addressListEntries(string $listId): array
    {
        return $this->paged('/address_lists/_/entries', ['address_list[id]' => $listId], 'address_list_entries');
    }

    /** @return array<string, mixed> {id, address, name} */
    public function addAddressListEntry(string $listId, string $address, string $name): array
    {
        return (array) ($this->request('POST', '/address_lists/_/entries', null, [
            'address_list' => ['id' => $listId],
            'properties' => ['address' => $address, 'name' => $name],
        ])['address_list_entry'] ?? []);
    }

    public function deleteAddressListEntry(string $entryId): void
    {
        $this->request('DELETE', '/address_list_entries/_', null, ['address_list_entry' => ['id' => $entryId]]);
    }

    // ---------------------------------------------------------------- DNS

    /** The organisation's DNS zone by name, or null. @return array<string, mixed>|null */
    public function dnsZone(string $name): ?array
    {
        try {
            return (array) $this->request('GET', '/dns_zones/_', ['dns_zone[name]' => $name])['dns_zone'];
        } catch (KatapultException $e) {
            if ($e->status === 404) {
                return null;
            }
            throw $e;
        }
    }

    /** @return array<string, mixed> */
    public function createDnsZone(string $organization, string $name, int $defaultTtl): array
    {
        return (array) $this->request('POST', '/organizations/_/dns_zones', null, [
            'organization' => ['sub_domain' => $organization],
            'properties' => ['name' => $name, 'default_ttl' => $defaultTtl],
        ])['dns_zone'];
    }

    /** Ask Katapult to check the zone's nameservers (or root TXT record). @return array<string, mixed> */
    public function verifyDnsZone(string $name): array
    {
        return (array) $this->request('POST', '/dns_zones/_/verify', null, ['dns_zone' => ['name' => $name]])['dns_zone'];
    }

    public function deleteDnsZone(string $name): void
    {
        $this->request('DELETE', '/dns_zones/_', null, ['dns_zone' => ['name' => $name]]);
    }

    /** The nameservers zones at Katapult are served from. @return list<string> */
    public function dnsNameservers(string $organization): array
    {
        return array_values(array_map(static fn ($n) => strtolower(rtrim((string) $n, '.')), (array) ($this->request('GET', '/organizations/_/dns_zones/nameservers', ['organization[sub_domain]' => $organization])['nameservers'] ?? [])));
    }

    /**
     * The nameservers Katapult gave this domain. Katapult can give each zone its own set, so
     * they are read from the zone (its details, then its apex NS records); the organisation's
     * list is only a last resort.
     * @param array<string, mixed>|null $details the zone as Katapult returned it, if at hand
     * @return list<string>
     */
    public function zoneNameservers(string $organization, string $zone, ?array $details = null): array
    {
        $norm = static fn (array $l): array => array_values(array_unique(array_filter(array_map(static fn ($n) => strtolower(rtrim(trim((string) (is_array($n) ? ($n['name'] ?? $n['hostname'] ?? '') : $n)), '.')), $l))));
        $details ??= $this->dnsZone($zone) ?? [];
        foreach (['nameservers', 'name_servers', 'assigned_nameservers'] as $k) {
            if (is_array($details[$k] ?? null) && ($ns = $norm($details[$k])) !== []) {
                return $ns;
            }
        }
        $zone = strtolower(rtrim($zone, '.'));
        $apex = [];
        foreach ($this->dnsRecords($zone) as $r) {
            $name = strtolower(rtrim((string) ($r['full_name'] ?? $r['name'] ?? ''), '.'));
            if (strtoupper((string) ($r['type'] ?? '')) === 'NS' && in_array($name, ['', '@', $zone], true)) {
                $a = (array) ($r['content_attributes']['NS'] ?? $r['content_attributes'] ?? []);
                $apex[] = (string) ($a['hostname'] ?? $r['content'] ?? '');
            }
        }
        if (($ns = $norm($apex)) !== []) {
            sort($ns);
            return $ns;
        }
        return $norm($this->dnsNameservers($organization));
    }

    /** @return list<array<string, mixed>> */
    public function dnsRecords(string $zone): array
    {
        return array_values(array_map(static fn ($r) => (array) $r, (array) ($this->request('GET', '/dns_zones/_/records', ['dns_zone[name]' => $zone])['dns_records'] ?? [])));
    }

    /** @param array<string, mixed> $properties @return array<string, mixed> */
    public function createDnsRecord(string $zone, array $properties): array
    {
        return (array) $this->request('POST', '/dns_zones/_/records', null, ['dns_zone' => ['name' => $zone], 'properties' => $properties])['dns_record'];
    }

    /** @param array<string, mixed> $properties @return array<string, mixed> */
    public function updateDnsRecord(string $id, array $properties): array
    {
        return (array) $this->request('PATCH', '/dns_records/_', null, ['dns_record' => ['id' => $id], 'properties' => $properties])['dns_record'];
    }

    public function deleteDnsRecord(string $id): void
    {
        try {
            $this->request('DELETE', '/dns_records/_', null, ['dns_record' => ['id' => $id]]);
        } catch (KatapultException $e) {
            if ($e->status !== 404) {
                throw $e;
            }
        }
    }

    /**
     * @param array<string, string> $query
     * @return list<array<string, mixed>>
     */
    private function paged(string $path, array $query, string $key): array
    {
        $out = [];
        for ($page = 1; $page <= 20; $page++) {
            $res = $this->request('GET', $path, $query + ['page' => (string) $page, 'per_page' => '100']);
            foreach ((array) ($res[$key] ?? []) as $item) {
                $out[] = (array) $item;
            }
            $total = $res['pagination']['total_pages'] ?? null;
            if ($total === null || $page >= (int) $total) {
                break;
            }
        }
        return $out;
    }

    /**
     * Documented paths name the object in a placeholder segment ("_" here);
     * the object itself goes in the query or body as `{type}[id]`.
     * @param array<string, string>|null $query
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $query = null, ?array $body = null): array
    {
        $url = $this->baseUrl . $path . ($query ? '?' . http_build_query($query) : '');
        $headers = ['Authorization: Bearer ' . $this->apiToken, 'Accept: application/json', 'Content-Type: application/json', 'User-Agent: ManageHost'];
        $json = $body !== null ? json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) : null;
        [$status, $raw] = $this->transport !== null ? ($this->transport)($method, $url, $headers, $json) : $this->curl($method, $url, $headers, $json);
        $data = json_decode($raw, true);
        if ($status < 200 || $status >= 300) {
            $err = is_array($data) ? (array) ($data['error'] ?? $data) : [];
            $code = (string) ($err['code'] ?? '');
            $detail = isset($err['detail']['errors']) ? ' (' . implode('; ', array_map('strval', (array) $err['detail']['errors'])) . ')' : '';
            throw new KatapultException('Katapult ' . $method . ' ' . $path . ': ' . ($err['description'] ?? "HTTP {$status}") . ($code !== '' ? " [{$code}]" : '') . $detail, $status, $code);
        }
        return is_array($data) ? $data : [];
    }

    /** @param list<string> $headers @return array{int, string} */
    private function curl(string $method, string $url, array $headers, ?string $body): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 10,
        ] + ($body !== null ? [CURLOPT_POSTFIELDS => $body] : []));
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new KatapultException("Katapult {$method} {$url}: {$err}");
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return [$status, (string) $raw];
    }
}
