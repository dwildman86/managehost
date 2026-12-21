<?php
declare(strict_types=1);

namespace ManageHost\Cloudflare;

use ManageHost\Core\Config;

/**
 * Minimal Cloudflare API v4 client for the platform's own Cloudflare account.
 *
 * Required API token permissions (see docs/CLOUDFLARE.md):
 *   Account  · Account Settings : Read
 *   Zone     · Zone              : Edit   (create zones for new customer domains)
 *   Zone     · Zone Settings     : Edit   (SSL mode, Always Use HTTPS, TLS 1.2+)
 *   Zone     · DNS               : Edit
 *   Zone     · SSL and Certificates : Edit (Origin CA certificates, Authenticated Origin Pulls)
 *   Zone     · Zone WAF          : Edit   (custom security rules and rate limiting rules)
 *   Zone     · Bot Management    : Edit   (Bot Fight Mode; optional)
 *   Account  · Account Filter Lists : Edit (the platform-wide IP blocklist)
 *   Zone     · Analytics         : Read   (edge security events; optional)
 */
final class Client
{
    private const BASE = 'https://api.cloudflare.com/client/v4';

    /** @var callable|null fn(string $method, string $url, array $headers, ?string $body): array{int, string} */
    private $transport;

    public function __construct(
        private readonly string $apiToken,
        private readonly string $accountId,
        private readonly ?string $originCaKey = null,
        ?callable $transport = null,
    ) {
        $this->transport = $transport;
    }

    public static function fromConfig(): self
    {
        $token = (string) Config::get('cloudflare.api_token', '');
        $account = (string) Config::get('cloudflare.account_id', '');
        if ($token === '' || $account === '') {
            throw new CloudflareException('Cloudflare is not configured: set cloudflare.api_token and cloudflare.account_id in /etc/managehost/config.php');
        }
        $caKey = Config::get('cloudflare.origin_ca_key');
        return new self($token, $account, is_string($caKey) && $caKey !== '' ? $caKey : null);
    }

    public function accountId(): string
    {
        return $this->accountId;
    }

    // ---------------------------------------------------------------- token

    /** @return array<string, mixed> */
    public function verifyToken(): array
    {
        try {
            return $this->request('GET', "/accounts/{$this->accountId}/tokens/verify");
        } catch (CloudflareException) {
            // User-owned tokens verify on a different endpoint.
            return $this->request('GET', '/user/tokens/verify');
        }
    }

    // ---------------------------------------------------------------- zones

    /** @return array<string, mixed>|null */
    public function findZone(string $name): ?array
    {
        $zones = $this->request('GET', '/zones', null, ['name' => $name, 'account.id' => $this->accountId]);
        return $zones[0] ?? null;
    }

    /**
     * Find the zone in the account that a hostname belongs to by walking up its
     * labels: blog.shop.example.com -> shop.example.com -> example.com.
     * @return array<string, mixed>|null
     */
    public function findZoneForHost(string $host): ?array
    {
        $labels = explode('.', $host);
        while (count($labels) >= 2) {
            $zone = $this->findZone(implode('.', $labels));
            if ($zone !== null) {
                return $zone;
            }
            array_shift($labels);
        }
        return null;
    }

    /** @return array<string, mixed> */
    public function getZone(string $zoneId): array
    {
        return $this->request('GET', "/zones/{$zoneId}");
    }

    /** @return array<string, mixed> */
    public function createZone(string $name): array
    {
        return $this->request('POST', '/zones', [
            'name' => $name,
            'account' => ['id' => $this->accountId],
            'type' => 'full',
        ]);
    }

    /** @return list<array<string, mixed>> */
    public function listZones(): array
    {
        return $this->paginate('/zones', ['account.id' => $this->accountId]);
    }

    public function setZoneSetting(string $zoneId, string $setting, mixed $value): void
    {
        $this->request('PATCH', "/zones/{$zoneId}/settings/{$setting}", ['value' => $value]);
    }

    public function zoneSetting(string $zoneId, string $setting): mixed
    {
        $result = $this->request('GET', "/zones/{$zoneId}/settings/{$setting}");
        return is_array($result) ? ($result['value'] ?? null) : null;
    }

    /** Apply the platform's security baseline to a zone. */
    public function hardenZone(string $zoneId): void
    {
        $this->setZoneSetting($zoneId, 'ssl', 'strict');            // Full (strict): validates our Origin CA cert
        $this->setZoneSetting($zoneId, 'always_use_https', 'on');
        $this->setZoneSetting($zoneId, 'min_tls_version', '1.2');
        $this->setZoneSetting($zoneId, 'tls_1_3', 'on');              // TLS 1.3: post-quantum key agreement to visitors
        $this->setZoneSetting($zoneId, 'automatic_https_rewrites', 'on');
        $this->setZoneSetting($zoneId, 'http3', 'on');                // HTTP/3 (QUIC) to visitors
    }

    /**
     * TLS 1.3 at the edge, required on every zone that serves a site.
     * Cloudflare offers the hybrid post-quantum key agreement X25519MLKEM768
     * to visitors only over TLS 1.3. 'on', not 'zrt': 0-RTT early data can be
     * replayed. Read back, because a zone can refuse silently. The origin
     * post-quantum setting is applied too; Cloudflare refusing it (older
     * plans or API versions) is returned as a warning, not an error.
     * Only TLS 1.3 is switched on here: the minimum version is left alone, so
     * a zone whose settings an admin kept as they were isn't narrowed.
     * @return list<string> warnings
     */
    public function ensureModernTls(string $zoneId, string $originPostQuantum = 'supported'): array
    {
        if ($this->zoneSetting($zoneId, 'tls_1_3') !== 'on') {
            $this->setZoneSetting($zoneId, 'tls_1_3', 'on');
            if ($this->zoneSetting($zoneId, 'tls_1_3') !== 'on') {
                throw new CloudflareException('Cloudflare did not turn on TLS 1.3 for this zone. Turn it on in the dashboard under SSL/TLS → Edge Certificates → TLS 1.3, then try again.');
            }
        }
        $warnings = [];
        $min = (string) $this->zoneSetting($zoneId, 'min_tls_version');
        if (in_array($min, ['1.0', '1.1'], true)) {
            $warnings[] = "the zone still accepts TLS {$min}; ManageHost's settings raise it to 1.2";
        }
        if (in_array($originPostQuantum, ['preferred', 'supported', 'off'], true)) {
            try {
                $this->request('PUT', "/zones/{$zoneId}/cache/origin_post_quantum_encryption", ['value' => $originPostQuantum]);
            } catch (CloudflareException $e) {
                $warnings[] = 'origin post-quantum setting not applied: ' . $e->getMessage();
            }
        }
        return $warnings;
    }

    /**
     * Which origin post-quantum setting to ask Cloudflare for. 'preferred'
     * makes Cloudflare offer ML-KEM to the origin first; that only helps when
     * the origin's OpenSSL has it (3.5 or later), otherwise it costs an extra
     * round trip on each new connection, so 'auto' chooses by this server's
     * OpenSSL. 'supported' still lets a capable origin choose it.
     */
    public static function originPostQuantumMode(string $setting, ?int $opensslVersion = null): string
    {
        if ($setting !== 'auto') {
            return $setting;
        }
        $opensslVersion ??= defined('OPENSSL_VERSION_NUMBER') ? (int) OPENSSL_VERSION_NUMBER : 0;
        return $opensslVersion >= 0x30500000 ? 'preferred' : 'supported';
    }

    /**
     * Global Authenticated Origin Pulls: Cloudflare presents its own shared
     * certificate (the CA in cloudflare-origin-pull-ca.pem) to the origin.
     * This is the zone setting tls_client_auth. It is NOT the zone-level
     * setting at /origin_tls_client_auth/settings, which presents a
     * certificate the account has uploaded and overrides the global one.
     */
    public function setAuthenticatedOriginPulls(string $zoneId, bool $enabled): void
    {
        $this->setZoneSetting($zoneId, 'tls_client_auth', $enabled ? 'on' : 'off');
    }

    public function authenticatedOriginPulls(string $zoneId): bool
    {
        $result = $this->request('GET', "/zones/{$zoneId}/settings/tls_client_auth");
        return is_array($result) && ($result['value'] ?? '') === 'on';
    }

    /** Zone-level AOP (presents an uploaded certificate; takes precedence over global). */
    public function zoneLevelOriginPulls(string $zoneId): bool
    {
        $result = $this->request('GET', "/zones/{$zoneId}/origin_tls_client_auth/settings");
        return is_array($result) && !empty($result['enabled']);
    }

    public function setZoneLevelOriginPulls(string $zoneId, bool $enabled): void
    {
        $this->request('PUT', "/zones/{$zoneId}/origin_tls_client_auth/settings", ['enabled' => $enabled]);
    }

    /**
     * Make Cloudflare present its own certificate to our origins: global AOP on,
     * and zone-level AOP off (ManageHost uploads no zone-level certificate, and
     * zone-level would override global, so Cloudflare would send none and nginx
     * answer "No required SSL certificate was sent"). Read back and retried.
     * @param callable(int): void|null $sleep
     */
    public function ensureAuthenticatedOriginPulls(string $zoneId, int $attempts = 3, ?callable $sleep = null): void
    {
        $sleep ??= static fn (int $s) => sleep($s);
        for ($i = 1; $i <= $attempts; $i++) {
            if ($this->zoneLevelOriginPulls($zoneId)) {
                $this->setZoneLevelOriginPulls($zoneId, false);
            }
            $this->setAuthenticatedOriginPulls($zoneId, true);
            if ($this->authenticatedOriginPulls($zoneId) && !$this->zoneLevelOriginPulls($zoneId)) {
                return;
            }
            $sleep(2 * $i);
        }
        throw new CloudflareException("Authenticated Origin Pulls isn't set up as ManageHost needs on this zone. In the Cloudflare dashboard, under SSL/TLS → Origin Server → Authenticated Origin Pulls, turn on the global setting (Cloudflare's certificate) and turn off zone-level, then try again.");
    }

    public function purgeCache(string $zoneId, ?array $hosts = null): void
    {
        $this->request('POST', "/zones/{$zoneId}/purge_cache", $hosts ? ['hosts' => $hosts] : ['purge_everything' => true]);
    }

    public function setBotFightMode(string $zoneId, bool $enabled): void
    {
        // Cloudflare refuses Bot Fight Mode without its JavaScript detections ("cannot enable
        // Fight_Mode while EnableJS is disabled"), so both go together.
        $this->request('PUT', "/zones/{$zoneId}/bot_management", $enabled ? ['enable_js' => true, 'fight_mode' => true] : ['fight_mode' => false]);
    }

    /**
     * AI crawlers (Free plan and up): block AI bots at the edge (training,
     * search and assistant fetchers), feed rule-breakers into AI Labyrinth,
     * and serve a managed robots.txt that tells AI crawlers no. Sent on its own,
     * so a field this account doesn't support can't affect Bot Fight Mode.
     * If the per-purpose fields are refused, the all-in-one switch is used.
     * @return string|null a note when only the basic settings could be applied
     */
    public function setAiCrawlers(string $zoneId, bool $block, bool $labyrinth, bool $robots): ?string
    {
        $basic = [
            'ai_bots_protection' => $block ? 'block' : 'disabled',
            'crawler_protection' => $labyrinth ? 'enabled' : 'disabled',
            'is_robots_txt_managed' => $robots,
        ];
        $detailed = $basic + [
            'ai_training' => $block ? 'block' : 'disabled',
            'ai_search' => $block ? 'block' : 'disabled',
            'ai_user' => $block ? 'block' : 'disabled',
        ];
        try {
            $this->request('PUT', "/zones/{$zoneId}/bot_management", $detailed);
        } catch (CloudflareException $e) {
            $this->request('PUT', "/zones/{$zoneId}/bot_management", $basic);
            return 'per-purpose AI settings (training/search/assistants) not accepted here, so the all-in-one "Block AI bots" switch was used';
        }
        // AI agents that browse on a person's behalf (OpenAI, Anthropic, Google…): on their own, so a
        // refusal can't undo the rest.
        $agents = array_fill_keys(['anthropic_agent', 'google_agent', 'instinct', 'muse', 'openai_agent'], $block ? 'block' : 'disabled');
        try {
            $this->request('PUT', "/zones/{$zoneId}/bot_management", ['ai_agents' => $agents]);
        } catch (CloudflareException $e) {
            return 'AI browsing agents could not be set here (' . $e->getMessage() . '); training, search and assistants are blocked';
        }
        return null;
    }

    // ---------------------------------------------------------------- rulesets (WAF)

    /** @return list<array<string, mixed>>|null rules of a zone phase entrypoint, or null if none exists yet */
    public function getPhaseRules(string $zoneId, string $phase): ?array
    {
        try {
            $ruleset = $this->request('GET', "/zones/{$zoneId}/rulesets/phases/{$phase}/entrypoint");
        } catch (CloudflareException $e) {
            if ($e->httpStatus === 404) {
                return null;
            }
            throw $e;
        }
        return array_values($ruleset['rules'] ?? []);
    }

    /** @param list<array<string, mixed>> $rules */
    public function putPhaseRules(string $zoneId, string $phase, array $rules): void
    {
        $this->request('PUT', "/zones/{$zoneId}/rulesets/phases/{$phase}/entrypoint", ['rules' => $rules]);
    }

    // ---------------------------------------------------------------- Cloudflare for SaaS (custom hostnames)

    /** Where custom hostnames' traffic goes unless told otherwise: a proxied name in the zone. */
    public function setFallbackOrigin(string $zoneId, string $origin): array
    {
        return (array) $this->request('PUT', "/zones/{$zoneId}/custom_hostnames/fallback_origin", ['origin' => $origin]);
    }

    /** @return array<string, mixed>|null null when none is set */
    public function fallbackOrigin(string $zoneId): ?array
    {
        try {
            return $this->request('GET', "/zones/{$zoneId}/custom_hostnames/fallback_origin");
        } catch (CloudflareException $e) {
            if ($e->httpStatus === 404) {
                return null;
            }
            throw $e;
        }
    }

    /**
     * A customer's own name on the zone. Ownership and the certificate are both proved with TXT records
     * the customer adds (they also add a CNAME to the fallback origin, which can come later).
     * @return array<string, mixed>
     */
    public function createCustomHostname(string $zoneId, string $hostname): array
    {
        return $this->request('POST', "/zones/{$zoneId}/custom_hostnames", [
            'hostname' => $hostname,
            'ssl' => ['method' => 'txt', 'type' => 'dv', 'settings' => ['min_tls_version' => '1.2']],
        ]);
    }

    /** @return array<string, mixed>|null null when Cloudflare no longer has it */
    public function customHostname(string $zoneId, string $id): ?array
    {
        try {
            return $this->request('GET', "/zones/{$zoneId}/custom_hostnames/{$id}");
        } catch (CloudflareException $e) {
            if ($e->httpStatus === 404) {
                return null;
            }
            throw $e;
        }
    }

    /** @return array<string, mixed>|null the first custom hostname with this name */
    public function findCustomHostname(string $zoneId, string $hostname): ?array
    {
        $found = $this->request('GET', "/zones/{$zoneId}/custom_hostnames", null, ['hostname' => $hostname]);
        return is_array($found) && isset($found[0]) ? $found[0] : null;
    }

    public function deleteCustomHostname(string $zoneId, string $id): void
    {
        try {
            $this->request('DELETE', "/zones/{$zoneId}/custom_hostnames/{$id}");
        } catch (CloudflareException $e) {
            if ($e->httpStatus !== 404) {
                throw $e;
            }
        }
    }

    // ---------------------------------------------------------------- account IP lists

    /** @return array<string, mixed> */
    public function ensureIpList(string $name, string $description): array
    {
        foreach ($this->request('GET', "/accounts/{$this->accountId}/rules/lists") ?? [] as $list) {
            if (($list['name'] ?? '') === $name) {
                return $list;
            }
        }
        return $this->request('POST', "/accounts/{$this->accountId}/rules/lists", ['name' => $name, 'kind' => 'ip', 'description' => $description]);
    }

    /** @return list<array<string, mixed>> */
    public function listItems(string $listId, ?string $search = null): array
    {
        $items = [];
        $cursor = null;
        do {
            $query = array_filter(['search' => $search, 'cursor' => $cursor, 'per_page' => 500], static fn ($v) => $v !== null);
            $response = $this->send('GET', "/accounts/{$this->accountId}/rules/lists/{$listId}/items", null, $query);
            $items = [...$items, ...($response['result'] ?? [])];
            $cursor = $response['result_info']['cursors']['after'] ?? null;
        } while ($cursor !== null && count($items) < 50000);
        return $items;
    }

    /** @param list<array{ip: string, comment?: string}> $items */
    public function addListItems(string $listId, array $items): void
    {
        $op = $this->request('POST', "/accounts/{$this->accountId}/rules/lists/{$listId}/items", $items);
        $this->waitForListOperation((string) ($op['operation_id'] ?? ''));
    }

    /** @param list<string> $itemIds */
    public function deleteListItems(string $listId, array $itemIds): void
    {
        if ($itemIds === []) {
            return;
        }
        $op = $this->request('DELETE', "/accounts/{$this->accountId}/rules/lists/{$listId}/items", ['items' => array_map(static fn ($id) => ['id' => $id], $itemIds)]);
        $this->waitForListOperation((string) ($op['operation_id'] ?? ''));
    }

    /** List changes are asynchronous; wait briefly so callers see a consistent list. */
    private function waitForListOperation(string $operationId): void
    {
        if ($operationId === '') {
            return;
        }
        for ($i = 0; $i < 20; $i++) {
            $op = $this->request('GET', "/accounts/{$this->accountId}/rules/lists/bulk_operations/{$operationId}");
            $status = $op['status'] ?? 'completed';
            if ($status === 'completed') {
                return;
            }
            if ($status === 'failed') {
                throw new CloudflareException('Cloudflare list update failed: ' . ($op['error'] ?? 'unknown error'));
            }
            usleep(250000);
        }
    }

    // ---------------------------------------------------------------- DNS

    /** @return list<array<string, mixed>> */
    public function listDnsRecords(string $zoneId, array $filter = []): array
    {
        return $this->paginate("/zones/{$zoneId}/dns_records", $filter);
    }

    /** @param array<string, mixed> $record @return array<string, mixed> */
    public function createDnsRecord(string $zoneId, array $record): array
    {
        return $this->request('POST', "/zones/{$zoneId}/dns_records", $record);
    }

    /** @param array<string, mixed> $record @return array<string, mixed> */
    public function updateDnsRecord(string $zoneId, string $recordId, array $record): array
    {
        return $this->request('PATCH', "/zones/{$zoneId}/dns_records/{$recordId}", $record);
    }

    public function deleteDnsRecord(string $zoneId, string $recordId): void
    {
        $this->request('DELETE', "/zones/{$zoneId}/dns_records/{$recordId}");
    }

    /**
     * Create the record, or update it in place when one of the same name and
     * type already exists. Returns the record ID.
     * @param array<string, mixed> $record
     */
    public function upsertDnsRecord(string $zoneId, array $record): string
    {
        $existing = $this->listDnsRecords($zoneId, ['name' => $record['name'], 'type' => $record['type']]);
        if ($existing !== []) {
            return (string) $this->updateDnsRecord($zoneId, (string) $existing[0]['id'], $record)['id'];
        }
        return (string) $this->createDnsRecord($zoneId, $record)['id'];
    }

    // ---------------------------------------------------------------- Origin CA

    /**
     * Issue a Cloudflare Origin CA certificate for the given CSR.
     * @param list<string> $hostnames
     * @return array{id: string, certificate: string, expires_on: string}
     */
    public function createOriginCertificate(string $csr, array $hostnames, int $validityDays = 5475, string $type = 'origin-ecc'): array
    {
        $result = $this->request('POST', '/certificates', [
            'csr' => $csr,
            'hostnames' => $hostnames,
            'requested_validity' => $validityDays,
            'request_type' => $type,
        ], [], true);
        return [
            'id' => (string) $result['id'],
            'certificate' => (string) $result['certificate'],
            'expires_on' => (string) ($result['expires_on'] ?? ''),
        ];
    }

    public function revokeOriginCertificate(string $certificateId): void
    {
        $this->request('DELETE', "/certificates/{$certificateId}", null, [], true);
    }

    // ---------------------------------------------------------------- analytics

    /**
     * A GraphQL Analytics API query (needs Zone · Analytics : Read). The API
     * answers {data, errors} rather than the v4 envelope; any error fails the
     * call, and a missing permission says which one to add.
     * @param array<string, mixed> $variables
     * @return array<string, mixed> the data
     */
    public function graphql(string $query, array $variables = []): array
    {
        [$status, $decoded] = $this->exchange('POST', '/graphql', ['query' => $query, 'variables' => (object) $variables], []);
        $errors = (array) ($decoded['errors'] ?? []);
        if ($errors !== [] || !is_array($decoded['data'] ?? null)) {
            $messages = array_map(static fn ($e): string => is_array($e) ? (string) ($e['message'] ?? 'error') : (string) $e, $errors);
            $text = $messages ? implode('; ', array_unique($messages)) : "HTTP {$status}";
            if ($status === 401 || $status === 403 || preg_match('/authz|not authori[sz]ed|permission|does not have access/i', $text)) {
                throw new CloudflareException("The Cloudflare API token can't read analytics: add the permission Zone · Analytics : Read to it ({$text})", $status ?: 403, $errors);
            }
            throw new CloudflareException("Cloudflare analytics error: {$text}", $status, $errors);
        }
        return $decoded['data'];
    }

    // ---------------------------------------------------------------- transport

    /** The API's address. `cloudflare.api_base` is a test hook (a stand-in API); never set in production. */
    private static function base(): string
    {
        $base = rtrim((string) \ManageHost\Core\Config::get('cloudflare.api_base', ''), '/');
        return preg_match('#^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9/._-]*)?$#', $base) ? $base : self::BASE;
    }

    /**
     * @param array<string, mixed>|null $body
     * @param array<string, scalar> $query
     */
    public function request(string $method, string $path, ?array $body = null, array $query = [], bool $originCa = false): mixed
    {
        return $this->send($method, $path, $body, $query, $originCa)['result'] ?? null;
    }

    /** @return list<array<string, mixed>> */
    private function paginate(string $path, array $query = []): array
    {
        $all = [];
        $page = 1;
        do {
            $response = $this->send('GET', $path, null, [...$query, 'page' => $page, 'per_page' => 100]);
            $all = [...$all, ...($response['result'] ?? [])];
            $totalPages = (int) ($response['result_info']['total_pages'] ?? 1);
            $page++;
        } while ($page <= $totalPages && $page <= 50);
        return $all;
    }

    /** @return array{int, array<string, mixed>} the HTTP status and the decoded body */
    private function exchange(string $method, string $path, ?array $body, array $query, bool $originCa = false): array
    {
        $url = self::base() . $path . ($query ? '?' . http_build_query($query) : '');
        $headers = ['Content-Type: application/json', 'Accept: application/json', 'User-Agent: ManageHost/' . (defined('MH_VERSION') ? MH_VERSION : 'dev')];
        if ($originCa && $this->originCaKey !== null) {
            // Legacy Origin CA Key, only needed for tokens that lack "SSL and Certificates: Edit".
            $headers[] = 'X-Auth-User-Service-Key: ' . $this->originCaKey;
        } else {
            $headers[] = 'Authorization: Bearer ' . $this->apiToken;
        }
        $payload = $body === null ? null : json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        [$status, $raw] = $this->transport !== null
            ? ($this->transport)($method, $url, $headers, $payload)
            : $this->curl($method, $url, $headers, $payload);

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            throw new CloudflareException("Cloudflare returned an unreadable response (HTTP {$status}) for {$method} {$path}", $status);
        }
        return [(int) $status, $decoded];
    }

    /** @return array<string, mixed> */
    private function send(string $method, string $path, ?array $body, array $query, bool $originCa = false): array
    {
        [$status, $decoded] = $this->exchange($method, $path, $body, $query, $originCa);
        if (($decoded['success'] ?? false) !== true) {
            $errors = $decoded['errors'] ?? [];
            // Cloudflare often puts the real reason in a nested error_chain, or in messages.
            $messages = array_map(static function ($e): string {
                $text = ($e['message'] ?? 'error') . (isset($e['code']) ? " ({$e['code']})" : '');
                foreach ((array) ($e['error_chain'] ?? []) as $c) {
                    $text .= ': ' . ($c['message'] ?? '') . (isset($c['code']) ? " ({$c['code']})" : '');
                }
                return $text;
            }, $errors);
            foreach ((array) ($decoded['messages'] ?? []) as $m) {
                $messages[] = is_array($m) ? (string) ($m['message'] ?? json_encode($m)) : (string) $m;
            }
            throw new CloudflareException(
                "Cloudflare API error on {$method} {$path}: " . ($messages ? implode('; ', $messages) : "HTTP {$status}"),
                $status,
                $errors,
            );
        }
        return $decoded;
    }

    /** @return array{int, string} */
    private function curl(string $method, string $url, array $headers, ?string $payload): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_PROTOCOLS => self::base() === self::BASE ? CURLPROTO_HTTPS : CURLPROTO_HTTPS | CURLPROTO_HTTP,
        ]);
        if ($payload !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
        }
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            throw new CloudflareException("Could not reach the Cloudflare API: {$err}");
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        return [$status, (string) $raw];
    }
}
