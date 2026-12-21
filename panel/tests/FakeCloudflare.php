<?php
declare(strict_types=1);

/**
 * In-memory stand-in for the Cloudflare API, used as the Client transport.
 * Origin CA requests are signed by a throwaway local CA so nginx accepts them.
 */
final class FakeCloudflare
{
    /** @var array<string, array<string, mixed>> */
    public array $zones = [];
    /** @var array<string, array<string, array<string, mixed>>> */
    public array $records = [];
    /** @var array<string, array<string, mixed>> */
    public array $settings = [];
    /** @var array<string, bool> */
    public array $originPulls = [];
    public int $ignoreOriginPulls = 0;
    /** Zone-level AOP (uploaded certificate), which overrides the global setting. @var array<string, bool> */
    public array $zoneLevelPulls = [];   // PUTs that are acknowledged but not applied
    /** @var array<string, array<string, mixed>> */
    public array $certificates = [];
    /** @var list<string> */
    public array $calls = [];
    /** @var array<string, array<string, list<array<string, mixed>>>> zone => phase => rules */
    public array $rulesets = [];
    /** @var array<string, array<string, mixed>> */
    public array $lists = [];
    /** @var array<string, array<string, array<string, mixed>>> list id => item id => item */
    public array $listItems = [];
    /** @var array<string, bool> */
    public array $botFight = [];
    /** Load balancing objects by kind (monitors, pools, lbs) => id => body. @var array<string, array<string, array<string, mixed>>> */
    public array $lb = ['monitors' => [], 'pools' => [], 'lbs' => []];
    /** bot_management fields other than fight_mode, by zone. @var array<string, array<string, mixed>> */
    public array $botManagement = [];
    public bool $aiPerPurposeUnsupported = false;
    /** Reject rules that use cf.client.bot (a plan without verified-bot detection). */
    public bool $verifiedBotUnsupported = false;
    public bool $lbEntitled = true;
    /** Security events per zone for the GraphQL API (firewallEventsAdaptive). @var array<string, list<array<string, mixed>>> */
    public array $firewallEvents = [];
    /** An error every GraphQL query answers with, e.g. a missing permission. */
    public ?string $graphqlError = null;
    /** Fields the GraphQL API refuses, as some plans do. @var list<string> */
    public array $graphqlUnknownFields = [];
    /** Phases that reject writes, to simulate plan limits. @var list<string> */
    public array $failPhases = [];
    /** The account's audit log (GET /accounts/acct/audit_logs). @var list<array<string, mixed>> */
    public array $auditLog = [];
    /** Answer the audit log with this HTTP status (403: the token lacks the permission). */
    public ?int $auditStatus = null;
    /** Cloudflare for SaaS: custom hostnames by zone => id, and each zone's fallback origin. @var array<string, array<string, array<string, mixed>>> */
    public array $customHostnames = [];
    /** @var array<string, string> */
    public array $fallbackOrigins = [];
    private mixed $caKey = null;
    private mixed $caCert = null;

    public function addZone(string $name, string $status = 'active'): string
    {
        $id = bin2hex(random_bytes(16));
        $this->zones[$id] = ['id' => $id, 'name' => $name, 'status' => $status, 'name_servers' => ['ada.ns.cloudflare.com', 'bob.ns.cloudflare.com']];
        return $id;
    }

    /** The customer added their records: Cloudflare has the name live. */
    public function activateHostname(string $hostname): void
    {
        foreach ($this->customHostnames as $zone => $list) {
            foreach ($list as $id => $h) {
                if ($h['hostname'] === $hostname) {
                    $this->customHostnames[$zone][$id]['status'] = 'active';
                    $this->customHostnames[$zone][$id]['ssl'] = ['status' => 'active', 'method' => 'txt', 'validation_records' => []];
                }
            }
        }
    }

    public function client(): \ManageHost\Cloudflare\Client
    {
        return new \ManageHost\Cloudflare\Client('test-token', 'acct', null, fn (...$args) => $this->handle(...$args));
    }

    /** @return array{int, string} */
    public function handle(string $method, string $url, array $headers, ?string $payload): array
    {
        $parts = parse_url($url);
        $path = substr($parts['path'], strlen('/client/v4'));
        parse_str($parts['query'] ?? '', $query);
        $body = $payload ? json_decode($payload, true) : [];
        $this->calls[] = "{$method} {$path}";

        $ok = static fn ($result, array $info = []) => [200, json_encode(['success' => true, 'errors' => [], 'result' => $result, 'result_info' => $info + ['total_pages' => 1]])];
        $err = static fn (int $status, int $code, string $msg) => [$status, json_encode(['success' => false, 'errors' => [['code' => $code, 'message' => $msg]], 'result' => null])];

        if ($method === 'POST' && $path === '/graphql') {
            if ($this->graphqlError !== null) {
                return [200, json_encode(['data' => null, 'errors' => [['message' => $this->graphqlError]]])];
            }
            foreach ($this->graphqlUnknownFields as $f) {
                if (preg_match('/\\b' . preg_quote($f, '/') . '\\b/', (string) $body['query'])) {
                    return [200, json_encode(['data' => null, 'errors' => [['message' => "unknown field \"{$f}\""]]])];
                }
            }
            $v = $body['variables'];
            $f = $v['filter'];
            $rows = array_values(array_filter($this->firewallEvents[$v['zone']] ?? [], static function ($e) use ($f): bool {
                $t = strtotime($e['datetime']);
                return (!isset($f['datetime_geq']) || $t >= strtotime($f['datetime_geq']))
                    && (!isset($f['datetime_gt']) || $t > strtotime($f['datetime_gt']))
                    && (!isset($f['datetime_lt']) || $t < strtotime($f['datetime_lt']));
            }));
            usort($rows, static fn ($a, $b) => strcmp($a['datetime'], $b['datetime']));
            return [200, json_encode(['data' => ['viewer' => ['zones' => [['firewallEventsAdaptive' => array_slice($rows, 0, (int) $v['limit'])]]]], 'errors' => null])];
        }
        if ($method === 'GET' && $path === '/zones') {
            $found = array_values(array_filter($this->zones, fn ($z) => !isset($query['name']) || $z['name'] === $query['name']));
            return $ok($found);
        }
        if ($method === 'POST' && $path === '/zones') {
            if (substr_count($body['name'], '.') > 1) {
                return $err(400, 1116, 'Invalid domain: please use the registrable domain');
            }
            $id = $this->addZone($body['name'], 'pending');
            return $ok($this->zones[$id]);
        }
        if (preg_match('#^/zones/(\w+)$#', $path, $m)) {
            return isset($this->zones[$m[1]]) ? $ok($this->zones[$m[1]]) : $err(404, 1001, 'zone not found');
        }
        if (preg_match('#^/zones/(\w+)/settings$#', $path, $m) && $method === 'GET') {
            $all = [];
            foreach (['tls_client_auth' => ($this->originPulls[$m[1]] ?? false) ? 'on' : 'off'] + ($this->settings[$m[1]] ?? []) as $k => $v) {
                $all[] = ['id' => $k, 'value' => $v];
            }
            return $ok($all);
        }
        if ($path === '/accounts/acct/audit_logs' && $method === 'GET') {
            if ($this->auditStatus !== null) {
                return $err($this->auditStatus, 10000, 'Authentication error');
            }
            $rows = array_values(array_filter($this->auditLog, static fn ($e) => !isset($query['since']) || $e['when'] >= $query['since']));
            usort($rows, static fn ($a, $b) => strcmp($a['when'], $b['when']));
            $per = (int) ($query['per_page'] ?? 100);
            return $ok(array_slice($rows, ((int) ($query['page'] ?? 1) - 1) * $per, $per));
        }
        if (preg_match('#^/zones/(\w+)/settings/(\w+)$#', $path, $m)) {
            if ($method === 'GET') {
                $value = $m[2] === 'tls_client_auth' ? (($this->originPulls[$m[1]] ?? false) ? 'on' : 'off') : ($this->settings[$m[1]][$m[2]] ?? null);
                return $ok(['id' => $m[2], 'value' => $value]);
            }
            if ($m[2] === 'tls_client_auth') {
                if ($this->ignoreOriginPulls > 0) {
                    $this->ignoreOriginPulls--;   // like Cloudflare once did: says yes, doesn't apply it
                    return $ok(['id' => $m[2], 'value' => $body['value']]);
                }
                $this->originPulls[$m[1]] = $body['value'] === 'on';
            }
            $this->settings[$m[1]][$m[2]] = $body['value'];
            return $ok(['id' => $m[2], 'value' => $body['value']]);
        }
        if (preg_match('#^/zones/(\w+)/cache/origin_post_quantum_encryption$#', $path, $m)) {
            if ($method === 'GET') {
                return $ok(['id' => 'origin_pqe', 'value' => $this->settings[$m[1]]['origin_pqe'] ?? 'supported']);
            }
            $this->settings[$m[1]]['origin_pqe'] = $body['value'];
            return $ok(['id' => 'origin_pqe', 'value' => $body['value']]);
        }
        if (preg_match('#^/zones/(\w+)/origin_tls_client_auth/settings$#', $path, $m)) {
            if ($method === 'GET') {
                return $ok(['enabled' => $this->zoneLevelPulls[$m[1]] ?? false]);
            }
            $this->zoneLevelPulls[$m[1]] = (bool) $body['enabled'];
            return $ok(['enabled' => $body['enabled']]);
        }
        if (preg_match('#^/zones/(\w+)/dns_records(?:/(\w+))?$#', $path, $m)) {
            [$zone, $id] = [$m[1], $m[2] ?? null];
            $this->records[$zone] ??= [];
            switch ($method) {
                case 'GET':
                    $list = array_values(array_filter($this->records[$zone], fn ($r) => (!isset($query['name']) || $r['name'] === $query['name']) && (!isset($query['type']) || $r['type'] === $query['type'])));
                    return $ok($list);
                case 'POST':
                    // Like Cloudflare: a CNAME can't share its name with any other A/AAAA/CNAME record.
                    foreach ($this->records[$zone] as $r) {
                        if ($r['name'] === $body['name'] && in_array($r['type'], ['A', 'AAAA', 'CNAME'], true) && in_array($body['type'], ['A', 'AAAA', 'CNAME'], true) && ($r['type'] === 'CNAME' || $body['type'] === 'CNAME')) {
                            return $err(400, 81054, 'A CNAME record with that host already exists.');
                        }
                    }
                    $id = bin2hex(random_bytes(16));
                    $this->records[$zone][$id] = ['id' => $id, 'proxiable' => in_array($body['type'], ['A', 'AAAA', 'CNAME'], true)] + $body;
                    return $ok($this->records[$zone][$id]);
                case 'PATCH':
                    $this->records[$zone][$id] = array_merge($this->records[$zone][$id], $body);
                    return $ok($this->records[$zone][$id]);
                case 'DELETE':
                    unset($this->records[$zone][$id]);
                    return $ok(['id' => $id]);
            }
        }
        if (preg_match('#^/accounts/acct/load_balancers/(monitors|pools)(?:/(\w+))?$#', $path, $m) || preg_match('#^/zones/\w+/(load_balancers)(?:/(\w+))?$#', $path, $m)) {
            if (!$this->lbEntitled) {
                return $err(403, 1002, 'Load Balancing is not enabled for this account');
            }
            $kind = $m[1] === 'load_balancers' ? 'lbs' : $m[1];
            $id = $m[2] ?? bin2hex(random_bytes(8));
            switch ($method) {
                case 'POST':
                case 'PUT':
                    $this->lb[$kind][$id] = ['id' => $id] + $body;
                    return $ok($this->lb[$kind][$id]);
                case 'DELETE':
                    unset($this->lb[$kind][$id]);
                    return $ok(['id' => $id]);
                case 'GET':
                    return isset($this->lb[$kind][$id]) ? $ok($this->lb[$kind][$id]) : $err(404, 1000, 'not found');
            }
        }
        if (preg_match('#^/zones/(\w+)/bot_management$#', $path, $m)) {
            if (array_key_exists('fight_mode', $body)) {
                $js = $body['enable_js'] ?? ($this->botManagement[$m[1]]['enable_js'] ?? false);
                if ($body['fight_mode'] && !$js) {   // what Cloudflare answers
                    return [400, json_encode(['success' => false, 'errors' => [['code' => 10400, 'message' => 'Bad Request']], 'messages' => [['code' => 10400, 'message' => 'cannot enable Fight_Mode while EnableJS is disabled']], 'result' => null])];
                }
                $this->botFight[$m[1]] = (bool) $body['fight_mode'];
            }
            if ($this->aiPerPurposeUnsupported && isset($body['ai_training'])) {
                return $err(400, 1004, 'Unknown field ai_training');
            }
            $this->botManagement[$m[1]] = array_merge($this->botManagement[$m[1]] ?? [], array_diff_key($body, ['fight_mode' => 1]));
            return $ok($body);
        }
        if (preg_match('#^/zones/(\w+)/custom_hostnames/fallback_origin$#', $path, $m)) {
            if ($method === 'PUT') {
                $this->fallbackOrigins[$m[1]] = (string) $body['origin'];
            }
            return isset($this->fallbackOrigins[$m[1]]) ? $ok(['origin' => $this->fallbackOrigins[$m[1]], 'status' => 'active']) : $err(404, 1551, 'no fallback origin');
        }
        if (preg_match('#^/zones/(\w+)/custom_hostnames(?:/(\w+))?$#', $path, $m)) {
            $zone = $m[1];
            $id = $m[2] ?? null;
            if ($method === 'POST') {
                foreach ($this->customHostnames[$zone] ?? [] as $h) {
                    if ($h['hostname'] === $body['hostname']) {
                        return $err(409, 1406, 'Duplicate custom hostname found.');
                    }
                }
                $id = bin2hex(random_bytes(16));
                $this->customHostnames[$zone][$id] = ['id' => $id, 'hostname' => $body['hostname'], 'status' => 'pending',
                    'ownership_verification' => ['type' => 'txt', 'name' => "_cf-custom-hostname.{$body['hostname']}", 'value' => 'own-' . substr($id, 0, 8)],
                    'ssl' => ['status' => 'pending_validation', 'method' => $body['ssl']['method'], 'validation_records' => [['txt_name' => "_acme-challenge.{$body['hostname']}", 'txt_value' => 'dcv-' . substr($id, 0, 8)]]]];
                return $ok($this->customHostnames[$zone][$id]);
            }
            if ($id === null) {
                return $ok(array_values(array_filter($this->customHostnames[$zone] ?? [], static fn ($h) => !isset($query['hostname']) || $h['hostname'] === $query['hostname'])));
            }
            if (!isset($this->customHostnames[$zone][$id])) {
                return $err(404, 1436, 'custom hostname not found');
            }
            if ($method === 'DELETE') {
                unset($this->customHostnames[$zone][$id]);
                return $ok(['id' => $id]);
            }
            return $ok($this->customHostnames[$zone][$id]);
        }
        if (preg_match('#^/zones/(\w+)/rulesets/phases/(\w+)/entrypoint$#', $path, $m)) {
            [, $zone, $phase] = $m;
            if ($method === 'GET') {
                return isset($this->rulesets[$zone][$phase]) ? $ok(['phase' => $phase, 'rules' => $this->rulesets[$zone][$phase]]) : $err(404, 10003, 'Could not find entrypoint ruleset');
            }
            if (in_array($phase, $this->failPhases, true)) {
                return $err(400, 20120, 'exceeded maximum number of rules in phase');
            }
            if ($this->verifiedBotUnsupported && str_contains(json_encode($body['rules']), 'cf.client.bot')) {
                return $err(400, 20124, 'not entitled to use field cf.client.bot');
            }
            foreach ($body['rules'] as &$rule) {
                $rule['id'] ??= bin2hex(random_bytes(16));
                $rule['version'] = '1';
                $rule['last_updated'] = gmdate('c');
            }
            $this->rulesets[$zone][$phase] = $body['rules'];
            return $ok(['phase' => $phase, 'rules' => $body['rules']]);
        }
        if ($path === '/accounts/acct/rules/lists') {
            if ($method === 'GET') {
                return $ok(array_values($this->lists));
            }
            $id = bin2hex(random_bytes(16));
            $this->lists[$id] = ['id' => $id, 'name' => $body['name'], 'kind' => $body['kind']];
            $this->listItems[$id] = [];
            return $ok($this->lists[$id]);
        }
        if (preg_match('#^/accounts/acct/rules/lists/bulk_operations/(\w+)$#', $path, $m)) {
            return $ok(['id' => $m[1], 'status' => 'completed']);
        }
        if (preg_match('#^/accounts/acct/rules/lists/(\w+)/items$#', $path, $m)) {
            $list = $m[1];
            if ($method === 'GET') {
                $items = array_values(array_filter($this->listItems[$list], fn ($i) => !isset($query['search']) || str_contains($i['ip'], $query['search'])));
                return $ok($items, ['cursors' => []]);
            }
            if ($method === 'POST') {
                foreach ($body as $item) {
                    $id = bin2hex(random_bytes(16));
                    $this->listItems[$list][$id] = ['id' => $id] + $item;
                }
            } else {
                foreach ($body['items'] as $item) {
                    unset($this->listItems[$list][$item['id']]);
                }
            }
            return $ok(['operation_id' => bin2hex(random_bytes(8))]);
        }
        if ($path === '/certificates' && $method === 'POST') {
            $cert = $this->sign($body['csr'], (int) $body['requested_validity']);
            $id = (string) random_int(10 ** 15, 10 ** 16);
            $this->certificates[$id] = ['hostnames' => $body['hostnames'], 'revoked' => false];
            return $ok(['id' => $id, 'certificate' => $cert, 'expires_on' => gmdate('Y-m-d H:i:s O', time() + $body['requested_validity'] * 86400)]);
        }
        if (preg_match('#^/certificates/(\d+)$#', $path, $m) && $method === 'DELETE') {
            $this->certificates[$m[1]]['revoked'] = true;
            return $ok(['id' => $m[1]]);
        }
        if (str_ends_with($path, '/tokens/verify')) {
            return $ok(['id' => 'tok', 'status' => 'active']);
        }
        return $err(404, 7003, "fake: no route for {$method} {$path}");
    }

    private function sign(string $csr, int $days): string
    {
        if ($this->caKey === null) {
            $this->caKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
            $caCsr = openssl_csr_new(['commonName' => 'Fake Origin CA'], $this->caKey, ['digest_alg' => 'sha256']);
            $this->caCert = openssl_csr_sign($caCsr, null, $this->caKey, 30, ['digest_alg' => 'sha256']);
        }
        $cert = openssl_csr_sign($csr, $this->caCert, $this->caKey, min($days, 3650), ['digest_alg' => 'sha256'], random_int(1, PHP_INT_MAX));
        openssl_x509_export($cert, $pem);
        return $pem;
    }
}
