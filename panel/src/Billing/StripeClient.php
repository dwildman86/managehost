<?php
declare(strict_types=1);

namespace ManageHost\Billing;

use ManageHost\Core\Config;

/**
 * A small client for Stripe's REST API (form-encoded requests, JSON replies),
 * pinned to one API version so replies keep their shape.
 *
 * Use a restricted key (rk_...). The permissions it needs are listed in
 * docs/BILLING.md; it never needs refunds, payouts or charges.
 */
final class StripeClient
{
    public const API_VERSION = '2025-03-31.basil';

    /** @var callable|null fn(string $method, string $url, array $headers, string $body): array{int, string} */
    private $transport;

    public function __construct(
        private readonly string $key,
        private readonly string $baseUrl = 'https://api.stripe.com',
        ?callable $transport = null,
    ) {
        $this->transport = $transport;
    }

    public static function configured(): bool
    {
        return (string) Config::get('billing.stripe.secret_key', '') !== '';
    }

    public static function fromConfig(?callable $transport = null): self
    {
        $key = (string) Config::get('billing.stripe.secret_key', '');
        if ($key === '') {
            throw new StripeException('Stripe is not configured: set billing.stripe.secret_key in /etc/managehost/config.php');
        }
        return new self($key, rtrim((string) Config::get('billing.stripe.api_url', 'https://api.stripe.com'), '/'), $transport);
    }

    /** @param array<string, mixed> $query @return array<string, mixed> */
    public function get(string $path, array $query = []): array
    {
        return $this->request('GET', $path, $query);
    }

    /** @param array<string, mixed> $params @return array<string, mixed> */
    public function post(string $path, array $params = [], ?string $idempotencyKey = null): array
    {
        return $this->request('POST', $path, $params, $idempotencyKey);
    }

    /** @param array<string, mixed> $params @return array<string, mixed> */
    public function request(string $method, string $path, array $params = [], ?string $idempotencyKey = null): array
    {
        $encoded = self::encode($params);
        $url = $this->baseUrl . $path;
        $body = '';
        if ($method === 'GET' || $method === 'DELETE') {
            $url .= $encoded !== '' ? '?' . $encoded : '';
        } else {
            $body = $encoded;
        }
        $headers = [
            'Authorization: Bearer ' . $this->key,
            'Stripe-Version: ' . self::API_VERSION,
            'Content-Type: application/x-www-form-urlencoded',
            'User-Agent: ManageHost',
        ];
        if ($idempotencyKey !== null && $method === 'POST') {
            $headers[] = 'Idempotency-Key: ' . substr(preg_replace('/[^A-Za-z0-9._:-]/', '', $idempotencyKey), 0, 255);
        }
        [$status, $raw] = $this->transport !== null ? ($this->transport)($method, $url, $headers, $body) : $this->curl($method, $url, $headers, $body);
        $data = json_decode($raw, true);
        if ($status < 200 || $status >= 300 || !is_array($data)) {
            $err = is_array($data) ? (array) ($data['error'] ?? []) : [];
            $message = (string) ($err['message'] ?? "HTTP {$status}");
            throw new StripeException('Stripe: ' . $message, $status, (string) ($err['code'] ?? $err['type'] ?? ''));
        }
        return $data;
    }

    /**
     * Stripe's form encoding: nested maps as a[b]=c, lists as a[0]=x.
     * Booleans become "true"/"false"; nulls are left out.
     * @param array<string, mixed> $params
     */
    public static function encode(array $params, string $prefix = ''): string
    {
        $parts = [];
        foreach ($params as $key => $value) {
            $name = $prefix === '' ? (string) $key : "{$prefix}[{$key}]";
            if ($value === null) {
                continue;
            }
            if (is_array($value)) {
                $inner = self::encode($value, $name);
                if ($inner !== '') {
                    $parts[] = $inner;
                }
                continue;
            }
            if (is_bool($value)) {
                $value = $value ? 'true' : 'false';
            }
            $parts[] = rawurlencode($name) . '=' . rawurlencode((string) $value);
        }
        return implode('&', $parts);
    }

    /**
     * Check a webhook's Stripe-Signature header (t=<time>,v1=<hmac>) against the
     * endpoint's signing secret, within $tolerance seconds.
     */
    public static function verifySignature(string $payload, string $header, string $secret, int $tolerance = 300, ?int $now = null): bool
    {
        if ($secret === '' || $header === '') {
            return false;
        }
        $time = null;
        $signatures = [];
        foreach (explode(',', $header) as $part) {
            [$k, $v] = array_pad(explode('=', trim($part), 2), 2, '');
            if ($k === 't' && ctype_digit($v)) {
                $time = (int) $v;
            } elseif ($k === 'v1') {
                $signatures[] = $v;
            }
        }
        if ($time === null || $signatures === [] || abs(($now ?? time()) - $time) > $tolerance) {
            return false;
        }
        $expected = hash_hmac('sha256', "{$time}.{$payload}", $secret);
        foreach ($signatures as $sig) {
            if (hash_equals($expected, $sig)) {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $headers @return array{int, string} */
    private function curl(string $method, string $url, array $headers, string $body): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 10,
        ]);
        if ($method !== 'GET' && $method !== 'DELETE') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new StripeException("Stripe: {$err}");
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return [$status, (string) $raw];
    }
}
