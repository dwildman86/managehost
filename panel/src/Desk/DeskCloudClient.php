<?php
declare(strict_types=1);

namespace ManageHost\Desk;

use ManageHost\Core\Config;

/**
 * desk-cloud's API for ManageHost ({desk.api_url}api/v1/, desk-cloud's src/Api.php). Each request is signed with the
 * shared secret (desk.api_secret, the same as managehost.secret in desk-cloud's admin.php):
 *
 *   X-Desk-Timestamp, X-Desk-Nonce, and X-Desk-Signature =
 *   hex(HMAC-SHA256(secret, "<timestamp>\n<nonce>\n<METHOD>\n<path with query>\n" . hex(SHA-256(body))))
 */
final class DeskCloudClient
{
    /** @var callable|null fn(string $method, string $url, array $headers, string $body): array{int, string} */
    private $transport;

    public function __construct(private readonly string $baseUrl, private readonly string $secret, ?callable $transport = null)
    {
        $this->transport = $transport;
    }

    public static function configured(): bool
    {
        return (string) Config::get('desk.api_url', '') !== '' && strlen((string) Config::get('desk.api_secret', '')) >= 32;
    }

    public static function fromConfig(?callable $transport = null): self
    {
        if (!self::configured()) {
            throw new DeskCloudException('Hosted Desk isn\'t set up: desk.api_url and desk.api_secret in the panel\'s config.', 0);
        }
        return new self((string) Config::get('desk.api_url'), (string) Config::get('desk.api_secret'), $transport);
    }

    public static function sign(string $secret, int $ts, string $nonce, string $method, string $path, string $body): string
    {
        return hash_hmac('sha256', $ts . "\n" . $nonce . "\n" . strtoupper($method) . "\n" . $path . "\n" . hash('sha256', $body), $secret);
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<string, mixed> the answer; a 202 (made, a set-up step failed) comes back like a 2xx
     */
    public function call(string $method, string $path, ?array $body = null): array
    {
        $path = '/api/v1/' . ltrim($path, '/');
        $raw = $body === null ? '' : json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $ts = time();
        $nonce = bin2hex(random_bytes(12));
        $headers = [
            'Content-Type: application/json', 'Accept: application/json', 'User-Agent: ManageHost',
            'X-Desk-Timestamp: ' . $ts, 'X-Desk-Nonce: ' . $nonce,
            'X-Desk-Signature: ' . self::sign($this->secret, $ts, $nonce, $method, $path, $raw),
        ];
        $url = rtrim($this->baseUrl, '/') . $path;
        [$status, $answer] = $this->transport !== null ? ($this->transport)($method, $url, $headers, $raw) : $this->curl($method, $url, $headers, $raw);
        $data = json_decode($answer, true);
        if ($status < 200 || $status >= 300 || !is_array($data)) {
            $message = is_array($data) ? (string) ($data['message'] ?? $data['error'] ?? '') : '';
            throw new DeskCloudException($message !== '' ? $message : "desk-cloud answered HTTP {$status}", $status);
        }
        return $data;
    }

    /** @param list<string> $headers @return array{int, string} */
    private function curl(string $method, string $url, array $headers, string $body): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
            // Setting a Desk up makes a database, a key and a GhostParse account: a few seconds, more when busy. Reads
            // (a page showing what a Desk uses) shouldn't keep the page waiting.
            CURLOPT_TIMEOUT => $method === 'GET' ? 10 : 90, CURLOPT_CONNECTTIMEOUT => $method === 'GET' ? 5 : 10, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
        ] + ($method === 'GET' ? [] : [CURLOPT_POSTFIELDS => $body]));
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new DeskCloudException("desk-cloud didn't answer: {$err}", 0);
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return [$status, (string) $raw];
    }
}
