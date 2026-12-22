<?php
declare(strict_types=1);

namespace ManageHost\Email;

use ManageHost\Core\Config;

/**
 * GhostParse's own dashboard and operator console APIs, used by the panel's Email pages (docs/EMAIL.md). GhostParse
 * keeps the mail: sending, receiving, DNS and its API; the panel is where people manage it.
 *
 * Each request is signed with mail.ghostparse.panel_secret (GhostParse's MANAGEHOST_SECRET):
 *
 *   X-ManageHost-Timestamp, X-ManageHost-Nonce, and X-ManageHost-Signature =
 *   hex(HMAC-SHA256(secret, "<timestamp>\n<nonce>\n<METHOD>\n<path with query>\n" . hex(SHA-256(body))))
 *
 * A customer's request names their GhostParse account (X-ManageHost-Account) and acts as its owner; an admin's goes
 * to the operator console. X-ManageHost-Actor says who in ManageHost asked, for GhostParse's logs.
 */
final class GhostParseClient
{
    /** @var callable|null fn(string $method, string $url, array $headers, string $body): array{int, string} */
    private $transport;

    public function __construct(private readonly string $baseUrl, private readonly string $secret, private readonly string $actor = 'ManageHost', ?callable $transport = null)
    {
        $this->transport = $transport;
    }

    public static function configured(): bool
    {
        return (string) Config::get('mail.ghostparse.api_url', '') !== '' && strlen((string) Config::get('mail.ghostparse.panel_secret', '')) >= 32;
    }

    public static function fromConfig(string $actor = 'ManageHost', ?callable $transport = null): self
    {
        if (!self::configured()) {
            throw new GhostParseException('Email isn\'t set up: mail.ghostparse.api_url and mail.ghostparse.panel_secret in the panel\'s config.', 0);
        }
        return new self((string) Config::get('mail.ghostparse.api_url'), (string) Config::get('mail.ghostparse.panel_secret'), $actor, $transport);
    }

    public static function sign(string $secret, int $ts, string $nonce, string $method, string $path, string $body): string
    {
        return hash_hmac('sha256', $ts . "\n" . $nonce . "\n" . strtoupper($method) . "\n" . $path . "\n" . hash('sha256', $body), $secret);
    }

    /**
     * A customer's account, through GhostParse's dashboard API (/portal/api/...).
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    public function account(string $accountId, string $method, string $path, ?array $body = null): array
    {
        return $this->call($method, '/portal/api/' . ltrim($path, '/'), $body, $accountId);
    }

    /**
     * The operator console's API (/ops/api/...).
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    public function ops(string $method, string $path, ?array $body = null): array
    {
        return $this->call($method, '/ops/api/' . ltrim($path, '/'), $body, null);
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    private function call(string $method, string $path, ?array $body, ?string $accountId): array
    {
        $method = strtoupper($method);
        // No empty query ("accounts?"): a proxy on the way (Cloudflare, nginx) may drop the bare "?", and then the path
        // GhostParse checks the signature against isn't the one signed.
        $path = rtrim($path, '?&');
        // GhostParse reads a JSON object for every write, even an empty one.
        $raw = $method === 'GET' ? '' : ($body ? json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : '{}');
        $ts = time();
        $nonce = bin2hex(random_bytes(12));
        $headers = [
            'Accept: application/json', 'User-Agent: ManageHost',
            'X-ManageHost-Timestamp: ' . $ts, 'X-ManageHost-Nonce: ' . $nonce,
            'X-ManageHost-Signature: ' . self::sign($this->secret, $ts, $nonce, $method, $path, $raw),
            'X-ManageHost-Actor: ' . preg_replace('/[\r\n]+/', ' ', mb_substr($this->actor, 0, 100)),
        ];
        if ($method !== 'GET') {
            $headers[] = 'Content-Type: application/json';
        }
        if ($accountId !== null) {
            $headers[] = 'X-ManageHost-Account: ' . $accountId;
        }
        $url = rtrim($this->baseUrl, '/') . $path;
        [$status, $answer] = $this->transport !== null ? ($this->transport)($method, $url, $headers, $raw) : $this->curl($method, $url, $headers, $raw);
        $data = json_decode($answer, true);
        if ($status < 200 || $status >= 300 || !is_array($data)) {
            $message = is_array($data) ? (string) ($data['message'] ?? $data['error'] ?? '') : '';
            throw new GhostParseException($message !== '' ? $message : "GhostParse answered HTTP {$status}", $status);
        }
        return $data;
    }

    /** @param list<string> $headers @return array{int, string} */
    private function curl(string $method, string $url, array $headers, string $body): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $method === 'GET' ? 15 : 60, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
        ] + ($method === 'GET' ? [] : [CURLOPT_POSTFIELDS => $body]));
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new GhostParseException("GhostParse didn't answer: {$err}", 0);
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return [$status, (string) $raw];
    }
}
