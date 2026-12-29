<?php
declare(strict_types=1);

namespace ManageHost\Mail;

use ManageHost\Core\Config;

/**
 * Transactional email through GhostParse (https://ghostparse.com/docs):
 * POST /v1/emails with a bearer API key that has the `send` permission.
 * The From address must be on a domain verified in GhostParse and listed
 * under that domain's email addresses with sending switched on.
 */
final class GhostParse
{
    /** @var callable|null fn(string $method, string $url, array $headers, string $body): array{int, string} */
    private $transport;

    public function __construct(
        private readonly string $apiKey,
        private readonly string $baseUrl = 'https://ghostparse.com',
        ?callable $transport = null,
        private readonly bool $queue = false,
    ) {
        $this->transport = $transport;
    }

    public static function configured(): bool
    {
        // The web process can't see the key in secrets.php; it queues mail for the worker (Outbox).
        return ((string) Config::get('mail.ghostparse.api_key', '') !== '' || Config::secretsHidden()) && (string) Config::get('alerts.from', '') !== '';
    }

    public static function fromConfig(?callable $transport = null): self
    {
        $key = (string) Config::get('mail.ghostparse.api_key', '');
        if ($key === '' && Config::secretsHidden() && $transport === null) {
            // The panel's web process: the control worker sends it within a minute.
            return new self('', '', null, true);
        }
        if ($key === '') {
            throw new MailException('GhostParse is not configured: set mail.ghostparse.api_key in /etc/managehost/secrets.php');
        }
        return new self($key, rtrim((string) Config::get('mail.ghostparse.api_url', 'https://ghostparse.com'), '/'), $transport);
    }

    /**
     * Send one email. Returns GhostParse's message id.
     * @param list<string> $to
     */
    public function send(string $from, string $fromName, array $to, string $subject, string $text, string $html, ?string $idempotencyKey = null): string
    {
        $to = array_values(array_unique(array_filter($to, static fn ($a) => filter_var($a, FILTER_VALIDATE_EMAIL) !== false)));
        if ($to === []) {
            throw new MailException('No valid recipients');
        }
        if (count($to) > 50) {
            throw new MailException('GhostParse allows at most 50 recipients per email');
        }
        if ($this->queue) {
            return Outbox::queue($from, $fromName, $to, $subject, $text, $html, $idempotencyKey);
        }
        $body = [
            'from' => $fromName !== '' ? ['address' => $from, 'name' => $fromName] : $from,
            'to' => $to,
            'subject' => mb_substr($subject, 0, 998),
            'text' => $text,
            'html' => $html,
            'headers' => ['X-ManageHost' => 'alert'],
        ];
        $headers = ['Authorization: Bearer ' . $this->apiKey, 'Content-Type: application/json', 'Accept: application/json', 'User-Agent: ManageHost'];
        if ($idempotencyKey !== null) {
            $headers[] = 'Idempotency-Key: ' . preg_replace('/[^A-Za-z0-9._:-]/', '', $idempotencyKey);
        }
        $json = json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $url = $this->baseUrl . '/v1/emails';
        [$status, $raw] = $this->transport !== null ? ($this->transport)('POST', $url, $headers, $json) : $this->curl($url, $headers, $json);
        $data = json_decode($raw, true);
        if ($status < 200 || $status >= 300) {
            $code = is_array($data) ? (string) ($data['error'] ?? '') : '';
            $message = is_array($data) ? (string) ($data['message'] ?? '') : '';
            throw new MailException('GhostParse: ' . ($message !== '' ? $message : "HTTP {$status}") . ($code !== '' ? " [{$code}]" : ''), $status, $code);
        }
        return is_array($data) ? (string) ($data['id'] ?? $data['message_id'] ?? '') : '';
    }

    /** @param list<string> $headers @return array{int, string} */
    private function curl(string $url, array $headers, string $body): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST => true, CURLOPT_HTTPHEADER => $headers, CURLOPT_POSTFIELDS => $body,
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20, CURLOPT_CONNECTTIMEOUT => 10,
        ]);
        $raw = curl_exec($ch);
        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new MailException("GhostParse: {$err}");
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return [$status, (string) $raw];
    }
}
