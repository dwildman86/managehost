<?php

declare(strict_types=1);

namespace ManageHost\Billing;

use ManageHost\Core\Config;
use ManageHost\Core\Database;

/**
 * Cards blocked for fraud (by Stripe's card fingerprint), shared with
 * GhostParse, which bills through the same Stripe account. A fingerprint is
 * the same card on both, so a card either platform blocks is refused by both.
 *
 * - Blocking or unblocking here writes an outbox row. sync() sends the rows in
 *   order to billing.blocklist.peer_url, straight away and then every minute
 *   from the worker, so a peer that was down catches up.
 * - The peer's changes arrive at POST /hooks/blocked-cards with source 'peer'.
 *   They are never sent back, so nothing loops.
 * - An unblock from the peer only lifts the peer's own block. A card blocked
 *   here stays blocked until an admin here lifts it.
 *
 * Each request is signed with billing.blocklist.secret (the same on both):
 *   X-Blocklist-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<raw body>">
 * and refused more than five minutes either side of now. Only the fingerprint
 * and a reason travel; never a customer.
 */
final class CardBlocklist
{
    public const FINGERPRINT = '/^[A-Za-z0-9_-]{6,64}$/D';
    private const TOLERANCE = 300;
    private const BATCH = 100;

    /** @var callable fn(string $url, array $headers, string $body): int HTTP status */
    private $transport;

    /** @param callable|null $transport fn(string $url, list<string> $headers, string $body): int */
    public function __construct(
        private readonly Database $db,
        private readonly string $secret = '',
        private readonly string $peerUrl = '',
        ?callable $transport = null,
    ) {
        $this->transport = $transport ?? self::curl(...);
    }

    public static function fromConfig(Database $db, ?callable $transport = null): self
    {
        return new self($db, (string) Config::get('billing.blocklist.secret', ''), (string) Config::get('billing.blocklist.peer_url', ''), $transport);
    }

    /** Both ends set: changes are shared. */
    public function shared(): bool
    {
        return strlen($this->secret) >= 32 && str_starts_with($this->peerUrl, 'https://');
    }

    public function isBlocked(?string $fingerprint): bool
    {
        return $fingerprint !== null && $fingerprint !== ''
            && $this->db->scalar('SELECT 1 FROM blocked_cards WHERE fingerprint = ?', [$fingerprint]) !== null;
    }

    /** Block a card here (and tell the peer). False if it was already blocked. */
    public function block(string $fingerprint, string $reason, ?int $userId = null): bool
    {
        $n = $this->db->query(
            "INSERT IGNORE INTO blocked_cards (fingerprint, reason, user_id, source, created_at) VALUES (?, ?, ?, 'local', UTC_TIMESTAMP())",
            [$fingerprint, mb_substr($reason, 0, 200), $userId],
        )->rowCount();
        if ($n === 0) {
            return false;
        }
        $this->queue('block', $fingerprint, $reason);
        return true;
    }

    /** Lift a block made here (and tell the peer). A peer's block is lifted on the peer. */
    public function unblock(string $fingerprint): bool
    {
        if ($this->db->query("DELETE FROM blocked_cards WHERE fingerprint = ? AND source = 'local'", [$fingerprint])->rowCount() === 0) {
            return false;
        }
        $this->queue('unblock', $fingerprint, '');
        return true;
    }

    private function queue(string $action, string $fingerprint, string $reason): void
    {
        if (!$this->shared()) {
            return;
        }
        $this->db->insert('card_blocklist_outbox', [
            'fingerprint' => $fingerprint, 'action' => $action, 'reason' => mb_substr($reason, 0, 200),
            'created_at' => gmdate('Y-m-d H:i:s'), 'attempts' => 0,
        ]);
        try {
            $this->sync();
        } catch (\Throwable $e) {
            error_log('card blocklist: ' . $e->getMessage());
        }
    }

    /** Send waiting changes, oldest first, stopping at the first failure so they arrive in order. */
    public function sync(): int
    {
        if (!$this->shared()) {
            return 0;
        }
        $sent = 0;
        foreach ($this->db->all('SELECT id, fingerprint, action, reason FROM card_blocklist_outbox WHERE sent_at IS NULL ORDER BY id LIMIT ' . self::BATCH) as $row) {
            $body = (string) json_encode(['action' => $row['action'], 'fingerprint' => $row['fingerprint'], 'reason' => $row['reason'], 'source' => 'managehost'], JSON_UNESCAPED_SLASHES);
            $error = null;
            try {
                $status = ($this->transport)($this->peerUrl, [
                    'Content-Type: application/json',
                    'X-Blocklist-Signature: ' . self::sign($body, $this->secret),
                    'User-Agent: managehost-blocklist/1.0',
                ], $body);
                if ($status < 200 || $status >= 300) {
                    $error = "HTTP {$status}";
                }
            } catch (\Throwable $e) {
                $error = $e->getMessage();
            }
            if ($error !== null) {
                $this->db->query('UPDATE card_blocklist_outbox SET attempts = attempts + 1, last_error = ? WHERE id = ?', [mb_substr($error, 0, 300), $row['id']]);
                break;
            }
            $this->db->query('UPDATE card_blocklist_outbox SET sent_at = UTC_TIMESTAMP(), attempts = attempts + 1, last_error = NULL WHERE id = ?', [$row['id']]);
            $sent++;
        }
        return $sent;
    }

    /**
     * A change from the peer.
     * @return array{int, array<string, mixed>} HTTP status and the JSON reply
     */
    public function receive(string $body, string $signature, ?int $now = null): array
    {
        if (strlen($this->secret) < 32) {
            return [404, ['error' => 'not found']];
        }
        if (!self::verify($body, $signature, $this->secret, $now)) {
            return [401, ['error' => 'missing, wrong or expired X-Blocklist-Signature']];
        }
        $c = json_decode($body, true);
        $fingerprint = is_array($c) && is_string($c['fingerprint'] ?? null) ? $c['fingerprint'] : '';
        $action = is_array($c) ? ($c['action'] ?? null) : null;
        if (!in_array($action, ['block', 'unblock'], true) || !preg_match(self::FINGERPRINT, $fingerprint)) {
            return [400, ['error' => 'expected an action (block or unblock) and a card fingerprint']];
        }
        if ($action === 'block') {
            $reason = mb_substr('Blocked by GhostParse: ' . (is_string($c['reason'] ?? null) && $c['reason'] !== '' ? $c['reason'] : 'fraud'), 0, 200);
            $n = $this->db->query("INSERT IGNORE INTO blocked_cards (fingerprint, reason, user_id, source, created_at) VALUES (?, ?, NULL, 'peer', UTC_TIMESTAMP())", [$fingerprint, $reason])->rowCount();
        } else {
            $n = $this->db->query("DELETE FROM blocked_cards WHERE fingerprint = ? AND source = 'peer'", [$fingerprint])->rowCount();
        }
        return [200, ['applied' => $n > 0]];
    }

    /** Sent changes are kept 90 days, then removed. */
    public static function prune(Database $db): void
    {
        $db->query('DELETE FROM card_blocklist_outbox WHERE sent_at IS NOT NULL AND sent_at < UTC_TIMESTAMP() - INTERVAL 90 DAY');
    }

    public static function sign(string $body, string $secret, ?int $t = null): string
    {
        $t ??= time();
        return "t={$t},v1=" . hash_hmac('sha256', "{$t}.{$body}", $secret);
    }

    public static function verify(string $body, string $header, string $secret, ?int $now = null): bool
    {
        if ($secret === '') {
            return false;
        }
        $t = null;
        $sigs = [];
        foreach (explode(',', $header) as $part) {
            [$k, $v] = array_pad(explode('=', trim($part), 2), 2, '');
            if ($k === 't' && ctype_digit($v)) {
                $t = (int) $v;
            } elseif ($k === 'v1' && $v !== '') {
                $sigs[] = $v;
            }
        }
        if ($t === null || $sigs === [] || abs(($now ?? time()) - $t) > self::TOLERANCE) {
            return false;
        }
        $expected = hash_hmac('sha256', "{$t}.{$body}", $secret);
        foreach ($sigs as $s) {
            if (hash_equals($expected, $s)) {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $headers */
    private static function curl(string $url, array $headers, string $body): int
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
        ]);
        if (curl_exec($ch) === false) {
            $e = curl_error($ch);
            throw new \RuntimeException("GhostParse didn't answer: {$e}");
        }
        return (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    }
}
