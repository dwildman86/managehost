<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * Platform-wide IP bans enforced at Cloudflare's edge. Bans go into the
 * account-level IP list that every zone's "blocklist" rule references, so a
 * ban from fail2ban on one site protects every site on the platform.
 */
final class Firewall
{
    public function __construct(private readonly Database $db, private readonly Client $cf)
    {
    }

    /**
     * Cloudflare lists hold IPv4 addresses/CIDRs and IPv6 CIDRs of /64 or
     * shorter; single IPv6 addresses are widened to their /64.
     */
    public static function normalize(string $input): ?string
    {
        $input = trim($input);
        [$addr, $prefix] = str_contains($input, '/') ? explode('/', $input, 2) : [$input, null];
        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if ($prefix === null || $prefix === '32') {
                return $addr;
            }
            if (!ctype_digit($prefix) || (int) $prefix < 8 || (int) $prefix > 32) {
                return null;
            }
            $mask = -1 << (32 - (int) $prefix);
            return long2ip(ip2long($addr) & $mask) . '/' . (int) $prefix;
        }
        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $bits = $prefix === null ? 64 : (ctype_digit($prefix) ? min(64, (int) $prefix) : -1);
            if ($bits < 12) {
                return null;
            }
            $bin = inet_pton($addr);
            $out = '';
            for ($i = 0; $i < 16; $i++) {
                $keep = max(0, min(8, $bits - $i * 8));
                $out .= chr(ord($bin[$i]) & (0xFF << (8 - $keep)) & 0xFF);
            }
            return inet_ntop($out) . '/' . $bits;
        }
        return null;
    }

    /** Refuse to ban addresses that would lock out the platform itself. */
    public static function protectedReason(string $cidr): ?string
    {
        $addr = explode('/', $cidr)[0];
        if (!filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return 'private or reserved address';
        }
        foreach (array_filter([Config::get('server.ipv4'), Config::get('server.ipv6')]) as $own) {
            if (self::contains($cidr, (string) $own)) {
                return "this server's own address";
            }
        }
        foreach (array_filter(array_map('trim', @file('/etc/managehost/cloudflare-ips.txt') ?: [])) as $range) {
            if (self::contains($range, $addr)) {
                return 'a Cloudflare edge address';
            }
        }
        foreach ((array) Config::get('firewall.allowlist', []) as $allowed) {
            if (self::contains((string) $allowed, $addr) || self::contains($cidr, explode('/', (string) $allowed)[0])) {
                return 'on the firewall allowlist';
            }
        }
        return null;
    }

    public function ban(string $ip, string $reason, string $source = 'manual', ?int $ttlSeconds = null, ?int $actor = null): string
    {
        $cidr = self::normalize($ip) ?? throw new ValidationException(['ip' => 'Enter an IPv4/IPv6 address or CIDR range.']);
        if ($why = self::protectedReason($cidr)) {
            throw new ValidationException(['ip' => "Refusing to ban {$cidr}: {$why}."]);
        }
        $existing = $this->db->first('SELECT * FROM blocked_ips WHERE ip = ?', [$cidr]);
        if ($existing === null && $ttlSeconds !== null && $ttlSeconds > 0 && in_array($source, self::ESCALATING, true)) {
            $ttlSeconds = $this->escalate($cidr, $ttlSeconds, time());
            $reason .= ' [ban ' . self::duration($ttlSeconds) . ']';
        }
        $expires = $ttlSeconds !== null && $ttlSeconds > 0 ? gmdate('Y-m-d H:i:s', time() + $ttlSeconds) : null;
        $list = $this->list();

        if ($existing === null || !$existing['cf_item_id']) {
            $comment = mb_substr("{$source}: {$reason}", 0, 100);
            $this->cf->addListItems($list['id'], [['ip' => $cidr, 'comment' => $comment]]);
        }
        $itemId = $existing['cf_item_id'] ?? $this->findItemId($list['id'], $cidr);
        $row = ['reason' => mb_substr($reason, 0, 255), 'cf_item_id' => $itemId];
        if ($existing === null) {
            $this->db->insert('blocked_ips', $row + ['ip' => $cidr, 'source' => $source, 'expires_at' => $expires, 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s')]);
        } else {
            // A manual (permanent) ban always wins over a temporary fail2ban one.
            if ($source === 'manual') {
                $row += ['source' => 'manual', 'expires_at' => $expires];
            } elseif (in_array($existing['source'], ['fail2ban', ...self::ESCALATING], true)) {
                $row['expires_at'] = $expires;
            }
            $this->db->update('blocked_ips', $row, 'id = ?', [$existing['id']]);
        }
        return $cidr;
    }

    /** Automatic bans: each one for an address lasts twice as long as the one before. */
    public const ESCALATING = ['waf', 'probe', 'canary', 'correlation', 'edge'];
    /** Strikes are forgotten after this long without a ban. */
    public const STRIKE_MEMORY = 30 * 86400;
    public const MAX_BAN = 30 * 86400;

    /**
     * Double the ban for an address that comes back: base, 2x, 4x… up to 30 days
     * (never shorter than the base). Records the strike.
     */
    public function escalate(string $cidr, int $base, int $now): int
    {
        $row = $this->db->first('SELECT strikes, last_at FROM ban_strikes WHERE ip = ?', [$cidr]);
        $strikes = $row !== null && strtotime($row['last_at'] . ' UTC') >= $now - self::STRIKE_MEMORY ? (int) $row['strikes'] : 0;
        $at = gmdate('Y-m-d H:i:s', $now);
        if ($row === null) {
            $this->db->insert('ban_strikes', ['ip' => $cidr, 'strikes' => 1, 'last_at' => $at]);
        } else {
            $this->db->update('ban_strikes', ['strikes' => $strikes + 1, 'last_at' => $at], 'ip = ?', [$cidr]);
        }
        return max($base, min(self::MAX_BAN, $base * (2 ** min($strikes, 20))));
    }

    public static function duration(int $seconds): string
    {
        return match (true) {
            $seconds >= 86400 => round($seconds / 86400, 1) . ' days',
            $seconds >= 3600 => round($seconds / 3600, 1) . ' hours',
            default => (int) round($seconds / 60) . ' minutes',
        };
    }

    public static function pruneStrikes(Database $db, ?int $now = null): void
    {
        $db->query('DELETE FROM ban_strikes WHERE last_at < ?', [gmdate('Y-m-d H:i:s', ($now ?? time()) - self::STRIKE_MEMORY)]);
    }

    /** @return bool whether a ban was removed */
    public function unban(string $ip, ?string $onlySource = null): bool
    {
        $cidr = self::normalize($ip) ?? throw new ValidationException(['ip' => 'Not a valid address.']);
        $row = $this->db->first('SELECT * FROM blocked_ips WHERE ip = ?', [$cidr]);
        if ($row === null || ($onlySource !== null && $row['source'] !== $onlySource)) {
            return false; // e.g. fail2ban expiring a ban an admin has since made permanent
        }
        $list = $this->list();
        $itemId = $row['cf_item_id'] ?: $this->findItemId($list['id'], $cidr);
        if ($itemId) {
            $this->cf->deleteListItems($list['id'], [$itemId]);
        }
        $this->db->query('DELETE FROM blocked_ips WHERE id = ?', [$row['id']]);
        return true;
    }

    /** Remove bans whose time is up. @return int number removed */
    public function expire(): int
    {
        $count = 0;
        foreach ($this->db->all('SELECT ip FROM blocked_ips WHERE expires_at IS NOT NULL AND expires_at < UTC_TIMESTAMP()') as $row) {
            $count += $this->unban($row['ip']) ? 1 : 0;
        }
        return $count;
    }

    /**
     * Make the Cloudflare list match the database exactly.
     * @return array{added: int, removed: int}
     */
    public function reconcile(): array
    {
        $list = $this->list();
        $remote = [];
        foreach ($this->cf->listItems($list['id']) as $item) {
            $remote[(string) $item['ip']] = (string) $item['id'];
        }
        $local = array_column($this->db->all('SELECT ip, reason, source FROM blocked_ips'), null, 'ip');
        $add = array_values(array_map(static fn ($r) => ['ip' => $r['ip'], 'comment' => mb_substr("{$r['source']}: {$r['reason']}", 0, 100)], array_diff_key($local, $remote)));
        $remove = array_values(array_diff_key($remote, $local));
        if ($add) {
            $this->cf->addListItems($list['id'], $add);
        }
        $this->cf->deleteListItems($list['id'], $remove);
        foreach ($this->cf->listItems($list['id']) as $item) {
            $this->db->update('blocked_ips', ['cf_item_id' => $item['id']], 'ip = ?', [$item['ip']]);
        }
        return ['added' => count($add), 'removed' => count($remove)];
    }

    /** @return array<string, mixed> */
    private function list(): array
    {
        return $this->cf->ensureIpList(SecurityManager::LIST_NAME, 'Managed by ManageHost: IPs banned by fail2ban, the WAF and administrators');
    }

    private function findItemId(string $listId, string $cidr): ?string
    {
        foreach ($this->cf->listItems($listId, explode('/', $cidr)[0]) as $item) {
            if ((string) $item['ip'] === $cidr) {
                return (string) $item['id'];
            }
        }
        return null;
    }

    public static function contains(string $range, string $ip): bool
    {
        [$net, $bits] = str_contains($range, '/') ? explode('/', $range, 2) : [$range, null];
        $a = @inet_pton($net);
        $b = @inet_pton($ip);
        if ($a === false || $b === false || strlen($a) !== strlen($b)) {
            return false;
        }
        $bits = $bits === null ? strlen($a) * 8 : (int) $bits;
        for ($i = 0; $i < strlen($a) && $bits > 0; $i++, $bits -= 8) {
            $mask = $bits >= 8 ? 0xFF : (0xFF << (8 - $bits)) & 0xFF;
            if ((ord($a[$i]) & $mask) !== (ord($b[$i]) & $mask)) {
                return false;
            }
        }
        return true;
    }
}
