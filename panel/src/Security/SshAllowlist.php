<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Cloud\KatapultClient;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * Who may reach SSH/SFTP at all. The servers' Katapult security group only
 * lets port 22 in from the addresses on one address list
 * (katapult.ssh_address_list). Customers add the addresses they connect from
 * here; the control worker puts them on that list and takes them off again
 * when they're removed or expire.
 *
 * Getting past the firewall isn't getting in: sshd still only accepts the
 * site's own keys (no passwords), and the account only reaches its own sites.
 *
 * Only entries this class made are ever changed at Katapult: their name
 * starts "ManageHost SSH". Anything else on the list (the team's own
 * addresses, the control server) is left alone.
 */
final class SshAllowlist
{
    public const MAX_PER_ACCOUNT = 10;
    public const NAME_PREFIX = 'ManageHost SSH';
    /** Choices offered for how long an address stays (days; 0 = until removed). */
    public const DURATIONS = [0 => 'Until I remove it', 30 => '30 days', 1 => '24 hours'];
    /** How long an address that couldn't be added waits before it's tried again (seconds). */
    public const RETRY_AFTER = 600;

    /** @var (callable(): KatapultClient)|null */
    private $client;

    /** @param (callable(): KatapultClient)|null $client tests pass their own */
    public function __construct(private readonly Database $db, ?callable $client = null)
    {
        $this->client = $client;
    }

    public static function listId(): string
    {
        return trim((string) Config::get('katapult.ssh_address_list', ''));
    }

    /**
     * Whether the allowlist is in use: a list is configured. Only the list is checked: the
     * Katapult token lives in secrets.php, which the panel's web process can't read, so
     * requiring it here hid the allowlist from every site page. The worker (root) needs it
     * to sync, and says so on each address if it's missing.
     */
    public static function enabled(): bool
    {
        return self::listId() !== '';
    }

    /** @return list<array<string, mixed>> */
    public function forAccount(int $accountId): array
    {
        return $this->db->all("SELECT * FROM ssh_allowed_addresses WHERE user_id = ? AND status <> 'removing' ORDER BY id", [$accountId]);
    }

    /**
     * A single address, or a small network. Returns it as stored.
     * @throws ValidationException
     */
    public static function normalize(string $input): string
    {
        $a = strtolower(trim($input));
        $bits = null;
        if (str_contains($a, '/')) {
            [$a, $b] = explode('/', $a, 2);
            if (!ctype_digit($b)) {
                throw new ValidationException(['address' => 'That isn\'t an IP address.']);
            }
            $bits = (int) $b;
        }
        $v4 = filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $v6 = !$v4 && filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        if (!$v4 && !$v6) {
            throw new ValidationException(['address' => 'That isn\'t an IP address.']);
        }
        if (filter_var($a, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            throw new ValidationException(['address' => 'That\'s a private or reserved address. Add the public address you connect from.']);
        }
        $max = $v4 ? 32 : 128;
        $min = $v4 ? 24 : 48; // at most 256 IPv4 addresses, or one IPv6 site
        if ($bits !== null && ($bits < $min || $bits > $max)) {
            throw new ValidationException(['address' => $v4 ? 'A network can be at most a /24 (256 addresses).' : 'An IPv6 network can be at most a /48.']);
        }
        $a = (string) inet_ntop((string) inet_pton($a));
        if ($bits === null || $bits === $max) {
            return $a;
        }
        // The network's own address, so 203.0.113.9/24 is stored as 203.0.113.0/24.
        $bin = (string) inet_pton($a);
        $mask = str_repeat("\xff", intdiv($bits, 8)) . ($bits % 8 ? chr((0xff << (8 - $bits % 8)) & 0xff) : '');
        $mask = str_pad($mask, strlen($bin), "\0");
        return inet_ntop($bin & $mask) . "/{$bits}";
    }

    /** Add an address for an account. Returns the row id. */
    public function add(int $accountId, string $address, string $label, int $days, ?int $actorId, ?int $now = null): int
    {
        if (!self::enabled()) {
            throw new ValidationException(['address' => 'The SSH allowlist isn\'t set up on this platform.']);
        }
        $now ??= time();
        $address = self::normalize($address);
        if (!array_key_exists($days, self::DURATIONS)) {
            $days = 0;
        }
        $existing = $this->db->first("SELECT id, status FROM ssh_allowed_addresses WHERE user_id = ? AND address = ?", [$accountId, $address]);
        if ($existing && $existing['status'] !== 'removing') {
            throw new ValidationException(['address' => 'That address is already on your list.']);
        }
        if ((int) $this->db->scalar("SELECT COUNT(*) FROM ssh_allowed_addresses WHERE user_id = ? AND status <> 'removing'", [$accountId]) >= self::MAX_PER_ACCOUNT) {
            throw new ValidationException(['address' => 'You can have at most ' . self::MAX_PER_ACCOUNT . ' addresses. Remove one you no longer use.']);
        }
        $row = [
            'user_id' => $accountId, 'address' => $address,
            'label' => mb_substr(trim($label) !== '' ? trim($label) : 'Added ' . gmdate('j M Y', $now), 0, 100),
            'status' => 'adding', 'entry_id' => null, 'error' => null,
            'expires_at' => $days > 0 ? gmdate('Y-m-d H:i:s', $now + $days * 86400) : null,
            'created_by' => $actorId, 'created_at' => gmdate('Y-m-d H:i:s', $now), 'synced_at' => null,
        ];
        if ($existing) {
            // Removed but not yet taken off the list: keep it on instead.
            $this->db->update('ssh_allowed_addresses', $row, 'id = ?', [$existing['id']]);
            return (int) $existing['id'];
        }
        return $this->db->insert('ssh_allowed_addresses', $row);
    }

    /** Take an address off (the worker removes it at Katapult). $accountId null: any account (admins). */
    public function remove(int $id, ?int $accountId): bool
    {
        $sql = "UPDATE ssh_allowed_addresses SET status = 'removing' WHERE id = ?";
        $params = [$id];
        if ($accountId !== null) {
            $sql .= ' AND user_id = ?';
            $params[] = $accountId;
        }
        return $this->db->query($sql, $params)->rowCount() > 0;
    }

    /** Whether there's anything for the worker to do. */
    public function pending(?int $now = null): bool
    {
        return (bool) $this->db->scalar(
            "SELECT 1 FROM ssh_allowed_addresses WHERE status IN ('adding','removing') OR (status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?)"
            . " OR (status = 'failed' AND (synced_at IS NULL OR synced_at <= ?)) LIMIT 1",
            [gmdate('Y-m-d H:i:s', $now ?? time()), gmdate('Y-m-d H:i:s', ($now ?? time()) - self::RETRY_AFTER)],
        );
    }

    /**
     * Bring the Katapult list into line: add what's waiting, remove what's
     * removed or expired, and (with $reconcile) remove entries of ours that
     * nothing here asks for any more. Returns lines describing what changed.
     * @return list<string>
     */
    public function sync(bool $reconcile = false, ?int $now = null): array
    {
        if (!self::enabled()) {
            return [];
        }
        $now ??= time();
        $at = gmdate('Y-m-d H:i:s', $now);
        $this->db->query("UPDATE ssh_allowed_addresses SET status = 'removing' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?", [$at]);
        if (!$reconcile && !$this->pending($now)) {
            return [];
        }
        if ($this->client === null && (string) Config::get('katapult.api_token', '') === '') {
            $this->db->query("UPDATE ssh_allowed_addresses SET status = 'failed', error = ?, synced_at = ? WHERE status = 'adding' OR (status = 'failed' AND (synced_at IS NULL OR synced_at <= ?))",
                ['the Katapult API token isn\'t set on the control server (secrets.php)', $at, gmdate('Y-m-d H:i:s', $now - self::RETRY_AFTER)]);
            return [];
        }
        $list = self::listId();
        $out = [];
        $retryBefore = gmdate('Y-m-d H:i:s', $now - self::RETRY_AFTER);
        try {
            $api = $this->client !== null ? ($this->client)() : KatapultClient::fromConfig();
            $entries = $api->addressListEntries($list);
        } catch (\Throwable $ex) {
            // Katapult unreachable, the token refused or the list not found: say so on each
            // address waiting to go on, instead of leaving it "Adding…" with the reason only in
            // the worker's log. They're tried again in RETRY_AFTER.
            $this->db->query(
                "UPDATE ssh_allowed_addresses SET status = 'failed', error = ?, synced_at = ? WHERE status = 'adding' OR (status = 'failed' AND (synced_at IS NULL OR synced_at <= ?))",
                [mb_substr('Katapult: ' . $ex->getMessage(), 0, 255), $at, $retryBefore],
            );
            return ["could not read the Katapult list: {$ex->getMessage()}"];
        }
        $ours = static fn (array $e): bool => str_starts_with((string) ($e['name'] ?? ''), self::NAME_PREFIX);
        $find = static function (string $address) use (&$entries): ?array {
            foreach ($entries as $e) {
                if (\ManageHost\Cloud\CloudNodes::sameAddress((string) ($e['address'] ?? ''), $address)) {
                    return $e;
                }
            }
            return null;
        };

        foreach ($this->db->all("SELECT * FROM ssh_allowed_addresses WHERE status = 'removing' ORDER BY id") as $r) {
            $stillWanted = (bool) $this->db->scalar("SELECT 1 FROM ssh_allowed_addresses WHERE address = ? AND id <> ? AND status IN ('adding','active','failed') LIMIT 1", [$r['address'], $r['id']]);
            $e = $find((string) $r['address']);
            try {
                if (!$stillWanted && $e !== null && $ours($e) && isset($e['id'])) {
                    $api->deleteAddressListEntry((string) $e['id']);
                    $entries = array_values(array_filter($entries, static fn ($x) => ($x['id'] ?? null) !== $e['id']));
                    $out[] = "removed {$r['address']} (account #{$r['user_id']})";
                }
                $this->db->query('DELETE FROM ssh_allowed_addresses WHERE id = ?', [$r['id']]);
            } catch (\Throwable $ex) {
                $this->db->update('ssh_allowed_addresses', ['error' => mb_substr($ex->getMessage(), 0, 255)], 'id = ?', [$r['id']]);
            }
        }

        foreach ($this->db->all("SELECT * FROM ssh_allowed_addresses WHERE status IN ('adding','failed') ORDER BY id") as $r) {
            if ($r['status'] === 'failed' && !$reconcile && $r['synced_at'] !== null && (string) $r['synced_at'] > $retryBefore) {
                continue; // tried again after RETRY_AFTER (and at every hourly check)
            }
            try {
                $e = $find((string) $r['address']);
                if ($e === null) {
                    $e = $api->addAddressListEntry($list, (string) $r['address'], self::NAME_PREFIX . " #{$r['id']} (account {$r['user_id']})");
                    $entries[] = $e;
                    $out[] = "added {$r['address']} (account #{$r['user_id']})";
                }
                $this->db->update('ssh_allowed_addresses', ['status' => 'active', 'entry_id' => $ours($e) ? (string) ($e['id'] ?? '') : null, 'error' => null, 'synced_at' => $at], 'id = ?', [$r['id']]);
            } catch (\Throwable $ex) {
                $this->db->update('ssh_allowed_addresses', ['status' => 'failed', 'error' => mb_substr($ex->getMessage(), 0, 255), 'synced_at' => $at], 'id = ?', [$r['id']]);
                $out[] = "could not add {$r['address']}: {$ex->getMessage()}";
            }
        }

        if ($reconcile) {
            $wanted = array_column($this->db->all("SELECT address FROM ssh_allowed_addresses WHERE status IN ('adding','active','failed')"), 'address');
            foreach ($entries as $e) {
                if (!$ours($e) || !isset($e['id'])) {
                    continue;
                }
                $keep = false;
                foreach ($wanted as $w) {
                    $keep = $keep || \ManageHost\Cloud\CloudNodes::sameAddress((string) ($e['address'] ?? ''), (string) $w);
                }
                if (!$keep) {
                    $api->deleteAddressListEntry((string) $e['id']);
                    $out[] = "removed {$e['address']}: nothing here asks for it";
                }
            }
        }
        return $out;
    }
}
