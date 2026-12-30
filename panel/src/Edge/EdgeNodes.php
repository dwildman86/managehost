<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;

/**
 * The WILDYE edge servers: adding one (its key is shown once), pausing,
 * retiring, and the secrets every edge shares.
 */
final class EdgeNodes
{
    /** No signed request for this long: the edge server is shown (and alerted) as offline. */
    public const OFFLINE_SECONDS = 300;

    public function __construct(private readonly Database $db)
    {
    }

    /** @return array<string, mixed> */
    public static function config(): array
    {
        return array_replace([
            'acme_email' => '',
            'interval_seconds' => 30,
            'attack_rps' => 400,
            'ttl' => 120,
        ], (array) Config::get('edge_firewall', []));
    }

    /** The address edges call: the panel's own, unless set. */
    public static function controlUrl(): string
    {
        $url = (string) (self::config()['control_url'] ?? '');
        if ($url === '') {
            $domain = (string) Config::get('app.panel_domain', '');
            $url = $domain !== '' ? "https://{$domain}/edge/v1" : '';
        }
        return rtrim($url, '/');
    }

    /**
     * Add an edge server. Returns its row and its key, which isn't shown again.
     * @return array{0: array<string, mixed>, 1: string}
     */
    public function add(string $name, string $ipv4, string $ipv6 = ''): array
    {
        $name = strtolower(trim($name));
        $ipv4 = trim($ipv4);
        $ipv6 = trim($ipv6);
        $errors = [];
        if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $name)) {
            $errors['name'] = 'Use letters, digits and dashes (for example edge-lon-1).';
        } elseif ($this->db->scalar('SELECT 1 FROM edge_nodes WHERE name = ?', [$name])) {
            $errors['name'] = 'There is already an edge server with this name.';
        }
        if (!filter_var($ipv4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            $errors['ipv4'] = 'Enter the server\'s public IPv4 address.';
        } elseif ($this->db->scalar("SELECT 1 FROM edge_nodes WHERE ipv4 = ? AND status <> 'retired'", [$ipv4])) {
            $errors['ipv4'] = 'Another edge server has this address.';
        }
        if ($ipv6 !== '' && !filter_var($ipv6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            $errors['ipv6'] = 'Enter a public IPv6 address, or leave it empty.';
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        $key = bin2hex(random_bytes(32));
        $id = $this->db->insert('edge_nodes', [
            'name' => $name, 'ipv4' => $ipv4, 'ipv6' => $ipv6 !== '' ? $ipv6 : null, 'node_key' => $key,
            'status' => 'new', 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->settings();
        return [$this->db->first('SELECT * FROM edge_nodes WHERE id = ?', [$id]), $key];
    }

    /** A new key: the old one stops working at once. */
    public function rotateKey(int $id): string
    {
        $key = bin2hex(random_bytes(32));
        $this->db->update('edge_nodes', ['node_key' => $key], 'id = ?', [$id]);
        return $key;
    }

    /** Paused: DNS stops pointing at it (it keeps its config). Active again: back in DNS. */
    public function setStatus(int $id, string $status): void
    {
        if (!in_array($status, ['active', 'paused', 'retired'], true)) {
            throw new ValidationException(['status' => 'Unknown status.']);
        }
        if ($status !== 'active') {
            $others = (int) $this->db->scalar("SELECT COUNT(*) FROM edge_nodes WHERE status = 'active' AND id <> ?", [$id]);
            $using = (int) $this->db->scalar("SELECT COUNT(*) FROM sites WHERE edge = 'wildye' OR edge_target = 'wildye'");
            if ($others === 0 && $using > 0) {
                throw new ValidationException(['status' => "{$using} site(s) use the WILDYE firewall and this is the only edge server in service. Move them to Cloudflare first, or add another edge server."]);
            }
        }
        $this->db->update('edge_nodes', ['status' => $status], 'id = ?', [$id]);
        if ($status === 'retired') {
            // Its agent too: the control worker takes away its database access (Worker, each minute).
            $this->db->query("UPDATE servers s JOIN edge_nodes e ON e.server_id = s.id SET s.status = 'retired', s.public_key = NULL, s.provider_state = 'revoking' WHERE e.id = ? AND s.kind = 'edge'", [$id]);
        }
    }

    /** @return list<array<string, mixed>> */
    public function all(): array
    {
        return $this->db->all("SELECT * FROM edge_nodes WHERE status <> 'retired' ORDER BY name");
    }

    /** Edge servers that visitors are sent to. @return list<array<string, mixed>> */
    public function inService(): array
    {
        return $this->db->all("SELECT * FROM edge_nodes WHERE status = 'active' ORDER BY name");
    }

    /** @param array<string, mixed> $node */
    public static function online(array $node, ?int $now = null): bool
    {
        return $node['last_seen_at'] !== null && strtotime($node['last_seen_at'] . ' UTC') >= ($now ?? time()) - self::OFFLINE_SECONDS;
    }

    /** The shared secrets, made the first time. @return array{origin_key: string, challenge_secret: string} */
    public function settings(): array
    {
        $row = $this->db->first('SELECT origin_key, challenge_secret FROM edge_settings WHERE id = 1');
        if ($row === null) {
            $this->db->query(
                'INSERT IGNORE INTO edge_settings (id, origin_key, challenge_secret, updated_at) VALUES (1, ?, ?, ?)',
                [bin2hex(random_bytes(32)), bin2hex(random_bytes(32)), gmdate('Y-m-d H:i:s')],
            );
            $row = $this->db->first('SELECT origin_key, challenge_secret FROM edge_settings WHERE id = 1');
        }
        return ['origin_key' => (string) $row['origin_key'], 'challenge_secret' => (string) $row['challenge_secret']];
    }

    /** The addresses of every edge server not retired: the sites' servers trust these. @return list<string> */
    public function addresses(): array
    {
        $out = [];
        foreach ($this->db->all("SELECT ipv4, ipv6 FROM edge_nodes WHERE status <> 'retired' ORDER BY id") as $n) {
            $out[] = (string) $n['ipv4'];
            if ($n['ipv6']) {
                $out[] = (string) $n['ipv6'];
            }
        }
        return $out;
    }
}
