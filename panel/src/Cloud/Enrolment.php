<?php
declare(strict_types=1);

namespace ManageHost\Cloud;

use ManageHost\Core\Database;
use ManageHost\Core\HttpException;
use ManageHost\Nodes\NodeManager;

/**
 * The panel side of a cloud server enrolling itself (no session, no CSRF).
 * Every request needs the server's single-use token, and once the server's
 * address is known it must come from that address. The token is spent when
 * the server registers its key. Nothing served here is secret on its own:
 * the database password in the join bundle is derived from the token.
 */
final class Enrolment
{
    public function __construct(private readonly Database $db)
    {
    }

    /** @return array<string, mixed> the server, once the token and address check out */
    public function verify(int $serverId, string $token, string $ip, bool $needAddress = true, array $states = ['enrolling']): array
    {
        // Katapult servers, and edge and email servers taking on the agent in place (Nodes\AgentEnrol).
        $s = $this->db->first("SELECT * FROM servers WHERE id = ? AND (provider = 'katapult' OR kind IN ('edge','email'))", [$serverId]);
        if ($s === null || !preg_match('/^[0-9a-f]{48}$/D', $token) || $s['enrol_token_hash'] === null
            || !hash_equals((string) $s['enrol_token_hash'], hash('sha256', $token))) {
            throw new HttpException(404, 'Not found');
        }
        if ($s['enrol_expires_at'] !== null && strtotime((string) $s['enrol_expires_at'] . ' UTC') < time()) {
            throw new HttpException(410, 'This enrolment has expired');
        }
        if (!in_array($s['provider_state'], $states, true)) {
            throw new HttpException(425, 'Not ready yet: try again shortly'); // still building at Katapult
        }
        if ($needAddress && !in_array($ip, array_filter([$s['public_ipv4'], $s['public_ipv6'], $s['private_ip'], ...\ManageHost\Nodes\NodeManager::extraIps($s)]), true)) {
            throw new HttpException(403, 'Enrolment must come from the new server itself');
        }
        return $s;
    }

    public function package(int $serverId, string $token, string $ip): string
    {
        $this->verify($serverId, $token, $ip, true, ['enrolling', 'refreshing', 'updating']);
        return $this->file("{$serverId}.tar.gz");
    }

    /** An edge's or email server's one-line install: the script that fetches the package and joins. */
    public function agentScript(int $serverId, string $token, string $ip): string
    {
        $s = $this->verify($serverId, $token, $ip, true, ['enrolling', 'updating']);
        if (!isset(\ManageHost\Nodes\AgentEnrol::INSTALLERS[$s['kind']]) || $s['provider'] === 'katapult') {
            throw new HttpException(404, 'Not found');
        }
        return $s['provider_state'] === 'updating'
            ? \ManageHost\Nodes\AgentEnrol::updateScript($serverId, $token, (string) $s['kind'])
            : \ManageHost\Nodes\AgentEnrol::script($serverId, $token, (string) $s['kind']);
    }

    /** An edge or email server reports its agent update finished: the token is spent. */
    public function updated(int $serverId, string $token, string $ip): void
    {
        $this->verify($serverId, $token, $ip, true, ['updating']);
        $this->db->update('servers', ['enrol_token_hash' => null, 'enrol_expires_at' => null, 'provider_state' => null], 'id = ?', [$serverId]);
        @unlink(CloudNodes::enrolDir() . "/{$serverId}.tar.gz");
    }

    public function bundle(int $serverId, string $token, string $ip): string
    {
        $this->verify($serverId, $token, $ip);
        return trim($this->file("{$serverId}.bundle"));
    }

    /** The server registers its public key: approve it and spend the token. */
    public function register(int $serverId, string $token, string $ip, string $publicKey): void
    {
        $this->verify($serverId, $token, $ip);
        try {
            (new NodeManager($this->db))->approve($serverId, trim($publicKey));
        } catch (\InvalidArgumentException $e) {
            throw new HttpException(422, $e->getMessage());
        }
        $edge = in_array($this->db->scalar('SELECT kind FROM servers WHERE id = ?', [$serverId]), ['edge', 'email'], true);
        $this->db->update('servers', [
            'enrol_token_hash' => null,
            'provider_message' => 'Enrolled; waiting for its first heartbeat',
        ] + ($edge ? ['provider_state' => null, 'enrol_expires_at' => null] : []), 'id = ?', [$serverId]);
        if ($edge) {
            foreach (['tar.gz', 'bundle'] as $ext) {
                @unlink(CloudNodes::enrolDir() . "/{$serverId}.{$ext}");
            }
        }
    }

    /** A restarted server reports its refresh finished (and whether it is about to reboot); the token is spent. */
    public function refreshed(int $serverId, string $token, string $ip, bool $reboot): void
    {
        $this->verify($serverId, $token, $ip, true, ['refreshing']);
        $this->db->update('servers', [
            'enrol_token_hash' => null,
            'provider_refreshed_at' => gmdate('Y-m-d H:i:s'),
            'provider_refresh_reboot' => $reboot ? 1 : 0,
            'provider_message' => $reboot ? 'Refreshed; rebooting for its updates' : 'Refreshed; waiting for its heartbeat',
        ], 'id = ?', [$serverId]);
    }

    private function file(string $name): string
    {
        $path = CloudNodes::enrolDir() . '/' . $name;
        $data = is_file($path) ? file_get_contents($path) : false;
        if ($data === false) {
            throw new HttpException(425, 'Not ready yet: try again shortly');
        }
        return $data;
    }
}
