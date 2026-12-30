<?php
declare(strict_types=1);

namespace ManageHost\Nodes;

use ManageHost\Cloud\CloudNodes;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;
use PDO;

/**
 * Put the ManageHost agent on a server that's already in service, in place: a WILDYE edge
 * (wildye-firewall) or the API email server (GhostParse). Nothing is rebuilt, and nothing the
 * server runs is restarted. On control (as root):
 *
 *   mh edge agent <edge name>
 *   mh email agent <name> --ipv4=<address>
 *
 * makes (or reuses) the server row, lets the server reach the control database (TLS,
 * firewalled to its address), and prints one command to run on it:
 *
 *   curl -fsS https://<panel>/enrol/<id>/<token>/agent | sudo bash
 *
 * The token works once, only from the server's own address, for a day. The server fetches the
 * ManageHost code and its join bundle, installs its agent (installer/edge-agent.sh or
 * installer/email-agent.sh) and registers its node key, which approves it.
 *
 * Updating the agent later works the same way (`mh edge agent <name> --update`, `mh email agent
 * <name> --update`): one command on the server fetches this control server's ManageHost code and
 * runs its installer with --update. Its key and database access stay as they are.
 */
final class AgentEnrol
{
    public const TTL = 86400;
    public const INSTALLERS = ['edge' => 'edge-agent.sh', 'email' => 'email-agent.sh'];

    public function __construct(private readonly Database $db, private readonly System $system, private readonly PDO $admin)
    {
    }

    /** A WILDYE edge from the Edge list. @return array{server_id: int, command: string, name: string} */
    public function edge(string $edgeName): array
    {
        $edge = $this->db->first("SELECT * FROM edge_nodes WHERE (name = ? OR id = ?) AND status <> 'retired'", [$edgeName, ctype_digit($edgeName) ? (int) $edgeName : 0])
            ?? throw new ProvisioningException("No edge server called {$edgeName}");
        $serverId = $edge['server_id'] !== null && $this->db->scalar('SELECT 1 FROM servers WHERE id = ?', [$edge['server_id']]) ? (int) $edge['server_id'] : null;
        if ($serverId === null) {
            $name = strtolower((string) $edge['name']);
            $name = str_starts_with($name, 'edge') ? $name : 'edge-' . preg_replace('/[^a-z0-9-]/', '-', $name);
            $serverId = $this->newServer(mb_substr($name, 0, 63), 'edge', (string) $edge['ipv4'], $edge['ipv6'] ?: null);
            $this->db->update('edge_nodes', ['server_id' => $serverId], 'id = ?', [$edge['id']]);
        }
        return $this->start($serverId, (string) $edge['name']);
    }

    /**
     * The API email server (GhostParse): an existing email server by name, or a new one with
     * its addresses. Each of --ipv4 and --ipv6 may list several, comma-separated: the first of
     * each is the server's address, and it may send from any of them.
     * @return array{server_id: int, command: string, name: string}
     */
    public function email(string $name, ?string $ipv4 = null, ?string $ipv6 = null): array
    {
        $name = strtolower(trim($name));
        $v4 = $ipv4 === null ? [] : array_values(array_filter(array_map('trim', explode(',', $ipv4))));
        $v6 = $ipv6 === null ? [] : array_values(array_filter(array_map('trim', explode(',', $ipv6))));
        foreach ($v4 as $ip) {
            Validator::ipv4($ip) || throw new ProvisioningException("Not an IPv4 address: {$ip}");
        }
        foreach ($v6 as $ip) {
            Validator::ipv6($ip) || throw new ProvisioningException("Not an IPv6 address: {$ip}");
        }
        $ipv4 = $v4[0] ?? null;
        $ipv6 = $v6[0] ?? null;
        $extra = implode(',', array_merge(array_slice($v4, 1), array_slice($v6, 1))) ?: null;
        $row = $this->db->first("SELECT * FROM servers WHERE name = ? AND status <> 'retired'", [$name]);
        if ($row !== null && $row['kind'] !== 'email') {
            throw new ProvisioningException("{$name} is a " . ($row['kind'] === 'edge' ? 'edge' : 'web') . ' server, not an email server');
        }
        if ($row === null) {
            if (!preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/', $name)) {
                throw new ProvisioningException('Name: lowercase letters, digits and hyphens.');
            }
            if ($ipv4 === null) {
                throw new ProvisioningException('A new email server needs its public addresses: --ipv4=<address>[,<address>…] (and --ipv6=… if it has any)');
            }
            $id = $this->newServer($name, 'email', $ipv4, $ipv6);
            $this->db->update('servers', ['extra_ips' => $extra], 'id = ?', [$id]);
        } else {
            $id = (int) $row['id'];
            if ($ipv4 !== null) {
                $this->db->update('servers', ['public_ipv4' => $ipv4, 'public_ipv6' => $ipv6 ?? $row['public_ipv6'], 'extra_ips' => $extra], 'id = ?', [$id]);
            }
        }
        return $this->start($id, $name);
    }

    private function newServer(string $name, string $kind, string $ipv4, ?string $ipv6): int
    {
        return (int) $this->db->insert('servers', [
            'name' => $name, 'role' => 'node', 'kind' => $kind, 'status' => 'pending',
            'public_ipv4' => $ipv4, 'public_ipv6' => $ipv6,
            // Security fixes in the window, never a reboot by surprise: mail and the edges keep serving.
            'auto_reboot' => 0, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /** @return array{server_id: int, command: string, name: string} */
    private function start(int $serverId, string $label): array
    {
        $s = $this->db->first('SELECT * FROM servers WHERE id = ?', [$serverId]) ?? throw new ProvisioningException("No server #{$serverId}");
        if ($s['public_key'] !== null && $s['status'] === 'active') {
            throw new ProvisioningException("{$label} already runs the agent (server #{$serverId}). To update it: mh {$s['kind']} agent {$label} --update");
        }
        $token = bin2hex(random_bytes(24));
        $this->db->update('servers', [
            'enrol_token_hash' => hash('sha256', $token),
            'enrol_expires_at' => gmdate('Y-m-d H:i:s', time() + self::TTL),
            'provider_state' => 'enrolling',
            'provider_message' => 'Waiting for the agent to be installed on it',
        ], 'id = ?', [$serverId]);
        $bundle = (new NodeManager($this->db, $this->admin))->prepareEnrolment($serverId, (string) $s['public_ipv4'], $s['public_ipv6'] ?: null, null, $token);
        (new CloudNodes($this->db, new JobQueue($this->db), $this->system, $this->admin))->writePackage($serverId, $bundle, null);
        if (is_executable('/usr/sbin/ufw')) {
            $port = (string) (int) Config::get('cluster.db_port', 3306);
            foreach (array_filter([(string) $s['public_ipv4'], (string) ($s['public_ipv6'] ?? ''), ...NodeManager::extraIps($s)]) as $ip) {
                $this->system->run(['/usr/sbin/ufw', 'allow', 'proto', 'tcp', 'from', $ip, 'to', 'any', 'port', $port, 'comment', "managehost {$s['kind']} {$serverId}"], false);
            }
        }
        return ['server_id' => $serverId, 'name' => $label, 'command' => 'curl -fsS ' . escapeshellarg(self::base($serverId, $token) . '/agent') . ' | sudo bash'];
    }

    /**
     * Update the agent on an edge or email server that already runs it: a single-use, address-locked
     * command that fetches this control server's code. @return array{server_id: int, command: string, name: string}
     */
    public function update(string $name, string $kind): array
    {
        $s = $kind === 'edge'
            ? $this->db->first("SELECT s.* FROM servers s LEFT JOIN edge_nodes e ON e.server_id = s.id WHERE s.kind = 'edge' AND s.status <> 'retired' AND (s.name = ? OR e.name = ?) LIMIT 1", [$name, $name])
            : $this->db->first("SELECT * FROM servers WHERE kind = 'email' AND status <> 'retired' AND name = ?", [strtolower(trim($name))]);
        if ($s === null) {
            throw new ProvisioningException("No {$kind} server called {$name}");
        }
        if ($s['public_key'] === null || $s['status'] !== 'active') {
            throw new ProvisioningException("{$name} doesn't run the agent yet: run mh {$kind} agent {$name} to add it");
        }
        if ($s['provider_state'] !== null && $s['provider_state'] !== 'updating') {
            throw new ProvisioningException("{$name} is busy ({$s['provider_state']}): try again later");
        }
        $token = bin2hex(random_bytes(24));
        $this->db->update('servers', [
            'enrol_token_hash' => hash('sha256', $token),
            'enrol_expires_at' => gmdate('Y-m-d H:i:s', time() + self::TTL),
            'provider_state' => 'updating',
        ], 'id = ?', [$s['id']]);
        (new CloudNodes($this->db, new JobQueue($this->db), $this->system, $this->admin))->writePackage((int) $s['id'], '', null);
        return ['server_id' => (int) $s['id'], 'name' => $name, 'command' => 'curl -fsS ' . escapeshellarg(self::base((int) $s['id'], $token) . '/agent') . ' | sudo bash'];
    }

    /** The update script (the token's server is already running the agent). */
    public static function updateScript(int $serverId, string $token, string $kind): string
    {
        $installer = self::INSTALLERS[$kind] ?? throw new \InvalidArgumentException("No agent for {$kind} servers");
        $q = static fn (string $v) => "'" . str_replace("'", "'\\''", $v) . "'";
        $base = self::base($serverId, $token);
        $running = $kind === 'edge' ? 'wildye-firewall' : 'GhostParse';
        return <<<SH
#!/bin/bash
# ManageHost: update the agent on this server (#{$serverId}) from the control server.
# Only the agent restarts; {$running} keeps running.
set -euo pipefail
[[ \$EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
BASE={$q($base)}
fetch() { curl -fsS --retry 3 --retry-delay 5 "\$@"; }
umask 077
rm -rf /root/managehost && mkdir -p /root/managehost
fetch -o /root/managehost.tar.gz "\$BASE/package"
tar -xzf /root/managehost.tar.gz -C /root/managehost
bash /root/managehost/installer/{$installer} --update
fetch -X POST "\$BASE/updated" > /dev/null || true
rm -f /root/managehost.tar.gz
SH;
    }

    public static function base(int $serverId, string $token): string
    {
        $panel = (string) Config::get('app.panel_domain', '');
        return (string) Config::get('katapult.enrol_base', "https://{$panel}") . "/enrol/{$serverId}/{$token}";
    }

    /** The script the server runs (served once the token and its address check out). */
    public static function script(int $serverId, string $token, string $kind): string
    {
        $installer = self::INSTALLERS[$kind] ?? throw new \InvalidArgumentException("No agent for {$kind} servers");
        $q = static fn (string $v) => "'" . str_replace("'", "'\\''", $v) . "'";
        $base = self::base($serverId, $token);
        $what = $kind === 'edge' ? 'WILDYE edge server' : 'API email server (GhostParse)';
        $running = $kind === 'edge' ? 'wildye-firewall' : 'emailparser';
        return <<<SH
#!/bin/bash
# ManageHost: add the agent to this {$what} (#{$serverId}), in place.
# What the server runs keeps running throughout: nothing here restarts it.
set -euo pipefail
[[ \$EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
systemctl is-active -q {$running} || echo "note: {$running} isn't running here"
BASE={$q($base)}
fetch() { curl -fsS --retry 3 --retry-delay 5 "\$@"; }
umask 077
rm -rf /root/managehost && mkdir -p /root/managehost
fetch -o /root/managehost.tar.gz "\$BASE/package"
tar -xzf /root/managehost.tar.gz -C /root/managehost
BUNDLE="\$(fetch "\$BASE/bundle")"
MH_ENROL_TOKEN={$q($token)} bash /root/managehost/installer/{$installer} --join="\$BUNDLE" --register="\$BASE"
rm -f /root/managehost.tar.gz
SH;
    }
}
