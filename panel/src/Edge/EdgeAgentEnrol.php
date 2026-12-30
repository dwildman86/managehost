<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Cloud\CloudNodes;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Nodes\NodeManager;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;
use PDO;

/**
 * Put the ManageHost agent on an edge server that's already serving, in place: nothing is
 * rebuilt and the edge program carries on. On control (as root):
 *
 *   mh edge agent <edge name>
 *
 * makes a server row (kind edge) linked to the edge, lets the edge reach the control
 * database (TLS, firewalled to its address), and prints one command to run on the edge:
 *
 *   curl -fsS https://<panel>/enrol/<id>/<token>/edge-agent | sudo bash
 *
 * The token works once, only from the edge's own address, for a day. The edge fetches the
 * ManageHost code and its join bundle, installs the agent (installer/edge-agent.sh), and
 * registers its node key, which approves it. Running it again for the same edge starts over.
 */
final class EdgeAgentEnrol
{
    public const TTL = 86400;

    public function __construct(private readonly Database $db, private readonly System $system, private readonly PDO $admin)
    {
    }

    /** @return array{server_id: int, command: string, edge: string} */
    public function start(string $edgeName): array
    {
        $edge = $this->db->first("SELECT * FROM edge_nodes WHERE (name = ? OR id = ?) AND status <> 'retired'", [$edgeName, ctype_digit($edgeName) ? (int) $edgeName : 0])
            ?? throw new ProvisioningException("No edge server called {$edgeName}");
        $serverId = $edge['server_id'] !== null ? (int) $edge['server_id'] : null;
        if ($serverId !== null && $this->db->scalar("SELECT public_key IS NOT NULL AND status = 'active' FROM servers WHERE id = ?", [$serverId])) {
            throw new ProvisioningException("{$edge['name']} already runs the agent (server #{$serverId}). To update it, run on the edge: bash /opt/managehost/installer/edge-agent.sh --update");
        }
        $token = bin2hex(random_bytes(24));
        if ($serverId === null || !$this->db->scalar('SELECT 1 FROM servers WHERE id = ?', [$serverId])) {
            $name = 'edge-' . preg_replace('/[^a-z0-9-]/', '-', strtolower((string) $edge['name']));
            $name = str_starts_with((string) $edge['name'], 'edge') ? strtolower((string) $edge['name']) : $name;
            $serverId = (int) $this->db->insert('servers', [
                'name' => mb_substr($name, 0, 63), 'role' => 'node', 'kind' => 'edge', 'status' => 'pending',
                'public_ipv4' => $edge['ipv4'], 'public_ipv6' => $edge['ipv6'] ?: null,
                // Security fixes in the window, never a reboot: the Edge page restarts edges one at a time, out of DNS.
                'auto_reboot' => 0, 'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $this->db->update('edge_nodes', ['server_id' => $serverId], 'id = ?', [$edge['id']]);
        }
        $this->db->update('servers', [
            'enrol_token_hash' => hash('sha256', $token),
            'enrol_expires_at' => gmdate('Y-m-d H:i:s', time() + self::TTL),
            'provider_state' => 'enrolling',
            'provider_message' => 'Waiting for the agent to be installed on the edge',
        ], 'id = ?', [$serverId]);
        $bundle = (new NodeManager($this->db, $this->admin))->prepareEnrolment($serverId, (string) $edge['ipv4'], $edge['ipv6'] ?: null, null, $token);
        $cloud = new CloudNodes($this->db, new JobQueue($this->db), $this->system, $this->admin);
        $cloud->writePackage($serverId, $bundle, null);
        if (is_executable('/usr/sbin/ufw')) {
            $port = (string) (int) Config::get('cluster.db_port', 3306);
            foreach (array_filter([(string) $edge['ipv4'], (string) ($edge['ipv6'] ?? '')]) as $ip) {
                $this->system->run(['/usr/sbin/ufw', 'allow', 'proto', 'tcp', 'from', $ip, 'to', 'any', 'port', $port, 'comment', "managehost edge {$serverId}"], false);
            }
        }
        return ['server_id' => $serverId, 'edge' => (string) $edge['name'], 'command' => 'curl -fsS ' . escapeshellarg(self::base($serverId, $token) . '/edge-agent') . ' | sudo bash'];
    }

    public static function base(int $serverId, string $token): string
    {
        $panel = (string) Config::get('app.panel_domain', '');
        return (string) Config::get('katapult.enrol_base', "https://{$panel}") . "/enrol/{$serverId}/{$token}";
    }

    /** The script the edge runs (served once the token and its address check out). */
    public static function script(int $serverId, string $token): string
    {
        $q = static fn (string $v) => "'" . str_replace("'", "'\\''", $v) . "'";
        $base = self::base($serverId, $token);
        return <<<SH
#!/bin/bash
# ManageHost: add the agent to this WILDYE edge server (#{$serverId}), in place.
# The edge program keeps serving throughout: nothing here restarts it.
set -euo pipefail
[[ \$EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
systemctl is-active -q wildye-firewall || echo "note: wildye-firewall isn't running here"
BASE={$q($base)}
fetch() { curl -fsS --retry 3 --retry-delay 5 "\$@"; }
umask 077
rm -rf /root/managehost && mkdir -p /root/managehost
fetch -o /root/managehost.tar.gz "\$BASE/package"
tar -xzf /root/managehost.tar.gz -C /root/managehost
BUNDLE="\$(fetch "\$BASE/bundle")"
MH_ENROL_TOKEN={$q($token)} bash /root/managehost/installer/edge-agent.sh --join="\$BUNDLE" --register="\$BASE"
rm -f /root/managehost.tar.gz
SH;
    }
}
