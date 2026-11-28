<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Database;
use ManageHost\Nodes\Sealer;
use ManageHost\Services\JobQueue;
use ManageHost\Services\Placements;

/**
 * Environment variables and secrets.
 *
 * The panel stores plain values as they are and seals secrets to the control
 * vault, so the panel can write secrets but never read them back. Publishing
 * (control plane) opens the secrets, renders the .env file and seals it to
 * each server's key; each server writes shared/.env, which every release links
 * to, and restarts the site's workers so they pick it up.
 */
final class Environments
{
    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    /** Control plane: render and send the .env to every server serving the site. */
    public function sync(int $siteId, ?int $actor): void
    {
        $content = $this->render($siteId);
        $count = 0;
        $children = [];
        foreach ((new Placements($this->db))->forSite($siteId) as $p) {
            if (!$p['public_key']) {
                throw new ProvisioningException("Server {$p['server_name']} has no key yet");
            }
            $children[] = ['type' => 'site.write_env', 'server_id' => (int) $p['server_id'], 'site_id' => $siteId, 'payload' => [
                'site_id' => $siteId, 'env' => Sealer::seal($content, (string) $p['public_key']),
            ]];
            $count++;
        }
        sodium_memzero($content);
        $this->jobs->fanOut($children, [], $actor);
        $this->system->log("environment published to {$count} server(s)");
    }

    /** The .env file for a site (control plane only: opens sealed secrets). */
    public function render(int $siteId): string
    {
        $site = $this->db->first('SELECT domain, environment FROM sites WHERE id = ?', [$siteId]) ?? throw new ProvisioningException("Site {$siteId} not found");
        $lines = ["# Managed by ManageHost for {$site['domain']} ({$site['environment']}). Edit in the panel: changes here are overwritten."];
        foreach ($this->db->all('SELECT * FROM site_env WHERE site_id = ? ORDER BY managed DESC, name', [$siteId]) as $var) {
            if (!preg_match('/^[A-Z_][A-Z0-9_]{0,63}$/', (string) $var['name'])) {
                continue;
            }
            $value = (int) $var['is_secret'] === 1 ? Sealer::fromVault((string) $var['sealed']) : (string) $var['value'];
            $lines[] = $var['name'] . '=' . self::quote($value);
        }
        return implode("\n", $lines) . "\n";
    }

    /** Double-quoted dotenv value (vlucas/phpdotenv and symfony/dotenv compatible). */
    public static function quote(string $value): string
    {
        return '"' . str_replace(['\\', '"', '$', "\r", "\n"], ['\\\\', '\\"', '\\$', '', '\\n'], $value) . '"';
    }

    /**
     * Node: write shared/.env as the site user (root never writes into the
     * customer's directories), link it into the live release, restart workers.
     */
    public function write(int $siteId, string $sealed): void
    {
        $site = (new NodeProvisioner($this->db, $this->system))->load($siteId);
        $user = (string) $site['system_user'];
        $home = Paths::siteHome($user);
        $content = Sealer::fromNode($sealed);
        $this->system->ensureDir("{$home}/shared", 02750, $user, 'www-data');

        $this->system->ensureDir(Paths::runDir(), 0700, 'root', 'root');
        $tmp = Paths::runDir() . '/env-' . bin2hex(random_bytes(6));
        $old = umask(0077);
        file_put_contents($tmp, $content);
        umask($old);
        try {
            $script = "set -e\numask 077\ncd " . escapeshellarg($home) . "\ncat > shared/.env.new\nmv -f shared/.env.new shared/.env\n"
                . "if [ -d current ] && [ ! -e current/.env ] && [ ! -L current/.env ]; then ln -s ../../shared/.env current/.env; fi\n";
            [$code, $out] = $this->system->run(['runuser', '-u', $user, '--', 'env', '-i', 'PATH=/usr/bin:/bin', '/bin/bash', '-c', $script], false, $tmp);
            if ($code !== 0) {
                throw new ProvisioningException('Writing .env failed: ' . trim($out));
            }
        } finally {
            @file_put_contents($tmp, str_repeat("\0", strlen($content)));
            @unlink($tmp);
            sodium_memzero($content);
        }
        $this->system->log('wrote shared/.env');
        (new AppServices($this->db, $this->system))->restartWorkers($siteId);
    }
}
