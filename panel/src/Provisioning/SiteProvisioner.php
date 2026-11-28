<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Cloudflare\Client;
use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\Validator;

/**
 * Root-side site lifecycle: Linux user, PHP-FPM pool, Cloudflare zone/DNS,
 * Origin CA certificate and nginx vhost. Every step is idempotent so a
 * failed job can simply be retried.
 */
final class SiteProvisioner
{
    public function __construct(
        private readonly Database $db,
        private readonly Client $cf,
        private readonly System $system,
        private readonly OriginCertificates $certs,
    ) {
    }

    public function create(int $siteId): void
    {
        $site = $this->load($siteId);
        try {
            $this->ensureSystemUser($site);
            $this->writePool($site, $site['php_version']);
            $zone = $this->ensureZone($site);
            $this->ensureDns($site, $zone);
            $this->ensureCertificate($site, false);
            $this->writeVhost($site, $zone, false);
            $this->db->update('sites', ['status' => 'active', 'status_message' => null], 'id = ?', [$siteId]);
            $this->system->log("site {$site['domain']} is active");
        } catch (\Throwable $e) {
            $this->db->update('sites', ['status' => 'error', 'status_message' => mb_substr($e->getMessage(), 0, 500)], 'id = ?', [$siteId]);
            throw $e;
        }
    }

    public function delete(int $siteId): void
    {
        $site = $this->load($siteId);
        $domain = $site['domain'];
        $user = $site['system_user'];

        $this->system->removeFile(Paths::nginxSite($domain));
        $this->testAndReloadNginx();

        foreach (Validator::phpVersions() as $version) {
            $pool = Paths::fpmPool($version, $user);
            if (is_file($pool)) {
                $this->system->removeFile($pool);
                $this->system->reloadService("php{$version}-fpm");
            }
        }

        $this->certs->revoke($site['cf_cert_id'], $domain);

        $zone = $site['zone_id'] ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        if ($zone !== null) {
            foreach (json_decode((string) $site['dns_record_ids'], true) ?: [] as $recordId) {
                try {
                    $this->cf->deleteDnsRecord($zone['cf_zone_id'], (string) $recordId);
                    $this->system->log("deleted DNS record {$recordId}");
                } catch (\Throwable $e) {
                    $this->system->log("could not delete DNS record {$recordId} (continuing): {$e->getMessage()}");
                }
            }
        }

        if ($this->system->userExists($user)) {
            $home = Paths::siteHome($user);
            if (is_dir($home) && Config::get('sites.backup_on_delete', true)) {
                $this->system->ensureDir(Paths::backups(), 0700, 'root', 'root');
                $archive = Paths::backups() . "/{$domain}-" . gmdate('Ymd-His') . '.tar.gz';
                $this->system->run(['tar', '-czf', $archive, '-C', Paths::sitesRoot(), $user]);
                chmod($archive, 0600);
                $this->system->log("archived site files to {$archive}");
            }
            $this->system->run(['pkill', '-u', $user], false);
            $this->system->run(['userdel', '--remove', $user], false);
            if (is_dir($home)) {
                $this->system->run(['rm', '-rf', '--one-file-system', $home]);
            }
        }

        $this->db->query('UPDATE `databases` SET site_id = NULL WHERE site_id = ?', [$siteId]);
        $this->db->query('DELETE FROM sites WHERE id = ?', [$siteId]);
        $this->system->log("site {$domain} deleted");
    }

    public function changePhpVersion(int $siteId, string $from, string $to): void
    {
        $site = $this->load($siteId);
        if (Validator::phpVersion($to) === null) {
            throw new ProvisioningException("PHP {$to} is not installed on this server");
        }
        // Stop the old pool first: both versions would otherwise fight over the socket.
        foreach (Validator::phpVersions() as $version) {
            $pool = Paths::fpmPool($version, $site['system_user']);
            if ($version !== $to && is_file($pool)) {
                $this->system->removeFile($pool);
                $this->system->reloadService("php{$version}-fpm");
            }
        }
        $this->db->update('sites', ['php_version' => $to], 'id = ?', [$siteId]);
        $site['php_version'] = $to;
        $this->writePool($site, $to);
        $this->system->log("site {$site['domain']} now runs PHP {$to}");
    }

    public function reissueCertificate(int $siteId): void
    {
        $site = $this->load($siteId);
        $old = $site['cf_cert_id'];
        $this->ensureCertificate($site, true);
        $this->writeVhost($this->load($siteId), $this->zoneFor($site), $site['status'] === 'suspended');
        if ($old) {
            try {
                $this->cf->revokeOriginCertificate($old);
                $this->system->log("revoked previous certificate {$old}");
            } catch (\Throwable $e) {
                $this->system->log("could not revoke previous certificate (continuing): {$e->getMessage()}");
            }
        }
    }

    public function setSuspended(int $siteId, bool $suspended): void
    {
        $site = $this->load($siteId);
        $this->writeVhost($site, $this->zoneFor($site), $suspended);
        $this->db->update('sites', ['status' => $suspended ? 'suspended' : 'active'], 'id = ?', [$siteId]);
        $this->system->log($suspended ? "site {$site['domain']} suspended" : "site {$site['domain']} restored");
    }

    // ------------------------------------------------------------------ steps

    /** @return array<string, mixed> */
    private function load(int $siteId): array
    {
        $site = $this->db->first('SELECT * FROM sites WHERE id = ?', [$siteId]);
        if ($site === null) {
            throw new ProvisioningException("Site {$siteId} no longer exists");
        }
        // Re-validate everything coming from the database before it touches the system.
        if (Validator::domain($site['domain']) !== $site['domain'] || !Validator::systemUser((string) $site['system_user'])) {
            throw new ProvisioningException("Site {$siteId} has invalid stored values; refusing to provision");
        }
        if (Validator::phpVersion($site['php_version']) === null) {
            throw new ProvisioningException("PHP {$site['php_version']} is not installed on this server");
        }
        return $site;
    }

    /** @param array<string, mixed> $site */
    private function ensureSystemUser(array $site): void
    {
        $user = $site['system_user'];
        $home = Paths::siteHome($user);
        $this->system->ensureDir(Paths::sitesRoot(), 0755, 'root', 'root');

        if (!$this->system->userExists($user)) {
            $this->system->run([
                'useradd', '--home-dir', $home, '--create-home', '--user-group',
                '--shell', '/usr/sbin/nologin', '--comment', "ManageHost {$site['domain']}", $user,
            ]);
        }

        // Home is group-owned by www-data so nginx can read static files,
        // while other sites' users (not in www-data) cannot.
        $this->system->ensureDir($home, 0750, $user, 'www-data');
        $this->system->ensureDir("{$home}/public", 0750, $user, 'www-data');
        $this->system->ensureDir("{$home}/logs", 0750, $user, 'www-data');
        $this->system->ensureDir("{$home}/tmp", 0700, $user, $user);
        $this->system->ensureDir("{$home}/tmp/sessions", 0700, $user, $user);

        if (!glob("{$home}/public/*")) {
            $index = (string) file_get_contents(MH_ROOT . '/templates/default-index.php');
            $this->system->writeFile("{$home}/public/index.php", $index, 0640, $user, 'www-data');
        }
    }

    /** @param array<string, mixed> $site */
    private function writePool(array $site, string $version): void
    {
        $user = $site['system_user'];
        $config = Templates::render('fpm-pool.conf', [
            'domain' => $site['domain'],
            'user' => $user,
            'home' => Paths::siteHome($user),
            'socket' => Paths::fpmSocket($user),
            'phpVersion' => $version,
            'maxChildren' => (int) Config::get('php.max_children', 10),
        ]);
        $path = Paths::fpmPool($version, $user);
        $this->system->writeFile($path, $config, 0644, 'root', 'root');
        [$code, $out] = $this->system->run(["php-fpm{$version}", '-t'], false);
        if ($code !== 0) {
            $this->system->removeFile($path);
            throw new ProvisioningException("PHP-FPM {$version} rejected the pool config: " . trim($out));
        }
        $this->system->reloadService("php{$version}-fpm");
    }

    /**
     * Find or create the Cloudflare zone for the site and make sure the
     * site's owner is allowed to use it.
     * @param array<string, mixed> $site
     * @return array<string, mixed>
     */
    private function ensureZone(array $site): array
    {
        $domain = $site['domain'];

        // Already linked, or tracked under a parent name (blog.example.com -> example.com).
        $tracked = $site['zone_id'] ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        if ($tracked === null) {
            $labels = explode('.', $domain);
            while ($tracked === null && count($labels) >= 2) {
                $tracked = $this->db->first('SELECT * FROM zones WHERE name = ?', [implode('.', $labels)]);
                array_shift($labels);
            }
        }

        if ($tracked !== null) {
            if ((int) $tracked['user_id'] !== (int) $site['user_id'] && !$this->isAdmin((int) $site['user_id'])) {
                throw new ProvisioningException("The DNS zone {$tracked['name']} belongs to another account");
            }
            $zone = $tracked;
        } else {
            $cfZone = $this->cf->findZoneForHost($domain);
            if ($cfZone !== null) {
                // The zone exists in the platform's Cloudflare account but the panel
                // does not track it (e.g. added by hand). Only admins may claim it.
                if (!$this->isAdmin((int) $site['user_id'])) {
                    throw new ProvisioningException("The zone {$cfZone['name']} already exists in the Cloudflare account; ask an administrator to assign it");
                }
                $this->system->log("using existing Cloudflare zone {$cfZone['name']}");
            } else {
                $this->system->log("creating Cloudflare zone {$domain}");
                $cfZone = $this->cf->createZone($domain);
            }
            $id = $this->db->insert('zones', [
                'user_id' => $site['user_id'],
                'name' => $cfZone['name'],
                'cf_zone_id' => $cfZone['id'],
                'status' => $cfZone['status'] ?? 'pending',
                'name_servers' => json_encode($cfZone['name_servers'] ?? []),
                'created_at' => gmdate('Y-m-d H:i:s'),
            ]);
            $zone = $this->db->first('SELECT * FROM zones WHERE id = ?', [$id]);
            $this->cf->hardenZone($cfZone['id']);
            $this->system->log('zone set to Full (strict) SSL, Always Use HTTPS, TLS 1.2+');
        }

        if ((int) $site['zone_id'] !== (int) $zone['id']) {
            $this->db->update('sites', ['zone_id' => $zone['id']], 'id = ?', [$site['id']]);
        }

        if (Config::get('cloudflare.authenticated_origin_pulls', true) && !(int) $zone['aop_enabled']) {
            $this->cf->setAuthenticatedOriginPulls($zone['cf_zone_id'], true);
            $this->db->update('zones', ['aop_enabled' => 1], 'id = ?', [$zone['id']]);
            $zone['aop_enabled'] = 1;
            $this->system->log('enabled Authenticated Origin Pulls on the zone');
        }
        return $zone;
    }

    /** @param array<string, mixed> $site @param array<string, mixed> $zone */
    private function ensureDns(array $site, array $zone): void
    {
        $ids = [];
        $ipv4 = (string) Config::get('server.ipv4', '');
        $ipv6 = (string) Config::get('server.ipv6', '');
        if (!Validator::ipv4($ipv4)) {
            throw new ProvisioningException('server.ipv4 is not set to a valid IPv4 address in the config');
        }
        $comment = 'Managed by ManageHost';
        $ids[] = $this->cf->upsertDnsRecord($zone['cf_zone_id'], ['type' => 'A', 'name' => $site['domain'], 'content' => $ipv4, 'proxied' => true, 'ttl' => 1, 'comment' => $comment]);
        if ($ipv6 !== '' && Validator::ipv6($ipv6)) {
            $ids[] = $this->cf->upsertDnsRecord($zone['cf_zone_id'], ['type' => 'AAAA', 'name' => $site['domain'], 'content' => $ipv6, 'proxied' => true, 'ttl' => 1, 'comment' => $comment]);
        }
        if ((int) $site['include_www']) {
            $ids[] = $this->cf->upsertDnsRecord($zone['cf_zone_id'], ['type' => 'CNAME', 'name' => 'www.' . $site['domain'], 'content' => $site['domain'], 'proxied' => true, 'ttl' => 1, 'comment' => $comment]);
        }
        $this->db->update('sites', ['dns_record_ids' => json_encode($ids)], 'id = ?', [$site['id']]);
        $this->system->log('DNS records point to this server (proxied through Cloudflare)');
    }

    /** @param array<string, mixed> $site */
    private function ensureCertificate(array $site, bool $force): void
    {
        if (!$force && $site['cf_cert_id'] && $this->certs->exists($site['domain'])) {
            $this->system->log('Origin CA certificate already present');
            return;
        }
        $hostnames = [$site['domain']];
        if ((int) $site['include_www']) {
            $hostnames[] = 'www.' . $site['domain'];
        }
        $cert = $this->certs->issue($site['domain'], $hostnames);
        $this->db->update('sites', [
            'cf_cert_id' => $cert['id'],
            'cert_expires_at' => $cert['expires_on'] !== '' ? gmdate('Y-m-d H:i:s', strtotime($cert['expires_on'])) : null,
        ], 'id = ?', [$site['id']]);
    }

    /** @param array<string, mixed> $site @param array<string, mixed>|null $zone */
    private function writeVhost(array $site, ?array $zone, bool $suspended): void
    {
        $user = $site['system_user'];
        $home = Paths::siteHome($user);
        $names = [$site['domain']];
        if ((int) $site['include_www']) {
            $names[] = 'www.' . $site['domain'];
        }
        $originPulls = $zone !== null && (int) $zone['aop_enabled'] === 1 && is_file(Paths::originPullCa());

        $config = Templates::render('nginx-site.conf', [
            'domain' => $site['domain'],
            'serverNames' => $names,
            'root' => "{$home}/public",
            'socket' => Paths::fpmSocket($user),
            'certificate' => Paths::certificate($site['domain']),
            'privateKey' => Paths::privateKey($site['domain']),
            'logDir' => "{$home}/logs",
            'originPulls' => $originPulls,
            'originPullCa' => Paths::originPullCa(),
            'suspended' => $suspended,
            'http2Directive' => $this->system->nginxHasHttp2Directive(),
            'ipv6' => $this->system->ipv6Available(),
        ]);

        $path = Paths::nginxSite($site['domain']);
        $previous = is_file($path) ? file_get_contents($path) : null;
        $this->system->writeFile($path, $config, 0644, 'root', 'root');
        try {
            $this->testAndReloadNginx();
        } catch (\Throwable $e) {
            // Roll back so one broken vhost can never take down every site.
            $previous === null ? $this->system->removeFile($path) : $this->system->writeFile($path, $previous, 0644, 'root', 'root');
            throw $e;
        }
    }

    private function testAndReloadNginx(): void
    {
        $this->system->run(['nginx', '-t', '-q']);
        $this->system->reloadService('nginx');
    }

    /** @param array<string, mixed> $site @return array<string, mixed>|null */
    private function zoneFor(array $site): ?array
    {
        return $site['zone_id'] ? $this->db->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
    }

    private function isAdmin(int $userId): bool
    {
        return $this->db->scalar('SELECT role FROM users WHERE id = ?', [$userId]) === 'admin';
    }
}
