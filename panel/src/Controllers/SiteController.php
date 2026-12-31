<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Validator;
use ManageHost\Services\SiteService;

final class SiteController extends Controller
{
    private function service(): SiteService
    {
        return new SiteService($this->db(), $this->jobs());
    }

    public function index(Request $request): Response
    {
        [$scope, $p] = Access::scope('s.user_id');
        $sites = $this->db()->all(
            "SELECT s.*, u.email AS owner_email, u.role AS owner_role, COALESCE(u.company, u.name) AS owner_name, z.status AS zone_status
               FROM sites s JOIN users u ON u.id = s.user_id LEFT JOIN zones z ON z.id = s.zone_id
              WHERE {$scope} AND s.environment <> 'restore_test' ORDER BY s.domain",
            $p,
        );
        return $this->view('sites/index', ['title' => 'Sites', 'sites' => $sites]);
    }

    public function create(Request $request): Response
    {
        return $this->view('sites/create', [
            'title' => 'New site',
            'phpVersions' => Validator::phpVersions(),
            'customers' => Auth::isAdmin() ? $this->db()->all("SELECT id, name, company, email FROM users WHERE role = 'customer' AND is_active = 1 ORDER BY COALESCE(company, name)") : [],
            'preselect' => $request->int('customer'),
            'networkStorage' => (bool) $this->db()->scalar("SELECT 1 FROM servers WHERE shared_storage_path IS NOT NULL AND shared_storage_ok = 1 AND status = 'active' LIMIT 1"),
            'edgeInService' => (bool) $this->db()->scalar("SELECT 1 FROM edge_nodes WHERE status = 'active' LIMIT 1"),
        ]);
    }

    public function store(Request $request): Response
    {
        $owner = $this->account();
        if (Auth::isAdmin() && $request->int('user_id') > 0) {
            $owner = $this->db()->first('SELECT * FROM users WHERE id = ? AND is_active = 1', [$request->int('user_id')]) ?? throw new HttpException(422, 'Unknown owner');
        }
        $extra = Auth::isAdmin() && $request->bool('network_files') ? ['network_requested' => 1] : [];
        if (Auth::isAdmin() && $request->bool('prepare_first')) {
            $extra += ['dns_state' => 'pending', 'dns_message' => 'Held back on purpose: the site is made ready first.'];
        }
        $appType = $request->string('app_type', 'website');
        $wordpress = $appType === 'wordpress';
        $wpNew = $wordpress && $request->string('wp_mode', 'new') !== 'existing';
        $wpIn = ['title' => $request->string('title'), 'admin_user' => $request->string('admin_user'), 'admin_email' => $request->string('admin_email'),
            'locale' => 'en_GB', 'woocommerce' => $request->bool('woocommerce')];
        // Check WordPress's fields before creating anything, so a typo doesn't leave a half-made site.
        if ($wpNew && ($errors = \ManageHost\Services\WordPressService::installErrors($wpIn))) {
            throw new \ManageHost\Core\ValidationException($errors);
        }
        $id = $this->service()->create($owner, $request->string('domain'), $request->string('php_version'), $request->bool('include_www'), Auth::id(), $wordpress ? 'website' : $appType, [], $extra, $request->string('dns') === 'own');
        Auth::audit('site.create', $request->string('domain'));
        if (!$wordpress) {
            return $this->redirect("/sites/{$id}", 'Site queued. Provisioning usually takes under a minute.');
        }
        if (!$wpNew) {
            return $this->redirect("/sites/{$id}/wordpress", 'Site queued. Once it\'s ready, copy the WordPress files in, import the database, then adopt it below.');
        }
        $site = $this->db()->first('SELECT * FROM sites WHERE id = ?', [$id]);
        $password = (new \ManageHost\Services\WordPressService($this->db(), $this->jobs()))->install($site, $wpIn, (int) Auth::id());
        \ManageHost\Core\Session::put('_wp_secret', ['user' => $wpIn['admin_user'], 'password' => $password, 'url' => "https://{$site['domain']}/wp-admin/"]);
        Auth::audit('site.wordpress_install', $site['domain']);
        return $this->redirect("/sites/{$id}/wordpress", 'Site queued, with WordPress' . ($wpIn['woocommerce'] ? ' and WooCommerce' : '') . ': the site, its database, then WordPress. This takes a minute or two.');
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $zone = $site['zone_id'] ? $this->db()->first('SELECT * FROM zones WHERE id = ?', [$site['zone_id']]) : null;
        $secret = \ManageHost\Core\Session::get('_secret');
        \ManageHost\Core\Session::forget('_secret');
        $owner = $this->db()->first('SELECT id, role, name, company FROM users WHERE id = ?', [$site['user_id']]);
        return $this->view('sites/show', [
            'owner' => $owner,
            'secret' => is_array($secret) ? $secret : null,
            'sshKeys' => $this->db()->all('SELECT * FROM ssh_keys WHERE site_id = ? ORDER BY id', [$site['id']]),
            'sshHost' => (string) (config('server.ssh_host') ?: config('server.ipv4', '')),
            'sshPort' => (int) config('server.ssh_port', 22),
            'sshAllow' => \ManageHost\Security\SshAllowlist::enabled() ? (new \ManageHost\Security\SshAllowlist($this->db()))->forAccount(self::sshAccount($site)) : null,
            'myIp' => $request->ip(),
            'backups' => $this->db()->all("SELECT * FROM backups WHERE site_id = ? AND kind <> 'binlog' ORDER BY id DESC LIMIT 10", [$site['id']]),
            'downloads' => $this->db()->all("SELECT d.*, u.name AS requested_name FROM backup_downloads d LEFT JOIN users u ON u.id = d.requested_by WHERE d.site_id = ? AND (d.status IN ('preparing','ready') OR d.created_at > UTC_TIMESTAMP() - INTERVAL 1 DAY) ORDER BY d.id DESC LIMIT 10", [$site['id']]),
            'backupsEnabled' => (bool) config('backups.enabled', false),
            'backupTarget' => \ManageHost\Backup\BackupTargets::allowed() ? (new \ManageHost\Backup\BackupTargets($this->db()))->forAccount(self::sshAccount($site)) : false,
            'restoreTests' => $this->db()->all('SELECT t.*, u.name AS verdict_name FROM restore_tests t LEFT JOIN users u ON u.id = t.verdict_by WHERE t.site_id = ? ORDER BY t.id DESC LIMIT 6', [$site['id']]),
            'title' => $site['domain'],
            'site' => $site,
            'zone' => $zone,
            'ownDnsRecords' => $zone !== null && $zone['dns_provider'] === 'external' ? \ManageHost\Edge\OwnDns::records($this->db(), $site) : [],
            'nameServers' => $zone ? (json_decode((string) $zone['name_servers'], true) ?: []) : [],
            'databases' => $this->db()->all('SELECT * FROM `databases` WHERE site_id = ? ORDER BY name', [$site['id']]),
            'decoys' => Auth::isAdmin() ? array_column($this->db()->all(
                "SELECT d.*, (SELECT COUNT(*) FROM decoy_mail m WHERE m.decoy_id = d.id AND m.from_site = 0) AS leaks FROM decoys d
                  WHERE d.site_id = ? AND d.status <> 'removed' ORDER BY d.id",
                [$site['id']],
            ), null, 'database_id') : [],
            'decoysEnabled' => \ManageHost\Security\Decoys::enabled(),
            'jobs' => $this->db()->all("SELECT * FROM jobs WHERE site_id = ? AND type <> 'site.log_tail' ORDER BY id DESC LIMIT 10", [$site['id']]),
            'phpVersions' => Validator::phpVersions(),
            'home' => rtrim((string) config('paths.sites_root', '/home/sites'), '/') . '/' . $site['system_user'],
            'burstMinutes' => \ManageHost\Billing\Billing::siteMonthMinutes($this->db(), (int) $site['id']),
            'burstPlan' => (string) ($this->db()->scalar('SELECT billing_plan FROM users WHERE id = ?', [$site['user_id']]) ?? ''),
            'autoscaleEvents' => $this->db()->all('SELECT e.*, s.name AS server_name FROM autoscale_events e LEFT JOIN servers s ON s.id = e.server_id WHERE e.site_id = ? ORDER BY e.id DESC LIMIT 6', [$site['id']]),
            'poolServers' => (int) $this->db()->scalar("SELECT COUNT(*) FROM servers WHERE autoscale_pool = 1 AND status = 'active' AND (user_id IS NULL OR user_id = ?)", [$site['user_id']]),
            'placements' => (new \ManageHost\Services\Placements($this->db()))->forSite((int) $site['id'], true),
            'recovery' => $this->db()->first(
                "SELECT r.*, f.name AS from_name, t.name AS to_name FROM site_recoveries r JOIN servers f ON f.id = r.from_server_id LEFT JOIN servers t ON t.id = r.to_server_id
                  WHERE r.site_id = ? AND (r.finished_at IS NULL OR r.finished_at > UTC_TIMESTAMP() - INTERVAL 7 DAY) ORDER BY r.id DESC LIMIT 1",
                [$site['id']],
            ),
            'move' => $this->db()->first(
                "SELECT m.*, f.name AS from_name, t.name AS to_name FROM site_moves m JOIN servers f ON f.id = m.from_server_id JOIN servers t ON t.id = m.to_server_id
                  WHERE m.site_id = ? AND (m.finished_at IS NULL OR m.finished_at > UTC_TIMESTAMP() - INTERVAL 7 DAY) ORDER BY m.id DESC LIMIT 1",
                [$site['id']],
            ),
            'candidateServers' => Auth::isAdmin() ? $this->db()->all(
                "SELECT id, name FROM servers WHERE status = 'active' AND public_key IS NOT NULL AND kind = 'web' AND (user_id IS NULL OR user_id = ?)
                   AND id NOT IN (SELECT server_id FROM site_placements WHERE site_id = ?) ORDER BY id",
                [$site['user_id'], $site['id']],
            ) : [],
            'customers' => Auth::isAdmin() ? $this->db()->all("SELECT id, name, company, email, view_only FROM users WHERE role = 'customer' AND is_active = 1 ORDER BY COALESCE(company, name)") : [],
            'busy' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND status IN ('queued','running') AND type <> 'site.log_tail' LIMIT 1", [$site['id']]),
        ]);
    }

    public function php(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->changePhpVersion($site, $request->string('php_version'), Auth::id());
        Auth::audit('site.php_version', "{$site['domain']} -> {$request->string('php_version')}");
        return $this->redirect("/sites/{$site['id']}", 'PHP version change queued.');
    }

    public function action(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $action = $request->string('action');
        $map = [
            'reissue' => ['site.reissue_certificate', 'A new certificate is being issued.'],
            'retry' => ['site.create', 'Provisioning restarted.'],
        ];
        if (Auth::isAdmin()) {
            $map['suspend'] = ['site.suspend', 'Site will be suspended.'];
            $map['unsuspend'] = ['site.unsuspend', 'Site will be restored.'];
        }
        if (!isset($map[$action])) {
            throw new HttpException(403);
        }
        [$type, $message] = $map[$action];
        if ($action === 'retry') {
            $replace = $request->bool('replace_dns');
            $zoneChoice = in_array($request->string('zone_settings'), ['apply', 'keep'], true) ? $request->string('zone_settings') : ($site['zone_settings'] ?? 'ask');
            $this->db()->update('sites', ['dns_replace' => $replace ? 1 : 0, 'zone_settings' => $zoneChoice], 'id = ?', [$site['id']]);
            if ($zoneChoice !== ($site['zone_settings'] ?? 'ask')) {
                Auth::audit('site.zone_settings', "{$site['domain']} {$zoneChoice}");
            }
            if ($replace) {
                Auth::audit('site.dns_replace', $site['domain']);
                $message = 'Provisioning restarted. Existing DNS records for the domain will be replaced; the job log lists what was there.';
            }
        }
        $this->service()->queue($site, $type, Auth::id());
        Auth::audit($type, $site['domain']);
        return $this->redirect("/sites/{$site['id']}", $message);
    }

    public function goLive(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            $this->service()->goLive($site, Auth::id(), $request->bool('replace_dns'), $request->string('zone_settings'));
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}", implode(' ', $e->errors), 'error');
        }
        Auth::audit('site.go_live', $site['domain'] . ($request->bool('replace_dns') ? ' (replacing existing records)' : ''));
        return $this->redirect("/sites/{$site['id']}", 'Going live: pointing the domain\'s DNS at this site. Cloudflare usually takes a few seconds.');
    }

    /** An admin has found and closed the way in. */
    public function clearCompromised(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->db()->update('sites', ['compromised_at' => null, 'compromised_reason' => null], 'id = ?', [$site['id']]);
        Auth::audit('site.compromised_clear', (string) $site['domain']);
        (new \ManageHost\Security\Incidents($this->db(), $this->jobs()))->note($site, Auth::id(), 'reopen', 'Marked as clean.');
        return $this->redirect($request->string('back') === 'incident' ? "/sites/{$site['id']}/incident#reopen" : "/sites/{$site['id']}", "{$site['domain']} is marked clean.");
    }

    public function moveToNetwork(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            $this->service()->publicToNetwork($site, Auth::id());
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}", implode(' ', $e->errors), 'error');
        }
        Auth::audit('site.public_to_network', $site['domain']);
        return $this->redirect("/sites/{$site['id']}", 'Moving the site\'s files to network storage. The local copy is kept until you remove it.');
    }

    public function destroy(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        if ($request->string('confirm') !== $site['domain']) {
            return $this->redirect("/sites/{$site['id']}", 'Type the domain name exactly to confirm deletion.', 'error');
        }
        $this->service()->delete($site, Auth::id());
        Auth::audit('site.delete', $site['domain']);
        (new \ManageHost\Billing\Billing($this->db()))->afterChange((int) $site['user_id']); // its add-ons stop (prorated)
        return $this->redirect('/sites', "{$site['domain']} is being deleted. Its files will be archived first.");
    }

    /** Admin: move the site (with its staging copies, databases and zone) to another customer, or to internal. */
    public function owner(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $owner = $this->db()->first("SELECT * FROM users WHERE id = ? AND (role = 'customer' OR id = ?)", [$request->int('user_id'), Auth::id()])
            ?? throw new \ManageHost\Core\ValidationException(['user_id' => 'Choose a customer.']);
        $r = (new \ManageHost\Services\OwnershipService($this->db()))->transfer($site, $owner);
        $name = $owner['role'] === 'customer' ? ($owner['company'] ?: $owner['name']) : 'internal';
        Auth::audit('site.owner', "{$site['domain']} from #{$r['from']} to #{$owner['id']} ({$name}); sites: " . implode(', ', $r['sites']) . "; zones: " . (implode(', ', $r['zones']) ?: 'none') . "; databases: {$r['databases']}");
        $billing = new \ManageHost\Billing\Billing($this->db());
        $warn = array_filter([$billing->afterChange($r['from']), $billing->afterChange((int) $owner['id'])]);
        $msg = "{$site['domain']} now belongs to {$name}"
            . (count($r['sites']) > 1 ? ', with ' . (count($r['sites']) - 1) . ' staging copy(ies)' : '')
            . ($r['databases'] ? ", {$r['databases']} database(s)" : '')
            . ($r['zones'] ? ' and the DNS zone' : '') . '. ' . implode(' ', [...$r['notes'], ...$warn]);
        return $this->redirect("/sites/{$site['id']}", trim($msg), $r['notes'] || $warn ? 'warning' : 'success');
    }

    /** Whose SSH allowlist a site's page shows: the site's customer, or the signed-in admin's own for platform sites. @param array<string, mixed> $site */
    public static function sshAccount(array $site): int
    {
        return $site['user_id'] !== null ? (int) $site['user_id'] : Auth::accountId();
    }
}
