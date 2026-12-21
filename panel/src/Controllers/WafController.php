<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Provisioning\Egress;
use ManageHost\Services\WafService;

/** The site's web application firewall: what it has seen (everyone), settings and exclusions (administrators). */
final class WafController extends Controller
{
    private function service(): WafService
    {
        return new WafService($this->db(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $ip = $request->string('ip');
        $rule = $request->string('rule');
        return $this->view('sites/waf', [
            'title' => "{$site['domain']} · Firewall",
            'site' => $site,
            'servers' => $this->db()->all('SELECT s.name, s.waf_available FROM site_placements p JOIN servers s ON s.id = p.server_id WHERE p.site_id = ? ORDER BY s.id', [$site['id']]),
            'overview' => $this->service()->overview($site),
            'events' => $this->service()->events($site, $ip, $rule),
            'filterIp' => filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '',
            'filterRule' => ctype_digit($rule) ? $rule : '',
            'exclusions' => $this->db()->all('SELECT x.*, u.name AS user_name FROM waf_exclusions x LEFT JOIN users u ON u.id = x.created_by WHERE x.site_id = ? ORDER BY x.id', [$site['id']]),
            'prefill' => ['rule_ids' => mb_substr($request->string('ex_rule'), 0, 32), 'path_prefix' => mb_substr($request->string('ex_path'), 0, 255), 'target' => mb_substr($request->string('ex_field'), 0, 128)],
            'test' => $this->service()->test($site, $request->int('test', 0) ?: null),
            'pending' => (bool) $this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND type = 'site.vhost' AND status IN ('queued','running') LIMIT 1", [$site['id']]),
            'probe' => \ManageHost\Provisioning\ProbeMonitor::overview($this->db(), (int) $site['id']),
            'egress' => \ManageHost\Provisioning\Egress::overview($this->db(), (int) $site['id']),
        ]);
    }

    public function settings(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('waf_mode');
        $this->service()->saveSettings($site, $mode, $request->int('waf_paranoia', 1), $request->int('waf_threshold', 5), $request->bool('waf_autoban'), Auth::id());
        Auth::audit('site.waf_settings', "{$site['domain']} {$mode} PL{$request->int('waf_paranoia', 1)}");
        $message = match ($mode) {
            'block' => 'Firewall set to block. Applying on every server.',
            'detect' => 'Firewall set to detect only: requests are logged, never blocked.',
            default => 'Firewall turned off for this site.',
        };
        return $this->redirect("/sites/{$site['id']}/waf", $message);
    }

    /** Admin: lock the site to the PHP files it shipped with (on), refresh the list, or unlock it (off). */
    public function phpLock(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $action = $request->string('php_lock');
        if (!in_array($action, ['on', 'off', 'refresh'], true)) {
            return $this->redirect("/sites/{$site['id']}/waf#php-lock", 'Choose on, off or refresh.', 'error');
        }
        $this->db()->update('sites', ['php_lock' => $action === 'off' ? 0 : 1], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.vhost', $action === 'off' ? [] : ['php_refresh' => $action === 'refresh' || !$site['deploy_repo']], Auth::id());
        Auth::audit('site.php_lock', "{$site['domain']} {$action}");
        $message = match ($action) {
            'on' => 'PHP lock on: only the PHP files this site shipped with will run. Applying on every server.',
            'refresh' => 'Refreshing the list of PHP files allowed to run, on every server.',
            default => 'PHP lock off: any PHP file in the site can run again.',
        };
        return $this->redirect("/sites/{$site['id']}/waf#php-lock", $message);
    }

    /** Admin: make the site's releases read-only to it (git deploys), or not. */
    public function codeLock(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        if (empty($site['deploy_repo'])) {
            return $this->redirect("/sites/{$site['id']}/waf#code-lock", 'The code lock is for sites deployed from git.', 'error');
        }
        $on = $request->string('code_lock') === '1';
        if (!$on && \ManageHost\Provisioning\AppPresets::cloudUser($site) !== null) {
            return $this->redirect("/sites/{$site['id']}/waf#code-lock", 'GhostParse Desk cloud keeps the code lock on: desk-cloud\'s account runs Desk\'s code when it sets organisations up, so Desk mustn\'t be able to change it.', 'error');
        }
        $this->db()->update('sites', ['code_lock' => $on ? 1 : 0], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.code_lock', [], Auth::id());
        Auth::audit('site.code_lock', "{$site['domain']} " . ($on ? 'on' : 'off'));
        return $this->redirect("/sites/{$site['id']}/waf#code-lock", $on
            ? 'Code lock on: the site\'s releases become read-only to it, on every server.'
            : 'Code lock off: the site can change its own files again.');
    }

    /** Admin: serve the site's *.map files, or not (the default). */
    public function sourceMaps(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $on = $request->string('source_maps') === '1';
        $this->db()->update('sites', ['source_maps' => $on ? 1 : 0], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.vhost', [], Auth::id());
        Auth::audit('site.source_maps', "{$site['domain']} " . ($on ? 'served' : 'not served'));
        return $this->redirect("/sites/{$site['id']}/waf#source-maps", $on ? 'Source maps will be served, on every server.' : 'Source maps will no longer be served, on every server.');
    }

    /** The site's outbound allowlist: mode, services and other hosts. */
    public function egress(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('egress_mode');
        if (!in_array($mode, ['off', 'observe', 'enforce'], true)) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'Choose off, observe or enforce.', 'error');
        }
        $services = array_values(array_intersect(array_keys(Egress::SERVICES), array_map('strval', array_filter((array) $request->input('egress_services', []), 'is_scalar'))));
        $parsed = Egress::parseHosts(mb_substr($request->string('egress_hosts'), 0, 10000));
        if ($parsed['bad'] !== []) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'Not a host name: ' . implode(', ', array_slice($parsed['bad'], 0, 5)) . '. Enter names such as api.example.com, without addresses.', 'error');
        }
        if (count($parsed['hosts']) > Egress::MAX_HOSTS) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'At most ' . Egress::MAX_HOSTS . ' hosts.', 'error');
        }
        $note = $mode === 'enforce' && $services === [] && $parsed['hosts'] === [] ? ' The list is empty, so the site can reach only this platform\'s servers.' : '';
        $this->save($site, $mode, $services, $parsed['hosts']);
        Auth::audit('site.egress', "{$site['domain']} {$mode} " . implode(',', array_merge($services, $parsed['hosts'])));
        $message = match ($mode) {
            'enforce' => 'Outbound allowlist enforced: connections to anything else are refused. Applying on every server within a minute.',
            'observe' => 'Observing outbound connections: anything outside the list is recorded, nothing is refused.',
            default => 'Outbound allowlist off: the site can connect anywhere.',
        };
        return $this->redirect("/sites/{$site['id']}/waf#egress", $message . $note);
    }

    /** Add one recorded destination to the site's list. */
    public function egressAllow(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $host = Egress::normalizeHost($request->string('host'));
        if ($host === null) {
            return $this->redirect("/sites/{$site['id']}/waf#egress", 'Not a host name.', 'error');
        }
        $hosts = Egress::parseHosts((string) ($site['egress_hosts'] ?? ''))['hosts'];
        if (!in_array($host, Egress::domains($site), true) && !array_filter(Egress::domains($site), static fn ($d) => Egress::covers($d, $host))) {
            $hosts[] = $host;
        }
        $this->save($site, (string) $site['egress_mode'], Egress::services($site), array_slice($hosts, 0, Egress::MAX_HOSTS));
        Auth::audit('site.egress_allow', "{$site['domain']} {$host}");
        return $this->redirect("/sites/{$site['id']}/waf#egress", "{$host} added to the list. Applying on every server.");
    }

    /** @param list<string> $services @param list<string> $hosts */
    private function save(array $site, string $mode, array $services, array $hosts): void
    {
        $this->db()->update('sites', ['egress_mode' => $mode, 'egress_services' => implode(',', $services), 'egress_hosts' => $hosts === [] ? null : implode("\n", $hosts)], 'id = ?', [$site['id']]);
        (new \ManageHost\Services\Placements($this->db()))->fanOut($this->jobs(), (int) $site['id'], 'site.egress', [], Auth::id());
    }

    /** The behavioural probe monitor's mode for the site: off, observe or enforce. */
    public function probe(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('probe_mode');
        if (!in_array($mode, ['off', 'observe', 'enforce'], true)) {
            return $this->redirect("/sites/{$site['id']}/waf#probe", 'Choose off, observe or enforce.', 'error');
        }
        $this->db()->update('sites', ['probe_mode' => $mode], 'id = ?', [$site['id']]);
        Auth::audit('site.probe_mode', "{$site['domain']} {$mode}");
        $message = match ($mode) {
            'enforce' => 'Probe monitor set to enforce: probing addresses are throttled on this site, and the worst banned at the edge. Takes effect within a minute.',
            'observe' => 'Probe monitor set to observe: alerts are recorded, nothing is blocked.',
            default => 'Probe monitor turned off for this site.',
        };
        return $this->redirect("/sites/{$site['id']}/waf#probe", $message);
    }

    /** Admin: send a request through the site's real firewall and show what it made of it. */
    public function test(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $id = $this->service()->startTest($site, $request->string('test_method'), $request->string('test_path'), $request->string('test_type'),
            $request->string('test_body'), $request->string('test_headers'), Auth::id());
        Auth::audit('site.waf_test', "{$site['domain']} {$request->string('test_method')} " . mb_substr($request->string('test_path'), 0, 200));
        return $this->redirect("/sites/{$site['id']}/waf?test={$id}#test");
    }

    public function addExclusion(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->addExclusion($site, $request->string('rule_ids'), $request->string('path_prefix'), $request->string('target'), $request->string('note'), Auth::id());
        Auth::audit('site.waf_exclusion_add', "{$site['domain']} {$request->string('rule_ids')} {$request->string('path_prefix')} {$request->string('target')}");
        return $this->redirect("/sites/{$site['id']}/waf#exclusions", 'Exclusion added. Applying on every server.');
    }

    public function deleteExclusion(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->deleteExclusion($site, (int) $request->param('exclusion'), Auth::id());
        Auth::audit('site.waf_exclusion_delete', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/waf#exclusions", 'Exclusion removed.');
    }
}
