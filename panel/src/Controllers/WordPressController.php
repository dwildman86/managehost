<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Provisioning\AppPresets;
use ManageHost\Services\WordPressService;

/**
 * The site's WordPress tab: install or adopt WordPress, then plugins, themes, users, updates and the
 * integrity check. Site owners manage their own WordPress here (wp-admin can't change code).
 */
final class WordPressController extends Controller
{
    private function service(): WordPressService
    {
        return new WordPressService($this->db(), $this->jobs());
    }

    public function show(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $secret = Session::get('_wp_secret');
        Session::forget('_wp_secret');
        $job = null;
        if ($request->int('job') > 0) {
            $job = $this->db()->first("SELECT id, status, log FROM jobs WHERE id = ? AND site_id = ? AND type = 'site.wordpress'", [$request->int('job'), $site['id']]);
        }
        // While something runs, show it without having to pick it from the list.
        $job ??= $this->db()->first("SELECT id, status, log FROM jobs WHERE site_id = ? AND type = 'site.wordpress' AND status IN ('queued','running') ORDER BY id DESC LIMIT 1", [$site['id']]);
        $job = \ManageHost\Services\JobQueue::withLog($this->db(), $job);
        return $this->view('sites/wordpress', [
            'title' => "{$site['domain']} · WordPress",
            'site' => $site,
            'wp' => $this->service()->state($site),
            'isWordPress' => AppPresets::isWordPress($site),
            'managesCode' => WordPressService::managesCode($site),
            'otherPreset' => AppPresets::of($site) !== null && !AppPresets::isWordPress($site) ? AppPresets::LABELS[AppPresets::of($site)] : null,
            'databases' => $this->db()->all("SELECT id, name FROM `databases` WHERE site_id = ? AND status = 'active' ORDER BY name", [$site['id']]),
            'busy' => $this->service()->busy($site),
            'managedSalts' => (bool) $this->db()->scalar("SELECT 1 FROM site_env WHERE site_id = ? AND name = 'AUTH_KEY' AND managed = 1", [$site['id']]),
            'history' => $this->service()->history($site),
            'job' => $job,
            'secret' => is_array($secret) ? $secret : null,
            'roles' => \ManageHost\Provisioning\WordPress::ROLES,
            'mailReady' => (bool) $this->db()->scalar("SELECT 1 FROM site_env WHERE site_id = ? AND name = 'GHOSTPARSE_API_KEY'", [$site['id']])
                && (bool) $this->db()->scalar("SELECT 1 FROM site_env WHERE site_id = ? AND name = 'GHOSTPARSE_FROM'", [$site['id']]),
            'prepared' => (bool) $this->db()->scalar("SELECT 1 FROM site_env WHERE site_id = ? AND name = 'DB_NAME' AND managed = 1", [$site['id']]),
        ]);
    }

    public function install(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $password = $this->service()->install($site, [
            'title' => $request->string('title'),
            'admin_user' => $request->string('admin_user'),
            'admin_email' => $request->string('admin_email'),
            'locale' => $request->string('locale') ?: 'en_GB',
            'woocommerce' => $request->bool('woocommerce'),
        ], (int) Auth::id());
        Session::put('_wp_secret', ['user' => $request->string('admin_user'), 'password' => $password, 'url' => "https://{$site['domain']}/wp-admin/"]);
        Auth::audit('site.wordpress_install', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/wordpress", 'Installing WordPress: a new database, its settings, then WordPress itself. This takes a minute or two.');
    }

    public function adopt(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->adopt($site, [
            'database_id' => $request->int('database_id'),
            'table_prefix' => $request->string('table_prefix') ?: 'wp_',
            'old_url' => $request->string('old_url'),
        ], (int) Auth::id());
        Auth::audit('site.wordpress_adopt', $site['domain']);
        return $this->redirect("/sites/{$site['id']}/wordpress", 'Adopting WordPress: its settings move into the site\'s environment and its address is updated.');
    }

    /** Git sites: a database and settings for the WordPress in the repository. */
    public function prepare(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $name = $this->service()->prepare($site, (int) Auth::id());
        Auth::audit('site.wordpress_prepare', "{$site['domain']} {$name}");
        return $this->redirect("/sites/{$site['id']}/wordpress", "Database {$name} and WordPress's settings are being set up. Deploy the site to use them.");
    }

    public function salts(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        try {
            $this->service()->newSalts($site, (int) Auth::id());
        } catch (\ManageHost\Core\ValidationException $e) {
            return $this->redirect("/sites/{$site['id']}/wordpress", implode(' ', $e->errors), 'error');
        }
        Auth::audit('site.wordpress_salts', (string) $site['domain']);
        return $this->redirect("/sites/{$site['id']}/wordpress", 'New salts are being published: everyone signed in to WordPress will have to sign in again.');
    }

    public function action(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $op = $request->string('op');
        $id = $this->service()->action($site, $op, [
            'action' => $request->string('action'),
            'slug' => $request->string('slug'),
            'activate' => $request->bool('activate'),
            'login' => $request->string('login'),
            'email' => $request->string('email'),
            'role' => $request->string('role'),
            'id' => $request->int('user_id'),
            'reassign' => $request->int('reassign'),
            'minor' => $request->bool('minor'),
        ], (int) Auth::id());
        return $this->redirect("/sites/{$site['id']}/wordpress?job={$id}#job", 'Queued: ' . WordPressService::describe($op, ['action' => $request->string('action'), 'slug' => $request->string('slug'), 'login' => $request->string('login'), 'role' => $request->string('role'), 'id' => $request->int('user_id')]) . '.');
    }
}
