<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Services\AccessService;

final class AccessController extends Controller
{
    private function service(): AccessService
    {
        return new AccessService($this->db(), $this->jobs());
    }

    public function mode(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $mode = $request->string('ssh_mode');
        $this->service()->setMode($site, $mode, Auth::isAdmin(), Auth::id());
        Auth::audit('site.ssh_mode', "{$site['domain']} -> {$mode}");
        return $this->redirect("/sites/{$site['id']}#access", 'Access settings are being applied.');
    }

    public function addKey(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->addKey($site, $request->string('name'), (string) ($request->post['public_key'] ?? ''), Auth::id());
        Auth::audit('site.ssh_key_add', $site['domain']);
        $holder = (new \ManageHost\Security\AccountNotices($this->db()))->holder($site['user_id'] !== null ? (int) $site['user_id'] : null);
        if ($holder !== null) {
            \ManageHost\Security\AccountNotices::tell((int) $holder['id'], 'ssh_key', "An SSH key was added to {$site['domain']}", 'Whoever holds this key can now sign in to ' . $site['domain'] . ' over SSH/SFTP and change its files. Added by ' . \ManageHost\Security\AccountWatch::actor() . '.');
        }
        \ManageHost\Security\AccountWatch::checkAddress("SSH key added to {$site['domain']}", (int) $site['id']);
        return $this->redirect("/sites/{$site['id']}#access", 'SSH key added.');
    }

    public function removeKey(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->removeKey($site, (int) $request->param('key'), Auth::id());
        Auth::audit('site.ssh_key_remove', $site['domain']);
        return $this->redirect("/sites/{$site['id']}#access", 'SSH key removed.');
    }

    public function password(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $password = $this->service()->generatePassword($site, Auth::id());
        Auth::audit('site.ssh_password', $site['domain']);
        Session::put('_secret', ['title' => "SFTP password for {$site['system_user']}", 'user' => $site['system_user'], 'password' => $password]);
        return $this->redirect("/sites/{$site['id']}#access");
    }

    public function removePassword(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->service()->removePassword($site, Auth::id());
        Auth::audit('site.ssh_password_remove', $site['domain']);
        return $this->redirect("/sites/{$site['id']}#access", 'Password login disabled. Key login still works.');
    }
}
