<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Security\SshAllowlist;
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

    /** Allow an address to reach SSH/SFTP (the account's allowlist, kept on the Katapult list). */
    public function allow(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $account = SiteController::sshAccount($site);
        $address = $request->string('address') !== '' ? $request->string('address') : $request->ip();
        (new SshAllowlist($this->db()))->add($account, $address, $request->string('label'), $request->int('days', 0), Auth::id());
        Auth::audit('ssh.allow', "{$address} for account #{$account} (from {$site['domain']})");
        \ManageHost\Security\AccountWatch::checkAddress("SSH address added from {$site['domain']}", (int) $site['id']);
        return $this->redirect("/sites/{$site['id']}#access", 'Address added. It can connect within a minute or two.');
    }

    public function disallow(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $account = SiteController::sshAccount($site);
        if ((new SshAllowlist($this->db()))->remove((int) $request->param('entry'), Auth::isAdmin() ? null : $account)) {
            Auth::audit('ssh.disallow', "entry #{$request->param('entry')} for account #{$account}");
        }
        return $this->redirect("/sites/{$site['id']}#access", 'Address removed. It stops connecting within a minute or two.');
    }
}
