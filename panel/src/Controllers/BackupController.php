<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Access;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;

final class BackupController extends Controller
{
    public function index(Request $request): Response
    {
        return $this->view('backups', [
            'title' => 'Backups',
            'enabled' => (bool) config('backups.enabled', false),
            'schedule' => (string) config('backups.schedule', '*-*-* 03:30:00'),
            'retention' => (int) config('backups.retention_days', 14),
            'storage' => (string) config('backups.storage_label', ''),
            'backups' => $this->db()->all("SELECT b.*, s.domain FROM backups b LEFT JOIN sites s ON s.id = b.site_id WHERE b.kind <> 'binlog' ORDER BY b.id DESC LIMIT 200"),
            'stats' => $this->db()->first("SELECT COUNT(*) AS total, COALESCE(SUM(size_bytes), 0) AS bytes, SUM(status = 'failed' AND started_at > UTC_TIMESTAMP() - INTERVAL 1 DAY) AS failed_today, MAX(CASE WHEN kind = 'server' AND status = 'done' THEN finished_at END) AS last_server FROM backups WHERE kind <> 'binlog'"),
        ]);
    }

    public function backupSite(Request $request): Response
    {
        $site = Access::site((int) $request->param('id'));
        $this->requireEnabled();
        if ($site['status'] !== 'active') {
            throw new ValidationException(['site' => 'Only active sites can be backed up.']);
        }
        $this->assertIdle((int) $site['id']);
        $this->jobs()->dispatch('site.backup', ['site_id' => (int) $site['id']], Auth::id(), (int) $site['id'], null, (new \ManageHost\Services\Placements($this->db()))->primaryServerId((int) $site['id']));
        Auth::audit('backup.site', $site['domain']);
        return $this->redirect("/sites/{$site['id']}#backups", 'Backup started. It appears below when it finishes.');
    }

    /** Daily or frequent backups, standard or extended retention (also switched by the billing add-ons). */
    public function schedule(Request $request): Response
    {
        $site = \ManageHost\Core\Access::site((int) $request->param('id'));
        $frequency = $request->string('backup_frequency') === 'frequent' ? 'frequent' : 'daily';
        $retention = $request->string('backup_retention') === 'extended' ? 'extended' : 'standard';
        $this->db()->update('sites', ['backup_frequency' => $frequency, 'backup_retention' => $retention], 'id = ?', [$site['id']]);
        \ManageHost\Core\Auth::audit('site.backup_schedule', "{$site['domain']} {$frequency} {$retention}");
        if (($warning = (new \ManageHost\Billing\Billing($this->db()))->afterChange((int) $site['user_id'])) !== null) {
            return $this->redirect("/sites/{$site['id']}#backups", $warning, 'warning');
        }
        return $this->redirect("/sites/{$site['id']}#backups", 'Backup schedule saved.');
    }

    /** The account's own S3 bucket: save (and check), check again, pause/resume, remove. */
    public function storageSave(Request $request): Response
    {
        [$site, $account, $targets] = $this->storageContext($request);
        $fields = [];
        foreach (['endpoint', 'region', 'bucket', 'prefix', 'access_key'] as $f) {
            $fields[$f] = $request->string($f);
        }
        $fields['secret_key'] = trim((string) ($request->post['secret_key'] ?? ''));
        $fields['path_style'] = $request->string('path_style') === '1' ? '1' : '';
        try {
            $message = $targets->save($account, $fields, Auth::id());
        } finally {
            $t = $targets->forAccount($account);
            if ($t !== null) {
                Auth::audit('backup.storage_save', "account #{$account} {$t['bucket']} at {$t['endpoint']} ({$t['status']})");
            }
        }
        $this->tellHolder($account, 'Your backup storage was changed', "Backups of your sites are set to go to the bucket {$fields['bucket']} at {$fields['endpoint']} once it passes its check. Changed by " . \ManageHost\Security\AccountWatch::actor() . '.');
        return $this->redirect("/sites/{$site['id']}#backup-storage", $message);
    }

    public function storageCheck(Request $request): Response
    {
        [$site, $account, $targets] = $this->storageContext($request);
        $t = $targets->forAccount($account) ?? throw new HttpException(404);
        $targets->recheck((int) $t['id']);
        return $this->redirect("/sites/{$site['id']}#backup-storage", 'Checking: this takes about a minute.');
    }

    public function storagePause(Request $request): Response
    {
        [$site, $account, $targets] = $this->storageContext($request);
        $t = $targets->forAccount($account) ?? throw new HttpException(404);
        $on = !(int) $t['enabled'];
        $targets->setEnabled($account, $on);
        Auth::audit('backup.storage_' . ($on ? 'resume' : 'pause'), "account #{$account} {$t['bucket']}");
        if (!$on) {
            $this->tellHolder($account, 'Backups are back on WILDYE storage', "New backups of your sites go to WILDYE's storage again instead of {$t['bucket']}. Changed by " . \ManageHost\Security\AccountWatch::actor() . '.');
        }
        return $this->redirect("/sites/{$site['id']}#backup-storage", $on ? 'New backups go to your bucket again.' : 'Paused: new backups go to WILDYE storage. Backups already in your bucket are kept and can still be restored.');
    }

    public function storageRemove(Request $request): Response
    {
        [$site, $account, $targets] = $this->storageContext($request);
        $t = $targets->forAccount($account) ?? throw new HttpException(404);
        $targets->remove($account);
        Auth::audit('backup.storage_remove', "account #{$account} {$t['bucket']}");
        $this->tellHolder($account, 'Your own backup storage was removed', "{$t['bucket']} is no longer used for backups; new backups go to WILDYE's storage. Changed by " . \ManageHost\Security\AccountWatch::actor() . '.');
        return $this->redirect("/sites/{$site['id']}#backup-storage", 'Removed. New backups go to WILDYE storage.');
    }

    /** @return array{0: array<string, mixed>, 1: int, 2: \ManageHost\Backup\BackupTargets} */
    private function storageContext(Request $request): array
    {
        $site = Access::site((int) $request->param('id'));
        $this->requireEnabled();
        if (!\ManageHost\Backup\BackupTargets::allowed()) {
            throw new HttpException(404);
        }
        $account = SiteController::sshAccount($site);
        if ($account < 1) {
            throw new ValidationException(['endpoint' => 'This site has no account to keep storage for.']);
        }
        return [$site, $account, new \ManageHost\Backup\BackupTargets($this->db())];
    }

    private function tellHolder(int $account, string $subject, string $body): void
    {
        $holder = (new \ManageHost\Security\AccountNotices($this->db()))->holder($account);
        if ($holder !== null) {
            \ManageHost\Security\AccountNotices::tell((int) $holder['id'], 'backup_storage', $subject, $body);
        }
    }

    public function restore(Request $request): Response
    {
        $this->requireEnabled();
        $backup = $this->db()->first("SELECT * FROM backups WHERE id = ? AND kind = 'site' AND status = 'done'", [(int) $request->param('id')]) ?? throw new HttpException(404);
        $site = Access::site((int) $backup['site_id']);
        $this->assertIdle((int) $site['id']);
        $this->jobs()->dispatch('site.restore', ['site_id' => (int) $site['id'], 'backup_id' => (int) $backup['id']], Auth::id(), (int) $site['id'], null, (new \ManageHost\Services\Placements($this->db()))->primaryServerId((int) $site['id']));
        Auth::audit('backup.restore', "{$site['domain']} from #{$backup['id']}");
        return $this->redirect("/sites/{$site['id']}", 'Restore started. Your files and databases will be replaced shortly.');
    }

    /**
     * Restore a backup into a temporary copy of the site, to check it works.
     * The live site isn't touched.
     */
    public function testRestore(Request $request): Response
    {
        $this->requireEnabled();
        $backup = $this->db()->first("SELECT * FROM backups WHERE id = ? AND kind = 'site'", [(int) $request->param('id')]) ?? throw new HttpException(404);
        $site = Access::site((int) $backup['site_id']);
        $test = $this->restoreTests()->start($site, $backup, (int) Auth::id());
        Auth::audit('backup.restore_test', "{$site['domain']} from backup #{$backup['id']} into {$test['domain']}");
        return $this->redirect("/sites/{$site['id']}#restore-test", 'Building a test copy from the backup. Your live site is not touched. This page shows the copy\'s link and checks when it is ready, usually within a few minutes.');
    }

    /** The answer after opening the copy: it works, or something is wrong. */
    public function restoreTestVerdict(Request $request): Response
    {
        [$test, $site] = $this->restoreTest($request);
        $works = $request->string('verdict') === 'works';
        $tests = $this->restoreTests();
        $tests->verdict($test, $works, $request->string('note'), (int) Auth::id());
        Auth::audit('backup.restore_test_verdict', "{$site['domain']}: " . ($works ? 'works' : 'problem'));
        if ($works && $test['status'] === 'ready') {
            $tests->remove($test, Auth::id());
            return $this->redirect("/sites/{$site['id']}#restore-test", 'Thanks: the restore test is recorded as working, and the test copy is being removed.');
        }
        return $this->redirect("/sites/{$site['id']}#restore-test", $works ? 'Recorded as working.' : 'Thanks. We have been alerted and will look into it. The copy stays up until it expires so we can see what you saw.');
    }

    public function restoreTestRemove(Request $request): Response
    {
        [$test, $site] = $this->restoreTest($request);
        if (in_array($test['status'], ['preparing', 'ready'], true)) {
            $this->restoreTests()->remove($test, Auth::id());
            Auth::audit('backup.restore_test_remove', "{$site['domain']} {$test['domain']}");
        }
        return $this->redirect("/sites/{$site['id']}#restore-test", 'The test copy is being removed.');
    }

    /** @return array{array<string, mixed>, array<string, mixed>} */
    private function restoreTest(Request $request): array
    {
        $test = $this->db()->first('SELECT * FROM restore_tests WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        $site = Access::site((int) $test['site_id']); // 404 for anyone else's
        return [$test, $site];
    }

    private function restoreTests(): \ManageHost\Backup\RestoreTests
    {
        return new \ManageHost\Backup\RestoreTests($this->db(), $this->jobs());
    }

    /**
     * Prepare a site backup to download. People who can make changes on the
     * site's account, and admins; view-only logins can't (it holds the
     * site's files and database contents).
     */
    public function requestDownload(Request $request): Response
    {
        $this->requireEnabled();
        $backup = $this->db()->first("SELECT * FROM backups WHERE id = ? AND kind = 'site'", [(int) $request->param('id')]) ?? throw new HttpException(404);
        $site = Access::site((int) $backup['site_id']);
        $id = (new \ManageHost\Backup\BackupDownloads($this->db()))->request($backup, $site, Auth::id(), $this->jobs());
        Auth::audit('backup.download_request', "{$site['domain']} backup #{$backup['id']} (download #{$id})");
        return $this->redirect("/sites/{$site['id']}#backups", 'Preparing the download. It appears under Downloads below in a minute or two, and stays available for ' . \ManageHost\Backup\BackupDownloads::hours() . ' hours.');
    }

    public function download(Request $request): Response
    {
        if (Auth::viewOnly()) {
            throw new HttpException(403, 'View-only logins can\'t download backups.');
        }
        $downloads = new \ManageHost\Backup\BackupDownloads($this->db());
        $row = $this->db()->first('SELECT * FROM backup_downloads WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        $site = Access::site((int) $row['site_id']); // 404 for anyone else's
        $row = $downloads->available((int) $row['id']) ?? throw new HttpException(410, 'This download has expired. Ask for it again from the site\'s Backups section.');
        $path = \ManageHost\Backup\BackupDownloads::path((int) $row['id']);
        $this->db()->query('UPDATE backup_downloads SET downloads = downloads + 1 WHERE id = ?', [$row['id']]);
        Auth::audit('backup.download', "{$site['domain']} {$row['filename']}");
        set_time_limit(0);
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        header('Content-Type: application/x-tar');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', (string) $row['filename']) . '"');
        header('Content-Length: ' . filesize($path));
        header('Cache-Control: no-store');
        header('X-Accel-Buffering: no');
        $fh = fopen($path, 'rb');
        while ($fh && !feof($fh) && !connection_aborted()) {
            echo fread($fh, 1024 * 1024);
            flush();
        }
        if ($fh) {
            fclose($fh);
        }
        exit;
    }

    public function backupServer(Request $request): Response
    {
        $this->requireEnabled();
        // Edge and email servers' agents don't take backup jobs (nothing on them is ours to restore).
        foreach ($this->db()->all("SELECT id FROM servers WHERE status = 'active' AND kind NOT IN ('edge','email')") as $server) {
            $this->jobs()->dispatch('server.backup', [], Auth::id(), null, null, (int) $server['id']);
        }
        Auth::audit('backup.server');
        return $this->redirect('/backups', 'Server backup started.');
    }

    private function requireEnabled(): void
    {
        if (!config('backups.enabled', false)) {
            throw new ValidationException(['site' => 'Backups are not configured on this server.']);
        }
    }

    private function assertIdle(int $siteId): void
    {
        if ($this->db()->scalar("SELECT 1 FROM jobs WHERE site_id = ? AND status IN ('queued','running') AND type <> 'site.log_tail' LIMIT 1", [$siteId])) {
            throw new ValidationException(['site' => 'Another change to this site is still in progress. Try again when it finishes.']);
        }
    }
}
