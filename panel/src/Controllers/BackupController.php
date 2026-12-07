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
            'backups' => $this->db()->all('SELECT b.*, s.domain FROM backups b LEFT JOIN sites s ON s.id = b.site_id ORDER BY b.id DESC LIMIT 200'),
            'stats' => $this->db()->first("SELECT COUNT(*) AS total, COALESCE(SUM(size_bytes), 0) AS bytes, SUM(status = 'failed' AND started_at > UTC_TIMESTAMP() - INTERVAL 1 DAY) AS failed_today, MAX(CASE WHEN kind = 'server' AND status = 'done' THEN finished_at END) AS last_server FROM backups"),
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
        foreach ($this->db()->all("SELECT id FROM servers WHERE status = 'active'") as $server) {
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
