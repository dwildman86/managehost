<?php
declare(strict_types=1);

/** Inline SVG icon set (stroke icons, currentColor). */
function icon(string $name, int $size = 18): string
{
    static $paths = [
        'dashboard' => '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
        'globe' => '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
        'database' => '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/>',
        'check' => '<path d="M20 6 9 17l-5-5"/>',
        'download' => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
        'cloud' => '<path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>',
        'bug' => '<path d="m8 2 1.88 1.88"/><path d="M14.12 3.88 16 2"/><path d="M9 7.13v-1a3 3 0 1 1 6 0v1"/><path d="M12 20c-3.3 0-6-2.7-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3c0 3.3-2.7 6-6 6"/><path d="M12 20v-9"/><path d="M6.53 9C4.6 8.8 3 7.1 3 5"/><path d="M6 13H2"/><path d="M3 21c0-2.1 1.7-3.9 3.8-4"/><path d="M20.97 5c0 2.1-1.6 3.8-3.5 4"/><path d="M22 13h-4"/><path d="M17.2 17c2.1.1 3.8 1.9 3.8 4"/>',
        'activity' => '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
        'users' => '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
        'settings' => '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
        'shield' => '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
        'lock' => '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
        'plus' => '<path d="M5 12h14"/><path d="M12 5v14"/>',
        'trash' => '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
        'refresh' => '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
        'copy' => '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
        'external' => '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
        'logout' => '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/>',
        'user' => '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
        'server' => '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>',
        'menu' => '<line x1="4" x2="20" y1="12" y2="12"/><line x1="4" x2="20" y1="6" y2="6"/><line x1="4" x2="20" y1="18" y2="18"/>',
        'key' => '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>',
        'pause' => '<rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/>',
        'play' => '<polygon points="6 3 20 12 6 21 6 3"/>',
        'upload' => '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>',
        'zap' => '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
        'git' => '<circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="8" r="3"/><path d="M6 9v6"/><path d="M18 11a6 6 0 0 1-6 6H9"/>',
        'rewind' => '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>',
        'terminal' => '<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>',
        'chart' => '<path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/>',
        'file' => '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
        'wordpress' => '<circle cx="12" cy="12" r="10"/><path d="M3.5 8.5 8 20l3-8.5"/><path d="M9.5 8.5 14 20l4.5-12.5"/><path d="M7 8.5h5"/><path d="M14 8.5h4.5"/>',
        'trace' => '<path d="M3 3v16a2 2 0 0 0 2 2h16"/><path d="M7 6h7"/><path d="M10 11h9"/><path d="M14 16h4"/>',
        'package' => '<path d="M11 21.73a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73z"/><path d="M12 22V12"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="m7.5 4.27 9 5.15"/>',
        'layers' => '<path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65"/><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65"/>',
        'list' => '<path d="M3 12h.01"/><path d="M3 18h.01"/><path d="M3 6h.01"/><path d="M8 12h13"/><path d="M8 18h13"/><path d="M8 6h13"/>',
        'sun' => '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>',
        'moon' => '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
    ];
    $inner = $paths[$name] ?? $paths['list'];
    return '<svg class="icon" width="' . $size . '" height="' . $size . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . $inner . '</svg>';
}

function status_badge(string $status, ?string $label = null): string
{
    $tone = match ($status) {
        'active', 'done' => 'success',
        'pending', 'queued', 'initializing' => 'neutral',
        'running', 'deleting', 'building', 'built' => 'info',
        'error', 'failed' => 'danger',
        'suspended', 'moved', 'ssh', 'degraded', 'switching', 'failing_over' => 'warning',
        'healthy' => 'success',
        'provisioning' => 'info',
        'sftp' => 'info',
        'off' => 'neutral',
        default => 'neutral',
    };
    $pulse = in_array($status, ['running', 'queued', 'pending', 'deleting', 'building'], true) ? ' badge-pulse' : '';
    return '<span class="badge badge-' . $tone . $pulse . '">' . e($label ?? ucfirst($status)) . '</span>';
}

function job_label(string $type): string
{
    return match ($type) {
        'site.create' => 'Provision site',
        'site.delete' => 'Delete site',
        'site.php_version' => 'Change PHP version',
        'site.reissue_certificate' => 'Reissue Origin certificate',
        'site.suspend' => 'Suspend site',
        'site.unsuspend' => 'Restore site',
        'database.create' => 'Create database',
        'database.password' => 'Reset database password',
        'database.delete' => 'Drop database',
        'database.schema_open' => 'Allow table changes for a while',
        'database.schema_close' => 'End table changes',
        'database.grants' => 'Apply database rights',
        'database.rewind' => 'Put a database back to a moment',
        'database.recover' => 'Recover a database from a failed server',
        'site.recover' => 'Recover site from a failed server',
        'site.recover_files' => 'Restore files for a recovered site',
        'site.deploy_build' => 'Build release',
        'job.unhold' => 'Start held command',
        'site.ssh_sync' => 'Apply SFTP/SSH access',
        'site.ssh_password' => 'Set SFTP/SSH password',
        'site.backup' => 'Back up site',
        'site.restore' => 'Restore backup',
        'server.backup' => 'Back up server',
        'zone.security' => 'Sync Cloudflare security',
        'site.install' => 'Install on server',
        'site.log_tail' => 'Read logs',
        'site.command' => 'Run command',
        'site.wordpress' => 'WordPress',
        'autoscale.evaluate' => 'Autoscaling check',
        'cloud.provision' => 'Create cloud server',
        'alerts.test' => 'Send a test alert',
        'database.import' => 'Import SQL file',
        'cloud.destroy' => 'Remove cloud server',
        'cloud.stop' => 'Shut down cloud server',
        'server.refresh' => 'Refresh a restarted server',
        'db.cluster_action' => 'Database cluster change',
        'db.cluster_step' => 'Database cluster step',
        'db.cluster_sync' => 'Update database endpoints',
        'mysql.prepare_primary' => 'Prepare primary database',
        'mysql.clone_from' => 'Copy database from primary',
        'mysql.fence' => 'Fence database (read-only)',
        'mysql.promote' => 'Promote database standby',
        'mysql.follow' => 'Follow new primary database',
        'mysql.leave' => 'Stop replicating',
        'mysql.firewall' => 'Open database firewall',
        'server.dbproxy' => 'Update local database endpoint',
        'node.db_tls' => 'Verify the control database certificate',
        'vulnscan.host' => 'Vulnerability scan of a server',
        'vulnscan.finish' => 'Network scan and scan results',
        'checkout.check' => 'Check checkout page',
        'database.allow_hosts' => 'Allow app servers to the database',
        'site.app_sync' => 'Plan workers, scheduler and Redis',
        'site.activated' => 'Mark site live',
        'site.uninstall' => 'Remove from server',
        'site.public_to_network' => 'Move files to network storage',
        'site.copy_from_parent' => 'Copy production files to staging',
        'site.staging_refresh' => 'Copy production data to staging',
        'backup.restore_test' => 'Restore a backup into a test copy',
        'backup.restore_test_done' => 'Record restore test checks',
        'backup.restore_test_failed' => 'Restore test failed',
        'site.go_live' => 'Go live (point DNS at the site)',
        'site.public_network_done' => 'Network storage switched on',
        'site.finalize_delete' => 'Finish deleting site',
        'site.install_certificate' => 'Install certificate',
        'certificate.revoke' => 'Revoke old certificate',
        'site.dns_sync' => 'Update DNS / load balancer',
        'site.vhost' => 'Update web server config',
        'site.deploy' => 'Start deployment',
        'release.build' => 'Build release',
        'site.deploy_activate' => 'Switch servers to release',
        'release.activate' => 'Activate release',
        'site.deploy_finish' => 'Finish deployment',
        'release.discard' => 'Remove failed release',
        'site.rollback' => 'Roll back',
        'site.app_services' => 'Apply workers, scheduler and Redis',
        'site.env_sync' => 'Publish environment variables',
        'site.write_env' => 'Write .env',
        'site.placement_add' => 'Add server to site',
        'site.placement_remove' => 'Remove server from site',
        'server.patch' => 'Install updates',
        'server.patch_check' => 'Check for updates',
        'server.patch_rolling' => 'Rolling update',
        default => $type,
    };
}

function format_bytes(int|float $bytes): string
{
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    $i = 0;
    while ($bytes >= 1024 && $i < count($units) - 1) {
        $bytes /= 1024;
        $i++;
    }
    return round($bytes, $i > 1 ? 1 : 0) . ' ' . $units[$i];
}

/** Render a field's validation error, if any. */
function field_error(array $errors, string $field): string
{
    return isset($errors[$field]) ? '<p class="field-error">' . e($errors[$field]) . '</p>' : '';
}

/** Update status written by `mh update-check` (root-owned, read-only for the panel). @return array<string, mixed>|null */
function update_status(): ?array
{
    $file = (string) config('app.update_status_file', '/var/lib/managehost-state/update-status.json');
    $data = @is_file($file) ? json_decode((string) @file_get_contents($file), true) : null;
    return is_array($data) ? $data : null;
}
