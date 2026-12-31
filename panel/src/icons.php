<?php
declare(strict_types=1);

/** Inline SVG icon set (stroke icons, currentColor). */
function icon(string $name, int $size = 18): string
{
    static $paths = [
        // Redesign pass: consistent 2px stroke on a 24 grid, rounded geometry,
        // optical centring, and enough presence to read at 16px.
        'dashboard' => '<rect x="4" y="4" width="7" height="7" rx="2"/><rect x="13" y="4" width="7" height="7" rx="2"/><rect x="4" y="13" width="16" height="7" rx="2"/>',
        'globe' => '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3.5 12h17"/>',
        'database' => '<ellipse cx="12" cy="5.8" rx="7.5" ry="2.8"/><path d="M4.5 5.8v12.4c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V5.8"/><path d="M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>',
        'check' => '<path d="M4.8 12.8l4.7 4.7L19.2 7.2"/>',
        'download' => '<path d="M12 3.8v10.7"/><path d="m7.2 10 4.8 4.8L16.8 10"/><path d="M4.5 19.8h15"/>',
        'cloud' => '<path d="M7 18.5a4.3 4.3 0 0 1-.4-8.56 5.8 5.8 0 0 1 11.2-1.9A3.6 3.6 0 0 1 17.5 18.5H7Z"/>',
        'bug' => '<path d="M12 4.5a2.5 2.5 0 0 1 2.5 2.5v1.8a3 3 0 0 1-5 0V7A2.5 2.5 0 0 1 12 4.5Z"/><path d="M12 8.8v10.7"/><path d="M9 10.5 6 8.8M9 14.5 5.8 15.8M15 10.5l3-1.7M15 14.5l3.2 1.3M9.8 20.5l1.4-3M14.2 20.5l-1.4-3"/><path d="M10.8 4.2 9.8 2.5M13.2 4.2l1-1.7"/>',
        'activity' => '<path d="M3.5 12h3.8l2.4-6.2 3.8 12.4 2.4-6.2h4.6"/>',
        'users' => '<circle cx="9" cy="8.6" r="3.2"/><path d="M3.6 19.6c.7-3 2.9-4.6 5.4-4.6s4.7 1.6 5.4 4.6"/><path d="M15.6 5.9a3.2 3.2 0 0 1 0 5.5"/><path d="M17 15.2c1.6.7 2.6 2 2.9 4.1"/>',
        'settings' => '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
        'shield' => '<path d="M12 3.2 5 5.7v5.3c0 4.2 2.9 7.4 7 8.8 4.1-1.4 7-4.6 7-8.8V5.7Z"/><path d="m9.1 11.9 2.1 2.1 3.7-3.9"/>',
        'mail' => '<rect x="3.5" y="5.5" width="17" height="13" rx="2.2"/><path d="m4 7 8 6 8-6"/>',
        'inbox' => '<path d="M3.5 13.5h5l1.5 2.5h4l1.5-2.5h5"/><path d="M5.6 6.2A2 2 0 0 1 7.4 5h9.2a2 2 0 0 1 1.8 1.2l2.1 7.3v4.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2v-4.5z"/>',
        'lock' => '<rect x="5.5" y="10.5" width="13" height="9.5" rx="2.5"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"/><circle cx="12" cy="15.1" r="1.4"/>',
        'plus' => '<path d="M12 5.5v13M5.5 12h13"/>',
        'trash' => '<path d="M4.5 6.5h15"/><path d="M9.2 6.5V5a1.5 1.5 0 0 1 1.5-1.5h2.6A1.5 1.5 0 0 1 14.8 5v1.5"/><path d="M6.5 6.5l.8 13a1.6 1.6 0 0 0 1.6 1.5h6.2a1.6 1.6 0 0 0 1.6-1.5l.8-13"/><path d="M10 10.5v6M14 10.5v6"/>',
        'refresh' => '<path d="M19.8 11.2A7.8 7.8 0 0 0 6.3 6.6L4 8.8"/><path d="M4.2 3.8v5h5"/><path d="M4.2 12.8a7.8 7.8 0 0 0 13.5 4.6l2.3-2.2"/><path d="M19.8 20.2v-5h-5"/>',
        'copy' => '<rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5.5 14.8V5.5A1.5 1.5 0 0 1 7 4h9.3"/>',
        'external' => '<path d="M14 4.8h5.2V10"/><path d="M19.2 4.8 11.5 12.5"/><path d="M18.5 13.8v4.4a1.8 1.8 0 0 1-1.8 1.8H6.3a1.8 1.8 0 0 1-1.8-1.8V8.3a1.8 1.8 0 0 1 1.8-1.8h4.4"/>',
        'logout' => '<path d="M9.8 4.8H6.5a1.7 1.7 0 0 0-1.7 1.7v11a1.7 1.7 0 0 0 1.7 1.7h3.3"/><path d="M14.5 8.3 18 12l-3.5 3.7"/><path d="M18 12H9.5"/>',
        'user' => '<circle cx="12" cy="8" r="3.5"/><path d="M5.5 20.2a6.5 6.5 0 0 1 13 0"/>',
        'server' => '<rect x="4" y="4.5" width="16" height="6" rx="2"/><rect x="4" y="13.5" width="16" height="6" rx="2"/><path d="M7.3 7.5h.01M7.3 16.5h.01"/>',
        'search' => '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>',
        'bell' => '<path d="M6 9a6 6 0 1 1 12 0c0 6 2.5 7.5 2.5 7.5h-17S6 15 6 9"/><path d="M10 20a2 2 0 0 0 4 0"/>',
        'more' => '<circle cx="5" cy="12" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="19" cy="12" r="1.4"/>',
        'menu' => '<path d="M4 7h16M4 12h16M4 17h10"/>',
        'key' => '<circle cx="8" cy="15" r="4"/><path d="m11 12 8.3-8.3"/><path d="m15.8 7.2 2.4 2.4M13.4 9.6l2.4 2.4"/>',
        'pause' => '<rect x="7" y="5" width="3.2" height="14" rx="1.2"/><rect x="13.8" y="5" width="3.2" height="14" rx="1.2"/>',
        'play' => '<path d="M8.8 5.6v12.8L18.8 12Z"/>',
        'upload' => '<path d="M12 15.2V4.5"/><path d="m7.4 8.6 4.6-4.6 4.6 4.6"/><path d="M4.5 19.5h15"/>',
        'zap' => '<path d="M13 3.8 5.8 13.4h5.4l-1 6.8 7.2-9.6h-5.4Z"/>',
        'git' => '<circle cx="6.5" cy="6" r="2.4"/><circle cx="6.5" cy="18" r="2.4"/><circle cx="17.5" cy="8" r="2.4"/><path d="M6.5 8.4v7.2"/><path d="M17.5 10.4c0 4.1-4.4 4.7-8.7 5.1"/>',
        'rewind' => '<path d="M4.2 10.2a7.8 7.8 0 1 1-1.2 5.8"/><path d="M4.2 4.2v6h6"/>',
        'terminal' => '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><path d="m7.2 9.8 3 2.4-3 2.4"/><path d="M13 15h3.5"/>',
        'chart' => '<path d="M4.5 4.5v15h15"/><path d="M8.5 15.5v-4M12.5 15.5V8M16.5 15.5v-6.5"/>',
        'file' => '<path d="M13.5 3.5H6.8a1.3 1.3 0 0 0-1.3 1.3v14.4a1.3 1.3 0 0 0 1.3 1.3h10.4a1.3 1.3 0 0 0 1.3-1.3V8.5Z"/><path d="M13.5 3.5v5h5"/>',
        'wordpress' => '<circle cx="12" cy="12" r="9"/><path d="M8 8.5 10.4 15.7 12 9.8 13.6 15.7 16 8.5"/>',
        'trace' => '<path d="M4 19.5h16"/><path d="M6.5 15.5v-4M10.5 15.5V8M14.5 15.5v-6M18.5 15.5V5"/>',
        'package' => '<path d="M12 3.6 4.6 7.4v9.2L12 20.4l7.4-3.8V7.4Z"/><path d="m4.6 7.4 7.4 3.8 7.4-3.8"/><path d="M12 11.2v9.2"/>',
        'layers' => '<path d="m12 4.2 8.3 4.3L12 12.8 3.7 8.5Z"/><path d="m3.7 12.4 8.3 4.3 8.3-4.3"/><path d="m3.7 16.3 8.3 4.3 8.3-4.3"/>',
        'list' => '<path d="M9.5 6.5h10.5M9.5 12h10.5M9.5 17.5h10.5"/><circle cx="4.6" cy="6.5" r="1.1"/><circle cx="4.6" cy="12" r="1.1"/><circle cx="4.6" cy="17.5" r="1.1"/>',
        'sun' => '<circle cx="12" cy="12" r="4"/><path d="M12 3v2.2M12 18.8V21M3 12h2.2M18.8 12H21M5.6 5.6l1.5 1.5M16.9 16.9l1.5 1.5M18.4 5.6l-1.5 1.5M7.1 16.9l-1.5 1.5"/>',
        'moon' => '<path d="M20 13.6A8.4 8.4 0 0 1 10.4 4 8.4 8.4 0 1 0 20 13.6Z"/>',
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
        'database.desk_cloud_accounts' => 'Desk cloud database accounts',
        'database.delete' => 'Drop database',
        'database.schema_open' => 'Allow table changes for a while',
        'database.schema_close' => 'End table changes',
        'database.grants' => 'Apply database rights',
        'database.rewind' => 'Put a database back to a moment',
        'database.recover' => 'Recover a database from a failed server',
        'site.recover' => 'Recover site from a failed server',
        'site.move' => 'Move site to another server',
        'database.drop_copy' => 'Drop a moved database\'s old copy',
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
        'alerts.webpush_test' => 'Send a test notification',
        'database.import' => 'Import SQL file',
        'database.export' => 'Export data',
        'cloud.destroy' => 'Remove cloud server',
        'edge.provision' => 'Create edge server',
        'edge.destroy' => 'Remove edge server',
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
        'cisscan.host' => 'CIS benchmark scan of a server',
        'cisscan.finish' => 'CIS benchmark results',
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
        'site.edge_switch' => 'Switch edge (Cloudflare, WILDYE, direct)',
        'site.edge_settle' => 'Close the old way in',
        'server.edge_trust' => 'Trust the WILDYE edge servers',
        'server.logins' => 'Administrators\' logins',
        'site.waf_test' => 'Test a request against the firewall',
        'incident.collect' => 'Collect incident evidence',
        'incident.evidence' => 'Assemble the incident evidence',
        'database.decoy' => 'Add or remove a decoy customer',
        'site.deploy' => 'Start deployment',
        'release.build' => 'Build release',
        'site.drift_check' => 'Check live code',
        'email.update' => 'Install GhostParse release',
        'email.restart' => 'Restart a mail service',
        'email.nginx_reload' => 'Reload Nginx',
        'email.check' => 'Check the mail stack',
        'site.deploy_activate' => 'Switch servers to release',
        'release.activate' => 'Activate release',
        'site.deploy_finish' => 'Finish deployment',
        'release.discard' => 'Remove failed release',
        'site.rollback' => 'Roll back',
        'site.app_services' => 'Apply workers, scheduler and Redis',
        'site.env_sync' => 'Publish environment variables',
        'site.write_env' => 'Write .env',
        'site.desk_cloud_publish' => 'Send desk-cloud\'s code or settings',
        'site.desk_cloud' => 'Put desk-cloud\'s code or settings in place',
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
