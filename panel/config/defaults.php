<?php
/**
 * Built-in defaults, merged underneath /etc/managehost/config.php (and
 * secrets.php). Ships with the code, so new settings introduced by an update
 * have sensible values without anyone editing the server's config file.
 * Do not edit on the server: override values in /etc/managehost/config.php.
 */
return [
    'app' => [
        'name' => 'ManageHost',
        'timezone' => 'UTC',
        'debug' => false,
        'secure_cookies' => true,
        'session_lifetime' => 7200,
        'auth_log' => '/var/log/managehost/panel-auth.log',
        'maintenance_file' => '/var/lib/managehost-state/maintenance',
        'update_status_file' => '/var/lib/managehost-state/update-status.json',
    ],
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3306,
        'name' => 'managehost',
        'user' => 'managehost',
    ],
    'provisioner' => [
        'mysql_socket' => '/var/run/mysqld/mysqld.sock',
        'mysql_user' => 'root',
        'mysql_password' => '',
    ],
    'security' => [
        // Administrators must have a second factor (authenticator app or passkey)
        // before they can use the panel. Customers can opt in.
        'require_2fa_for_admins' => true,
        'require_2fa_for_customers' => false,
        // Passkeys: defaults to the panel domain / https://<panel domain>.
        'webauthn_rp_id' => null,
        'webauthn_origins' => [],
    ],
    'cloudflare' => [
        'authenticated_origin_pulls' => true,
        'ratelimit_period' => 10,
        'ratelimit_timeout' => 10,
    ],
    'server' => [
        'ssh_port' => 22,
    ],
    'firewall' => [
        'allowlist' => [],
    ],
    'backups' => [
        'enabled' => false,
        'schedule' => '*-*-* 03:30:00',
        'retention_days' => 14,
        'prefix' => 'managehost',
    ],
    'php' => [
        'versions' => ['8.5', '8.4', '8.3'],
        'max_children' => 10,
    ],
    'sites' => [
        'backup_on_delete' => true,
    ],
    'paths' => [
        'sites_root' => '/home/sites',
        'nginx_sites' => '/etc/nginx/managehost/sites',
        'ssl' => '/etc/managehost/ssl',
        'backups' => '/var/backups/managehost',
        'ssh_keys' => '/etc/ssh/managehost_keys',
    ],
];
