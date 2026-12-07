<?php
/**
 * ManageHost configuration. Installed to /etc/managehost/config.php
 * (owner root:managehost, mode 0640). The installer fills this in.
 */
return [
    'app' => [
        'name' => 'ManageHost',
        'panel_domain' => 'panel.example.com',
        'timezone' => 'UTC',
        'debug' => false,
        'secure_cookies' => true,
        'session_lifetime' => 7200,
    ],

    // The panel's own database on the local Percona Server.
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3306,
        'socket' => '/var/run/mysqld/mysqld.sock',
        'name' => 'managehost',
        'user' => 'managehost',
        'password' => 'change-me',
    ],

    // Used by the root worker to create customer databases. With the default
    // empty password it authenticates as MySQL root via auth_socket.
    'provisioner' => [
        'mysql_socket' => '/var/run/mysqld/mysqld.sock',
        'mysql_user' => 'root',
        'mysql_password' => '',
    ],

    // The platform's own Cloudflare account. See docs/CLOUDFLARE.md for the
    // exact API token permissions.
    'cloudflare' => [
        'account_id' => '',
        'api_token' => '',
        // Optional legacy "Origin CA Key"; only needed if your API token
        // cannot be granted "SSL and Certificates: Edit".
        'origin_ca_key' => '',
        // Require Cloudflare's client certificate on every origin connection.
        'authenticated_origin_pulls' => true,
    ],

    // Public addresses that site DNS records point to.
    'server' => [
        'ipv4' => '203.0.113.10',
        'ipv6' => '',
    ],

    'php' => [
        // First entry is the default for new sites.
        'versions' => ['8.5', '8.4', '8.3'],
        'max_children' => 10,
    ],

    'sites' => [
        'backup_on_delete' => true,
        'delete_archive_days' => 30,   // encrypted archives of deleted sites are removed after this (0: keep)
    ],

    'paths' => [
        'sites_root' => '/home/sites',
        'nginx_sites' => '/etc/nginx/managehost/sites',
        'ssl' => '/etc/managehost/ssl',
        'backups' => '/var/backups/managehost',
    ],
];
