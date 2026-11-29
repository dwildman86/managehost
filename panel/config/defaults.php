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
    // This server's identity in the cluster. The installer's control server is #1.
    'node' => [
        'server_id' => 1,
        'role' => 'control',
    ],
    // How nodes reach the control plane's database.
    'cluster' => [
        'db_host' => '',          // control server address nodes connect to (private IP recommended)
        'db_port' => 3306,
        'db_require_tls' => true,
    ],
    'cloudflare' => [
        'authenticated_origin_pulls' => true,
        // High availability: Cloudflare Load Balancing (paid add-on) health-checks
        // every node and stops sending traffic to failed ones. Without it, sites
        // on several nodes get one proxied DNS record per node.
        'load_balancing' => false,
        'lb_monitor_path' => '/',
        'lb_monitor_codes' => '2xx',
        'lb_monitor_interval' => 60,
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
        'htpasswd' => '/etc/nginx/managehost/htpasswd',
        'node_key' => '/etc/managehost/node.key',
        'vault_key' => '/etc/managehost/vault.key',
        'vault_pub' => '/etc/managehost/vault.pub',
        'waf_http' => '/etc/nginx/managehost/waf-http.conf',
        'waf_sites' => '/etc/managehost-waf/sites',
        'waf_audit' => '/var/log/managehost-waf/audit.log',
    ],
    // Web application firewall (ModSecurity + OWASP CRS). Per-site settings live on the site.
    'waf' => [
        'enabled' => true,
        'retention_days' => 30,          // detail events; per-minute counts follow metrics retention
        'autoban' => true,               // ban repeat offenders at Cloudflare (sites can opt out)
        'autoban_threshold' => 20,       // blocked requests from one address...
        'autoban_window_minutes' => 10,  // ...within this many minutes, across all sites
        'autoban_ttl_minutes' => 60,     // ban length
    ],
];
