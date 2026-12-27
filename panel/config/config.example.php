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

    // The WILDYE firewall: our own edge servers, an alternative to Cloudflare's
    // proxy chosen per site (see docs/EDGE.md). Nothing here is needed until
    // the first edge server is added under Platform -> Edge servers.
    'edge_firewall' => [
        // Let's Encrypt's contact address for certificates (sites' servers and the edges).
        'acme_email' => '',
        // How often each edge fetches its config, in seconds.
        'interval_seconds' => 30,
        // Seconds resolvers may keep records that don't go through Cloudflare.
        'ttl' => 120,
        // Requests a second to one site that switch on Under Attack at the edge.
        'attack_rps' => 400,
        // Optional: the address edges call, when it isn't https://{app.panel_domain}/edge/v1.
        // 'control_url' => 'https://panel.example.com/edge/v1',
        // The roll-out (Edge servers -> Roll-out): hours each site spends in monitor mode,
        // minutes between checks through every edge, failed checks in a row that put it
        // back on Cloudflare, and whether a clean monitor period promotes it by itself.
        'rollout_monitor_hours' => 48,
        'rollout_check_minutes' => 5,
        'rollout_fail_after' => 3,
        'rollout_auto_promote' => false,
        // Automatic fallback: each edge is fetched every minute. After this many misses in a
        // row it leaves DNS; when every edge is down, sites whose DNS is at Cloudflare go onto
        // its proxy, and move back once every edge has answered for failback_minutes.
        'fallback_enabled' => true,
        'fallback_fail_after' => 3,
        'failback_minutes' => 15,
        // Updating edges in place (Edge servers -> a server -> Update in place): one at a time,
        // out of DNS for drain_seconds before the build is installed or the server restarts.
        // auto: edges take each new build, and restarts after kernel updates, by themselves.
        'updates' => [
            'auto' => false,
            'drain_seconds' => 240,
            'timeout_minutes' => 15,
            'check_minutes' => 10,
        ],
        // Edge servers created from the panel on Katapult (Edge servers -> Create):
        // at least two, from a wildye-firewall build on this server. Katapult has one
        // data centre (London); list more here if it adds them, to spread the edges.
        // 'katapult' => [
        //     'data_centers' => ['uk-lon-01'],
        //     'memory_gb' => 2,             // the smallest package with at least this much memory
        //     'cpu_cores' => 2,             // and at least this many cores (or 'package' => '<permalink>')
        //     'security_groups' => ['sg_ULbidAC51vNqLHge'], // the edges' own group (the default): 80/443 from anywhere, never the site servers' group
        //     'address_lists' => ['adlst_BoYUifyZeUNG8Dhl'], // each edge's IPv4 and IPv6 go here: the list the servers' group lets in on 80/443
        //     'count' => 2,                  // "Build edge firewalls" builds up to this many
        //     'build_dir' => '/opt/wildye-firewall',
        // ],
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
