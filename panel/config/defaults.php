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
        'session_max' => 43200,       // a session ends 12 hours after sign-in, however busy (0: no limit)
        'auth_log' => '/var/log/managehost/panel-auth.log',
        'maintenance_file' => '/var/lib/managehost-state/maintenance',
        'update_status_file' => '/var/lib/managehost-state/update-status.json',
    ],
    // Links to the operator's policies, shown under the sign-in form and at the foot of every panel page.
    // Leave a URL empty to hide that link.
    'legal' => [
        'company' => '',        // e.g. 'WILDYE LIMITED'
        'terms_url' => '',      // e.g. 'https://wildye.com/terms.html'
        'privacy_url' => '',
        'aup_url' => '',
        'cookies_url' => '',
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
    // The browser check on sign-in and sign-up (HumanCheck): a puzzle the browser solves in the
    // background, with no third party. bits: 18 is about 0.1 s on a laptop, under a second on an
    // older phone; addresses with recent failed sign-ins get 2 or 4 more (4 and 16 times the work).
    'human_check' => [
        'enabled' => true,
        'bits' => 18,
    ],

    'security' => [
        // Administrators must have a second factor (authenticator app or passkey)
        // before they can use the panel. Customers can opt in.
        'require_2fa_for_admins' => true,
        'require_2fa_for_customers' => false,
        // CIS Ubuntu Level 1 benchmark: every server measured (read-only) this often; 0 turns it off.
        'cis_scan_days' => 7,
        // Passkeys: defaults to the panel domain / https://<panel domain>.
        'webauthn_rp_id' => null,
        'webauthn_origins' => [],
        // Decoy credentials beside every site's files; any use alerts, bans and marks the site compromised.
        'canaries' => true,
        // Dangerous actions (deletes, restores, unfreezing, team changes, the console...) ask for a passkey
        // or authenticator code again unless the person confirmed in the last this-many minutes.
        'confirm_minutes' => 10,
        // Email people about their own account: a sign-in from a new browser or country, a changed
        // password or second factor, an SSH key added to their site, an export of their data.
        // Sent by the control worker through GhostParse (mail.ghostparse.api_key, alerts.from).
        'account_notices' => true,
        'notice_from_name' => null,   // defaults to app.name
        // Refuse new passwords found in known breaches, and ask people to change one that turns up
        // later (Have I Been Pwned's range API: only 5 characters of the SHA-1 leave the server).
        'breached_passwords' => true,
        'breached_passwords_url' => 'https://api.pwnedpasswords.com/range/',
        // The network IDS (Suricata with ManageHost's signatures, installed on every server): alerts become security events.
        'ids' => true,
        // Containment (docs/INCIDENT-RESPONSE.md). Freeze a site by itself when its PHP starts a
        // program or its decoy database login is used; isolate a server when three destructive
        // commands run on it within ten minutes with nobody signed in.
        'auto_freeze' => true,
        'auto_freeze_on' => ['site_shell', 'canary_db'],
        'auto_isolate' => true,
        'auto_isolate_after' => 3,
    ],
    // Logs off the server (docs/OPERATIONS.md, Security): every server sends its security and
    // site logs to the control server as they're written; archived hourly to the backup bucket.
    'logs' => [
        'ship' => true,
        'site_logs' => true,          // each site's access and error logs too
        'retention_days' => 365,      // PCI DSS 10.5.1: a year, three months of it at hand
        // The daily log review (PCI DSS 10.4.1.1, docs/OPERATIONS.md): every line is read on the
        // control server and the day before is compared with the week before it. Nothing leaves the platform.
        'review' => true,
        'review_hour' => 7,           // local time (app.timezone) the review of the day before is emailed
        'review_email' => 'always',   // always | attention (only when something's found) | off
    ],
    // Who may reach the panel at all: addresses or ranges, e.g. ['203.0.113.7', '198.51.100.0/24'].
    // Empty: everyone. Webhooks, enrolment and decoy routes stay open (docs/OPERATIONS.md).
    'panel' => [
        'allowed_ips' => [],
        // Cloudflare Access in front of the panel (docs/OPERATIONS.md, Panel access gate): every request must
        // carry a valid Access token, e.g. ['team_domain' => 'yourteam.cloudflareaccess.com', 'aud' => ['<application audience tag>']].
        'access' => ['team_domain' => '', 'aud' => []],
        // Self-service sign-up with the gate on: customers sign up and sign in from anywhere, while admin
        // pages and admin accounts still only answer inside the gate (docs/OPERATIONS.md, Panel access gate).
        'customers_anywhere' => false,
        // The customers' own address, e.g. 'my.example.com': outside the gate and Cloudflare Access, customer
        // pages only. Run `sudo mh panel-ssl` after setting it (docs/OPERATIONS.md, The customers' address).
        'customer_host' => '',
    ],
    // Adding up probing across every site and server (docs/OPERATIONS.md, Security).
    'correlation' => [
        'enabled' => true,
        'sites' => 20,                 // one address probing this many sites...
        'window_minutes' => 10,        // ...within this long is banned
        'range_addresses' => 3,        // a /24 (/64) is banned when this many of its addresses do it together
        'ban_minutes' => 1440,         // doubled each time an address comes back, up to 30 days
        'range_ban_minutes' => 360,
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
    // Behavioural probe monitor (bin/mh-probe on every server). Sites start in
    // observe mode; "enforce" throttles on the server and bans at the edge.
    // Automatic "I'm Under Attack" mode (docs/CLOUDFLARE.md). A zone opts out on its DNS page.
    'attack_mode' => [
        'enabled' => true,
        'min_rpm' => 600,          // origin requests a minute before a surge counts
        'surge_factor' => 10,      // ...and this many times the zone's normal rate
        'attackers' => 30,         // addresses tripping the WAF / probe monitor in 10 minutes
        'hold_minutes' => 30,      // doubled for each switch-on in the last six hours, up to max_hold_minutes
        'max_hold_minutes' => 360,
        'calm_minutes' => 20,
        'snooze_minutes' => 60,    // after an administrator ends it
    ],
    'probe' => [
        'enabled' => true,
        'throttle_minutes' => 15,   // nginx limit of 30 requests a minute for the address on that site
        'ban_minutes' => 60,        // Cloudflare edge ban for "ban"-tier alerts
        'slow_ban' => true,         // ban slow repeated probing (errors over 4+ hours, never a real page) from any watched site
        'slow_ban_minutes' => 10080, // a week
        'trap_ban' => true,         // ban addresses that hit two decoy paths, or announce an AI attack agent, from any watched site
        'trap_ban_minutes' => 10080, // a week
        'retention_days' => 30,
    ],
    // Outbound allowlist: which outside services each site's code may connect to (per site, Firewall tab).
    'egress' => [
        'enabled' => true,          // false: no outbound rules on this server, whatever the sites say
        'always_allow' => [],       // extra addresses or CIDRs every site may reach (private networks and our servers always are)
        'dns_port' => 5354,         // the allowlist resolver, on 127.0.0.1 and ::1
        'retention_days' => 30,     // refused destinations shown in the panel
    ],
    'cloudflare' => [
        'authenticated_origin_pulls' => true,
        // Networks (AS numbers) blocked at the edge on every zone, whatever the zone's own settings:
        // DigitalOcean (AS14061), the source of an attack that put a zone under attack mode, and BestDC (AS216014),
        // a dormant shell company's network an attack tool swept a zone for backup files from.
        // Addresses in firewall.allowlist still get through. Applied by `mh security sync --all` (run by every update).
        'block_networks' => [14061, 216014],
        // TLS 1.3 on every zone with a site: Cloudflare's post-quantum key
        // agreement (X25519MLKEM768) to visitors needs it.
        'tls_1_3' => true,
        // Post-quantum between Cloudflare and the origin: 'auto' (preferred when
        // this server's OpenSSL is 3.5+, else supported), 'preferred', 'supported', 'off'.
        'origin_post_quantum' => 'auto',
        // High availability: Cloudflare Load Balancing (paid add-on) health-checks
        // every node and stops sending traffic to failed ones. Without it, sites
        // on several nodes get one proxied DNS record per node.
        'load_balancing' => false,
        'lb_monitor_path' => '/',
        'lb_monitor_codes' => '2xx',
        'lb_monitor_interval' => 60,
        'ratelimit_period' => 10,
        'ratelimit_timeout' => 10,
        // Watch the account (docs/CLOUDFLARE.md): zones drifting from the panel's settings, records that
        // bypass the proxy, and changes in the audit log not made by the panel.
        'watch' => true,
        'watch_ignore_ips' => [],      // addresses (or ranges) whose dashboard changes are expected, e.g. your office
    ],
    'server' => [
        'ssh_port' => 22,
    ],
    'firewall' => [
        'allowlist' => [],
    ],
    'backups' => [
        // Customers may keep their backups in their own S3-compatible bucket (Backup\BackupTargets).
        'customer_storage' => true,
        'enabled' => false,
        'schedule' => '*-*-* 03:30:00',
        'retention_days' => 14,
        'prefix' => 'managehost',
        'download_hours' => 24,       // prepared downloads are deleted after this
        'restore_test_hours' => 48,   // restore test copies are removed after this
        'point_in_time' => true,      // ship each database's binary log every 5 minutes (docs/OPERATIONS.md)
        'point_in_time_days' => 7,    // how far back a database can be put back to a moment
        // A locked copy of the backup bucket at a second provider, which nobody can delete for retain_days
        // (S3 Object Lock; docs/OPERATIONS.md). Credentials go in secrets.php on the control server only.
        'offsite' => [
            'endpoint' => '',
            'region' => 'us-east-1',
            'bucket' => '',
            'access_key' => '',
            'secret_key' => '',
            'retain_days' => 30,
            'mode' => 'COMPLIANCE',   // or GOVERNANCE (removable by an account allowed to bypass it)
        ],
    ],
    // Hosted Desk sold from the panel (docs/DESK-CLOUD.md, Selling Desk from the panel): desk-cloud's billing site
    // (e.g. https://billing.desk.example.com/), the secret shared with it (desk-cloud api:secret; at least 32
    // characters) and its base domain, shown on the order form. Empty: no Desk page.
    'desk' => [
        'api_url' => '',
        'api_secret' => '',
        'base_domain' => '',
    ],

    // Customer billing through Stripe (docs/BILLING.md). The restricted key and
    // webhook signing secret go in config.php under billing.stripe.
    'billing' => [
        'enabled' => false,
        'vat_percent' => 20,          // UK VAT on every price (UK companies only)
        'allow_cards' => true,        // Bacs Direct Debit by default; cards as a fallback
        'alert_after_days' => 7,      // admins alerted about an unpaid invoice
        'pause_after_days' => 14,     // optional add-ons paused (never security features)
        // Non-payment and cancellation (Billing\Closure; docs/BILLING.md). The terms (clauses 6.4, 7.7) state these numbers.
        'remind_after_days' => 7,     // a reminder email with the suspension date
        'suspend_after_days' => 14,   // sites suspended (cancelled: at the end of the paid period)
        'final_warning_days' => 7,    // the final notice, this many days before deletion
        'delete_after_days' => 30,    // a final backup, then sites and their databases deleted (0: never automatically)
        'final_backup_days' => 90,    // final backups kept this long
        'email_failed_payments' => true,
        'prices' => [],               // price review: e.g. 'warm_standby' => 5900 (pence), then mh billing sync-catalogue
        // Cards blocked for fraud, shared with GhostParse (same Stripe account; docs/BILLING.md).
        // The same secret on both (openssl rand -hex 32), and GhostParse's endpoint:
        // https://<ghostparse>/v1/billing/blocked-cards. Empty: blocks stay here.
        'blocklist' => ['secret' => '', 'peer_url' => ''],
        // Self-service sign-up at /signup (docs/BILLING.md, Self-service sign-up). Needs billing on and GhostParse
        // for the confirmation email. Accounts open when the first payment clears.
        'signup' => [
            'enabled' => false,
            'plans' => ['app', 'essential', 'production'],
            'max_sites' => 5,
            'max_databases' => 10,
            'per_ip_per_day' => 5,
            // An admin approves each confirmed sign-up before its account is made (Customers → Sign-ups).
            'review' => true,
        ],
    ],
    'php' => [
        'versions' => ['8.5', '8.4', '8.3'],
        'max_children' => 10,
    ],
    'sites' => [
        'backup_on_delete' => true,
        'delete_archive_days' => 30,   // encrypted archives of deleted sites are removed after this (0: keep)
    ],
    'paths' => [
        'geoip' => '/var/lib/managehost-state/geoip',             // the country database (threat map), on the control server
        'cis' => '/var/lib/managehost-state/cis',                 // CIS benchmark content and rule index, on every server
        'sites_root' => '/home/sites',
        'nginx_sites' => '/etc/nginx/managehost/sites',
        'ssl' => '/etc/managehost/ssl',
        'backups' => '/var/backups/managehost',
        'ssh_keys' => '/etc/ssh/managehost_keys',
        'htpasswd' => '/etc/nginx/managehost/htpasswd',
        'node_key' => '/etc/managehost/node.key',
        'vault_key' => '/etc/managehost/vault.key',
        'vault_pub' => '/etc/managehost/vault.pub',
        'vapid_key' => '/etc/managehost/vapid.key',               // signs device notifications (root only)
        'vapid_pub' => '/etc/managehost/vapid.pub',               // its public half, for browsers subscribing
        'waf_http' => '/etc/nginx/managehost/waf-http.conf',
        'waf_sites' => '/etc/managehost-waf/sites',
        'waf_audit' => '/var/log/managehost-waf/audit.log',
        'enrol' => '/var/lib/managehost/enrol',
        'audit' => '/var/lib/managehost/audit',                   // advisory feeds, on the control server
        'imports' => '/var/lib/managehost/imports',               // uploads, on the control server
        'import_staging' => '/var/lib/managehost-agent/imports',  // downloaded copies, on a node
        'exports' => '/var/lib/managehost/exports',               // the Data tab's exports, on the control server
        'export_staging' => '/var/lib/managehost-agent/exports',  // exports being made, on the database's server
        'otel_log' => '/var/log/managehost-otel/traces.log',      // exports apps send to the receiver, on a node
        'otel_key' => '/var/lib/managehost-agent/otel.key',       // the key sites' tracing tokens are made with, on a node
    ],
    // Pool servers created automatically at Katapult (Krystal Cloud). The API token goes in secrets.php.
    'dns' => [
        'katapult_default_ttl' => 300,     // zones at Katapult DNS: TTL for records Cloudflare would set to automatic
    ],
    'katapult' => [
        'enabled' => false,
        'api_url' => 'https://api.katapult.io/core/v1',
        'api_token' => '',                 // secrets.php: Katapult API token (see docs/KATAPULT.md for scopes)
        'organization' => '',              // organisation sub-domain
        'data_center' => '',               // data centre permalink, e.g. uk-lon-01
        'package' => '',                   // package permalink; empty = smallest shared-CPU package with at least memory_gb
        'memory_gb' => 4,
        'disk_template' => '',             // disk template permalink; empty = Ubuntu 24.04
        'name_prefix' => 'pool',           // servers are named pool-<id>
        'host_prefix' => 'host',           // shared hosts are named host-<id>
        'min_nodes' => 0,                  // cloud servers kept even when empty
        'max_nodes' => 4,                  // never more cloud servers than this (hosts and autoscaling together)
        'auto_provision' => true,          // autoscaling may create servers when the pool is full
        'autoscale_pool' => true,          // new servers join the autoscaling pool
        'idle_minutes' => 60,              // after serving nothing this long, a cloud server is shut down (or removed)
        'idle_action' => 'stop',           // 'stop': shut it down, start it again when needed · 'destroy': delete it
        'stopped_days' => 30,              // delete a server that has been shut down this long (0: never)
        'enrol_timeout_minutes' => 45,     // give up (and remove it) if it hasn't set itself up by then
        'destroy_failed' => true,          // remove servers that fail to set up (false: keep for inspection)
        'purge_trash' => false,            // also purge removed VMs from Katapult's trash
        'private_network' => false,        // nodes reach the control database on a private address
        'file_storage_volume' => '',       // Katapult file storage volume id: new servers are allowed to mount it
        'storage_path' => '/mnt/managehost-files',
        'manage_firewall' => true,         // open/close the control database port to each server (ufw)
        'source_dir' => '',                // where installer/ and panel/ are; empty = the checkout updates run from
        // The address list the servers' SSH rule allows (docs/KATAPULT.md, SSH allowlist). Customers add their
        // addresses from a site's SSH section; the control worker keeps them on it. Empty: no allowlist.
        'ssh_address_list' => 'adlst_Z2WOiHZHLfNH8DaK',
    ],
    // Shared hosting that grows (docs/KATAPULT.md, Shared hosting that grows). Customers without a server of their
    // own share the "host" servers; a new site goes to the one with the most room.
    'hosting' => [
        'sites_per_server' => 40,          // a host takes no new sites once it has this many...
        'disk_percent' => 75,              // ...or its disk is this full...
        'memory_percent' => 85,            // ...or its memory this used
        'auto_grow' => true,               // build another host at Katapult when room runs low
        'spare_sites' => 10,               // keep room for at least this many new sites
        'keep_for_bursts' => 2,            // of katapult.max_nodes, servers hosts leave for autoscaling
        // Each site's share of a shared host (SiteLimits; docs/KATAPULT.md, Fair shares). Admins can set a customer's own.
        // Keys: workers, php_memory_mb, memory_mb, cpu_percent, tasks, disk_gb, db_connections (0: no limit).
        'site_limits' => [],               // empty: SiteLimits::SHARED
        'mail_per_hour' => 200,            // messages a site may send an hour through the mail relay (0: no limit)
        'block_smtp' => true,              // sites on shared hosts can't connect out to port 25
    ],
    // Automatic recovery of the sites on a server that has failed (docs/RECOVERY.md).
    'recovery' => [
        'enabled' => true,
        'after_minutes' => 10,             // no heartbeat for this long (at least 5)...
        'probe_ports' => [22, 443],        // ...and nothing answers on these ports
        'timeout_minutes' => 90,           // a recovery still running after this is marked failed
    ],
    // Planned moves of a site to another server (Provisioning\SiteMove, docs/CLUSTER.md).
    'moves' => [
        'timeout_minutes' => 240,          // a move not switched by then is undone
        'keep_old_databases_hours' => 24,  // old copies stay read-only on the old server this long
    ],
    // SQL files uploaded through the browser (Databases → Import).
    'imports' => [
        'max_bytes' => 21474836480,          // 20 GB
    ],
    // Email alerts to administrators, sent through GhostParse. The API key goes in secrets.php.
    'mail' => [
        'ghostparse' => [
            'api_url' => 'https://ghostparse.com',
            'api_key' => '',                 // secrets.php: a GhostParse API key with the `send` permission
            // secrets.php: GhostParse's MANAGEHOST_SECRET (32+ characters), for the Email pages and Email ops (docs/EMAIL.md)
            'panel_secret' => '',
        ],
    ],
    'alerts' => [
        'enabled' => true,
        'from' => '',                        // e.g. alerts@yourcompany.co.uk (verified in GhostParse, sending on)
        'from_name' => 'ManageHost alerts',
        'recipients' => [],                  // extra addresses besides administrators who opted in
        'repeat_hours' => 6,                 // remind about conditions still open this often
        'max_per_hour' => 12,                // never more alert emails than this an hour
        'disk_percent' => 90,                // disk use that raises an alert
        'replication_lag_seconds' => 300,    // standby lag that raises an alert
        // Dead-man's switch (docs/ALERTS.md): pinged every minute by the control server while alerts can
        // reach someone. Put the URL in secrets.php. Empty: off (the security checkup warns).
        'deadman_url' => '',                 // e.g. https://hc-ping.com/<uuid>
        'deadman_fail_url' => '',            // pinged with what's wrong; empty: <deadman_url>/fail for healthchecks.io and Better Stack
        // A second channel for alerts besides email: an ntfy topic, a Slack incoming webhook, or any webhook.
        'push_url' => '',
        'push_format' => '',                 // ntfy | slack | json; empty: worked out from the URL
        'push_token' => '',                  // sent as "Authorization: Bearer" (ntfy access tokens); in secrets.php
        'push_severity' => 'critical',       // critical, or warning for both
        // Notifications on administrators' phones and computers (Web Push to the installed panel app).
        // Each person turns them on per device on their Account page and picks the level there.
        'webpush' => true,
        'webpush_per_hour' => 20,            // most notifications a device gets an hour; the rest become one summary
    ],
    // Monthly reports for customers (docs/REPORTS.md).
    'reports' => [
        'enabled' => true,
        'email' => true,              // email each customer's report on the 1st (needs GhostParse, as alerts do)
        'send_hour' => 7,             // UTC hour on the 1st from which reports are made and sent
        'from' => '',                 // sender address; empty: alerts.from
    ],
    // Deploy guard: each deploy is watched after it goes live and rolled back if it makes things clearly worse. See docs/ERRORS.md.
    'deploy_guard' => [
        'enabled' => true,
        'minutes' => 10,              // how long a release is watched
        'min_requests' => 30,         // requests needed since the deploy before error rates or times count
        'error_rate' => 0.05,         // server errors: at least this share of requests, and 3x the hour before
        'slower_ms' => 500,           // slower: 95th percentile doubled and at least this much slower
        'new_errors' => 10,           // or this many occurrences of errors first seen with the release
    ],
    // Capacity forecasts from the last 30 days (see /capacity, docs/CAPACITY.md). Disk uses alerts.disk_percent.
    'capacity' => [
        'warn_days' => 30,            // alert when disk, memory or CPU is on course to reach its level within this many days
        'memory_percent' => 90,       // memory level (busiest hour's average)
        'cpu_percent' => 80,          // CPU level (busiest hour's average)
    ],
    // Known vulnerabilities in sites' Composer, npm and WordPress packages. See docs/PACKAGES.md.
    'audit' => [
        'enabled' => true,            // look packages up in OSV (osv.dev) after each deploy and daily
        'alerts' => true,             // email new critical and high findings in packages the site runs (not dev-only ones)
        'wordfence_key' => '',        // Wordfence Intelligence API key (free) to check WordPress core, plugins and themes
    ],
    // Scheduler, queue workers and Laravel's queue, checked on each server every minute. See docs/APPLICATIONS.md.
    'app_health' => [
        'alerts' => true,
        'scheduler_minutes' => 10,    // alert when the scheduler hasn't run for this long
        'worker_grace_minutes' => 3,  // ...when fewer workers than configured have been running this long
        'queue_wait_minutes' => 15,   // ...when the oldest waiting job (database queue driver) has waited this long
        'failed_per_hour' => 10,      // ...when this many jobs failed in the last hour
    ],
    // Application errors and endpoint performance. See docs/ERRORS.md.
    'apm' => [
        'errors' => true,             // read sites' PHP error logs and Laravel's storage/logs into issues
        'alerts' => true,             // email new errors, errors that come back, and spikes (fatal errors and errors only)
        'spike_min' => 100,           // an issue is spiking at this many an hour...
        'spike_factor' => 10,         // ...and this many times its usual hourly rate
        'route_days' => 30,           // how long requests by route are kept
    ],
    // OpenTelemetry tracing: turned on per site, on its Traces tab. See docs/TRACING.md.
    'tracing' => [
        'retention_days' => 7,        // how long kept traces stay
        'max_per_site_hour' => 200,   // traces kept per site per server an hour at most (errors first, then the slowest)
    ],
    // Cloudflare edge security analytics (needs Zone · Analytics : Read on the API token). See docs/CLOUDFLARE.md.
    'edge' => [
        'enabled' => true,
        'keep_days' => 90,            // counts and sampled events
        'ban_zones' => 3,             // blocked at the edge on this many zones...
        'ban_window_minutes' => 60,   // ...within this long, with at least ban_min_events requests, is banned everywhere
        'ban_min_events' => 10,
        'ban_minutes' => 1440,        // first ban; doubles each time the address comes back
        'spike_min_events' => 500,    // blocks and challenges in a 15-minute bucket that can be a spike...
        'spike_factor' => 10,         // ...at this many times the zone's normal bucket
    ],
    'checkout' => [
        'check_hours' => 24,          // how often each monitored checkout page is fetched and compared (PCI asks for weekly or more)
    ],
    // Data being taken in bulk (docs/OPERATIONS.md, Bulk reads): rows a site's database reads in a minute, and
    // bytes one address downloads from a site in an hour, against the site's own normal.
    // The Data tab (Databases → a database): browse, edit, query and export in the panel.
    'data_browser' => [
        'max_rows' => 1000,   // rows a query shows (Export CSV gets them all)
        'timeout' => 30,      // seconds a query or change may run before it is stopped
        'export_notices' => true,      // email the customer who holds the database about every export and download
        'export_alert_per_day' => 5,   // a security event when one person downloads more exports than this in a day
    ],
    // Domains the platform serves (docs/OPERATIONS.md, Domains): registration expiry, nameservers and
    // registrar from RDAP daily; certificates issued for them from Certificate Transparency (Cert Spotter).
    'domains' => [
        'watch' => true,
        'expiry_days' => 30,          // alert (and email the customer) this many days before a registration runs out
        'ct' => true,
        'certspotter_token' => '',    // optional, in secrets.php: higher Cert Spotter limits for many domains
        'ct_ignore' => [],            // names whose certificates come from elsewhere on purpose, e.g. 'mail.example.com', '*.shop.example.com'
    ],
    // What runs out before CPU, memory or disk do, read by each server's heartbeat once a minute.
    // Organisations' own domains on GhostParse Desk cloud sites (Cloudflare for SaaS custom hostnames).
    'custom_hostnames' => [
        'max_per_site' => 1000,
    ],
    // Other domains a site answers for, redirecting to it or serving it (docs/DOMAINS.md).
    'extra_domains' => [
        'max_per_site' => 20,
    ],
    'resources' => [
        'ignore_units' => [],         // failed systemd units to ignore, e.g. 'cloud-init*.service'
        'inode_percent' => 85,        // inodes used on any filesystem (critical from 95)
        'files_percent' => 80,        // open file handles against fs.file-max (critical from 95)
        'mysql_percent' => 85,        // MySQL connections against max_connections (refused connections: critical)
    ],
    'data_watch' => [
        'enabled' => true,
        'factor' => 10,               // alert above 10 × the site's usual peak (95th percentile of the last 14 days)...
        'db_rows_floor' => 100000,    // ...and never below this many rows a minute
        'http_mb_floor' => 500,       // ...or this many MB from one address in an hour
        'ignore_ips' => [],           // addresses or ranges of known heavy integrations, e.g. '203.0.113.0/24'
        // Decoy customers (site page → Databases): a domain whose mail is forwarded to
        // https://<panel>/hooks/decoy-mail/<decoy_webhook_secret> (secrets.php; openssl rand -hex 24).
        'decoy_domain' => '',
        'decoy_webhook_secret' => '',
    ],
    // Incident response (site → Incident). Evidence bundles go in paths.incidents (default /root/incidents).
    'incidents' => [
        'max_upload_mb' => 500,       // a server's evidence archive larger than this stays on that server
    ],
    // Web application firewall (ModSecurity + OWASP CRS). Per-site settings live on the site.
    'waf' => [
        'enabled' => true,
        'retention_days' => 30,          // detail events; per-minute counts follow metrics retention
        'autoban' => true,               // ban repeat offenders at Cloudflare (sites can opt out)
        'autoban_threshold' => 20,       // blocked requests from one address...
        'autoban_window_minutes' => 10,  // ...within this many minutes, across all sites
        'autoban_ttl_minutes' => 60,     // ban length
        'test_port' => 8781,             // loopback-only entrance for live firewall tests (0: no live tests)
    ],
];
