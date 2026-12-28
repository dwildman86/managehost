<?php
/**
 * @var string $domain
 * @var list<string> $serverNames
 * @var list<string> $redirectNames  extra domains (in $serverNames) that send visitors to $domain
 * @var string $root
 * @var string $socket
 * @var string $certificate
 * @var string $privateKey
 * @var string $logDir
 * @var bool $originPulls
 * @var bool $edgeOnly  WILDYE firewall: only requests carrying the edge's key (X-WFW-Key) are served
 * @var bool $cloudflareBackup  with $edgeOnly: Cloudflare's authenticated origin pulls are let in too (automatic fallback)
 * @var string $originPullCa
 * @var bool $suspended
 * @var bool $http2Directive
 * @var bool $ipv6
 * @var string $basicAuthFile
 * @var string $wafRules
 * @var int $wafTestPort  loopback port of the live WAF tester's entrance (0: none)
 * @var string $probeLog
 * @var array{deny_dirs: list<string>, deny_files: list<string>, nocache_static: list<string>, nocache_php: list<string>, wordpress?: array{core: string, content: string}|null} $preset
 * @var list<string>|null $phpAllow  the only PHP files that run (null: any)
 * @var string $phpMapVar
 * @var bool $sourceMaps  serve *.map files (off: they hand over the app's source and API map)
 * @var array{header: string, paths: list<string>, policy: string}|null $csp  checkout pages' policy, base64 (CheckoutMonitor::vhostCsp)
 * @var string $cspVar
 * @var string $cspLog  where browsers' violation reports are logged ('' when nginx can't take them)
 * @var array{host: string, root: string, socket: string}|null $billing  Desk cloud: billing.{domain}, desk-cloud's own web app, in its own PHP pool
 */
$preset ??= ['deny_dirs' => [], 'deny_files' => [], 'nocache_static' => [], 'nocache_php' => []];
$lit = static fn (string $name): string => preg_match('/^[A-Za-z0-9._-]+$/', $name) ? $name : throw new \InvalidArgumentException('bad preset path');
$q = static fn (string $name): string => str_replace('.', '\\.', $lit($name)); // for regex locations
$wp = $preset['wordpress'] ?? null;
if ($wp !== null && (!preg_match('#^(?:[a-z]+/)?$#', $wp['core']) || !preg_match('#^[a-z][a-z-]*$#', $wp['content']))) {
    throw new \InvalidArgumentException('bad WordPress layout');
}
$http2Directive ??= true;
$ipv6 ??= true;
$basicAuthFile ??= '';
$noindex ??= false;
$wafRules ??= '';
$wafTestPort ??= 0;
$probeLog ??= '';
$phpAllow ??= null;
$phpMapVar ??= '';
$phpLocked = $phpAllow !== null && preg_match('/^mh_php_\d+$/', $phpMapVar) === 1;
$csp ??= null;
$cspVar ??= '';
$cspLog ??= '';
$cspPolicy = $csp !== null ? (string) base64_decode($csp['policy'], true) : '';
$cspOn = $csp !== null && preg_match('/^mh_csp_\d+$/', $cspVar) === 1 && preg_match(\ManageHost\Security\CheckoutMonitor::SAFE_POLICY, $cspPolicy) === 1
    && in_array($csp['header'], ['Content-Security-Policy', 'Content-Security-Policy-Report-Only'], true);
$billing ??= null;
if ($billing !== null && (!preg_match('/^[a-z0-9.-]+$/', $billing['host']) || !preg_match('#^/[A-Za-z0-9._/-]+$#', $billing['root'])
    || !preg_match('#^/run/php/[A-Za-z0-9._-]+\.sock$#', (string) ($billing['socket'] ?? '')))) {
    throw new \InvalidArgumentException('bad billing server');
}
foreach ($serverNames as $n) {
    if (!preg_match('/^(?:\*\.)?[a-z0-9.-]+$/i', $n)) {
        throw new \InvalidArgumentException('bad server name');
    }
}
$names = implode(' ', $serverNames);
$redirectNames = array_values(array_intersect($redirectNames ?? [], $serverNames));
foreach ([$domain, ...$redirectNames] as $n) {
    if (!preg_match('/^[a-z0-9.-]+$/', $n)) {
        throw new \InvalidArgumentException('bad redirect name');
    }
}
?>
# Managed by ManageHost — changes will be overwritten.
# Site: <?= $domain ?>
<?php if ($phpLocked): ?>

# Only the PHP files this site shipped with run (<?= count($phpAllow) ?>); anything added later is a 404.
map $uri $<?= $phpMapVar ?> {
    default 0;
<?php foreach ($phpAllow as $u): if (\ManageHost\Security\PhpLock::safe($u)): ?>
    <?= $u ?> 1;
<?php endif; endforeach; ?>
}
<?php endif; ?>
<?php if ($cspOn): ?>

# Checkout monitoring: the Content-Security-Policy for the checkout pages only.
map $request_uri $<?= $cspVar ?> {
    default "";
<?php foreach ($csp['paths'] as $path): if (\ManageHost\Security\CheckoutMonitor::safePath($path)): ?>
    "~<?= \ManageHost\Security\CheckoutMonitor::pathRegex($path) ?>" "<?= $cspPolicy ?>";
<?php endif; endforeach; ?>
}
map $<?= $cspVar ?> $<?= $cspVar ?>_ep {
    ""      "";
    default 'mh-csp="https://$host<?= \ManageHost\Security\CheckoutMonitor::REPORT_PATH ?>"';
}
<?php endif; ?>

server {
    listen 80;
<?php if ($ipv6): ?>
    listen [::]:80;
<?php endif; ?>
    server_name <?= $names ?>;
    return 301 https://$host$request_uri;
}

server {
<?php if ($http2Directive): ?>
    listen 443 ssl;
<?php if ($ipv6): ?>
    listen [::]:443 ssl;
<?php endif; ?>
    http2 on;
<?php else: ?>
    listen 443 ssl http2;
<?php if ($ipv6): ?>
    listen [::]:443 ssl http2;
<?php endif; ?>
<?php endif; ?>
    server_name <?= $names ?>;

    # Cloudflare Origin CA certificate (trusted by Cloudflare's edge only), or
    # Let's Encrypt for sites reached without Cloudflare (WILDYE firewall, direct).
    ssl_certificate     <?= $certificate ?>;
    ssl_certificate_key <?= $privateKey ?>;
<?php if ($originPulls): ?>

    # Authenticated Origin Pulls: only Cloudflare can complete the TLS handshake.
    ssl_client_certificate <?= $originPullCa ?>;
    ssl_verify_client on;
<?php endif; ?>
<?php if (!empty($edgeOnly)): ?>

    # WILDYE firewall: only the edge servers, which send the platform's key, reach
    # the site (and this server itself). Anyone going around the edge gets 403.
    set $mh_edge_ok $mh_edge_key_ok;
    if ($remote_addr = 127.0.0.1) { set $mh_edge_ok 1; }
<?php if (!empty($cloudflareBackup)): ?>
    # Cloudflare is the backup: requests with its origin-pull client certificate get in too.
    ssl_client_certificate <?= $originPullCa ?>;
    ssl_verify_client optional;
    if ($ssl_client_verify = SUCCESS) { set $mh_edge_ok 1; }
<?php endif; ?>
    if ($mh_edge_ok = 0) { return 403; }
<?php endif; ?>
<?php if ($redirectNames !== []): ?>

    # Extra domains that send visitors to <?= $domain ?>, keeping the page they asked for.
    if ($host ~* "^(?:<?= implode('|', array_map(static fn ($n) => str_replace('.', '\\.', $n), $redirectNames)) ?>)$") {
        return 301 https://<?= $domain ?>$request_uri;
    }
<?php endif; ?>

    root  <?= $root ?>;
    index index.php index.html;

    access_log <?= $logDir ?>/access.log managehost;
<?php if ($probeLog !== ''): ?>
    access_log <?= $probeLog ?> managehost_probe;   # behavioural probe monitor
<?php endif; ?>
    error_log  <?= $logDir ?>/nginx-error.log warn;

    client_max_body_size 64m;

    include /etc/nginx/managehost/snippets/security-headers.conf;
<?php if ($wafRules !== ''): ?>

    # Web application firewall (ModSecurity + OWASP CRS); per-site settings.
    modsecurity on;
    modsecurity_rules_file <?= $wafRules ?>;
<?php endif; ?>
<?php if ($cspOn): ?>
    add_header <?= $csp['header'] ?> $<?= $cspVar ?> always;
    add_header Reporting-Endpoints $<?= $cspVar ?>_ep always;
<?php endif; ?>
<?php if ($noindex): ?>
    # Staging: keep it out of search engines.
    add_header X-Robots-Tag "noindex, nofollow" always;
<?php endif; ?>
<?php if ($basicAuthFile !== ''): ?>

    # Password protected (staging environments, or on request).
    auth_basic "Restricted";
    auth_basic_user_file <?= $basicAuthFile ?>;
<?php endif; ?>
<?php if ($suspended): ?>

    location / {
        default_type text/html;
        return 503 '<!doctype html><title>Site unavailable</title><h1>This site is temporarily unavailable.</h1>';
    }
<?php else: ?>

    location = /favicon.ico { access_log off; log_not_found off; }
<?php if ($cspOn && $cspLog !== ''): ?>

    # Browsers report Content-Security-Policy violations here: logged, never passed to the site.
    location = <?= \ManageHost\Security\CheckoutMonitor::REPORT_PATH ?> {
        limit_except POST { deny all; }
        limit_req zone=mh_csp burst=20 nodelay;
        client_max_body_size 16k;
        client_body_buffer_size 16k;
<?php if ($wafRules !== ''): ?>
        modsecurity off; # reports quote the blocked script: never ban a visitor for one
<?php endif; ?>
        access_log <?= $cspLog ?> managehost_csp;
        proxy_pass http://127.0.0.1:8737;
    }
<?php endif; ?>
    location = /robots.txt  { access_log off; log_not_found off; }

    # Never serve dotfiles (.env, .git, .htaccess) except ACME/well-known.
    location ~ /\.(?!well-known/) { deny all; }

    # Never run PHP from upload folders: that is where planted web shells land.
    location ~* /uploads?/.*\.(?:php\d?|phtml|phar)$ { return 404; }

    # Dependency lockfiles and changelogs name every package's exact version: attack tools read them
    # to pick CVEs. Nothing a visitor needs, so they look missing, whatever folder the site serves.
    location ~* ^/(?:composer\.(?:json|lock)|package(?:-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|gemfile(?:\.lock)?|requirements\.txt|changelog(?:\.md|\.txt)?|changes\.txt)$ { return 404; }
<?php if ($preset['deny_dirs'] !== [] || $preset['deny_files'] !== []): ?>

    # The application's private files (it serves its repository's top folder).
<?php if ($preset['deny_dirs'] !== []): ?>
    location ~ ^/(?:<?= implode('|', array_map($q, $preset['deny_dirs'])) ?>)(?:/|$) { deny all; }
<?php endif; ?>
<?php if ($preset['deny_files'] !== []): ?>
    location ~ ^/(?:<?= implode('|', array_map($q, $preset['deny_files'])) ?>)$ { deny all; }
<?php endif; ?>
<?php endif; ?>
<?php if ($wp !== null): $core = $wp['core']; $content = $wp['content']; ?>

    # WordPress. Front-end user enumeration (?author=N): wp-admin's own lists are under /wp-admin/.
    if ($request_uri ~* "^/(?:index\.php)?\?(?:.*&)?author=\d") { return 403; }
    # Version giveaways, and the installer (WordPress is installed from the panel).
    location ~ ^/<?= $core ?>(?:xmlrpc\.php|readme\.html|license\.txt|wp-admin/install\.php|wp-admin/setup-config\.php)$ { deny all; }
    # wp-includes is code WordPress loads, never a page (except the editor's TinyMCE loader).
    location ~* ^/<?= $core ?>wp-includes/(?!js/tinymce/wp-tinymce\.php$).+\.php$ { return 404; }
    # Folders plugins write to never run PHP; logs, dumps and backups there are never served.
    location ~* ^/<?= $content ?>/(?:upgrade|upgrade-temp-backup|cache|backups?|languages|wflogs|uploads)/.*\.(?:php\d?|phtml|phar)$ { return 404; }
    location ~* ^/<?= $content ?>/.*\.(?:log|sql|sql\.gz|bak|old|orig|swp|zip|tar|tgz|gz|7z|wpress)$ { deny all; }
<?php endif; ?>
<?php foreach ($preset['nocache_static'] as $f): ?>

    # Checked for updates on every visit (installed apps follow each deploy).
    location = /<?= $lit($f) ?> {
        include /etc/nginx/managehost/snippets/security-headers.conf;
        add_header Cache-Control "no-cache" always;
        try_files $uri =404;
    }
<?php endforeach; ?>
<?php foreach ($preset['nocache_php'] as $f): ?>

    location = /<?= $lit($f) ?> {
        include /etc/nginx/managehost/snippets/security-headers.conf;
        add_header Cache-Control "no-cache" always;
        try_files $uri =404;
        fastcgi_pass unix:<?= $socket ?>;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        fastcgi_param DOCUMENT_ROOT $realpath_root;
        fastcgi_param HTTPS on;
        fastcgi_read_timeout 300;
    }
<?php endforeach; ?>

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
<?php if ($phpLocked): ?>
        if ($<?= $phpMapVar ?> = 0) { return 404; }
<?php endif; ?>
        try_files $uri =404;
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        fastcgi_pass unix:<?= $socket ?>;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        fastcgi_param DOCUMENT_ROOT $realpath_root;
        fastcgi_param HTTPS on;
        fastcgi_read_timeout 300;
    }

<?php if (!($sourceMaps ?? false)): ?>
    # Source maps hand over the app's own source and every API route: not served (a per-site setting).
    location ~* \.map$ { access_log off; return 404; }

<?php endif; ?>
    location ~* \.(?:css|js|mjs|jpg|jpeg|gif|png|webp|avif|svg|ico|woff2?|ttf)$ {
        expires 30d;
        access_log off;
<?php if ($wafRules !== ''): ?>
        modsecurity off; # static files never reach PHP: skip the ~1.5 ms inspection
<?php endif; ?>
        try_files $uri =404;
    }
<?php endif; ?>
}
<?php if ($billing !== null): ?>

# Desk cloud's own web app (billing, sign-up, operator console) at <?= $billing['host'] ?>: an exact name, so it
# wins over *.<?= $domain ?>. Every path is its index.php, except Stripe's webhook; nothing else there is served.
server {
<?php if ($http2Directive): ?>
    listen 443 ssl;
<?php if ($ipv6): ?>
    listen [::]:443 ssl;
<?php endif; ?>
    http2 on;
<?php else: ?>
    listen 443 ssl http2;
<?php if ($ipv6): ?>
    listen [::]:443 ssl http2;
<?php endif; ?>
<?php endif; ?>
    server_name <?= $billing['host'] ?>;

    ssl_certificate     <?= $certificate ?>;
    ssl_certificate_key <?= $privateKey ?>;
<?php if ($originPulls): ?>
    ssl_client_certificate <?= $originPullCa ?>;
    ssl_verify_client on;
<?php endif; ?>

    root <?= $billing['root'] ?>;
    access_log <?= $logDir ?>/access.log managehost;
<?php if ($probeLog !== ''): ?>
    access_log <?= $probeLog ?> managehost_probe;
<?php endif; ?>
    error_log  <?= $logDir ?>/nginx-error.log warn;
    client_max_body_size 1m;

    include /etc/nginx/managehost/snippets/security-headers.conf;
<?php if ($wafRules !== ''): ?>
    modsecurity on;
    modsecurity_rules_file <?= $wafRules ?>;
<?php endif; ?>

    location = /stripe-webhook.php {
        limit_except POST { deny all; }
        fastcgi_pass unix:<?= $billing['socket'] ?>;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/stripe-webhook.php;
        fastcgi_param DOCUMENT_ROOT $realpath_root;
        fastcgi_param HTTPS on;
    }

    location / {
        fastcgi_pass unix:<?= $billing['socket'] ?>;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/index.php;
        fastcgi_param SCRIPT_NAME /index.php;
        fastcgi_param DOCUMENT_ROOT $realpath_root;
        fastcgi_param HTTPS on;
    }
}
<?php endif; ?>
<?php if ($wafRules !== '' && $wafTestPort > 0): ?>

# Live firewall tests (WafLiveTest): the panel sends a request here from this server, and this
# site's own firewall rules inspect it. Only reachable from the server itself, never logged as
# traffic, and nothing reaches the site's code: try_files answers after ModSecurity has run.
server {
    listen 127.0.0.1:<?= (int) $wafTestPort ?>;
    server_name <?= $names ?>;
    access_log off;
    root /nonexistent;
    client_max_body_size 64m;

    modsecurity on;
    modsecurity_rules_file <?= $wafRules ?>;
    modsecurity_rules 'SecRule REQUEST_HEADERS:<?= \ManageHost\Provisioning\WafLiveTest::HEADER ?> "@rx ^[a-f0-9]{32}$" "id:<?= \ManageHost\Provisioning\WafLiveTest::MARKER_RULE ?>,phase:1,pass,nolog,auditlog,t:none"';

    location / { try_files /nonexistent =204; }
}
<?php endif; ?>
