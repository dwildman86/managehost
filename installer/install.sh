#!/usr/bin/env bash
#
# ManageHost installer: managed PHP hosting on Nginx + PHP-FPM, Percona Server
# and Cloudflare (DNS, proxy and Origin CA certificates).
#
# Target: a fresh Ubuntu 26.04 LTS (recommended: OpenSSL 3.5, post-quantum TLS at the
# origin), 24.04 LTS or 22.04 LTS server with a public IPv4 address.
#
# Usage:
#   sudo ./installer/install.sh \
#       --panel-domain panel.example.com \
#       --admin-email you@example.com \
#       --cf-account-id <cloudflare account id> \
#       --cf-api-token <cloudflare api token>
#
# Options:
#   --admin-name NAME         Name for the first administrator (default: Administrator)
#   --ipv4 ADDR               Public IPv4 that sites point at (default: auto-detect)
#   --ipv6 ADDR               Public IPv6 (optional; adds AAAA records)
#   --php-versions "8.5 8.4"  PHP versions to install; the first is the default (default: "8.5 8.4 8.3")
#   --php-repo auto|sury|ppa  Where PHP comes from (default auto: packages.sury.org on 26.04,
#                             ppa:ondrej/php on 24.04/22.04)
#   --percona-series SERIES   percona-release series (default: ps-84-lts)
#   --nginx-ppa               Use nginx from the ondrej/nginx PPA instead of Ubuntu's (the WAF
#                             needs a ModSecurity module built for that nginx; Ubuntu's always matches)
#   --cf-origin-ca-key KEY    Legacy Origin CA key, only if the token lacks "SSL and Certificates: Edit"
#   --no-firewall             Don't configure UFW (by default 80/443 accept Cloudflare IPs only)
#   --no-origin-pulls         Don't require Cloudflare Authenticated Origin Pulls
#   --install-dir DIR         Where the panel code goes (default: /opt/managehost)
#   --ssh-host HOST           Hostname/IP shown to customers for SFTP/SSH (default: the IPv4).
#                             Must not be a Cloudflare-proxied name.
#   --allowlist "IP CIDR…"    Admin addresses fail2ban and the edge firewall never ban
#
# Off-site backups (any S3-compatible storage: AWS S3, Cloudflare R2, B2, Wasabi):
#   --s3-endpoint URL         e.g. https://<account>.r2.cloudflarestorage.com or https://s3.eu-west-2.amazonaws.com
#   --s3-region REGION        "auto" for R2 (default: auto)
#   --s3-bucket NAME          --s3-access-key KEY   --s3-secret-key SECRET
#   --s3-prefix PREFIX        Key prefix inside the bucket (default: managehost)
#   --backup-schedule SPEC    time of the daily backup (default: "*-*-* 03:30:00"; the timer runs hourly for frequent backups)
#   --backup-retention DAYS   Days to keep backups (default: 14)
#
# Joining a cluster as a node (dedicated or high-availability server):
#   sudo ./installer/install.sh --join <bundle>
#   The bundle comes from `mh node add` on the control server. A node runs sites only:
#   no panel, no Cloudflare credentials; it prints a key to approve on the control server.
#
# Receiving a platform migration (see docs/MIGRATION.md; run for you by installer/migrate.sh):
#   sudo ./installer/install.sh --migration-target --php-versions "8.6 8.4"
#   Installs the packages (nginx, PHP, Percona, NFS client) and the panel code only. The
#   configuration, secrets, databases and sites then arrive from the old control server.
#
# Every variable can also be passed through the environment (e.g. CF_API_TOKEN).
#
set -Eeuo pipefail

# --------------------------------------------------------------------- options
PANEL_DOMAIN="${PANEL_DOMAIN:-}"
ADMIN_EMAIL="${ADMIN_EMAIL:-}"
ADMIN_NAME="${ADMIN_NAME:-Administrator}"
CF_ACCOUNT_ID="${CF_ACCOUNT_ID:-}"
CF_API_TOKEN="${CF_API_TOKEN:-}"
CF_ORIGIN_CA_KEY="${CF_ORIGIN_CA_KEY:-}"
PUBLIC_IPV4="${PUBLIC_IPV4:-}"
PUBLIC_IPV6="${PUBLIC_IPV6:-}"
PHP_VERSIONS="${PHP_VERSIONS:-8.5 8.4 8.3}"
PERCONA_SERIES="${PERCONA_SERIES:-ps-84-lts}"
PHP_REPO="${PHP_REPO:-auto}"
NGINX_PPA="${NGINX_PPA:-no}"
INSTALL_DIR="${INSTALL_DIR:-/opt/managehost}"
FIREWALL="${FIREWALL:-yes}"
ORIGIN_PULLS="${ORIGIN_PULLS:-yes}"
SSH_HOST="${SSH_HOST:-}"
ALLOWLIST="${ALLOWLIST:-}"
S3_ENDPOINT="${S3_ENDPOINT:-}"
S3_REGION="${S3_REGION:-auto}"
S3_BUCKET="${S3_BUCKET:-}"
S3_ACCESS_KEY="${S3_ACCESS_KEY:-}"
S3_SECRET_KEY="${S3_SECRET_KEY:-}"
S3_PREFIX="${S3_PREFIX:-managehost}"
BACKUP_SCHEDULE="${BACKUP_SCHEDULE:-*-*-* 03:30:00}"
BACKUP_RETENTION="${BACKUP_RETENTION:-14}"
JOIN="${JOIN:-}"
MIGRATION_TARGET="${MIGRATION_TARGET:-no}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --panel-domain) PANEL_DOMAIN="$2"; shift 2 ;;
        --admin-email) ADMIN_EMAIL="$2"; shift 2 ;;
        --admin-name) ADMIN_NAME="$2"; shift 2 ;;
        --cf-account-id) CF_ACCOUNT_ID="$2"; shift 2 ;;
        --cf-api-token) CF_API_TOKEN="$2"; shift 2 ;;
        --cf-origin-ca-key) CF_ORIGIN_CA_KEY="$2"; shift 2 ;;
        --ipv4) PUBLIC_IPV4="$2"; shift 2 ;;
        --ipv6) PUBLIC_IPV6="$2"; shift 2 ;;
        --php-versions) PHP_VERSIONS="$2"; shift 2 ;;
        --php-repo) PHP_REPO="$2"; shift 2 ;;
        --percona-series) PERCONA_SERIES="$2"; shift 2 ;;
        --nginx-ppa) NGINX_PPA="yes"; shift ;;
        --install-dir) INSTALL_DIR="$2"; shift 2 ;;
        --no-firewall) FIREWALL="no"; shift ;;
        --no-origin-pulls) ORIGIN_PULLS="no"; shift ;;
        --ssh-host) SSH_HOST="$2"; shift 2 ;;
        --allowlist) ALLOWLIST="$2"; shift 2 ;;
        --s3-endpoint) S3_ENDPOINT="$2"; shift 2 ;;
        --s3-region) S3_REGION="$2"; shift 2 ;;
        --s3-bucket) S3_BUCKET="$2"; shift 2 ;;
        --s3-access-key) S3_ACCESS_KEY="$2"; shift 2 ;;
        --s3-secret-key) S3_SECRET_KEY="$2"; shift 2 ;;
        --s3-prefix) S3_PREFIX="$2"; shift 2 ;;
        --backup-schedule) BACKUP_SCHEDULE="$2"; shift 2 ;;
        --backup-retention) BACKUP_RETENTION="$2"; shift 2 ;;
        --join) JOIN="$2"; shift 2 ;;
        --join=*) JOIN="${1#--join=}"; shift ;;
        --migration-target) MIGRATION_TARGET="yes"; shift ;;
        -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=installer/lib.sh
. "${SCRIPT_DIR}/lib.sh"
read -r -a PHP_LIST <<< "${PHP_VERSIONS}"
PANEL_PHP="${PHP_LIST[0]}"
export DEBIAN_FRONTEND=noninteractive
trap 'die "installation failed at line ${LINENO}: ${BASH_COMMAND}"' ERR

# ------------------------------------------------------------------ preflight
step "Checking the server"
[[ ${EUID} -eq 0 ]] || die "run this installer as root (sudo)"
. /etc/os-release
[[ "${ID}" == "ubuntu" && " 26.04 24.04 22.04 " == *" ${VERSION_ID} "* ]] \
    || die "Ubuntu 26.04, 24.04 or 22.04 LTS is required (found ${PRETTY_NAME})"
if [[ -n "${JOIN}" ]]; then
    # The bundle is read with python3, which minimal images may not have yet.
    command -v python3 > /dev/null || { apt-get update -qq && apt-get install -y -qq python3-minimal > /dev/null; } || die "python3 is needed to read the join bundle"
    bundle_field() { python3 -c 'import base64,json,sys; print(json.loads(base64.b64decode(sys.argv[1]))[sys.argv[2]])' "${JOIN}" "$1" 2>/dev/null; }
    [[ "$(bundle_field v)" == "1" ]] || die "that join bundle is not valid (run mh node add on the control server)"
    PUBLIC_IPV4="${PUBLIC_IPV4:-$(bundle_field ipv4)}"
    PUBLIC_IPV6="${PUBLIC_IPV6:-$(bundle_field ipv6)}"
    PANEL_DOMAIN="$(bundle_field panel_domain)"
    NODE_NAME="$(bundle_field name)"
elif [[ "${MIGRATION_TARGET}" == "yes" ]]; then
    :   # everything else comes from the old control server
else
[[ -n "${PANEL_DOMAIN}" ]] || die "--panel-domain is required"
[[ -n "${ADMIN_EMAIL}" ]] || die "--admin-email is required"
[[ -n "${CF_ACCOUNT_ID}" ]] || die "--cf-account-id is required"
[[ -n "${CF_API_TOKEN}" ]] || die "--cf-api-token is required"
[[ "${PANEL_DOMAIN}" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || die "invalid panel domain: ${PANEL_DOMAIN}"
fi
for v in "${PHP_LIST[@]}"; do [[ "${v}" =~ ^[0-9]\.[0-9]$ ]] || die "invalid PHP version: ${v}"; done

if [[ -z "${PUBLIC_IPV4}" ]]; then
    PUBLIC_IPV4="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
fi
[[ "${PUBLIC_IPV4}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "could not detect the public IPv4; pass --ipv4"
case "${PUBLIC_IPV4}" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*)
        echo "  note: ${PUBLIC_IPV4} is a private address. If this server is behind NAT, re-run with --ipv4 <public address>." ;;
esac
ok "Ubuntu ${VERSION_ID}, IPv4 ${PUBLIC_IPV4}${PUBLIC_IPV6:+, IPv6 ${PUBLIC_IPV6}}"
SSH_HOST="${SSH_HOST:-${PUBLIC_IPV4}}"
BACKUPS_ENABLED=false
if [[ -n "${S3_BUCKET}" ]]; then
    [[ -n "${S3_ENDPOINT}" && -n "${S3_ACCESS_KEY}" && -n "${S3_SECRET_KEY}" ]] || die "--s3-bucket needs --s3-endpoint, --s3-access-key and --s3-secret-key"
    [[ "${BACKUP_RETENTION}" =~ ^[0-9]+$ ]] || die "--backup-retention must be a number of days"
    BACKUPS_ENABLED=true
fi
for a in ${ALLOWLIST}; do [[ "${a}" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]] || die "invalid allowlist entry: ${a}"; done

if [[ -z "${JOIN}" && "${MIGRATION_TARGET}" != "yes" ]]; then
step "Verifying the Cloudflare API token"
CF_API="${MH_CF_API_BASE:-https://api.cloudflare.com/client/v4}"   # MH_CF_API_BASE: test hook (a stand-in API)
verify="$(curl -fsS -H "Authorization: Bearer ${CF_API_TOKEN}" "${CF_API}/accounts/${CF_ACCOUNT_ID}/tokens/verify" 2>/dev/null \
    || curl -fsS -H "Authorization: Bearer ${CF_API_TOKEN}" "${CF_API}/user/tokens/verify" 2>/dev/null || true)"
grep -q '"status":"active"' <<< "${verify}" || die "the Cloudflare API token is not valid or not active"
ok "token is active"
fi

# --------------------------------------------------------------- base system
step "Installing base packages"
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg lsb-release software-properties-common \
    unzip acl ufw fail2ban python3-systemd logrotate cron tar gzip rsync git openssh-server \
    supervisor redis-server nfs-common nftables dnsmasq-base > /dev/null
ok "base packages"

step "Adding package repositories (PHP, Percona)"
# Show why a repository couldn't be added instead of failing silently.
add_ppa() {
    local out
    if ! out="$(add-apt-repository -y "$1" 2>&1)"; then
        printf '%s\n' "${out}" | tail -n 15 >&2
        return 1
    fi
}
add_php_repo || die "couldn't add the PHP package repository (needed for PHP ${PHP_VERSIONS}); see the lines above. Check the server can reach packages.sury.org (Ubuntu 26.04) or launchpad.net and ppa.launchpadcontent.net (24.04/22.04), then run the installer again."
if [[ "${NGINX_PPA}" == "yes" ]]; then
    add_ppa ppa:ondrej/nginx || warn "couldn't add the ondrej/nginx repository; using Ubuntu's nginx instead"
fi
if ! command -v percona-release > /dev/null; then
    curl -fsSL -o /tmp/percona-release.deb https://repo.percona.com/apt/percona-release_latest.generic_all.deb
    apt-get install -y -qq /tmp/percona-release.deb > /dev/null
    rm -f /tmp/percona-release.deb
fi
percona-release setup -y "${PERCONA_SERIES}" > /dev/null
apt-get update -qq
ok "repositories ready"

# --------------------------------------------------------------------- nginx
step "Installing Nginx"
apt-get install -y -qq nginx > /dev/null
ok "$(nginx -v 2>&1)"
install_waf_packages
MH_ROLE="$([[ -n "${JOIN}" ]] && echo node || echo control)" install_security_tools

# ----------------------------------------------------------------------- PHP
# A version missing from the PHP repository for this release (say, a brand-new one) is
# skipped with a warning, and only the installed versions are recorded.
available=()
for v in "${PHP_LIST[@]}"; do
    # (captured first: with pipefail, grep -q closing the pipe early would read as a failure)
    candidate="$(apt-cache policy "php${v}-fpm" 2>/dev/null || true)"
    if grep -qE 'Candidate: [0-9]' <<< "${candidate}"; then
        available+=("${v}")
    else
        warn "PHP ${v} isn't packaged for Ubuntu ${VERSION_ID}: skipped"
    fi
done
(( ${#available[@]} > 0 )) || die "none of PHP ${PHP_VERSIONS} is available for Ubuntu ${VERSION_ID}; pass --php-versions with one that is (e.g. 8.5)"
PHP_LIST=("${available[@]}")
PHP_VERSIONS="${PHP_LIST[*]}"
PANEL_PHP="${PHP_LIST[0]}"
step "Installing PHP ${PHP_VERSIONS}"
for v in "${PHP_LIST[@]}"; do
    pkgs=()
    for ext in fpm cli common mysql curl mbstring xml zip gd intl bcmath readline soap; do
        pkgs+=("php${v}-${ext}")
    done
    # OPcache is built into PHP 8.5 and later: there's no separate package to install.
    if apt-cache show "php${v}-opcache" > /dev/null 2>&1; then
        pkgs+=("php${v}-opcache")
    fi
    apt-get install -y -qq "${pkgs[@]}" > /dev/null
    ensure_php_optional "${v}"
    rm -f "/etc/php/${v}/fpm/pool.d/www.conf"
    sed -i 's/^;\?expose_php.*/expose_php = Off/' "/etc/php/${v}/fpm/php.ini"
    ok "PHP ${v}"
done
ensure_composer
ensure_wpcli
[[ -x /usr/local/bin/composer ]] && ok "$(/usr/local/bin/composer --version 2>/dev/null | head -1)"

# ------------------------------------------------------------------- Percona
step "Installing Percona Server (${PERCONA_SERIES})"
# An empty root password leaves MySQL root on auth_socket: only the Linux root
# user can log in as root, which is what the provisioning worker relies on.
case "${PERCONA_SERIES}" in
    ps-84*) PS_PKG="percona-server-server"; XB_PKG="percona-xtrabackup-84" ;;
    ps-80*|ps80) PS_PKG="percona-server-server"; XB_PKG="percona-xtrabackup-80" ;;
    *) PS_PKG="percona-server-server"; XB_PKG="" ;;
esac
echo "percona-server-server percona-server-server/root-pass password" | debconf-set-selections
echo "percona-server-server percona-server-server/re-root-pass password" | debconf-set-selections
apt-get install -y -qq "${PS_PKG}" percona-toolkit > /dev/null
if [[ -n "${XB_PKG}" ]]; then
    # XtraBackup has its own Percona repository (pxb-84-lts / pxb-80).
    XB_REPO="pxb-${XB_PKG##*-}"; [[ "${XB_REPO}" == "pxb-84" ]] && XB_REPO="pxb-84-lts"
    { percona-release enable "${XB_REPO}" release > /dev/null 2>&1 && apt-get update -qq > /dev/null 2>&1 \
        && apt-get install -y -qq "${XB_PKG}" > /dev/null 2>&1; } || echo "  note: ${XB_PKG} not installed (optional: manual hot database backups)"
fi

MEM_MB="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)"
BUFFER_POOL_MB=$(( MEM_MB * 35 / 100 ))
(( BUFFER_POOL_MB < 128 )) && BUFFER_POOL_MB=128
# MySQL listens on every interface; the firewall (default deny) decides who may connect:
# nodes to the control database, app servers to a multi-server site's databases.
render percona-managehost.cnf /etc/mysql/mysql.conf.d/zz-managehost.cnf "BUFFER_POOL=${BUFFER_POOL_MB}M"
sed -i -E 's/^bind-address[[:space:]].*/bind-address                   = */' /etc/mysql/mysql.conf.d/zz-managehost.cnf
systemctl restart mysql
mysql -e "SELECT 1" > /dev/null || die "cannot connect to Percona Server as root over the socket"
configure_binlog
configure_connect_errors
ok "$(mysql -Nse 'SELECT CONCAT(VERSION(), " · ", @@version_comment)'), buffer pool ${BUFFER_POOL_MB}M"


if [[ "${MIGRATION_TARGET}" == "yes" ]]; then
step "Installing the panel code"
ensure_runtime_dirs
deploy_code "${REPO_DIR}/panel" "${INSTALL_DIR}"
printf 'PHP_VERSIONS="%s"\nPERCONA_SERIES="%s"\nINSTALL_DIR="%s"\n' "${PHP_VERSIONS}" "${PERCONA_SERIES}" "${INSTALL_DIR}" > "${MH_STATE}/migration-target"
trap - ERR
cat <<READY

${c_ok}This server is ready to receive a ManageHost migration.${c_off}
  PHP ${PHP_VERSIONS} · $(mysql -Nse 'SELECT VERSION()') · $(nginx -v 2>&1 | sed 's#.*/##') · $(openssl version | awk '{print "OpenSSL "$2}')
  Nothing is running yet: installer/migrate.sh on the old control server does the rest.
READY
exit 0
fi

if [[ -n "${JOIN}" ]]; then
step "Joining the cluster as ${NODE_NAME}"
ensure_runtime_dirs
deploy_code "${REPO_DIR}/panel" "${INSTALL_DIR}"
MH="/usr/bin/php${PANEL_PHP} ${INSTALL_DIR}/bin/mh"
JOIN_OUTPUT="$(MH_CONFIG=/etc/managehost/config.php ${MH} node join "${JOIN}" --force --php-versions="${PHP_VERSIONS}")"
echo "${JOIN_OUTPUT}" | sed 's/^/  /'
${MH} check > /dev/null 2>&1 || echo "  note: could not reach the control database yet (approve the node, check the firewall on the control server)"
else
# ---------------------------------------------------------- panel database
step "Creating the panel database"
DB_PASSWORD="$(openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 32)"
mysql <<SQL
CREATE DATABASE IF NOT EXISTS managehost CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER IF NOT EXISTS 'managehost'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
ALTER USER 'managehost'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
GRANT ALL PRIVILEGES ON managehost.* TO 'managehost'@'localhost';
SQL
ok "database managehost"

# ------------------------------------------------------------- panel files
step "Installing the control panel to ${INSTALL_DIR}"
ensure_runtime_dirs
deploy_code "${REPO_DIR}/panel" "${INSTALL_DIR}"

PHP_ARRAY="$(printf "'%s', " "${PHP_LIST[@]}")"
ALLOW_ARRAY=""
for a in ${ALLOWLIST}; do ALLOW_ARRAY+="'${a}', "; done
ALLOW_ARRAY="${ALLOW_ARRAY%, }"
# On Ubuntu 24.04 and later sshd is socket-activated, so /run/sshd may not exist yet and `sshd -T` refuses to run.
install -d -m 0755 /run/sshd
SSH_PORT="$( (sshd -T 2>/dev/null || true) | awk '/^port /{print $2}' | head -n1 )" || SSH_PORT=""
SSH_PORT="${SSH_PORT:-22}"
AOP_BOOL=$([[ "${ORIGIN_PULLS}" == "yes" ]] && echo true || echo false)
umask 027
cat > /etc/managehost/config.php <<PHP
<?php
// Generated by the ManageHost installer on $(date -u +%Y-%m-%dT%H:%M:%SZ).
return [
    'app' => [
        'name' => 'ManageHost',
        'panel_domain' => $(php_quote "${PANEL_DOMAIN}"),
        'timezone' => 'UTC',
        'debug' => false,
        'secure_cookies' => true,
        'session_lifetime' => 7200,
        'auth_log' => '/var/log/managehost/panel-auth.log',
    ],
    'db' => [
        'host' => '127.0.0.1',
        'port' => 3306,
        'socket' => '/var/run/mysqld/mysqld.sock',
        'name' => 'managehost',
        'user' => 'managehost',
        'password' => $(php_quote "${DB_PASSWORD}"),
    ],
    'provisioner' => [
        'mysql_socket' => '/var/run/mysqld/mysqld.sock',
        'mysql_user' => 'root',
        'mysql_password' => '',
    ],
    'cloudflare' => [
        'account_id' => $(php_quote "${CF_ACCOUNT_ID}"),
        'api_token' => $(php_quote "${CF_API_TOKEN}"),
        'origin_ca_key' => $(php_quote "${CF_ORIGIN_CA_KEY}"),
        'authenticated_origin_pulls' => ${AOP_BOOL},${MH_CF_API_BASE:+
        'api_base' => $(php_quote "${MH_CF_API_BASE}"),}
    ],
    'server' => [
        'ipv4' => $(php_quote "${PUBLIC_IPV4}"),
        'ipv6' => $(php_quote "${PUBLIC_IPV6}"),
        'ssh_host' => $(php_quote "${SSH_HOST}"),
        'ssh_port' => ${SSH_PORT},
    ],
    'firewall' => [
        'allowlist' => [${ALLOW_ARRAY}],
    ],
    // Non-secret backup settings; S3 credentials and the encryption key are
    // in /etc/managehost/secrets.php, readable by root only.
    'backups' => [
        'enabled' => ${BACKUPS_ENABLED},
        'schedule' => $(php_quote "${BACKUP_SCHEDULE}"),
        'retention_days' => ${BACKUP_RETENTION},
        'prefix' => $(php_quote "${S3_PREFIX}"),
        'storage_label' => $(php_quote "${S3_BUCKET:+s3://${S3_BUCKET}}"),
    ],
    'php' => [
        'versions' => [${PHP_ARRAY%, }],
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
PHP
ensure_secrets "/usr/bin/php${PANEL_PHP}"
umask 022
chown root:managehost /etc/managehost/config.php
chmod 0640 /etc/managehost/config.php
ok "config written to /etc/managehost/config.php"
fi

# ------------------------------------------------------------ nginx config
step "Configuring Nginx for Cloudflare"
curl -fsSL -o /etc/managehost/ssl/cloudflare-origin-pull-ca.pem \
    https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem
grep -q "BEGIN CERTIFICATE" /etc/managehost/ssl/cloudflare-origin-pull-ca.pem || die "could not download Cloudflare's origin pull CA"
rm -f /etc/nginx/sites-enabled/default
sed -i -E 's/^(\s*)ssl_protocols .*/\1ssl_protocols TLSv1.2 TLSv1.3;/; s/^(\s*)ssl_prefer_server_ciphers .*/\1ssl_prefer_server_ciphers off;/' /etc/nginx/nginx.conf
grep -qE '^\s*gzip on;' /etc/nginx/nginx.conf || sed -i -E 's/^(\s*)http \{/\1http {\n\tgzip on;/' /etc/nginx/nginx.conf
# One shared routine writes and validates nginx, PHP-FPM, sshd, fail2ban and
# systemd config — the same one update.sh uses.
apply_system_config
BACKUPS_ENABLED_ON_BOOT=false   # the backup timer is enabled after `mh backup test` below
BACKUPS_ENABLED="${BACKUPS_ENABLED_ON_BOOT}" reload_services
"/usr/bin/php${PANEL_PHP}" "${INSTALL_DIR}/bin/mh" cloudflare-ips
ok "nginx, PHP-FPM (panel pool on PHP ${PANEL_PHP}), sshd and fail2ban configured"
ok "real visitor IPs restored from CF-Connecting-IP; unknown hosts rejected"

# ------------------------------------------------------------ app bootstrap
if [[ -z "${JOIN}" ]]; then
step "Setting up the panel database and administrator"
MH="/usr/bin/php${PANEL_PHP} ${INSTALL_DIR}/bin/mh"
${MH} migrate
${MH} vault --ensure > /dev/null
ADMIN_OUTPUT="$(${MH} create-admin --email="${ADMIN_EMAIL}" --name="${ADMIN_NAME}" 2>&1 || true)"
echo "${ADMIN_OUTPUT}" | sed 's/^/  /'

step "Issuing the panel's Cloudflare Origin CA certificate"
${MH} panel-ssl
${MH} db-tls setup 2>&1 | sed 's/^/  /' || warn "could not set up the database certificate: run 'mh db-tls setup' later"
step "Building the WILDYE Firewall for edge servers"
build_edge_firewall "${REPO_DIR}/edge-firewall" "$(${MH} config-get edge_firewall.katapult.build_dir 2>/dev/null || true)" || warn "could not build the WILDYE Firewall for edge servers"
fi

# ---------------------------------------------------------------- services
step "Starting background services"
svc enable --now managehost-worker.service > /dev/null
[[ -f /etc/systemd/system/managehost-agent.service ]] && svc enable --now managehost-agent.service > /dev/null
svc enable --now managehost-heartbeat.service > /dev/null
write_install_env
ok "managehost-worker running; Cloudflare IP refresh weekly; update check daily"
if [[ "${BACKUPS_ENABLED}" == "true" ]]; then
    ${MH} backup test | sed 's/^/  /' || die "could not write to the S3 bucket; check the --s3-* options"
    svc enable --now managehost-backup.timer > /dev/null
    ok "encrypted backups to s3://${S3_BUCKET} on '${BACKUP_SCHEDULE}', kept ${BACKUP_RETENTION} days"
else
    echo "  note: off-site backups are off. Re-run with --s3-* options or edit /etc/managehost/{config,secrets}.php."
fi

# ---------------------------------------------------------------- firewall
if [[ "${FIREWALL}" == "yes" ]]; then
    step "Configuring the firewall"
    ufw default deny incoming > /dev/null
    ufw default allow outgoing > /dev/null
    ufw allow OpenSSH > /dev/null
    ${MH} cloudflare-ips --firewall > /dev/null
    ufw --force enable > /dev/null
    systemctl enable --now fail2ban > /dev/null
    ok "SSH open; HTTP/HTTPS accept Cloudflare's edge only; fail2ban on"
fi

# ------------------------------------------------------- integrity baseline
if command -v aide > /dev/null; then
    step "Taking the file integrity baseline (a minute or two)"
    ${MH} integrity accept --reason="installed" 2>&1 | sed 's/^/  /' || warn "could not take the baseline now: the daily check takes one"
fi

# ------------------------------------------------------------------- done
trap - ERR
if [[ -n "${JOIN}" ]]; then
cat <<NODE

${c_ok}${NODE_NAME} is installed as a node.${c_off}

$(echo "${JOIN_OUTPUT}" | sed 's/^/  /')

  Or paste the key on the server's page in the panel (Servers → ${NODE_NAME}).
  Worker: systemctl status managehost-worker   ·   journalctl -u managehost-worker -f
NODE
exit 0
fi
cat <<DONE

${c_ok}ManageHost is installed.${c_off}

  Panel:     https://${PANEL_DOMAIN}
  Admin:     ${ADMIN_EMAIL}
$(echo "${ADMIN_OUTPUT}" | { grep '^password:' || echo 'password: (unchanged: the administrator already existed)'; } | sed 's/^/  /')

  SFTP/SSH:  ${SSH_HOST}:${SSH_PORT} (enable per site in the panel)
  Config:    /etc/managehost/config.php   (secrets: /etc/managehost/secrets.php, root only)
  Worker:    systemctl status managehost-worker   ·   journalctl -u managehost-worker -f
  CLI:       mh check   ·   updates: mh self-update (see docs/OPERATIONS.md)

Next: sign in and add a passkey (or an authenticator app). Two-factor sign-in is required for
admins, so the panel asks for it first. Then add your first customer and site.
DONE
if [[ -n "${NEW_BACKUP_KEY:-}" ]]; then
    cat <<KEY

${c_err}Backup encryption key — store it in your password manager now:${c_off}
  ${NEW_BACKUP_KEY}
Backups cannot be restored without it (also saved in /etc/managehost/secrets.php).
KEY
fi
