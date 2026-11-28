#!/usr/bin/env bash
#
# ManageHost installer: managed PHP hosting on Nginx + PHP-FPM, Percona Server
# and Cloudflare (DNS, proxy and Origin CA certificates).
#
# Target: a fresh Ubuntu 24.04 LTS (or 22.04) server with a public IPv4 address.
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
#   --percona-series SERIES   percona-release series (default: ps-84-lts)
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
#   --backup-schedule SPEC    systemd OnCalendar (default: "*-*-* 03:30:00")
#   --backup-retention DAYS   Days to keep backups (default: 14)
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
        --percona-series) PERCONA_SERIES="$2"; shift 2 ;;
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
        -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEMPLATES="${SCRIPT_DIR}/templates"
read -r -a PHP_LIST <<< "${PHP_VERSIONS}"
PANEL_PHP="${PHP_LIST[0]}"
export DEBIAN_FRONTEND=noninteractive

c_info=$'\e[1;34m'; c_ok=$'\e[1;32m'; c_err=$'\e[1;31m'; c_off=$'\e[0m'
step() { echo; echo "${c_info}==>${c_off} $*"; }
ok()   { echo "${c_ok}  ✓${c_off} $*"; }
die()  { echo "${c_err}error:${c_off} $*" >&2; exit 1; }
trap 'die "installation failed at line ${LINENO}: ${BASH_COMMAND}"' ERR

render() { # render <template> <dest> KEY=VALUE...
    local src="$1" dest="$2"; shift 2
    local content; content="$(cat "${TEMPLATES}/${src}")"
    for pair in "$@"; do
        local key="${pair%%=*}" value="${pair#*=}"
        content="${content//\{\{${key}\}\}/${value}}"
    done
    printf '%s\n' "${content}" > "${dest}"
}

php_quote() { # Escape a value for a single-quoted PHP string.
    local s="${1//\\/\\\\}"
    printf "'%s'" "${s//\'/\\\'}"
}

# ------------------------------------------------------------------ preflight
step "Checking the server"
[[ ${EUID} -eq 0 ]] || die "run this installer as root (sudo)"
. /etc/os-release
[[ "${ID}" == "ubuntu" && ( "${VERSION_ID}" == "24.04" || "${VERSION_ID}" == "22.04" ) ]] \
    || die "Ubuntu 24.04 or 22.04 is required (found ${PRETTY_NAME})"
[[ -n "${PANEL_DOMAIN}" ]] || die "--panel-domain is required"
[[ -n "${ADMIN_EMAIL}" ]] || die "--admin-email is required"
[[ -n "${CF_ACCOUNT_ID}" ]] || die "--cf-account-id is required"
[[ -n "${CF_API_TOKEN}" ]] || die "--cf-api-token is required"
[[ "${PANEL_DOMAIN}" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || die "invalid panel domain: ${PANEL_DOMAIN}"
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

step "Verifying the Cloudflare API token"
verify="$(curl -fsS -H "Authorization: Bearer ${CF_API_TOKEN}" "https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/tokens/verify" 2>/dev/null \
    || curl -fsS -H "Authorization: Bearer ${CF_API_TOKEN}" "https://api.cloudflare.com/client/v4/user/tokens/verify" 2>/dev/null || true)"
grep -q '"status":"active"' <<< "${verify}" || die "the Cloudflare API token is not valid or not active"
ok "token is active"

# --------------------------------------------------------------- base system
step "Installing base packages"
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg lsb-release software-properties-common \
    unzip acl ufw fail2ban logrotate cron tar gzip openssh-server > /dev/null
ok "base packages"

step "Adding package repositories (PHP, Nginx, Percona)"
add-apt-repository -y ppa:ondrej/php > /dev/null
add-apt-repository -y ppa:ondrej/nginx > /dev/null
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

# ----------------------------------------------------------------------- PHP
step "Installing PHP ${PHP_VERSIONS}"
for v in "${PHP_LIST[@]}"; do
    pkgs=()
    for ext in fpm cli common mysql curl mbstring xml zip gd intl bcmath opcache readline soap; do
        pkgs+=("php${v}-${ext}")
    done
    apt-get install -y -qq "${pkgs[@]}" > /dev/null
    # Optional extensions that may lag behind a brand-new PHP release.
    for opt in redis imagick; do
        apt-get install -y -qq "php${v}-${opt}" > /dev/null 2>&1 || echo "  note: php${v}-${opt} not available yet, skipped"
    done
    rm -f "/etc/php/${v}/fpm/pool.d/www.conf"
    sed -i 's/^;\?expose_php.*/expose_php = Off/' "/etc/php/${v}/fpm/php.ini"
    ok "PHP ${v}"
done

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
[[ -n "${XB_PKG}" ]] && { apt-get install -y -qq "${XB_PKG}" > /dev/null 2>&1 || echo "  note: ${XB_PKG} not installed"; }

MEM_MB="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)"
BUFFER_POOL_MB=$(( MEM_MB * 35 / 100 ))
(( BUFFER_POOL_MB < 128 )) && BUFFER_POOL_MB=128
render percona-managehost.cnf /etc/mysql/mysql.conf.d/zz-managehost.cnf "BUFFER_POOL=${BUFFER_POOL_MB}M"
systemctl restart mysql
mysql -e "SELECT 1" > /dev/null || die "cannot connect to Percona Server as root over the socket"
ok "$(mysql -Nse 'SELECT CONCAT(VERSION(), " · ", @@version_comment)'), buffer pool ${BUFFER_POOL_MB}M"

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
id managehost > /dev/null 2>&1 || useradd --system --home-dir /var/lib/managehost --shell /usr/sbin/nologin managehost
install -d -m 0755 "${INSTALL_DIR}"
cp -a "${REPO_DIR}/panel/." "${INSTALL_DIR}/"
rm -f "${INSTALL_DIR}/public/dev-router.php"
chown -R root:root "${INSTALL_DIR}"
find "${INSTALL_DIR}" -type d -exec chmod 0755 {} +
find "${INSTALL_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 "${INSTALL_DIR}/bin/mh"
ln -sf "${INSTALL_DIR}/bin/mh" /usr/local/bin/mh

install -d -m 0750 -o root -g managehost /etc/managehost
install -d -m 0700 -o root -g root /etc/managehost/ssl
install -d -m 0755 /etc/nginx/managehost /etc/nginx/managehost/sites /etc/nginx/managehost/snippets
install -d -m 0750 -o managehost -g adm /var/log/managehost
install -d -m 0700 -o managehost -g managehost /var/lib/managehost /var/lib/managehost/sessions
install -d -m 0755 /home/sites
install -d -m 0700 /var/backups/managehost
install -m 0640 -o managehost -g adm /dev/null /var/log/managehost/panel-auth.log
touch /var/log/managehost/panel-access.log

PHP_ARRAY="$(printf "'%s', " "${PHP_LIST[@]}")"
ALLOW_ARRAY=""
for a in ${ALLOWLIST}; do ALLOW_ARRAY+="'${a}', "; done
ALLOW_ARRAY="${ALLOW_ARRAY%, }"
SSH_PORT="$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')"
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
        'authenticated_origin_pulls' => ${AOP_BOOL},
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
umask 077
if [[ ! -f /etc/managehost/secrets.php ]]; then
    BACKUP_KEY="$("/usr/bin/php${PANEL_PHP}" -r 'echo base64_encode(random_bytes(32));')"
    cat > /etc/managehost/secrets.php <<PHP
<?php
// Root-only secrets (mode 0600). The panel's web process cannot read this file.
return [
    'backups' => [
        // Backups are encrypted with this key before upload. KEEP A COPY OFFLINE:
        // without it, backups cannot be restored.
        'encryption_key' => $(php_quote "${BACKUP_KEY}"),
        's3' => [
            'endpoint' => $(php_quote "${S3_ENDPOINT}"),
            'region' => $(php_quote "${S3_REGION}"),
            'bucket' => $(php_quote "${S3_BUCKET}"),
            'access_key' => $(php_quote "${S3_ACCESS_KEY}"),
            'secret_key' => $(php_quote "${S3_SECRET_KEY}"),
        ],
    ],
];
PHP
    NEW_BACKUP_KEY="${BACKUP_KEY}"
fi
chown root:root /etc/managehost/secrets.php
chmod 0600 /etc/managehost/secrets.php
umask 022
chown root:managehost /etc/managehost/config.php
chmod 0640 /etc/managehost/config.php
ok "config written to /etc/managehost/config.php"

# ------------------------------------------------------------ nginx config
step "Configuring Nginx for Cloudflare"
curl -fsSL -o /etc/managehost/ssl/cloudflare-origin-pull-ca.pem \
    https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem
grep -q "BEGIN CERTIFICATE" /etc/managehost/ssl/cloudflare-origin-pull-ca.pem || die "could not download Cloudflare's origin pull CA"
rm -f /etc/nginx/sites-enabled/default
sed -i -E 's/^(\s*)ssl_protocols .*/\1ssl_protocols TLSv1.2 TLSv1.3;/; s/^(\s*)ssl_prefer_server_ciphers .*/\1ssl_prefer_server_ciphers off;/' /etc/nginx/nginx.conf
grep -qE '^\s*gzip on;' /etc/nginx/nginx.conf || sed -i -E 's/^(\s*)http \{/\1http {\n\tgzip on;/' /etc/nginx/nginx.conf
render nginx-managehost.conf /etc/nginx/conf.d/managehost.conf
render nginx-default.conf /etc/nginx/managehost/default.conf
if [[ ! -s /proc/net/if_inet6 ]]; then
    sed -i '/listen \[::\]/d' /etc/nginx/managehost/default.conf   # no IPv6 on this host
fi
render security-headers.conf /etc/nginx/managehost/snippets/security-headers.conf
: > /etc/nginx/managehost/cloudflare-realip.conf
nginx -t -q
systemctl enable --now nginx > /dev/null
"/usr/bin/php${PANEL_PHP}" "${INSTALL_DIR}/bin/mh" cloudflare-ips
ok "real visitor IPs restored from CF-Connecting-IP; unknown hosts rejected"

step "Configuring PHP-FPM for the panel"
render php-fpm-panel.conf "/etc/php/${PANEL_PHP}/fpm/pool.d/managehost-panel.conf" "PANEL_DIR=${INSTALL_DIR}"
for v in "${PHP_LIST[@]}"; do systemctl enable "php${v}-fpm" > /dev/null; systemctl restart "php${v}-fpm"; done
ok "panel pool on PHP ${PANEL_PHP}"

# ------------------------------------------------------------ app bootstrap
step "Setting up the panel database and administrator"
MH="/usr/bin/php${PANEL_PHP} ${INSTALL_DIR}/bin/mh"
${MH} migrate
ADMIN_OUTPUT="$(${MH} create-admin --email="${ADMIN_EMAIL}" --name="${ADMIN_NAME}" 2>&1 || true)"
echo "${ADMIN_OUTPUT}" | sed 's/^/  /'

step "Issuing the panel's Cloudflare Origin CA certificate"
${MH} panel-ssl

# ------------------------------------------------------------- SFTP / SSH
step "Configuring SFTP/SSH access for sites"
getent group mh-sftp > /dev/null || groupadd --system mh-sftp
getent group mh-ssh > /dev/null || groupadd --system mh-ssh
install -d -m 0755 -o root -g root /etc/ssh/managehost_keys
render sshd-managehost.conf /etc/ssh/sshd_config.d/10-managehost.conf
sshd -t || die "sshd rejected the ManageHost SSH configuration"
systemctl try-reload-or-restart ssh > /dev/null 2>&1 || systemctl try-reload-or-restart sshd > /dev/null 2>&1 || true
ok "chrooted SFTP (group mh-sftp), optional shell (group mh-ssh), keys in /etc/ssh/managehost_keys"

# ---------------------------------------------------------------- fail2ban
step "Configuring fail2ban"
render fail2ban/jail-managehost.conf /etc/fail2ban/jail.d/managehost.conf "IGNORE_IPS=${ALLOWLIST}"
for f in panel probes wp-login; do
    render "fail2ban/filter-managehost-${f}.conf" "/etc/fail2ban/filter.d/managehost-${f}.conf"
done
render fail2ban/action-managehost-cloudflare.conf /etc/fail2ban/action.d/managehost-cloudflare.conf
fail2ban-client -t > /dev/null || die "fail2ban rejected the ManageHost jails"
systemctl enable fail2ban > /dev/null
systemctl restart fail2ban
ok "sshd + recidive ban locally; panel logins, exploit probes and WordPress brute force are banned at Cloudflare"

# ---------------------------------------------------------------- services
step "Starting background services"
render managehost-worker.service /etc/systemd/system/managehost-worker.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
render managehost-cloudflare-ips.service /etc/systemd/system/managehost-cloudflare-ips.service \
    "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}" "FIREWALL_FLAG=$([[ "${FIREWALL}" == "yes" ]] && echo --firewall)"
render managehost-cloudflare-ips.timer /etc/systemd/system/managehost-cloudflare-ips.timer
render managehost-backup.service /etc/systemd/system/managehost-backup.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
render managehost-backup.timer /etc/systemd/system/managehost-backup.timer "BACKUP_SCHEDULE=${BACKUP_SCHEDULE}"
render logrotate-managehost /etc/logrotate.d/managehost
systemctl daemon-reload
systemctl enable --now managehost-worker.service managehost-cloudflare-ips.timer > /dev/null
ok "managehost-worker running; Cloudflare IP refresh scheduled weekly"
if [[ "${BACKUPS_ENABLED}" == "true" ]]; then
    ${MH} backup test | sed 's/^/  /' || die "could not write to the S3 bucket; check the --s3-* options"
    systemctl enable --now managehost-backup.timer > /dev/null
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

# ------------------------------------------------------------------- done
trap - ERR
cat <<DONE

${c_ok}ManageHost is installed.${c_off}

  Panel:     https://${PANEL_DOMAIN}
  Admin:     ${ADMIN_EMAIL}
$(echo "${ADMIN_OUTPUT}" | grep '^password:' | sed 's/^/  /')

  SFTP/SSH:  ${SSH_HOST}:${SSH_PORT} (enable per site in the panel)
  Config:    /etc/managehost/config.php   (secrets: /etc/managehost/secrets.php, root only)
  Worker:    systemctl status managehost-worker   ·   journalctl -u managehost-worker -f
  CLI:       mh check

Next: sign in, turn on two-factor authentication under Account, and create your first site.
DONE
if [[ -n "${NEW_BACKUP_KEY:-}" ]]; then
    cat <<KEY

${c_err}Backup encryption key — store it in your password manager now:${c_off}
  ${NEW_BACKUP_KEY}
Backups cannot be restored without it (also saved in /etc/managehost/secrets.php).
KEY
fi
