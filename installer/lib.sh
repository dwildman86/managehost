# shellcheck shell=bash
#
# Shared by install.sh and update.sh: logging, template rendering and the
# system configuration ManageHost manages (nginx, PHP-FPM, sshd, fail2ban,
# systemd units). Keeping it in one place means an update applies exactly
# what a fresh install would.
#
# Test hooks (not needed in production):
#   MH_SYSTEMCTL  replacement for systemctl (containers without systemd)
#   MH_ETC        config directory (default /etc/managehost)

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATES="${LIB_DIR}/templates"
MH_ETC="${MH_ETC:-/etc/managehost}"
MH_STATE="${MH_STATE:-/var/lib/managehost-state}"   # root-owned; the panel can read it, not write it
SYSTEMCTL="${MH_SYSTEMCTL:-systemctl}"
# Files we write must never be world-writable, whatever umask we were started with
# (MySQL, for one, ignores a world-writable config file).
umask 022

c_info=$'\e[1;34m'; c_ok=$'\e[1;32m'; c_warn=$'\e[1;33m'; c_err=$'\e[1;31m'; c_off=$'\e[0m'
step() { echo; echo "${c_info}==>${c_off} $*"; }
ok()   { echo "${c_ok}  ✓${c_off} $*"; }
warn() { echo "${c_warn}  !${c_off} $*"; }
die()  { echo "${c_err}error:${c_off} $*" >&2; exit 1; }
svc()  { "${SYSTEMCTL}" "$@"; }

render() { # render <template> <dest> KEY=VALUE...
    local src="$1" dest="$2"; shift 2
    local content; content="$(cat "${TEMPLATES}/${src}")"
    for pair in "$@"; do
        local key="${pair%%=*}" value="${pair#*=}"
        content="${content//\{\{${key}\}\}/${value}}"
    done
    printf '%s\n' "${content}" > "${dest}"
    chmod go-w "${dest}"
}

# Before v0.21.1 the installer overwrote the tuned Percona settings with just
# bind-address, so the buffer pool, slow log and utf8mb4 defaults never applied.
# Write the tuned file where it's still that bare stub (a file someone has tuned
# is left alone); if MySQL won't start with it, put the old file back.
# Many databases on one server (Desk cloud: one per organisation, ~60 tables each)
# need room to keep their tables open; MySQL's defaults (2000 definitions) run out
# at a few dozen and every query then reopens them (half the throughput in the
# Desk cloud load test). Raised at run time and kept (SET PERSIST), never lowered.
ensure_mysql_table_cache() {
    command -v mysql > /dev/null 2>&1 && mysql -e "SELECT 1" > /dev/null 2>&1 || return 0
    local var want have
    for var in table_open_cache:16000 table_definition_cache:8000 thread_cache_size:64; do
        want="${var#*:}"; var="${var%%:*}"
        have="$(mysql -Nse "SELECT @@GLOBAL.${var}" 2>/dev/null || echo 0)"
        if (( ${have:-0} < want )); then
            mysql -e "SET PERSIST ${var} = ${want}" > /dev/null 2>&1 && echo "  MySQL ${var} ${have} → ${want}"
        fi
    done
    return 0
}

repair_percona_tuning() {
    local cnf=/etc/mysql/mysql.conf.d/zz-managehost.cnf
    [[ -f "${cnf}" ]] || return 0
    grep -q '^innodb_buffer_pool_size' "${cnf}" && return 0
    local mem_mb pool_mb backup
    mem_mb="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)"
    pool_mb=$(( mem_mb * 35 / 100 )); (( pool_mb < 128 )) && pool_mb=128
    backup="$(mktemp)"; cp -p "${cnf}" "${backup}"
    render percona-managehost.cnf "${cnf}" "BUFFER_POOL=${pool_mb}M"
    sed -i -E 's/^bind-address[[:space:]].*/bind-address                   = */' "${cnf}"
    if svc restart mysql > /dev/null 2>&1 && mysql -e "SELECT 1" > /dev/null 2>&1; then
        echo "  Percona tuning applied (buffer pool ${pool_mb}M, slow log, utf8mb4)"
    else
        cp -p "${backup}" "${cnf}"; svc restart mysql > /dev/null 2>&1 || true
        echo "  could not apply the Percona tuning (MySQL refused it): kept the previous settings"
    fi
    rm -f "${backup}"
}

# Binary logs: kept a few days (MH_BINLOG_DAYS, default 3) instead of MySQL's 30.
# Point-in-time recovery has copied them off the server long before then. Applied
# live as well, so the space comes back without restarting MySQL.
configure_binlog() {
    [[ -d /etc/mysql/mysql.conf.d ]] || return 0
    local file=/etc/mysql/mysql.conf.d/zz-managehost-binlog.cnf days="${MH_BINLOG_DAYS:-}" seconds
    # A number of days chosen before (MH_BINLOG_DAYS on an earlier update) is kept.
    if [[ -z "${days}" && -f "${file}" ]]; then
        days="$(awk -F= '/^binlog_expire_logs_seconds/ {gsub(/ /, "", $2); print int($2 / 86400)}' "${file}")"
    fi
    [[ "${days}" =~ ^[0-9]+$ ]] && (( days >= 1 )) || days=3
    seconds=$(( days * 86400 ))
    render percona-binlog.cnf "${file}" "SECONDS=${seconds}"
    mysql -e "SELECT 1" > /dev/null 2>&1 || return 0
    if mysql -e "SET GLOBAL binlog_expire_logs_seconds = ${seconds}; SET GLOBAL binlog_row_image = 'NOBLOB'; SET GLOBAL max_binlog_size = 268435456" > /dev/null 2>&1; then
        if [[ "$(mysql -Nse 'SELECT @@log_bin' 2>/dev/null)" == "1" ]]; then
            mysql -e "PURGE BINARY LOGS BEFORE NOW() - INTERVAL ${days} DAY" > /dev/null 2>&1 || true
        fi
        echo "  binary logs kept ${days} day(s), large values logged once"
    else
        echo "  could not change the binary log settings now: they apply when MySQL next restarts"
    fi
}

# Local database endpoints (HAProxy) check that a database server is up by opening
# a connection and closing it. MySQL counts each as a failed connection from that
# address and, after max_connect_errors (100 by default) with no successful one in
# between, refuses the address until FLUSH HOSTS: a quiet site would be cut off
# from its database. Addresses are already limited by the firewall and the grants,
# so the count is set out of reach. Applied live as well.
configure_connect_errors() {
    [[ -d /etc/mysql/mysql.conf.d ]] || return 0
    printf '%s\n' '# Managed by ManageHost: see configure_connect_errors in installer/lib.sh' '[mysqld]' 'max_connect_errors = 1000000000' \
        > /etc/mysql/mysql.conf.d/zz-managehost-connect.cnf
    mysql -e "SELECT 1" > /dev/null 2>&1 || return 0
    mysql -e "SET GLOBAL max_connect_errors = 1000000000" > /dev/null 2>&1 || true
    mysql -e "TRUNCATE TABLE performance_schema.host_cache" > /dev/null 2>&1 || true  # lift any block already in place
}

# Settings that belong in the stock nginx.conf's http block, where some Ubuntu
# releases already set them (26.04 sets `server_tokens build`): declared again
# in conf.d they would be duplicates and nginx would refuse to start.
pin_nginx_conf() {
    local conf="${1:-/etc/nginx/nginx.conf}"
    [[ -f "${conf}" ]] || return 0
    pin_nginx_directive "${conf}" server_tokens off
    # Compression: the stock file turns it on; make sure (the details are in conf.d/managehost.conf).
    pin_nginx_directive "${conf}" gzip on
}

# pin_nginx_directive <conf> <name> <value>: sets it where the file has it (or has it commented
# out), or adds it at the top of the http block.
pin_nginx_directive() {
    local conf=$1 name=$2 value=$3
    if grep -qE "^\s*${name}\s" "${conf}"; then
        sed -i -E "s/^(\s*)${name}\s+[^;]*;.*/\1${name} ${value};/" "${conf}"
    elif grep -qE "^\s*#\s*${name}\s" "${conf}"; then
        sed -i -E "0,/^(\s*)#\s*${name}\s+[^;]*;/s//\1${name} ${value};/" "${conf}"
    else
        sed -i -E "0,/^(\s*)http\s*\{/s//&\n\t${name} ${value};/" "${conf}"
    fi
}

# Brotli where this nginx has the module (Ubuntu: libnginx-mod-http-brotli-*): smaller than gzip
# for text, and every current browser asks for it. Without it the file is empty and gzip does the work.
configure_compression() {
    local conf=/etc/nginx/managehost/compression.conf
    install -d -m 0755 /etc/nginx/managehost
    if ! ls /etc/nginx/modules-enabled/*brotli* > /dev/null 2>&1; then
        local p
        for p in libnginx-mod-http-brotli-filter libnginx-mod-http-brotli-static; do
            apt-cache show "${p}" > /dev/null 2>&1 && ensure_packages "${p}" || true
        done
    fi
    printf '# Managed by ManageHost installer: no Brotli module in this nginx; gzip only.\n' > "${conf}"
    if ls /etc/nginx/modules-enabled/*brotli* > /dev/null 2>&1; then
        {
            echo '# Managed by ManageHost installer: Brotli for text, then gzip for clients without it.'
            echo 'brotli on;'
            echo 'brotli_comp_level 5;'
            echo 'brotli_min_length 256;'
            echo 'brotli_types text/plain text/css text/xml text/javascript application/javascript application/json application/ld+json application/manifest+json application/xml application/rss+xml application/atom+xml application/xhtml+xml application/wasm image/svg+xml image/x-icon font/ttf font/otf application/vnd.ms-fontobject;'
            ls /etc/nginx/modules-enabled/*brotli-static* > /dev/null 2>&1 && echo 'brotli_static on;'
        } > "${conf}"
        if ! nginx -t > /dev/null 2>&1; then
            printf '# Managed by ManageHost installer: the Brotli module did not load; gzip only.\n' > "${conf}"
            warn "Brotli didn't load in this nginx; compressing with gzip only"
        else
            ok "compression: Brotli and gzip"
        fi
    fi
    return 0
}

# Larger OPcache than PHP's defaults: every site on a server shares one per PHP version, and a
# few WordPress sites fill 128 MB, after which PHP compiles files again on every request.
# Timestamps are still checked (every 2 seconds), so a deploy's new code is picked up.
configure_opcache() {
    local v dir
    for v in "${PHP_LIST[@]}"; do
        dir="/etc/php/${v}/fpm/conf.d"
        [[ -d "${dir}" ]] || continue
        printf '%s\n' '; Managed by ManageHost installer.' \
            'opcache.enable = 1' \
            'opcache.memory_consumption = 256' \
            'opcache.interned_strings_buffer = 32' \
            'opcache.max_accelerated_files = 60000' \
            'opcache.validate_timestamps = 1' \
            'opcache.revalidate_freq = 2' \
            > "${dir}/90-managehost-opcache.ini"
    done
}

php_quote() { # Escape a value for a single-quoted PHP string.
    local s="${1//\\/\\\\}"
    printf "'%s'" "${s//\'/\\\'}"
}

# Every system file ManageHost writes (snapshotted before an update so it can be rolled back).
managed_paths() {
    local v
    printf '%s\n' \
        /etc/nginx/conf.d/managehost.conf \
        /etc/nginx/managehost/default.conf \
        /etc/nginx/managehost/panel.conf \
        /etc/nginx/managehost/snippets/security-headers.conf \
        /etc/nginx/managehost/compression.conf \
        /etc/ssh/sshd_config.d/10-managehost.conf \
        /etc/fail2ban/jail.d/managehost.conf \
        /etc/fail2ban/filter.d/managehost-panel.conf \
        /etc/fail2ban/filter.d/managehost-probes.conf \
        /etc/fail2ban/filter.d/managehost-wp-login.conf \
        /etc/fail2ban/filter.d/managehost-scan.conf \
        /etc/fail2ban/action.d/managehost-cloudflare.conf \
        /etc/systemd/system/managehost-worker.service \
        /etc/systemd/system/managehost-agent.service \
        /etc/systemd/system/managehost-backup-broker.service \
        /etc/systemd/system/managehost-heartbeat.service \
        /etc/systemd/system/managehost-dbagent.service \
        /etc/systemd/system/managehost-probe.service \
        /etc/systemd/system/managehost-egress.service \
        /etc/systemd/system/managehost-egress-dns.service \
        /etc/systemd/system/managehost-cloudflare-ips.service \
        /etc/systemd/system/managehost-cloudflare-ips.timer \
        /etc/systemd/system/managehost-backup.service \
        /etc/systemd/system/managehost-backup.timer \
        /etc/systemd/system/managehost-binlog.service \
        /etc/systemd/system/managehost-binlog.timer \
        /etc/systemd/system/managehost-update-check.service \
        /etc/systemd/system/managehost-update-check.timer \
        /etc/systemd/system/managehost-host-scan.service \
        /etc/systemd/system/managehost-host-scan.timer \
        /etc/audit/rules.d/managehost.rules \
        /etc/audit/rules.d/managehost-destructive.rules \
        /etc/systemd/system/audit-rules.service.d/managehost.conf \
        /usr/local/lib/managehost/audit-destructive-rules.sh \
        /etc/systemd/system/managehost-sentinel.service \
        /etc/managehost/aide.conf \
        /etc/logrotate.d/managehost \
        /etc/modprobe.d/managehost-cis.conf \
        /etc/sysctl.d/60-managehost-cis.conf \
        /etc/sysctl.d/61-managehost-cis-ra.conf \
        /etc/security/limits.d/60-managehost-cis.conf \
        /etc/systemd/coredump.conf.d/60-managehost-cis.conf \
        /etc/login.defs \
        /etc/bash.bashrc \
        /etc/cron.daily/managehost-cis-logs \
        /etc/default/useradd \
        /etc/security/faillock.conf \
        /etc/security/pwquality.conf \
        /etc/security/pwquality.conf.d/60-managehost-cis.conf \
        /usr/share/pam-configs/mh-faillock \
        /usr/share/pam-configs/mh-faillock-notify \
        /usr/share/pam-configs/mh-pwhistory \
        /usr/share/pam-configs/unix \
        /var/lib/pam \
        /etc/pam.d/common-auth \
        /etc/pam.d/common-account \
        /etc/pam.d/common-password \
        /etc/pam.d/common-session \
        /etc/pam.d/common-session-noninteractive \
        /etc/pam.d/su \
        /etc/sudoers.d/60-managehost-cis \
        /etc/profile.d/60-managehost-cis.sh \
        /etc/profile \
        /etc/bash.bashrc \
        /etc/systemd/journald.conf.d/60-managehost-cis.conf \
        /etc/systemd/system/managehost-cis-logmodes.service \
        /etc/systemd/system/managehost-cis-logmodes.timer \
        /etc/chrony/chrony.conf
    for v in "${PHP_LIST[@]}"; do
        printf '%s\n' "/etc/php/${v}/fpm/pool.d/managehost-panel.conf" "/etc/php/${v}/fpm/pool.d/managehost-idle.conf"
    done
}

# Packages added in later releases, installed on update if missing. Idempotent.
ensure_packages() {
    local missing=() p
    for p in "$@"; do
        dpkg -s "$p" > /dev/null 2>&1 || missing+=("$p")
    done
    if (( ${#missing[@]} )); then
        echo "  installing ${missing[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}" > /dev/null
    fi
}

# Optional PHP extensions, for each PHP version, where the repository has them:
# they can lag behind a brand-new PHP release, so a missing one is a note, not a failure.
# opentelemetry (with protobuf, which makes exporting faster) lets an app's
# OpenTelemetry SDK trace frameworks, PDO and HTTP clients with no code (docs/TRACING.md).
# apcu: a per-server shared cache; Desk cloud keeps which organisation an address is,
# and each organisation's requests a minute, there (docs/DESK-CLOUD.md, load test).
ensure_php_optional() { # ensure_php_optional <version>...
    local v opt
    for v in "$@"; do
        for opt in redis imagick opentelemetry protobuf apcu; do
            dpkg -s "php${v}-${opt}" > /dev/null 2>&1 && continue
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "php${v}-${opt}" > /dev/null 2>&1 || echo "  note: php${v}-${opt} not available yet, skipped"
        done
    done
}

# ModSecurity for nginx and the OWASP Core Rule Set. Skipped (with a warning)
# rather than let apt replace or downgrade the installed nginx to satisfy the
# module's build dependency.
# Where PHP comes from. Ondřej Surý's packages carry every supported PHP version
# (8.0-8.6) for each Ubuntu release: the Launchpad PPA (ppa:ondrej/php) up to 24.04,
# and packages.sury.org for 26.04, which the PPA doesn't build for.
# PHP_REPO: auto (default), sury or ppa.
add_php_repo() {
    local mode="${PHP_REPO:-auto}" codename out
    codename="$(. /etc/os-release && echo "${VERSION_CODENAME}")"
    if [[ "${mode}" == "auto" ]]; then
        case "${codename}" in jammy|noble) mode=ppa ;; *) mode=sury ;; esac
    fi
    if [[ "${mode}" == "ppa" ]]; then
        if ! out="$(add-apt-repository -y ppa:ondrej/php 2>&1)"; then
            printf '%s\n' "${out}" | tail -n 15 >&2
            return 1
        fi
        return 0
    fi
    # packages.sury.org, set up as its own README.txt does: signing key package, then a deb822 source.
    curl -fsSL -o /tmp/debsuryorg-archive-keyring.deb https://packages.sury.org/debsuryorg-archive-keyring.deb || return 1
    dpkg -i /tmp/debsuryorg-archive-keyring.deb > /dev/null || return 1
    rm -f /tmp/debsuryorg-archive-keyring.deb /etc/apt/sources.list.d/php.list
    cat > /etc/apt/sources.list.d/php.sources <<SOURCES
Types: deb
URIs: https://packages.sury.org/php/
Suites: ${codename}
Components: main
Signed-By: /usr/share/keyrings/debsuryorg-archive-keyring.gpg
SOURCES
}

install_waf_packages() {
    local pkgs=(libnginx-mod-http-modsecurity modsecurity-crs) sim
    [[ "${MH_WAF:-yes}" == "yes" ]] || return 0
    if dpkg -s "${pkgs[@]}" > /dev/null 2>&1; then
        return 0
    fi
    if ! sim="$(DEBIAN_FRONTEND=noninteractive apt-get install -s -y "${pkgs[@]}" 2>&1)"; then
        warn "ModSecurity packages not installable here: $(tail -1 <<< "${sim}")"
        return 0
    fi
    if grep -qE '^(Remv |Inst nginx(-common|-core|-full|-light|-extras)? )' <<< "${sim}"; then
        warn "installing ModSecurity would replace this server's nginx; WAF skipped"
        return 0
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}" > /dev/null || warn "ModSecurity packages failed to install; WAF skipped"
}

# PCI DSS basics on every server: chrony (time sync), auditd (audit trail),
# AIDE (file integrity), ClamAV (malware in sites' files) and the vulnerability scan tools. Without recommended
# packages: AIDE's would add a mail server. MH_SECURITY_TOOLS=no skips them.
install_security_tools() {
    # OpenSCAP for the vulnerability scans on every server; nmap only on the control server (MH_ROLE).
    local pkgs=(chrony auditd aide clamav clamav-freshclam openscap-scanner bzip2 xz-utils) missing=() p
    # The network IDS (Suricata, ManageHost's signatures only). MH_IDS=no leaves it out.
    [[ "${MH_IDS:-yes}" == "yes" ]] && pkgs+=(suricata)
    [[ "${MH_ROLE:-control}" == "node" ]] || pkgs+=(nmap)
    [[ "${MH_SECURITY_TOOLS:-yes}" == "yes" ]] || return 0
    for p in "${pkgs[@]}"; do
        dpkg -s "$p" > /dev/null 2>&1 || missing+=("$p")
    done
    (( ${#missing[@]} )) || return 0
    echo "  installing ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}" > /dev/null \
        || warn "could not install ${missing[*]}: the security checkup will list what's missing"
}

# CIS Ubuntu Level 1, Phase A (docs/CIS-PLAN.md §3): low-risk settings with no
# service impact. Every file here is in managed_paths, so a failed update
# removes it again. CIS_HARDENING=no in install.env leaves a server out.
# Sets KEY VALUE in login.defs: the live line for KEY is changed, or one is added. Commented
# lines are left alone (Ubuntu's file explains each setting in comments that start with the key).
login_def() {
    local key="$1" value="$2" file="${LOGIN_DEFS:-/etc/login.defs}"
    if grep -qE "^[[:space:]]*${key}[[:space:]]" "${file}"; then
        sed -i -E "s|^[[:space:]]*${key}[[:space:]].*|${key}\t${value}|" "${file}"
    else
        printf '%s\t%s\n' "${key}" "${value}" >> "${file}"
    fi
}

# Whether PAM still lets root switch user and sudo run: a broken common-* file would stop sudo and
# SSH logins, so every PAM change is tested with these and put back if they fail.
pam_works() {
    runuser -u nobody -- true > /dev/null 2>&1 \
        && sudo -n -u nobody true > /dev/null 2>&1 \
        && su -s /bin/sh -c true nobody > /dev/null 2>&1
}

# CIS Level 1, Phase D: accounts, passwords, sudo and su (docs/CIS-PLAN.md). Administrators and
# site users sign in with keys and have no passwords, so the password rules guard any local
# password that is ever set. PAM is changed through pam-auth-update profiles, tested, and put
# back if root can no longer switch user or sudo.
cis_phase_d() {
    echo "  CIS Level 1, Phase D"
    local f

    # Passwords: age and hashing for new ones; existing passwords get the same maximum age.
    login_def PASS_MAX_DAYS 365
    login_def PASS_MIN_DAYS 1
    login_def PASS_WARN_AGE 7
    login_def ENCRYPT_METHOD YESCRYPT
    login_def UMASK 027
    # And for interactive Bash shells, which the CIS scan checks in /etc/bash.bashrc too. ManageHost's own
    # scripts set their own umask, so this changes nothing they make.
    if [[ -f /etc/bash.bashrc ]]; then
        sed -i '/^# ManageHost CIS (begin)$/,/^# ManageHost CIS (end)$/d' /etc/bash.bashrc
        printf '# ManageHost CIS (begin)\numask 027\n# ManageHost CIS (end)\n' >> /etc/bash.bashrc
    fi
    local u last old=() today=$(( $(date +%s) / 86400 ))
    while IFS=: read -r u f last _; do
        if [[ "${f}" == '$'* ]]; then
            chage --maxdays 365 "${u}" 2> /dev/null || true
            if [[ "${last}" =~ ^[0-9]+$ ]] && (( today - last > 365 )); then old+=("${u}"); fi
        fi
    done < /etc/shadow
    if (( ${#old[@]} )); then warn "these accounts' passwords are over a year old and must be changed at their next password sign-in: ${old[*]}"; fi
    useradd -D -f 30

    # Password quality, history and lockout.
    if ! dpkg -s libpam-pwquality > /dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpam-pwquality > /dev/null 2>&1 || warn "could not install libpam-pwquality"
    fi
    install -d -m 0755 /etc/security/pwquality.conf.d
    install -m 0644 "${TEMPLATES}/cis/pwquality-managehost-cis.conf" /etc/security/pwquality.conf.d/60-managehost-cis.conf
    # The same settings in pwquality.conf itself: the CIS scan on Ubuntu reads only that file.
    if [[ -f /etc/security/pwquality.conf ]]; then
        sed -i '/^# ManageHost CIS (begin)$/,/^# ManageHost CIS (end)$/d' /etc/security/pwquality.conf
        local pwkey
        while read -r pwkey _; do
            if [[ "${pwkey}" == \#* || -z "${pwkey}" ]]; then continue; fi
            sed -i -E "s/^([[:space:]]*${pwkey}([[:space:]]*=|[[:space:]]*$))/# \1/" /etc/security/pwquality.conf
        done < "${TEMPLATES}/cis/pwquality-managehost-cis.conf"
        { echo '# ManageHost CIS (begin)'; grep -vE '^[[:space:]]*(#|$)' "${TEMPLATES}/cis/pwquality-managehost-cis.conf"; echo '# ManageHost CIS (end)'; } >> /etc/security/pwquality.conf
    fi
    if [[ -f /etc/security/faillock.conf ]]; then
        local key val
        while read -r key _ val; do
            if [[ "${key}" == \#* || -z "${key}" ]]; then continue; fi
            if grep -qE "^[[:space:]]*#?[[:space:]]*${key}[[:space:]]*=" /etc/security/faillock.conf; then
                sed -i -E "s|^[[:space:]]*#?[[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" /etc/security/faillock.conf
            else
                echo "${key} = ${val}" >> /etc/security/faillock.conf
            fi
        done < "${TEMPLATES}/cis/faillock-managehost-cis.conf"
    fi

    # PAM: a copy of everything first; the profiles; no empty passwords; then test.
    local before="${MH_STATE}/cis-phase-d-before"
    if [[ ! -d "${before}" ]]; then
        install -d -m 0700 "${before}"
        cp -a /etc/pam.d "${before}/pam.d"
        cp -a /usr/share/pam-configs "${before}/pam-configs"
    fi
    local pamd pamc
    pamd="$(mktemp -d -p "${MH_STATE}")"; cp -a /etc/pam.d/. "${pamd}/"
    pamc="$(mktemp -d -p "${MH_STATE}")"; cp -a /usr/share/pam-configs/. "${pamc}/"
    local paml; paml="$(mktemp -d -p "${MH_STATE}")"; if [[ -d /var/lib/pam ]]; then cp -a /var/lib/pam/. "${paml}/"; fi
    for f in mh-faillock mh-faillock-notify mh-pwhistory; do
        install -m 0644 "${TEMPLATES}/cis/pam-config-${f}" "/usr/share/pam-configs/${f}"
    done
    # nullok lets an account with an empty password sign in. A libpam-runtime upgrade puts it back;
    # the next update takes it out again.
    sed -i -E 's/[[:space:]]+nullok\b//' /usr/share/pam-configs/unix
    # And from the live files: pam-auth-update keeps a line it thinks was edited locally, and after a
    # rollback that put back /etc/pam.d but not its own record in /var/lib/pam, nullok looked local.
    for f in /etc/pam.d/common-auth /etc/pam.d/common-password; do
        if [[ -f "${f}" ]]; then sed -i -E 's/[[:space:]]+nullok\b//' "${f}"; fi
    done
    # pam-auth-update carries over whatever it thinks was edited by hand, judged against its record in
    # /var/lib/pam. That record goes out of step (a rollback, an old edit), and then it keeps nullok or
    # drops use_authtok. Without the record the stacks are built from the profiles alone. The copy
    # above is kept, and "seen" (which profiles are on or off) stays.
    rm -f /var/lib/pam/auth /var/lib/pam/account /var/lib/pam/password /var/lib/pam/session /var/lib/pam/session-noninteractive
    if ! DEBIAN_FRONTEND=noninteractive pam-auth-update --package --force --enable mh-faillock mh-faillock-notify mh-pwhistory pwquality > /dev/null 2>&1 \
        || ! grep -q 'pam_faillock.so preauth' /etc/pam.d/common-auth || grep -q nullok /etc/pam.d/common-auth \
        || ! grep -qE '^password.*pam_unix\.so.*use_authtok' /etc/pam.d/common-password \
        || ! pam_works; then
        warn "the CIS password and lockout settings could not be applied (or PAM stopped working with them): the previous PAM settings were put back"
        rm -rf /etc/pam.d.mh-failed; cp -a /etc/pam.d /etc/pam.d.mh-failed
        cp -a "${pamd}/." /etc/pam.d/
        rm -f /usr/share/pam-configs/mh-faillock /usr/share/pam-configs/mh-faillock-notify /usr/share/pam-configs/mh-pwhistory
        cp -a "${pamc}/unix" /usr/share/pam-configs/unix
        # pam-auth-update's own record too, or its next run treats the restored lines as local edits.
        if [[ -d /var/lib/pam ]]; then rm -rf /var/lib/pam.mh-tmp && cp -a "${paml}" /var/lib/pam.mh-tmp && rm -rf /var/lib/pam && mv /var/lib/pam.mh-tmp /var/lib/pam; fi
    fi
    rm -rf "${pamd}" "${pamc}" "${paml}"

    # su only for root: everyone else uses sudo (pam_wheel with an empty group).
    getent group sugroup > /dev/null || groupadd --system sugroup
    if [[ -n "$(getent group sugroup | cut -d: -f4)" ]]; then gpasswd -M '' sugroup > /dev/null; fi
    if [[ -f /etc/pam.d/su ]] && ! grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so.*group=sugroup' /etc/pam.d/su; then
        cp -p /etc/pam.d/su "${MH_STATE}/pam-su.before"
        # After pam_rootok, so root itself still can.
        sed -i -E '0,/^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so.*/s//&\n# ManageHost (CIS): only members of the empty sugroup may su; administrators use sudo.\nauth       required   pam_wheel.so use_uid group=sugroup/' /etc/pam.d/su
        if ! grep -q 'group=sugroup' /etc/pam.d/su || ! pam_works; then
            cp -p "${MH_STATE}/pam-su.before" /etc/pam.d/su
            warn "su could not be limited to root: /etc/pam.d/su was put back"
        fi
    fi

    # sudo: its own terminal, its own log, and a time limit on remembered passwords.
    # Each setting is kept only if this server's sudo accepts it: Ubuntu 26.04's sudo-rs has no
    # logfile or umask settings (it logs every command to the journal and auth.log itself).
    local tmp line why skipped=()
    tmp="$(mktemp -p "${MH_STATE}")"
    : > "${tmp}"; chmod 0440 "${tmp}"
    while IFS= read -r line || [[ -n "${line}" ]]; do
        if [[ "${line}" != Defaults* ]]; then printf '%s\n' "${line}" >> "${tmp}"; continue; fi
        cp "${tmp}" "${tmp}.try"; printf '%s\n' "${line}" >> "${tmp}.try"; chmod 0440 "${tmp}.try"
        if visudo -cf "${tmp}.try" > /dev/null 2>&1; then mv "${tmp}.try" "${tmp}"; else skipped+=("${line#Defaults }"); rm -f "${tmp}.try"; fi
    done < "${TEMPLATES}/cis/sudoers-managehost-cis"
    if [[ ${#skipped[@]} -gt 0 ]]; then
        printf '# Not supported by this sudo (%s), so left out: %s\n' "$(sudo --version 2>&1 | head -n 1 || true)" "${skipped[*]}" >> "${tmp}"
        echo "  sudo: left out what this sudo doesn't support: ${skipped[*]}"
    fi
    if why="$(visudo -cf "${tmp}" 2>&1)"; then
        install -m 0440 -o root -g root "${tmp}" /etc/sudoers.d/60-managehost-cis
    else
        warn "the CIS sudo settings were refused by visudo and not installed: $(echo ${why} | cut -c1-300)"
    fi
    rm -f "${tmp}" "${tmp}.try"

    # Interactive shells: umask 027 and a 15-minute idle sign-out. Site files keep group
    # www-data (folders are setgid), so nginx still reads what a site user creates.
    install -m 0644 "${TEMPLATES}/cis/profile-managehost-cis.sh" /etc/profile.d/60-managehost-cis.sh
    if [[ -f /etc/bash.bashrc ]] && ! grep -q '^umask 027  # ManageHost' /etc/bash.bashrc; then
        printf '\numask 027  # ManageHost (CIS): new files not readable by others\n' >> /etc/bash.bashrc
    fi
    if [[ -f /etc/profile ]] && ! grep -q '^umask 027  # ManageHost' /etc/profile; then
        printf '\numask 027  # ManageHost (CIS): new files not readable by others\n' >> /etc/profile
    fi
}

# Tightens /var/log: files 0640 or less, with nothing executable. Files the logins need writable by
# their group (wtmp, btmp, lastlog) and the journal are left alone. Run at each update and daily,
# as log rotation creates new files with each program's own mode.
cis_var_log_modes() {
    install -m 0755 "${TEMPLATES}/cis/cron-managehost-cis-logs" /etc/cron.daily/managehost-cis-logs
    /etc/cron.daily/managehost-cis-logs || true
}

# CIS wants named time servers as well as pools (the check reads chrony.conf itself). Cloudflare's is
# authenticated with NTS (TCP 4460); if it can't be reached, the others keep the time.
cis_chrony_servers() {
    if [[ -f /etc/chrony/chrony.conf ]] && ! grep -q '^# ManageHost (CIS) time servers' /etc/chrony/chrony.conf; then
        printf '\n%s\n%s\n%s\n' '# ManageHost (CIS) time servers: named servers as well as the pools above.' \
            'server time.cloudflare.com iburst nts' 'server 3.ubuntu.pool.ntp.org iburst' >> /etc/chrony/chrony.conf
        svc restart chrony > /dev/null 2>&1 || true
    fi
    # Ubuntu 26.04 ships NTS-only pools, so a network that blocks NTS key exchange (TCP 4460) leaves
    # the clock free-running: chrony won't pick plain servers on their own. 'prefer' keeps NTS when it
    # works and falls back to plain NTP (three pool servers, so a wrong one is outvoted) when it doesn't.
    if [[ -f /etc/chrony/chrony.conf ]] && ! grep -q '^# ManageHost time fallback' /etc/chrony/chrony.conf; then
        if ! grep -q '^authselectmode' /etc/chrony/chrony.conf; then
            printf '\n%s\n%s\n%s\n' '# ManageHost time fallback: authenticated (NTS) servers first, plain NTP if none can be reached.' \
                'authselectmode prefer' 'pool 0.ubuntu.pool.ntp.org iburst maxsources 3' >> /etc/chrony/chrony.conf
        else
            printf '\n%s\n%s\n' '# ManageHost time fallback: plain NTP pool (authselectmode is set above).' \
                'pool 0.ubuntu.pool.ntp.org iburst maxsources 3' >> /etc/chrony/chrony.conf
        fi
        svc restart chrony > /dev/null 2>&1 || true
    fi
}

# CIS Level 1 Phases A, D and E on an edge or email server, whose agent installer has no update
# snapshot: each step keeps its own copy of what it changes (PAM is tested and put back, settings
# files it comments out keep a .mh-pre-cis copy). CIS_HARDENING=no leaves a server out.
cis_agent_server() {
    if [[ "${CIS_HARDENING:-yes}" != "yes" ]]; then
        echo "  CIS hardening skipped (CIS_HARDENING=no)"
        return 0
    fi
    install -d -m 0700 "${MH_STATE}"
    cis_phase_a
    cis_phase_d
    cis_phase_e
    cis_chrony_servers
}

# CIS Level 1, Phase E: logging (docs/CIS-PLAN.md). auditd's rules and retention are set by the
# audit step; this keeps the journal on disk and bounded, passes it to rsyslog, and tightens /var/log.
cis_phase_e() {
    echo "  CIS Level 1, Phase E"
    install -d -m 0755 /etc/systemd/journald.conf.d
    if ! cmp -s "${TEMPLATES}/cis/journald-managehost-cis.conf" /etc/systemd/journald.conf.d/60-managehost-cis.conf; then
        install -m 0644 "${TEMPLATES}/cis/journald-managehost-cis.conf" /etc/systemd/journald.conf.d/60-managehost-cis.conf
        install -d -m 2755 -g systemd-journal /var/log/journal 2> /dev/null || install -d -m 2755 /var/log/journal
        svc restart systemd-journald > /dev/null 2>&1 || warn "systemd-journald did not restart: the journal settings apply at the next boot"
    fi
    cis_var_log_modes
    install -m 0644 "${TEMPLATES}/managehost-cis-logmodes.service" /etc/systemd/system/managehost-cis-logmodes.service
    install -m 0644 "${TEMPLATES}/managehost-cis-logmodes.timer" /etc/systemd/system/managehost-cis-logmodes.timer
    svc daemon-reload > /dev/null 2>&1 || true
    svc enable --now managehost-cis-logmodes.timer > /dev/null 2>&1 || warn "the daily /var/log check could not be started"
    # Log files whose group isn't root, adm or a system account's: CIS flags them; listed, not changed.
    # One pass, no lookup per file, and never fatal: it only reports.
    local logins odd
    logins="$(getent passwd | awk -F: '$1 != "root" && $7 != "" && $7 !~ /(nologin|false)$/ {print $1}' | tr '\n' ' ' || true)"
    odd="$( { find /var/log -xdev -type f ! -name '*.journal*' ! -name '[bw]tmp*' ! -name 'lastlog*' ! -path '/var/log/apt/*' \
        -printf '%g %p\n' 2> /dev/null || true; } | awk -v logins="${logins}" \
        'BEGIN { n = split(logins, l, " "); for (i = 1; i <= n; i++) login[l[i]] = 1 }
         ($1 in login) { print $2 " (" $1 ")"; if (++c == 10) exit }' || true)"
    if [[ -n "${odd}" ]]; then warn "log files with a login group (CIS wants root, adm or a system group): $(echo ${odd})"; fi
}

# IPv6 router advertisements off (CIS accept_ra), but only where IPv6 doesn't depend on them:
# the default route must be configured (Katapult's is "proto static"), and no global address
# may come from SLAAC ("dynamic"). A server that does rely on them keeps them, with a warning,
# and the CIS scan lists it. Checked on every run, so a network change is noticed.
cis_accept_ra() {
    local conf=/etc/sysctl.d/61-managehost-cis-ra.conf routes dynamic
    routes="$(ip -6 route show default 2> /dev/null || true)"
    dynamic="$(ip -6 addr show scope global dynamic 2> /dev/null || true)"
    if grep -q 'proto ra' <<< "${routes}" || [[ -n "${dynamic}" ]]; then
        rm -f "${conf}"
        warn "IPv6 here uses router advertisements: accept_ra left on (CIS lists it)"
        return 0
    fi
    printf '%s\n' "# ManageHost CIS Level 1: IPv6 is configured statically here (checked by cis_accept_ra)." \
        'net.ipv6.conf.all.accept_ra = 0' 'net.ipv6.conf.default.accept_ra = 0' > "${conf}.tmp"
    if ! cmp -s "${conf}.tmp" "${conf}"; then mv "${conf}.tmp" "${conf}"; chmod 0644 "${conf}"; else rm -f "${conf}.tmp"; fi
    sysctl -q -p "${conf}" > /dev/null 2>&1 || warn "accept_ra could not be set now; it applies at the next boot"
}

cis_phase_a() {
    echo "  CIS Level 1, Phase A"
    install -d -m 0755 /etc/modprobe.d /etc/sysctl.d
    install -m 0644 "${TEMPLATES}/cis/modprobe-managehost-cis.conf" /etc/modprobe.d/managehost-cis.conf
    install -m 0644 "${TEMPLATES}/cis/sysctl-managehost-cis.conf" /etc/sysctl.d/60-managehost-cis.conf
    install -d -m 0755 /etc/security/limits.d /etc/systemd/coredump.conf.d
    install -m 0644 "${TEMPLATES}/cis/limits-managehost-cis.conf" /etc/security/limits.d/60-managehost-cis.conf
    install -m 0644 "${TEMPLATES}/cis/coredump-managehost-cis.conf" /etc/systemd/coredump.conf.d/60-managehost-cis.conf
    # Other settings files in /etc that set the same keys differently (Ubuntu's 10-network-security.conf
    # sets rp_filter=2) are commented out, keeping a copy as <file>.mh-pre-cis.
    local key want conf
    for conf in /etc/sysctl.conf /etc/sysctl.d/*.conf /etc/ufw/sysctl.conf; do
        if [[ ! -f "${conf}" || -L "${conf}" || "${conf}" == /etc/sysctl.d/60-managehost-cis.conf ]]; then continue; fi
        while read -r key want; do
            # Lines that already set our value stay (the edge's own 90-wildye-firewall.conf sets several).
            if grep -E "^[[:space:]]*${key//./[./]}[[:space:]]*=" "${conf}" | grep -Eqv "=[[:space:]]*${want}[[:space:]]*$"; then
                if [[ ! -f "${conf}.mh-pre-cis" ]]; then cp -p "${conf}" "${conf}.mh-pre-cis"; fi
                sed -i -E "/=[[:space:]]*${want}[[:space:]]*$/!s|^([[:space:]]*${key//./[./]}[[:space:]]*=.*)$|# managehost-cis (see 60-managehost-cis.conf): \\1|" "${conf}"
            fi
        done < <(awk -F'[[:space:]]*=[[:space:]]*' '/^[a-z]/{print $1, $2}' /etc/sysctl.d/60-managehost-cis.conf)
    done
    # Kernel settings now (a container may refuse some: the files still apply at boot).
    sysctl -q -p /etc/sysctl.d/60-managehost-cis.conf > /dev/null 2>&1 || warn "some CIS kernel settings could not be applied now; they apply at the next boot"
    cis_accept_ra

    # Apport (crash reports) off; the rsync daemon off and masked (the rsync command stays: deploys and backups use it).
    local unit
    for unit in apport.service apport.socket apport-forward.socket rsync.service; do
        if systemctl list-unit-files "${unit}" > /dev/null 2>&1 && systemctl cat "${unit}" > /dev/null 2>&1; then
            svc disable --now "${unit}" > /dev/null 2>&1 || true
            # Masked, not just disabled, so nothing starts them again (CIS checks rsync.service is masked).
            svc mask "${unit}" > /dev/null 2>&1 || true
        fi
    done

    # cron and at: root-owned, not readable by others, and only root may add jobs. Site schedulers
    # run from systemd and Supervisor; any account that already has a crontab keeps its access.
    if [[ -f /etc/crontab ]]; then chown root:root /etc/crontab; chmod 0600 /etc/crontab; fi
    local d
    for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
        if [[ -d "${d}" ]]; then chown root:root "${d}"; chmod 0700 "${d}"; fi
    done
    local allow=(root) u
    if [[ -d /var/spool/cron/crontabs ]]; then
        for u in /var/spool/cron/crontabs/*; do
            if [[ ! -f "${u}" ]]; then continue; fi
            u="$(basename "${u}")"
            if [[ "${u}" == root ]]; then continue; fi
            allow+=("${u}")
            warn "${u} has its own crontab: added to /etc/cron.allow so it keeps working"
        done
    fi
    printf '%s\n' "${allow[@]}" > /etc/cron.allow
    # Group crontab: the crontab command runs as that group and must be able to read the list.
    if getent group crontab > /dev/null; then chown root:crontab /etc/cron.allow; else chown root:root /etc/cron.allow; fi
    chmod 0640 /etc/cron.allow
    echo root > /etc/at.allow
    chown root:root /etc/at.allow; chmod 0640 /etc/at.allow
    rm -f /etc/cron.deny /etc/at.deny

    # Sign-in banners: an authorised-use notice that gives nothing away (no OS or version).
    local notice='Authorised access only. Activity on this system is monitored and recorded.'
    for f in /etc/issue /etc/issue.net /etc/motd; do
        if [[ "$(cat "${f}" 2> /dev/null)" != "${notice}" ]]; then printf '%s\n' "${notice}" > "${f}"; fi
        chown root:root "${f}"; chmod 0644 "${f}"
    done

    # Account files, as CIS asks.
    local f
    for f in /etc/passwd /etc/passwd- /etc/group /etc/group-; do
        if [[ -f "${f}" ]]; then chown root:root "${f}"; chmod 0644 "${f}"; fi
    done
    for f in /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-; do
        if [[ -f "${f}" ]]; then chown root:shadow "${f}"; chmod 0640 "${f}"; fi
    done

    # Shell start-up files of accounts that can sign in: not writable by group, nothing for others.
    local home shell
    while IFS=: read -r u _ _ _ _ home shell; do
        case "${shell}" in */nologin|*/false|/usr/sbin/nologin|"") continue ;; esac
        if [[ ! -d "${home}" || "${home}" == / ]]; then continue; fi
        for f in "${home}"/.bashrc "${home}"/.bash_profile "${home}"/.bash_login "${home}"/.bash_logout "${home}"/.profile "${home}"/.zshrc "${home}"/.cshrc "${home}"/.kshrc "${home}"/.login "${home}"/.logout; do
            if [[ -f "${f}" && ! -L "${f}" ]]; then chmod g-wx,o-rwx "${f}"; fi
        done
    done < /etc/passwd

    # Other limits files that allow core dumps (systemd-coredump's 10-coredump-debian.conf sets
    # "hard core infinity"): ours, read later, already wins; CIS checks every file. Copy kept as <file>.mh-pre-cis.
    for conf in /etc/security/limits.d/*.conf; do
        if [[ ! -f "${conf}" || -L "${conf}" || "${conf}" == /etc/security/limits.d/60-managehost-cis.conf ]]; then continue; fi
        if grep -qE '^[[:space:]]*[^#[:space:]]+[[:space:]]+(hard|-)[[:space:]]+core[[:space:]]+[^0[:space:]]' "${conf}"; then
            if [[ ! -f "${conf}.mh-pre-cis" ]]; then cp -p "${conf}" "${conf}.mh-pre-cis"; fi
            sed -i -E 's/^([[:space:]]*[^#[:space:]]+[[:space:]]+(hard|-)[[:space:]]+core[[:space:]]+[^0[:space:]].*)$/# \1  # turned off by ManageHost: no core dumps (CIS)/' "${conf}"
        fi
    done

    # SSH settings files owner-only (Ubuntu's and cloud-init's are 0644): sshd reads them as root.
    if [[ -d /etc/ssh/sshd_config.d ]]; then
        find /etc/ssh/sshd_config.d -maxdepth 1 -type f -exec chmod 0600 {} +
    fi

    # Old clients and desktop services no server needs. Only removed when nothing else goes with them.
    local legacy=() p
    for p in telnet inetutils-telnet ftp ftp-ssl tnftp inetutils-ftp rsh-client talk nis ldap-utils avahi-daemon cups; do
        if dpkg -s "${p}" > /dev/null 2>&1; then legacy+=("${p}"); fi
    done
    if (( ${#legacy[@]} )); then
        # Ubuntu's bundles ask for "an FTP client" (ubuntu-standard: ftp | ftp-ssl | tnftp): removing the
        # (not --installed: with ftp-ssl standing in for ftp, apt leaves "Depends: ftp" out of that list)
        # one installed makes apt install another. A bundle that asks for one of these goes too, once
        # what it pulled in is marked as wanted, so nothing else is removed with it later.
        local m meta=() x other=() extra inst sim
        for m in ubuntu-standard ubuntu-server ubuntu-server-minimal ubuntu-minimal; do
            if dpkg -s "${m}" > /dev/null 2>&1 \
                && apt-cache depends --no-suggests --no-recommends "${m}" 2> /dev/null \
                    | grep -qE '^[[:space:]|]*Depends: <?(telnet|inetutils-telnet|ftp|ftp-ssl|tnftp|inetutils-ftp|rsh-client|talk|nis|ldap-utils)>?$'; then
                meta+=("${m}")
            fi
        done
        sim="$(apt-get -s purge "${legacy[@]}" "${meta[@]}" 2> /dev/null || true)"
        extra="$(printf '%s\n' "${sim}" | awk '/^Purg /{print $2}' | grep -vxF -f <(printf '%s\n' "${legacy[@]}" "${meta[@]}") || true)"
        inst="$(printf '%s\n' "${sim}" | awk '/^Inst /{print $2}' || true)"
        for x in ${extra}; do
            case "${x}" in
                ubuntu-standard|ubuntu-server|ubuntu-server-minimal|ubuntu-minimal) meta+=("${x}") ;;
                *) other+=("${x}") ;;
            esac
        done
        if (( ${#other[@]} )) || [[ -n "${inst}" ]]; then
            warn "not removing ${legacy[*]}: other packages would go with them or be installed ($(echo ${other[@]+"${other[@]}"} ${inst}))"
        else
            if (( ${#meta[@]} )); then
                { apt-cache depends --installed --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances "${meta[@]}" 2> /dev/null || true; } \
                    | awk '$1 ~ /^\|?(PreDepends|Depends|Recommends):$/ && $2 !~ /^</ {print $2}' | sort -u \
                    | grep -vxE '(telnet|inetutils-telnet|ftp|ftp-ssl|tnftp|inetutils-ftp|rsh-client|talk|nis|ldap-utils|avahi-daemon|cups|ubuntu-standard|ubuntu-server|ubuntu-server-minimal|ubuntu-minimal)' \
                    | xargs -r apt-mark manual > /dev/null 2>&1 || true
            fi
            # apt waits up to 5 minutes for the lock: unattended-upgrades may be running (the agents start its timers just before).
            if DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq "${legacy[@]}" ${meta[@]+"${meta[@]}"} > /dev/null 2>&1; then
                echo "  removed ${legacy[*]} ${meta[*]+${meta[*]}}"
            else
                warn "could not remove ${legacy[*]}"
            fi
        fi
    fi

    # AppArmor: its tools, and enabled on the kernel command line from the next reboot.
    local aa=()
    for p in apparmor apparmor-utils; do
        if ! dpkg -s "${p}" > /dev/null 2>&1; then aa+=("${p}"); fi
    done
    if (( ${#aa[@]} )); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${aa[@]}" > /dev/null 2>&1 || warn "could not install ${aa[*]}"
    fi
    if [[ -f /etc/default/grub ]] && command -v update-grub > /dev/null && ! grep -q '^GRUB_CMDLINE_LINUX=.*apparmor=1' /etc/default/grub; then
        if [[ ! -f /etc/default/grub.mh-pre-cis ]]; then cp -p /etc/default/grub /etc/default/grub.mh-pre-cis; fi
        if grep -q '^GRUB_CMDLINE_LINUX=' /etc/default/grub; then
            sed -i -E 's/^(GRUB_CMDLINE_LINUX=")(.*)"/\1\2 apparmor=1 security=apparmor"/; s/^(GRUB_CMDLINE_LINUX=")[[:space:]]+/\1/' /etc/default/grub
        else
            echo 'GRUB_CMDLINE_LINUX="apparmor=1 security=apparmor"' >> /etc/default/grub
        fi
        if ! update-grub > /dev/null 2>&1; then
            cp -p /etc/default/grub.mh-pre-cis /etc/default/grub
            warn "update-grub failed: the boot settings were put back"
        fi
    fi
}

# How much audit history auditd keeps. Ubuntu's default (5 files of 8 MB) holds only a
# few hours on a busy server. Up to half of /var/log/audit when it's a disk of its own
# (CIS), otherwise up to 2% of the disk it shares, at most 2 GB, so it can't fill it.
# Files of 100 MB (50 MB for small budgets), at least 5, at most 99 (auditd's limit).
# auditd re-reads these on SIGHUP, so it isn't restarted. Never fatal.
configure_audit_retention() {
    local conf=/etc/audit/auditd.conf kb budget size logs
    [[ -f "${conf}" ]] || return 0
    kb=$(df -Pk /var/log/audit 2> /dev/null | awk 'NR == 2 {print $2}') || true
    [[ "${kb}" =~ ^[0-9]+$ ]] || return 0
    if mountpoint -q /var/log/audit; then
        budget=$((kb / 2 / 1024))
    else
        budget=$((kb / 50 / 1024))
        ((budget <= 2048)) || budget=2048
    fi
    size=100
    ((budget >= 1000)) || size=50
    logs=$((budget / size))
    ((logs >= 5)) || logs=5
    ((logs <= 99)) || logs=99
    local before after
    before=$(cat "${conf}")
    set_audit_option "${conf}" max_log_file "${size}"
    set_audit_option "${conf}" num_logs "${logs}"
    set_audit_option "${conf}" max_log_file_action ROTATE
    after=$(cat "${conf}")
    if [[ "${before}" != "${after}" ]]; then
        pkill -HUP -x auditd 2> /dev/null || true
        ok "audit log kept: ${logs} files of ${size} MB"
    fi
}

set_audit_option() {
    local conf="$1" key="$2" value="$3"
    if grep -Eq "^[[:space:]]*${key}[[:space:]]*=" "${conf}"; then
        sed -i -E "s/^[[:space:]]*${key}[[:space:]]*=.*/${key} = ${value}/" "${conf}"
    else
        printf '%s = %s\n' "${key}" "${value}" >> "${conf}"
    fi
}

# Their configuration (called from apply_system_config): ManageHost's audit rules,
# its own AIDE configuration and the daily scan timer.
configure_security_tools() {
    if [[ -d /etc/audit/rules.d ]]; then
        render security/audit-managehost.rules /etc/audit/rules.d/managehost.rules
        chmod 0640 /etc/audit/rules.d/managehost.rules
        write_destructive_audit_rules /etc/audit/rules.d/managehost-destructive.rules
    fi
    configure_audit_retention
    render managehost-sentinel.service /etc/systemd/system/managehost-sentinel.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    install -d -m 0750 "${MH_STATE}/integrity" "${MH_STATE}/malware"
    render security/aide.conf /etc/managehost/aide.conf "STATE=${MH_STATE}/integrity" "INSTALL_DIR=${INSTALL_DIR}"
    chmod 0640 /etc/managehost/aide.conf
    if command -v aide > /dev/null; then
        aide --config-check -c /etc/managehost/aide.conf > /dev/null || die "AIDE rejected /etc/managehost/aide.conf"
    fi
    configure_ids
    render managehost-host-scan.service /etc/systemd/system/managehost-host-scan.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    render managehost-host-scan.timer /etc/systemd/system/managehost-host-scan.timer
}

# Suricata with ManageHost's signatures only, on the interface the default route uses. HOME_NET is this
# server's own addresses plus the private ranges, so "outbound" means leaving for the internet.
configure_ids() {
    command -v suricata > /dev/null || return 0
    local iface home addr
    iface="$(ip -o route show default 2> /dev/null | awk '{print $5; exit}')"
    [[ -n "${iface}" ]] || { warn "no default route: the network IDS is not configured"; return 0; }
    home="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7,fe80::/10"
    while read -r addr; do
        [[ -n "${addr}" ]] && home+=",${addr%/*}"
    done < <(ip -o addr show scope global 2> /dev/null | awk '{print $4}')
    install -d -m 0755 /etc/managehost/ids
    install -m 0644 "${TEMPLATES}/security/suricata-managehost.rules" /etc/managehost/ids/managehost.rules
    render security/suricata-managehost.yaml /etc/managehost/suricata.yaml "HOME_NET=${home}" "INTERFACE=${iface}"
    chmod 0644 /etc/managehost/suricata.yaml
    install -d -m 0755 /etc/systemd/system/suricata.service.d
    install -m 0644 "${TEMPLATES}/suricata-managehost.service.conf" /etc/systemd/system/suricata.service.d/managehost.conf
    install -d -m 0750 /var/log/suricata
    # The package's log rotation signals the PID in suricata.pid, which a foreground Suricata doesn't write:
    # the reload failed and logrotate.service with it. Signal the unit's main process instead.
    if [[ -f /etc/logrotate.d/suricata ]] && grep -q 'suricata\.pid' /etc/logrotate.d/suricata; then
        sed -i '/suricata\.pid/c\                systemctl kill --kill-whom=main -s HUP suricata.service > /dev/null 2>\&1 || true' /etc/logrotate.d/suricata
    fi
    suricata -T -c /etc/managehost/suricata.yaml > /dev/null 2>&1 || warn "Suricata rejected /etc/managehost/suricata.yaml: the network IDS won't start (suricata -T -c /etc/managehost/suricata.yaml)"
}

# Destructive programs, whoever runs them (mh-sentinel judges the arguments). Paths differ between releases
# and package updates, and a rule for a missing file stops the rest loading (audit-rules.service fails), so the
# rules are written from the files present, by a script audit-rules.service also runs before every load.
write_destructive_audit_rules() {
    local out=$1
    install -d -m 0755 /usr/local/lib/managehost
    install -m 0755 "${TEMPLATES}/security/audit-destructive-rules.sh" /usr/local/lib/managehost/audit-destructive-rules.sh
    /usr/local/lib/managehost/audit-destructive-rules.sh "$out"
    install -d -m 0755 /etc/systemd/system/audit-rules.service.d
    printf '%s\n' '# ManageHost: the destructive-program rules name files that package updates move; write them afresh first.' \
        '[Service]' "ExecStartPre=-/usr/local/lib/managehost/audit-destructive-rules.sh ${out}" \
        > /etc/systemd/system/audit-rules.service.d/managehost.conf
    svc daemon-reload > /dev/null 2>&1 || true
}

# Start them (called from reload_services). Each may be unavailable (containers): never fatal.
start_security_tools() {
    if command -v chronyd > /dev/null; then
        cis_chrony_servers
        svc enable --now chrony > /dev/null 2>&1 || warn "chrony did not start"
    fi
    if command -v auditd > /dev/null; then
        svc enable --now auditd > /dev/null 2>&1 || true
        local out
        # auditd may still be starting (it's just been enabled or restarted): try again once.
        if ! out=$(augenrules --load 2>&1) && ! { sleep 3; out=$(augenrules --load 2>&1); }; then
            warn "the audit rules could not be loaded now (augenrules --load):"
            printf '%s\n' "${out}" | grep -v '^\s*$' | tail -n 6 | sed 's/^/      /'
        elif systemctl is-failed --quiet audit-rules.service 2> /dev/null; then
            # Loaded now: an earlier failure (a rule for a program a package update moved) is over.
            svc reset-failed audit-rules.service > /dev/null 2>&1 || true
        fi
    fi
    if systemctl list-unit-files clamav-freshclam.service > /dev/null 2>&1; then
        svc enable --now clamav-freshclam > /dev/null 2>&1 || true
    fi
    # Our own daily check replaces the distribution's (which would mail root).
    svc disable --now dailyaidecheck.timer > /dev/null 2>&1 || true
    if command -v suricata > /dev/null && [[ -f /etc/managehost/suricata.yaml ]]; then
        svc daemon-reload > /dev/null 2>&1 || true
        svc enable suricata > /dev/null 2>&1 || true
        if ! svc restart suricata > /dev/null 2>&1; then
            warn "the network IDS (suricata) did not start. Its last messages:"
            journalctl -u suricata -n 8 --no-pager -o cat 2> /dev/null | sed 's/^/      /' || true
        fi
    fi
    svc enable --now managehost-host-scan.timer > /dev/null 2>&1 || true
    svc enable managehost-sentinel.service > /dev/null 2>&1 || true
    svc restart managehost-sentinel.service > /dev/null 2>&1 || true
}

# Composer for site builds (composer install in a site's build commands). The official
# build, checked against its published SHA-256, in /usr/local/bin, which builds have on
# their PATH; it runs on the site's own PHP version. Kept current on every update.
ensure_composer() {
    local bin=/usr/local/bin/composer tmp sum
    if [[ -x "${bin}" ]]; then
        "${bin}" self-update --stable --no-interaction > /dev/null 2>&1 || true
        return 0
    fi
    tmp="$(mktemp)"
    if curl -fsSL --retry 2 -o "${tmp}" https://getcomposer.org/download/latest-stable/composer.phar \
        && sum="$(curl -fsSL --retry 2 https://getcomposer.org/download/latest-stable/composer.phar.sha256 | awk '{print $1}')" \
        && [[ -n "${sum}" && "$(sha256sum "${tmp}" | awk '{print $1}')" == "${sum}" ]]; then
        install -m 0755 -o root -g root "${tmp}" "${bin}"
    else
        warn "couldn't download Composer (getcomposer.org); site builds that run composer will fail until it's installed"
    fi
    rm -f "${tmp}"
}

# WP-CLI for WordPress sites: the panel installs and updates plugins, themes and core with it, as each
# site's own user. The phar from the official builds, checked against its published SHA-512; refreshed on
# every update so it stays current.
ensure_wpcli() {
    local bin=/usr/local/bin/wp tmp sum
    tmp="$(mktemp)"
    if curl -fsSL --retry 2 -o "${tmp}" https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar \
        && sum="$(curl -fsSL --retry 2 https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar.sha512 | awk '{print $1}')" \
        && [[ -n "${sum}" && "$(sha512sum "${tmp}" | awk '{print $1}')" == "${sum}" ]]; then
        if ! cmp -s "${tmp}" "${bin}"; then
            install -m 0755 -o root -g root "${tmp}" "${bin}"
        fi
    elif [[ ! -x "${bin}" ]]; then
        warn "couldn't download WP-CLI (raw.githubusercontent.com); WordPress sites can't be managed from the panel until it's installed"
    fi
    rm -f "${tmp}"
}

# Directories, groups and log files the panel and worker expect. Idempotent.
ensure_runtime_dirs() {
    id managehost > /dev/null 2>&1 || useradd --system --home-dir /var/lib/managehost --shell /usr/sbin/nologin managehost
    getent group mh-sftp > /dev/null || groupadd --system mh-sftp
    getent group mh-ssh > /dev/null || groupadd --system mh-ssh
    install -d -m 0750 -o root -g managehost "${MH_ETC}"
    install -d -m 0700 -o root -g root "${MH_ETC}/ssl"
    install -d -m 0755 /etc/nginx/managehost /etc/nginx/managehost/sites /etc/nginx/managehost/snippets
    install -d -m 0750 -o managehost -g adm /var/log/managehost
    install -d -m 0700 -o managehost -g managehost /var/lib/managehost /var/lib/managehost/sessions /var/lib/managehost/imports /var/lib/managehost/downloads /var/lib/managehost/exports
    install -d -m 0750 -o root -g managehost "${MH_STATE}"
    install -d -m 0755 /home/sites
    install -d -m 0700 /var/backups/managehost
    install -d -m 0755 -o root -g root /etc/ssh/managehost_keys
    # Root-owned agent state (git mirrors, PHP bin links, known_hosts): never inside the panel user's home.
    install -d -m 0755 -o root -g root /var/lib/managehost-agent /var/lib/managehost-agent/php /etc/managehost-redis
    install -d -m 0700 -o root -g root /var/lib/managehost-agent/repos
    install -d -m 0750 -o root -g www-data /etc/nginx/managehost/htpasswd
    [[ -e /var/log/managehost/panel-auth.log ]] || install -m 0640 -o managehost -g adm /dev/null /var/log/managehost/panel-auth.log
    [[ -e /var/log/managehost/panel-access.log ]] || touch /var/log/managehost/panel-access.log
    [[ -e /etc/nginx/managehost/cloudflare-realip.conf ]] || : > /etc/nginx/managehost/cloudflare-realip.conf
    [[ -e /etc/nginx/managehost/waf-http.conf ]] || : > /etc/nginx/managehost/waf-http.conf
    [[ -e /etc/nginx/managehost/tls.conf ]] || : > /etc/nginx/managehost/tls.conf
    [[ -e /etc/nginx/managehost/probe-throttle.map ]] || : > /etc/nginx/managehost/probe-throttle.map
    install -d -m 0750 -o root -g adm /var/log/managehost-probe
    install -d -m 0750 -o root -g adm /var/log/managehost-egress
    # Traces apps send to this server's OpenTelemetry receiver (nginx-managehost.conf, docs/TRACING.md).
    install -d -m 0750 -o root -g adm /var/log/managehost-otel
    # Builds and the site console run in this group, which outbound allowlists let through.
    getent group mh-egress > /dev/null || groupadd --system mh-egress
    install -d -m 0755 -o root -g root /etc/managehost-waf /etc/managehost-waf/sites
    install -d -m 0750 -o www-data -g adm /var/log/managehost-waf
}

# The web application firewall (ModSecurity v3 + OWASP CRS). Wires the rule set
# in at nginx's http level only if the module loads in this nginx; otherwise
# the WAF is left out (sites keep working, uninspected) and the panel says so.
# Call after the rest of the nginx config is written, before `nginx -t`.
configure_waf() {
    local http=/etc/nginx/managehost/waf-http.conf
    local module=/usr/lib/nginx/modules/ngx_http_modsecurity_module.so
    local load=/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf
    local out
    printf '# Managed by ManageHost installer: WAF unavailable on this server.\n' > "${http}"
    if [[ "${MH_WAF:-yes}" != "yes" || ! -f "${module}" || ! -d /usr/share/modsecurity-crs/rules ]]; then
        rm -f "${load}"
        waf_strip_sites
        warn "web application firewall not installed (ModSecurity or the OWASP CRS package is missing)"
        return 0
    fi
    [[ -e "${load}" ]] || ln -s /usr/share/nginx/modules-available/mod-http-modsecurity.conf "${load}"
    # A module built for a different nginx refuses to load: take it out again.
    if ! out="$(nginx -t 2>&1)" && grep -qi "modsecurity" <<< "${out}"; then
        rm -f "${load}"
        waf_strip_sites
        warn "ModSecurity does not load in this nginx ($(grep -i modsecurity <<< "${out}" | head -1)); WAF left out"
        return 0
    fi
    render modsecurity-managehost.conf /etc/managehost-waf/main.conf
    render modsecurity-crs-setup.conf /etc/managehost-waf/crs-setup.conf
    [[ -e /var/log/managehost-waf/audit.log ]] || install -m 0640 -o www-data -g adm /dev/null /var/log/managehost-waf/audit.log
    printf '# Managed by ManageHost installer.\nmodsecurity_rules_file /etc/managehost-waf/main.conf;\n' > "${http}"
    if ! out="$(nginx -t 2>&1)" && grep -qiE "modsecurity|/etc/managehost-waf" <<< "${out}"; then
        printf '# Managed by ManageHost installer: WAF rule set failed to load.\n' > "${http}"
        waf_strip_sites
        warn "the WAF rule set failed to load ($(grep -iE 'modsecurity|managehost-waf' <<< "${out}" | head -1)); WAF left out"
        return 0
    fi
    ok "web application firewall ready (ModSecurity + OWASP CRS $(dpkg-query -W -f='${Version}' modsecurity-crs 2>/dev/null))"
}

# TLS key agreement at the origin. With OpenSSL 3.5+ nginx offers the hybrid
# post-quantum group X25519MLKEM768 (what Cloudflare uses) first; older OpenSSL
# (Ubuntu 24.04 ships 3.0) doesn't know it and nginx would refuse to start, so
# the classical groups are used and the panel's `mh tls status` says so.
# Call after the rest of the nginx config is written, before `nginx -t`.
configure_tls() {
    local conf=/etc/nginx/managehost/tls.conf
    local out
    printf '# Managed by ManageHost installer: post-quantum key agreement (OpenSSL 3.5+).\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;\n' > "${conf}"
    if out="$(nginx -t 2>&1)"; then
        ok "origin TLS: post-quantum key agreement (X25519MLKEM768) enabled"
        return 0
    fi
    if grep -qiE "ssl_ecdh_curve|curves|MLKEM" <<< "${out}"; then
        printf '# Managed by ManageHost installer: this OpenSSL has no ML-KEM; post-quantum\n# applies between visitors and Cloudflare only. Upgrade to OpenSSL 3.5+ for the origin.\nssl_ecdh_curve X25519:prime256v1:secp384r1;\n' > "${conf}"
        warn "origin TLS: $(openssl version 2>/dev/null || echo 'this OpenSSL') has no ML-KEM; post-quantum key agreement applies at Cloudflare's edge only"
    fi
    return 0
}

# Without the module, `modsecurity` lines in site vhosts would stop nginx from loading.
waf_strip_sites() {
    local f
    for f in /etc/nginx/managehost/sites/*.conf; do
        [[ -f "${f}" ]] && sed -i -E 's/(^|[[:space:];{])modsecurity(_rules_file)?[[:space:]]+[^;]*;/\1/g' "${f}"
    done
    return 0
}

# Write all managed system config and validate it. Needs: INSTALL_DIR, PANEL_PHP,
# PHP_LIST, FIREWALL (yes/no), ALLOWLIST, BACKUP_SCHEDULE. Does not reload anything.
apply_system_config() {
    local v
    # nginx
    pin_nginx_conf
    render nginx-managehost.conf /etc/nginx/conf.d/managehost.conf
    render nginx-default.conf /etc/nginx/managehost/default.conf
    if [[ ! -s /proc/net/if_inet6 ]]; then
        sed -i '/listen \[::\]/d' /etc/nginx/managehost/default.conf   # no IPv6 on this host
    fi
    render security-headers.conf /etc/nginx/managehost/snippets/security-headers.conf
    configure_waf
    configure_tls
    configure_compression
    configure_opcache

    # PHP-FPM pool for the panel (only on the panel's PHP version)
    for v in "${PHP_LIST[@]}"; do
        [[ "${v}" == "${PANEL_PHP}" ]] || rm -f "/etc/php/${v}/fpm/pool.d/managehost-panel.conf"
    done
    # The Edge servers page checks the WILDYE Firewall build is there (read only).
    local edge_build
    edge_build="$("${INSTALL_DIR}/bin/mh" config-get edge_firewall.katapult.build_dir 2>/dev/null || true)"
    edge_build="${edge_build:-/opt/wildye-firewall}"
    render php-fpm-panel.conf "/etc/php/${PANEL_PHP}/fpm/pool.d/managehost-panel.conf" "PANEL_DIR=${INSTALL_DIR}" "STATE_DIR=${MH_STATE}" "EDGE_BUILD_DIR=${edge_build%/}"
    # PHP-FPM won't start without at least one pool, and the other versions have none
    # until a site uses them: give each an idle placeholder that runs no processes.
    for v in "${PHP_LIST[@]}"; do
        local idle="/etc/php/${v}/fpm/pool.d/managehost-idle.conf"
        if [[ "${v}" == "${PANEL_PHP}" ]]; then
            rm -f "${idle}"
        elif [[ -d "/etc/php/${v}/fpm/pool.d" ]]; then
            printf '%s\n' "; Placeholder so PHP-FPM ${v} starts before any site uses it (managed by ManageHost)." \
                "[managehost-idle]" "user = www-data" "group = www-data" \
                "listen = /run/php/php${v}-fpm-managehost-idle.sock" "listen.owner = root" "listen.group = root" "listen.mode = 0600" \
                "pm = ondemand" "pm.max_children = 1" "pm.process_idle_timeout = 10s" > "${idle}"
        fi
    done

    # SFTP / SSH
    render sshd-managehost.conf /etc/ssh/sshd_config.d/10-managehost.conf

    # fail2ban
    if [[ -d /etc/fail2ban ]]; then
        render fail2ban/jail-managehost.conf /etc/fail2ban/jail.d/managehost.conf "IGNORE_IPS=${ALLOWLIST}"
        for f in panel probes wp-login scan; do
            render "fail2ban/filter-managehost-${f}.conf" "/etc/fail2ban/filter.d/managehost-${f}.conf"
        done
        render fail2ban/action-managehost-cloudflare.conf /etc/fail2ban/action.d/managehost-cloudflare.conf
    fi

    # systemd units and logrotate
    local fw=""; [[ "${FIREWALL}" == "yes" ]] && fw="--firewall"
    local role; role="$("/usr/bin/php${PANEL_PHP}" "${INSTALL_DIR}/bin/mh" config-get node.role 2>/dev/null || true)"
    if [[ "${role:-control}" == "node" ]]; then
        render managehost-worker.service /etc/systemd/system/managehost-worker.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}" "WORKER_SCOPE=all"
        rm -f /etc/systemd/system/managehost-agent.service /etc/systemd/system/managehost-backup-broker.service
    else
        # Control server: control-plane jobs and this server's own site jobs in separate services.
        render managehost-worker.service /etc/systemd/system/managehost-worker.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}" "WORKER_SCOPE=control"
        render managehost-agent.service /etc/systemd/system/managehost-agent.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
        # Other servers' backups go through the control server, the only one with storage credentials.
        render managehost-backup-broker.service /etc/systemd/system/managehost-backup-broker.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    fi
    render managehost-heartbeat.service /etc/systemd/system/managehost-heartbeat.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    # The panel's Data tab: answers browse, edit and query requests for the databases on this server.
    render managehost-dbagent.service /etc/systemd/system/managehost-dbagent.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    render managehost-probe.service /etc/systemd/system/managehost-probe.service "PANEL_DIR=${INSTALL_DIR}"
    render managehost-egress.service /etc/systemd/system/managehost-egress.service
    render managehost-egress-dns.service /etc/systemd/system/managehost-egress-dns.service
    render managehost-cloudflare-ips.service /etc/systemd/system/managehost-cloudflare-ips.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}" "FIREWALL_FLAG=${fw}"
    render managehost-cloudflare-ips.timer /etc/systemd/system/managehost-cloudflare-ips.timer
    render managehost-backup.service /etc/systemd/system/managehost-backup.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    render managehost-backup.timer /etc/systemd/system/managehost-backup.timer "BACKUP_SCHEDULE=${BACKUP_SCHEDULE}"
    render managehost-binlog.service /etc/systemd/system/managehost-binlog.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    render managehost-binlog.timer /etc/systemd/system/managehost-binlog.timer
    render managehost-update-check.service /etc/systemd/system/managehost-update-check.service "PANEL_PHP=${PANEL_PHP}" "PANEL_DIR=${INSTALL_DIR}"
    render managehost-update-check.timer /etc/systemd/system/managehost-update-check.timer
    render logrotate-managehost /etc/logrotate.d/managehost
    configure_security_tools
    if [[ "${CIS_HARDENING:-yes}" == "yes" ]]; then cis_phase_a; cis_phase_d; cis_phase_e; fi
    # CIS Phase B (SSH) is applied by hand on each server (mh security ssh-harden); once confirmed, updates keep it current.
    if [[ -f /etc/managehost/cis-ssh.json ]]; then
        "/usr/bin/php${PANEL_PHP}" "${INSTALL_DIR}/bin/mh" security ssh-harden --reapply || warn "could not refresh the CIS SSH settings (the previous ones are kept)"
    fi

    # Validate everything before anything is reloaded.
    nginx -t -q || die "nginx rejected the configuration"
    "php-fpm${PANEL_PHP}" -t > /dev/null 2>&1 || die "PHP-FPM ${PANEL_PHP} rejected the panel pool: $("php-fpm${PANEL_PHP}" -t 2>&1 | tail -3)"
    for v in "${PHP_LIST[@]}"; do
        if command -v "php-fpm${v}" > /dev/null && ! "php-fpm${v}" -t > /dev/null 2>&1; then
            die "PHP-FPM ${v} rejected its configuration: $("php-fpm${v}" -t 2>&1 | tail -3)"
        fi
    done
    sshd -t || die "sshd rejected the ManageHost SSH configuration"
    if command -v fail2ban-client > /dev/null; then
        fail2ban-client -t > /dev/null || die "fail2ban rejected the ManageHost jails"
    fi
}

# Reload or start everything that reads managed config. BACKUPS_ENABLED=true|false.
reload_services() {
    local v
    svc daemon-reload
    svc enable nginx > /dev/null 2>&1 || true
    svc reload-or-restart nginx
    for v in "${PHP_LIST[@]}"; do
        svc enable "php${v}-fpm" > /dev/null 2>&1 || true
        svc reload-or-restart "php${v}-fpm"   # also clears OPcache so new code is served
    done
    svc try-reload-or-restart ssh > /dev/null 2>&1 || svc try-reload-or-restart sshd > /dev/null 2>&1 || true
    if command -v fail2ban-client > /dev/null; then
        svc enable fail2ban > /dev/null 2>&1 || true
        svc reload-or-restart fail2ban
    fi
    svc enable --now managehost-cloudflare-ips.timer managehost-update-check.timer > /dev/null 2>&1 || true
    start_security_tools
    svc enable managehost-heartbeat.service > /dev/null 2>&1 || true
    svc restart managehost-heartbeat.service > /dev/null 2>&1 || true
    svc enable managehost-dbagent.service > /dev/null 2>&1 || true
    svc restart managehost-dbagent.service > /dev/null 2>&1 || true
    # Behavioural probe monitor (python3); `probe.enabled => false` in the config turns it off.
    if command -v python3 > /dev/null && [[ "$("/usr/bin/php${PANEL_PHP}" "${INSTALL_DIR}/bin/mh" config-get probe.enabled 2>/dev/null || echo true)" != "false" ]]; then
        svc enable managehost-probe.service > /dev/null 2>&1 || true
        svc restart managehost-probe.service > /dev/null 2>&1 || true
    else
        svc disable --now managehost-probe.service > /dev/null 2>&1 || true
    fi
    # Outbound allowlists: rules saved by the agent are loaded at boot; its resolver runs while a site uses one.
    svc enable managehost-egress.service > /dev/null 2>&1 || true
    if [[ -f /etc/managehost/egress-dns.conf ]]; then
        svc enable managehost-egress-dns.service > /dev/null 2>&1 || true
        svc restart managehost-egress-dns.service > /dev/null 2>&1 || true
    fi
    if [[ -f /etc/systemd/system/managehost-agent.service ]]; then
        svc enable managehost-agent.service > /dev/null 2>&1 || true
    fi
    # Queue workers and per-site Redis instances run under Supervisor; the distribution's
    # shared Redis on 6379 is not used (every site gets its own, password-protected).
    if command -v supervisord > /dev/null; then
        svc enable --now supervisor > /dev/null 2>&1 || true
    fi
    if systemctl list-unit-files redis-server.service > /dev/null 2>&1; then
        svc disable --now redis-server > /dev/null 2>&1 || true
    fi
    if [[ "${BACKUPS_ENABLED:-false}" == "true" ]]; then
        svc enable --now managehost-backup.timer > /dev/null 2>&1 || true
        svc enable --now managehost-binlog.timer > /dev/null 2>&1 || true
        if [[ -f /etc/systemd/system/managehost-backup-broker.service ]]; then
            svc enable managehost-backup-broker.service > /dev/null 2>&1 || true
            svc restart managehost-backup-broker.service > /dev/null 2>&1 || true
        fi
    else
        svc disable --now managehost-backup.timer > /dev/null 2>&1 || true
        svc disable --now managehost-binlog.timer > /dev/null 2>&1 || true
        svc disable --now managehost-backup-broker.service > /dev/null 2>&1 || true
    fi
}

# Remember how this server was installed, for updates.
write_install_env() {
    umask 077
    {
        echo "# Written by ManageHost install/update. Used by installer/update.sh."
        printf 'INSTALL_DIR=%q\n' "${INSTALL_DIR}"
        printf 'REPO_DIR=%q\n' "${REPO_DIR}"
        printf 'PANEL_PHP=%q\n' "${PANEL_PHP}"
        printf 'PHP_VERSIONS=%q\n' "${PHP_LIST[*]}"
        printf 'FIREWALL=%q\n' "${FIREWALL}"
        printf 'CIS_HARDENING=%q\n' "${CIS_HARDENING:-yes}"
        printf 'UPDATED_AT=%q\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } > "${MH_ETC}/install.env"
    umask 022
    chmod 0600 "${MH_ETC}/install.env"
}

# Create secrets.php with a fresh backup key if missing; sets NEW_BACKUP_KEY.
# S3_* variables (optional) fill in the bucket settings.
ensure_secrets() {
    local php_bin="$1"
    [[ -f "${MH_ETC}/secrets.php" ]] && { chown root:root "${MH_ETC}/secrets.php"; chmod 0600 "${MH_ETC}/secrets.php"; return 0; }
    local key; key="$("${php_bin}" -r 'echo base64_encode(random_bytes(32));')"
    umask 077
    cat > "${MH_ETC}/secrets.php" <<PHP
<?php
// Root-only secrets (mode 0600). The panel's web process cannot read this file.
return [
    'backups' => [
        // Backups are encrypted with this key before upload. KEEP A COPY OFFLINE:
        // without it, backups cannot be restored.
        'encryption_key' => $(php_quote "${key}"),
        's3' => [
            'endpoint' => $(php_quote "${S3_ENDPOINT:-}"),
            'region' => $(php_quote "${S3_REGION:-auto}"),
            'bucket' => $(php_quote "${S3_BUCKET:-}"),
            'access_key' => $(php_quote "${S3_ACCESS_KEY:-}"),
            'secret_key' => $(php_quote "${S3_SECRET_KEY:-}"),
        ],
    ],
];
PHP
    umask 022
    chown root:root "${MH_ETC}/secrets.php"
    chmod 0600 "${MH_ETC}/secrets.php"
    # shellcheck disable=SC2034  # read by install.sh / update.sh
    NEW_BACKUP_KEY="${key}"
}

# Copy panel code into place with root ownership and safe permissions.
# A Go toolchain at least as new as <version> (go.mod's "go" line), installing
# Ubuntu's golang-go if there's none. Prints its path.
edge_go() {
    local want="$1" g v
    for g in "$(command -v go 2>/dev/null)" /usr/local/go/bin/go /usr/lib/go-1.*/bin/go; do
        [[ -n "${g}" && -x "${g}" ]] || continue
        v="$("${g}" env GOVERSION 2>/dev/null)"; v="${v#go}"
        if [[ -n "${v}" && "$(printf '%s\n%s\n' "${want}" "${v}" | sort -V | head -n1)" == "${want}" ]]; then
            echo "${g}"; return 0
        fi
    done
    if [[ "${EDGE_GO_TRIED:-}" == "yes" ]]; then return 1; fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q golang-go > /dev/null 2>&1 || return 1
    EDGE_GO_TRIED=yes edge_go "${want}"
}

# The WILDYE Firewall build the panel installs on edge servers it creates on
# Katapult (edge_firewall.katapult.build_dir, default /opt/wildye-firewall).
# Built from edge-firewall/ in this release, so the release signature covers it
# and the server needs no access to the wildye-firewall repository. Only rebuilt
# when the source changes. Never fails the install or update: if it can't build,
# it says why and the Edge servers page shows the build is missing.
build_edge_firewall() { # build_edge_firewall <source dir> <build dir>
    local src="$1" dest="${2:-/opt/wildye-firewall}" stamp want go tmp
    [[ -f "${src}/go.mod" ]] || return 0
    if [[ -d "${dest}/.git" ]]; then
        ok "${dest} is a git checkout: left for you to build (sh deploy/build.sh)"
        return 0
    fi
    stamp="$(head -c 12 "${src}/SOURCE" 2>/dev/null || echo dev)"
    if [[ -f "${dest}/.source" && "$(cat "${dest}/.source")" == "${stamp}" && -f "${dest}/dist/wfw-linux-amd64" && -f "${dest}/deploy/install.sh" ]]; then
        ok "WILDYE Firewall build for edge servers is current (${stamp})"
        return 0
    fi
    want="$(sed -n 's/^go \([0-9.]*\).*/\1/p' "${src}/go.mod")"
    if ! go="$(edge_go "${want:-1.24}")"; then
        warn "no Go ${want} or newer to build the WILDYE Firewall for edge servers: install it (https://go.dev/dl) and re-run the update"
        return 0
    fi
    # Not /tmp: Go runs what it builds from its work folder, and /tmp may be noexec (CIS Phase C).
    install -d -m 0700 "${MH_STATE}/tmp"
    # The source and Go's temp folder apart: Go ignores a go.mod in its own temp folder.
    tmp="$(mktemp -d -p "${MH_STATE}/tmp")"
    install -d -m 0700 "${tmp}/src" "${tmp}/work"
    cp -a "${src}/." "${tmp}/src/"
    if (cd "${tmp}/src" && PATH="$(dirname "${go}"):${PATH}" TMPDIR="${tmp}/work" GOTMPDIR="${tmp}/work" GOTOOLCHAIN=local GOFLAGS=-mod=readonly sh deploy/build.sh "${stamp}" dist > "${tmp}/build.log" 2>&1); then
        install -d -m 0755 "${dest}" "${dest}/dist" "${dest}/deploy"
        rm -rf "${dest}/dist/"* "${dest}/deploy/"*
        install -m 0755 "${tmp}"/src/dist/wfw-linux-* "${dest}/dist/"
        install -m 0644 "${tmp}/src/dist/SHA256SUMS" "${dest}/dist/"
        cp -a "${tmp}/src/deploy/." "${dest}/deploy/"
        chown -R root:root "${dest}"
        find "${dest}/deploy" -type d -exec chmod 0755 {} +
        find "${dest}/deploy" -type f -exec chmod 0644 {} +
        echo "${stamp}" > "${dest}/.source"
        ok "WILDYE Firewall ${stamp} built for edge servers in ${dest}"
    else
        warn "could not build the WILDYE Firewall for edge servers: $(tail -n 3 "${tmp}/build.log" | tr '\n' ' ')"
    fi
    rm -rf "${tmp}"
}

deploy_code() {
    local src="$1" dest="$2"
    install -d -m 0755 "${dest}"
    if command -v rsync > /dev/null; then
        rsync -a --delete --exclude public/dev-router.php "${src}/" "${dest}/"
    else
        find "${dest}" -mindepth 1 -delete
        cp -a "${src}/." "${dest}/"
        rm -f "${dest}/public/dev-router.php"
    fi
    chown -R root:root "${dest}"
    find "${dest}" -type d -exec chmod 0755 {} +
    find "${dest}" -type f -exec chmod 0644 {} +
    chmod 0755 "${dest}/bin/mh"
    ln -sf "${dest}/bin/mh" /usr/local/bin/mh
}
