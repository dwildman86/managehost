#!/usr/bin/env bash
#
# Move the whole ManageHost platform (control server and the sites on it) to a
# new server: configuration, secrets, panel and site databases, site files,
# users, certificates and services. Network file storage stays where it is and
# is mounted on the new server. DNS is switched only once every site answers
# on the new server as it did on the old one. See docs/MIGRATION.md.
#
# Run on the CURRENT control server, from an up-to-date checkout:
#   sudo ./installer/migrate.sh --to root@203.0.113.20
#
# Options:
#   --to [USER@]HOST       The new server (Ubuntu 26.04 recommended; 24.04 works). USER is root,
#                          or a user with passwordless sudo. Password logins are asked for once
#                          and replaced by a temporary key (or set MH_MIGRATE_PASSWORD).
#   --port N               SSH port of the new server (default 22)
#   --key FILE             SSH private key to log in with (default: a temporary migration key)
#   --new-ipv4 ADDR        The new server's public IPv4 (default: the one it routes out with)
#   --new-ipv6 ADDR        Its public IPv6 (default: detected when this server has IPv6)
#   --php-versions "…"     PHP versions for the new server (default: those configured here and
#                          used by sites, plus 8.6)
#   --skip-backups         Don't back up every site first (not recommended)
#   --yes                  Don't ask before the cut-over and the DNS switch
#   --step STEP            Run one step: check, backup, prepare, sync, cutover, dns, finish
#                          (default: all of them in order; each can be run again)
#   --rollback             Before the DNS switch: undo the freeze here (writable database,
#                          services and cron back on, maintenance off). The new server is left
#                          as it is.
#
# What happens:
#   check     SSH to the new server; Ubuntu release, disk space, nothing installed there yet
#   backup    an off-site backup of every site and of the panel (mh backup)
#   prepare   copy this checkout across, install the packages there (PHP from packages.sury.org
#             on 26.04), mount the network file storage there
#   sync      copy site files and state across while everything is still live
#   cutover   freeze this server (panel in maintenance, databases read-only, cron, queue
#             workers and the provisioning worker stopped), copy the databases and the last
#             changes, bring everything up on the new server, and check every site there
#   dns       point every Cloudflare record for this server's addresses at the new server
#   finish    keep this server frozen and its services off; remove the migration key
#
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=installer/lib.sh
. "${SCRIPT_DIR}/lib.sh"
export DEBIAN_FRONTEND=noninteractive
export MH_CONFIG="${MH_ETC}/config.php"

# Everything the migration keeps on this server: answers from earlier steps, dumps, the SSH key.
WORK="${MH_STATE}/migration"
STATE_FILE="${WORK}/state.env"
CRON_PARKED="${WORK}/cron.d"
MYSQL_SYSTEM_USERS="'root','mysql.sys','mysql.session','mysql.infoschema','debian-sys-maint'"

TARGET=""; PORT=22; KEY=""; NEW4=""; NEW6=""; NEW6_SET=no; PHP_WANT=""; SKIP_BACKUPS=no; YES=no
ONLY_STEP=""; ROLLBACK=no; RECEIVE=""
# Earlier steps' answers first, so options given now win.
# shellcheck disable=SC1090
[[ -f "${STATE_FILE}" ]] && . "${STATE_FILE}"
[[ -n "${NEW6}" ]] && NEW6_SET=yes
while [[ $# -gt 0 ]]; do
    case "$1" in
        --to) TARGET="$2"; shift 2 ;;
        --port) PORT="$2"; shift 2 ;;
        --key) KEY="$2"; shift 2 ;;
        --new-ipv4) NEW4="$2"; shift 2 ;;
        --new-ipv6) NEW6="$2"; NEW6_SET=yes; shift 2 ;;
        --php-versions) PHP_WANT="$2"; shift 2 ;;
        --skip-backups) SKIP_BACKUPS=yes; shift ;;
        --yes) YES=yes; shift ;;
        --step) ONLY_STEP="$2"; shift 2 ;;
        --rollback) ROLLBACK=yes; shift ;;
        --receive) RECEIVE="$2"; shift 2 ;;   # internal: run on the new server
        -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done
[[ ${EUID} -eq 0 ]] || die "run as root (sudo)"

# ======================================================================
# The new server's side (run over SSH by the old server: --receive DIR)
# ======================================================================
receive() {
    local dir="$1"
    [[ -f "${MH_STATE}/migration-target" ]] \
        || die "this server wasn't prepared with install.sh --migration-target: refusing to overwrite it"
    # shellcheck disable=SC1090,SC1091
    . "${dir}/migration.env"   # OLD4 OLD6 NEW4 NEW6 PHP_VERSIONS FIREWALL INSTALL_DIR
    read -r -a PHP_LIST <<< "${PHP_VERSIONS}"
    PANEL_PHP="${PHP_LIST[0]}"
    local php="/usr/bin/php${PANEL_PHP}" mh u
    mh=("${php}" "${INSTALL_DIR}/bin/mh")

    step "Site users"
    local count=0
    while IFS=: read -r u uid gid gecos home shell hash groups; do
        [[ -n "${u}" ]] || continue
        # Site IDs (100000 + site id) sit above Ubuntu's UID_MAX on purpose.
        getent group "${u}" > /dev/null || groupadd -K GID_MAX=2000000000 --gid "${gid}" "${u}"
        if ! id "${u}" > /dev/null 2>&1; then
            useradd -K UID_MAX=2000000000 -K GID_MAX=2000000000 --uid "${uid}" --gid "${gid}" --home-dir "${home}" --no-create-home --shell "${shell}" --comment "${gecos}" "${u}"
        fi
        [[ "$(id -u "${u}")" == "${uid}" ]] || die "user ${u} exists here with a different ID"
        usermod --shell "${shell}" -G "${groups}" "${u}"
        usermod -p "${hash}" "${u}"
        count=$((count + 1))
    done < "${dir}/users.txt"
    ok "${count} site user(s), same IDs and passwords"

    step "Databases"
    mysql < "${dir}/mysql-users.sql"
    gzip -dc "${dir}/databases.sql.gz" | mysql
    mysql -e "FLUSH PRIVILEGES"
    ok "$(mysql -Nse "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name NOT IN ('mysql','information_schema','performance_schema','sys')") database(s), $(wc -l < "${dir}/mysql-users.list") account(s)"

    step "Configuration"
    "${mh[@]}" move adopt --old-ipv4="${OLD4}" --new-ipv4="${NEW4}" --old-ipv6="${OLD6}" --new-ipv6="${NEW6}" --php-versions="${PHP_VERSIONS}"
    ensure_secrets "${php}"
    ALLOWLIST="$("${mh[@]}" config-get firewall.allowlist)"
    BACKUP_SCHEDULE="$("${mh[@]}" config-get backups.schedule)"
    BACKUPS_ENABLED="$("${mh[@]}" config-get backups.enabled)"
    [[ -s "${MH_ETC}/ssl/cloudflare-origin-pull-ca.pem" ]] || curl -fsSL -o "${MH_ETC}/ssl/cloudflare-origin-pull-ca.pem" \
        https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem
    rm -f /etc/nginx/sites-enabled/default
    sed -i -E 's/^(\s*)ssl_protocols .*/\1ssl_protocols TLSv1.2 TLSv1.3;/; s/^(\s*)ssl_prefer_server_ciphers .*/\1ssl_prefer_server_ciphers off;/' /etc/nginx/nginx.conf
    grep -qE '^\s*gzip on;' /etc/nginx/nginx.conf || sed -i -E 's/^(\s*)http \{/\1http {\n\tgzip on;/' /etc/nginx/nginx.conf
    apply_system_config
    "${mh[@]}" migrate | sed 's/^/  /'
    "${mh[@]}" vault --ensure > /dev/null
    "${mh[@]}" sites refresh-vhosts | sed 's/^/  /'
    "${mh[@]}" panel-ssl --vhost-only | sed 's/^/  /'
    "${mh[@]}" cloudflare-ips | sed 's/^/  /'
    ok "config adopted, system configuration applied, vhosts rendered"

    step "Services"
    BACKUPS_ENABLED="${BACKUPS_ENABLED}" reload_services
    svc enable --now managehost-worker.service > /dev/null
    [[ -f /etc/systemd/system/managehost-agent.service ]] && svc enable --now managehost-agent.service > /dev/null
    if [[ "${BACKUPS_ENABLED}" == "true" ]]; then
        svc enable --now managehost-backup.timer > /dev/null
    fi
    supervisorctl reread > /dev/null 2>&1 || true
    supervisorctl update > /dev/null 2>&1 || true
    # Programs stopped by an earlier cut-over (then rolled back) keep their config, so update alone won't start them.
    supervisorctl start all > /dev/null 2>&1 || true
    if [[ "${FIREWALL}" == "yes" ]]; then
        ufw default deny incoming > /dev/null
        ufw default allow outgoing > /dev/null
        ufw allow OpenSSH > /dev/null
        [[ "${SSH_PORT_RULE:-}" =~ ^[0-9]+$ ]] && ufw allow "${SSH_PORT_RULE}/tcp" > /dev/null
        "${mh[@]}" cloudflare-ips --firewall > /dev/null
        ufw --force enable > /dev/null
    fi
    write_install_env
    rm -f "${MH_STATE}/maintenance"
    ok "nginx, PHP ${PHP_VERSIONS}, queue workers, cron and the provisioning worker are running"
    "${mh[@]}" health 2>&1 | sed 's/^/  /' || warn "mh health reported a problem (see above)"
}

if [[ -n "${RECEIVE}" ]]; then
    receive "${RECEIVE}"
    exit 0
fi

# ======================================================================
# The old server's side
# ======================================================================
install -d -m 0700 "${WORK}"
save_state() { # save_state KEY=VALUE…
    local kv
    for kv in "$@"; do
        sed -i "/^${kv%%=*}=/d" "${STATE_FILE}" 2>/dev/null || true
        printf '%s=%q\n' "${kv%%=*}" "${kv#*=}" >> "${STATE_FILE}"
        printf -v "${kv%%=*}" '%s' "${kv#*=}"   # and for the steps still to come in this run
    done
    chmod 0600 "${STATE_FILE}"
}

[[ -f "${MH_CONFIG}" ]] || die "${MH_CONFIG} not found: run this on the control server"
INSTALL_DIR=""; PANEL_PHP=""; FIREWALL=""
# shellcheck disable=SC1091
[[ -f "${MH_ETC}/install.env" ]] && . "${MH_ETC}/install.env"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_DIR="${INSTALL_DIR:-/opt/managehost}"
PHP_BIN="/usr/bin/php${PANEL_PHP}"
[[ -n "${PANEL_PHP}" && -x "${PHP_BIN}" ]] || PHP_BIN="$(command -v php)"
MH=("${PHP_BIN}" "${INSTALL_DIR}/bin/mh")
cfg() { "${MH[@]}" config-get "$1"; }
FIREWALL="${FIREWALL:-no}"

[[ -n "${TARGET:-${MIGRATE_TARGET:-}}" ]] || die "--to [user@]host is required"
TARGET="${TARGET:-${MIGRATE_TARGET}}"
[[ "${TARGET}" =~ ^([a-z_][a-z0-9_-]*@)?[A-Za-z0-9.:-]+$ ]] || die "invalid --to: ${TARGET}"
[[ "${PORT}" =~ ^[0-9]+$ ]] || die "invalid --port"
save_state MIGRATE_TARGET="${TARGET}"
RUSER="${TARGET%@*}"; [[ "${TARGET}" == *@* ]] || RUSER=root
RHOST="${TARGET#*@}"

# ------------------------------------------------------------------ SSH
KNOWN="${WORK}/known_hosts"
MKEY="${WORK}/migration_ed25519"
[[ -n "${KEY}" ]] || KEY="${MKEY}"
SSH_OPTS=(-p "${PORT}" -i "${KEY}" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new
    -o "UserKnownHostsFile=${KNOWN}" -o ServerAliveInterval=30 -o ConnectTimeout=15
    -o ControlMaster=auto -o "ControlPath=${WORK}/cm-%C" -o ControlPersist=15m)
RSUDO=""; [[ "${RUSER}" == "root" ]] || RSUDO="sudo -n"
rsh() { ssh "${SSH_OPTS[@]}" "${TARGET}" "$@"; }
# Run a bash snippet on the new server as root.
remote() { rsh "${RSUDO} bash -c $(printf '%q' "set -Eeuo pipefail; $1")"; }
# Copy local paths to the same paths there (rsync options first, then sources ending in /).
rcopy() { rsync -e "ssh $(printf '%q ' "${SSH_OPTS[@]}")" --rsync-path="${RSUDO:+sudo -n }rsync" "$@"; }

connect() {
    if [[ "${KEY}" == "${MKEY}" && ! -f "${MKEY}" ]]; then
        ssh-keygen -q -t ed25519 -N '' -C managehost-migration -f "${MKEY}"
    fi
    if ! rsh true 2> /dev/null; then
        [[ "${KEY}" == "${MKEY}" ]] || die "can't log in to ${TARGET} with ${KEY}"
        local pw="${MH_MIGRATE_PASSWORD:-}"
        if [[ -z "${pw}" ]]; then
            [[ -t 0 ]] || die "can't log in to ${TARGET} with a key: set MH_MIGRATE_PASSWORD or pass --key"
            read -r -s -p "  password for ${TARGET}: " pw; echo
        fi
        command -v sshpass > /dev/null || apt-get install -y -qq sshpass > /dev/null
        # Install the migration key once; the password is not kept anywhere.
        SSHPASS="${pw}" sshpass -e ssh -p "${PORT}" -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=${KNOWN}" \
            -o PubkeyAuthentication=no -o ConnectTimeout=15 "${TARGET}" \
            'umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys' < "${MKEY}.pub" \
            || die "could not log in to ${TARGET} with that password"
        rsh true || die "the migration key was installed but logging in with it failed"
    fi
    if [[ -n "${RSUDO}" ]]; then
        rsh 'sudo -n true' 2> /dev/null || die "${RUSER} needs passwordless sudo on the new server (or log in as root)"
    fi
}

# Writing to the new server is only allowed while it is still a migration target and DNS
# hasn't moved: after that it's the live platform, and copying old data over it would lose work.
require_target() {
    [[ "${DNS_SWITCHED:-no}" != "yes" ]] || die "DNS already points at the new server: it is live, so nothing more is copied to it"
    remote "test -f ${MH_STATE}/migration-target" \
        || die "${RHOST} isn't (or is no longer) a migration target: it was not prepared by this migration, or it has finished"
}

# Stop everything on the new server that acts on its copy (jobs, cron, queue workers),
# so the platform never runs in two places at once.
quiesce_target() {
    remote "for u in managehost-worker managehost-agent managehost-heartbeat managehost-dbagent managehost-backup.timer; do ${SYSTEMCTL} stop \$u 2>/dev/null || true; done
        rm -f /etc/cron.d/managehost-*
        supervisorctl stop all > /dev/null 2>&1 || true"
}

# --------------------------------------------------------------- the plan
REPORT="${WORK}/report.json"
load_plan() {
    "${MH[@]}" move report > "${REPORT}" || die "mh move report failed"
    j() { "${PHP_BIN}" -r '$d = json_decode(file_get_contents($argv[1]), true); $v = $d; foreach (explode(".", $argv[2]) as $k) { $v = $v[$k] ?? ""; } echo is_array($v) ? implode(" ", array_map(fn ($x) => is_array($x) ? json_encode($x) : $x, $v)) : (is_bool($v) ? ($v ? "true" : "false") : $v);' "${REPORT}" "$1"; }
    OLD4="$(j ipv4)"; OLD6="$(j ipv6)"; SITES_ROOT="$(j sites_root)"; STORAGE="$(j shared_storage_path)"
    PANEL_DOMAIN="$(j panel_domain)"; BACKUPS_ON="$(j backups_enabled)"
    SITE_COUNT="$("${PHP_BIN}" -r 'echo count(json_decode(file_get_contents($argv[1]), true)["sites"]);' "${REPORT}")"
    BLOCKERS="$("${PHP_BIN}" -r 'echo implode("\n", json_decode(file_get_contents($argv[1]), true)["blockers"]);' "${REPORT}")"
    if [[ -z "${PHP_WANT}" ]]; then
        PHP_WANT="$( { j php_versions; echo; j php_in_use; echo; echo 8.6; } | tr ' ' '\n' | awk 'NF && !seen[$0]++' | tr '\n' ' ')"
    fi
    PHP_WANT="$(echo ${PHP_WANT})"
    [[ "${SITES_ROOT}" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "unexpected sites root: ${SITES_ROOT}"
}

# --------------------------------------------------------------- rollback
if [[ "${ROLLBACK}" == "yes" ]]; then
    [[ -n "${MIGRATE_TARGET:-}" ]] && { TARGET="${TARGET:-${MIGRATE_TARGET}}"; RUSER="${TARGET%@*}"; [[ "${TARGET}" == *@* ]] || RUSER=root; RHOST="${TARGET#*@}"; }
    step "Undoing the freeze on this server"
    [[ "${DNS_SWITCHED:-no}" != "yes" || "${MH_MIGRATE_FORCE_ROLLBACK:-}" == "1" ]] || die "DNS already points at the new server: changes made there since would be lost. Switch DNS back first (on the new server: mh move dns --old-ipv4=<new> --new-ipv4=<old>), then run this with MH_MIGRATE_FORCE_ROLLBACK=1."
    mysql -e "SET PERSIST super_read_only = OFF; SET PERSIST read_only = OFF;"
    if [[ -d "${CRON_PARKED}" ]]; then
        find "${CRON_PARKED}" -maxdepth 1 -type f -name 'managehost-*' -exec mv -t /etc/cron.d/ {} +
    fi
    supervisorctl start all > /dev/null 2>&1 || true
    svc enable --now managehost-worker.service > /dev/null 2>&1 || true
    [[ -f /etc/systemd/system/managehost-agent.service ]] && { svc enable --now managehost-agent.service > /dev/null 2>&1 || true; }
    svc enable --now managehost-heartbeat.service > /dev/null 2>&1 || true
    [[ "$(cfg backups.enabled)" == "true" ]] && { svc enable --now managehost-backup.timer > /dev/null 2>&1 || true; }
    svc start managehost-probe.service > /dev/null 2>&1 || true
    rm -f "${MH_STATE}/maintenance"
    save_state FROZEN=no
    if ( connect ) > /dev/null 2>&1 && remote "test -f ${MH_STATE}/migration-target"; then
        quiesce_target
        ok "the new server's jobs, cron and queue workers are stopped (its copy is left in place)"
    fi
    ok "this server is live again (databases writable, cron, workers and the panel back on)"
    exit 0
fi

# ======================================================================
step_check() {
    step "Checking this server"
    [[ "$(cfg node.role 2>/dev/null || echo control)" == "control" ]] || die "run this on the control server"
    local installed checkout
    installed="$(cat "${INSTALL_DIR}/VERSION" 2>/dev/null || echo unknown)"
    checkout="$(cat "${REPO_DIR}/panel/VERSION")"
    [[ "${installed}" == "${checkout}" ]] || die "this server runs v${installed} but the checkout is v${checkout}: update first (sudo ./installer/update.sh), then migrate"
    load_plan
    [[ -z "${BLOCKERS}" ]] || die "this server can't be moved by itself yet:"$'\n'"${BLOCKERS}"
    ok "v${installed}; ${SITE_COUNT} site(s); panel ${PANEL_DOMAIN}; IPv4 ${OLD4}${OLD6:+, IPv6 ${OLD6}}"
    if [[ -n "${STORAGE}" ]]; then
        findmnt -no FSTYPE --target "${STORAGE}" 2> /dev/null | grep -qE '^nfs' \
            || die "network storage is set to ${STORAGE}, but no NFS mount holds it here"
        ok "network storage at ${STORAGE} ($(findmnt -no SOURCE --target "${STORAGE}"))"
    fi

    step "Checking the new server (${TARGET})"
    connect
    local os disk need
    os="$(remote '. /etc/os-release; echo "${ID} ${VERSION_ID} ${PRETTY_NAME}"')"
    read -r rid rver rname <<< "${os}"
    [[ "${rid}" == "ubuntu" && ( "${rver}" == "26.04" || "${rver}" == "24.04" ) ]] || die "the new server runs ${rname}: Ubuntu 26.04 LTS (or 24.04) is needed"
    [[ "${rver}" == "26.04" ]] || warn "the new server runs Ubuntu ${rver}: 26.04 is the release with OpenSSL 3.5 (post-quantum TLS)"
    if remote 'test -f /etc/managehost/config.php' && ! remote "test -f ${MH_STATE}/migration-target"; then
        die "ManageHost is already installed on ${RHOST}: migrate to a fresh server"
    fi
    if remote 'command -v mysqld >/dev/null 2>&1' && ! remote "test -f ${MH_STATE}/migration-target"; then
        die "MySQL is already installed on ${RHOST}: migrate to a fresh server"
    fi
    disk="$(remote 'df -Pk / | awk "NR==2 {print \$4}"')"
    need="$(du -skx "${SITES_ROOT}" /var/lib/mysql /var/backups/managehost 2> /dev/null | awk '{s+=$1} END {print int(s*1.2)+2097152}')"
    (( disk > need )) || die "the new server has $((disk / 1048576)) GB free; about $((need / 1048576)) GB is needed"
    if [[ -z "${NEW4}" ]]; then
        NEW4="$(remote "ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if(\$i==\"src\"){print \$(i+1); exit}}'")"
        [[ "${RHOST}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && NEW4="${RHOST}"
    fi
    [[ "${NEW4}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "could not tell the new server's IPv4: pass --new-ipv4"
    [[ "${NEW4}" != "${OLD4}" ]] || die "the new server's IPv4 is the same as this one's (${OLD4})"
    if [[ "${NEW6_SET}" == "no" && -n "${OLD6}" ]]; then
        NEW6="$(remote "ip -6 addr show scope global | awk '/inet6/ {sub(\"/.*\", \"\", \$2); print \$2; exit}'" || true)"
    fi
    save_state OLD4="${OLD4}" OLD6="${OLD6}" NEW4="${NEW4}" NEW6="${NEW6}" PHP_WANT="${PHP_WANT}"
    ok "${rname}; $((disk / 1048576)) GB free; IPv4 ${NEW4}${NEW6:+, IPv6 ${NEW6}}"
    [[ -z "${OLD6}" || -n "${NEW6}" ]] || warn "the new server has no IPv6: AAAA records for ${OLD6} will be removed (Cloudflare still serves visitors over IPv6)"
    ok "PHP for the new server: ${PHP_WANT}"
}

step_backup() {
    step "Backing up every site before the move"
    load_plan
    if [[ "${SKIP_BACKUPS}" == "yes" ]]; then
        warn "skipped (--skip-backups)"
        return
    fi
    [[ "${BACKUPS_ON}" == "true" ]] || die "off-site backups are off: turn them on (backups.* in ${MH_CONFIG}) or pass --skip-backups"
    local id domain out
    while read -r id domain; do
        echo "  ${domain}"
        out="$("${MH[@]}" backup site "${id}" 2>&1)" || { printf '%s\n' "${out}" | tail -n 5 | sed 's/^/    /'; die "the backup of ${domain} failed: fix it, or pass --skip-backups"; }
        printf '%s\n' "${out}" | tail -n 1 | sed 's/^/    /'
    done < <("${PHP_BIN}" -r 'foreach (json_decode(file_get_contents($argv[1]), true)["sites"] as $s) { echo $s["id"], " ", $s["domain"], "\n"; }' "${REPORT}")
    out="$("${MH[@]}" backup server 2>&1)" || { printf '%s\n' "${out}" | tail -n 5 | sed 's/^/    /'; die "the panel backup failed"; }
    printf '%s\n' "${out}" | tail -n 1 | sed 's/^/  panel: /'
    ok "every site and the panel are backed up off-site"
}

step_prepare() {
    load_plan; connect
    [[ "${DNS_SWITCHED:-no}" != "yes" ]] || die "DNS already points at the new server: the migration is done"
    step "Copying ManageHost to the new server (${REPO_DIR})"
    remote "install -d -m 0755 $(printf '%q' "${REPO_DIR}")"
    rcopy -a --delete "${REPO_DIR}/" "${TARGET}:${REPO_DIR}/"
    ok "checkout copied"

    step "Installing packages on the new server (this takes a few minutes)"
    # The same Percona Server series as here (a dump from 8.4 doesn't load into 8.0).
    local series=ps-84-lts
    [[ "$(mysql -Nse 'SELECT VERSION()')" == 8.0.* ]] && series=ps80
    if ! remote "cd $(printf '%q' "${REPO_DIR}") && ./installer/install.sh --migration-target --php-versions $(printf '%q' "${PHP_WANT}") --percona-series ${series} --ipv4 ${NEW4}" 2>&1 | sed 's/^/  /'; then
        die "installing the new server failed (see above); fix it and run --step prepare again"
    fi
    local got
    got="$(remote ". ${MH_STATE}/migration-target; echo \"\${PHP_VERSIONS}\"")"
    PHP_WANT="${got}"
    save_state PHP_WANT="${PHP_WANT}"
    local v
    for v in $("${PHP_BIN}" -r 'echo implode(" ", json_decode(file_get_contents($argv[1]), true)["php_in_use"]);' "${REPORT}"); do
        [[ " ${PHP_WANT} " == *" ${v} "* ]] || die "a site uses PHP ${v}, which couldn't be installed on the new server"
    done
    ok "PHP ${PHP_WANT} on the new server"

    if [[ -n "${STORAGE}" ]]; then
        step "Mounting the network storage on the new server"
        local mount src fstype opts
        mount="$(findmnt -no TARGET --target "${STORAGE}")"
        src="$(findmnt -no SOURCE --target "${STORAGE}")"
        fstype="$(findmnt -no FSTYPE --target "${STORAGE}")"
        opts="$(awk -v m="${mount}" '$2 == m && $1 !~ /^#/ {print $4; exit}' /etc/fstab)"
        opts="${opts:-defaults,_netdev}"
        [[ "${opts}" == *_netdev* ]] || opts="${opts},_netdev"
        remote "install -d -m 0755 $(printf '%q' "${mount}")
            awk -v m=$(printf '%q' "${mount}") '\$1 !~ /^#/ && \$2 == m {f=1} END {exit !f}' /etc/fstab \
                || printf '%s %s %s %s 0 0\n' $(printf '%q ' "${src}" "${mount}" "${fstype}" "${opts}") >> /etc/fstab
            mountpoint -q $(printf '%q' "${mount}") || mount $(printf '%q' "${mount}")
            findmnt -no FSTYPE --target $(printf '%q' "${STORAGE}") | grep -q '^nfs'
            test -d $(printf '%q' "${STORAGE}")" \
            || die "could not mount ${src} at ${mount} on the new server: allow ${NEW4} on the storage's export list, then run --step prepare again"
        ok "${src} mounted at ${mount} (added to /etc/fstab)"
    fi
}

# Copy site files and platform state. Runs live (sync) and again while frozen (cutover).
sync_files() {
    local final="$1" d
    # The new server must not have the storage bound into site homes while we copy into them:
    # --delete would reach through the bind into the network storage.
    require_target
    quiesce_target
    remote "for p in \$(findmnt -rno TARGET | grep -E '^$(printf '%s' "${SITES_ROOT}")/[^/]+/network\$' || true); do umount \"\$p\" || umount -l \"\$p\"; done"
    # Site homes, never crossing into the network storage: binds show as empty network/ folders, and
    # whatever is under network/ on the new side is protected from --delete.
    rcopy -aHAX --numeric-ids --delete --one-file-system --exclude='/*/network/*' "${SITES_ROOT}/" "${TARGET}:${SITES_ROOT}/"
    for d in /var/lib/managehost-agent /var/lib/managehost "${MH_ETC}" /etc/ssh/managehost_keys /etc/managehost-redis /etc/managehost-waf /etc/nginx/managehost; do
        [[ -d "${d}" ]] || continue
        # By name, not number: system users and groups (managehost, redis…) get different IDs on a
        # new release, and a numeric copy left /etc/managehost unreadable by the panel.
        # Decrypted backup downloads stay behind (they expire anyway): ask again after the move.
        rcopy -aHAX --delete --exclude=/install.env --exclude=/migration-target --exclude=/downloads/ "${d}/" "${TARGET}:${d}/"
    done
    rcopy -aHAX --exclude='/staging/' --exclude='/.lock' /var/backups/managehost/ "${TARGET}:/var/backups/managehost/"
    if [[ "${final}" == "yes" ]]; then
        # Generated per-site service files: PHP-FPM pools, Supervisor programs, cron (parked while frozen).
        local files=()
        mapfile -t files < <(ls -1 /etc/php/*/fpm/pool.d/managehost-*.conf /etc/supervisor/conf.d/managehost-*.conf 2> /dev/null \
            | grep -vE '/managehost-(panel|idle)\.conf$' || true)
        if (( ${#files[@]} )); then
            tar -C / -cf - "${files[@]#/}" | rsh "${RSUDO} tar -C / -xpf -"
        fi
        if compgen -G "${CRON_PARKED}/managehost-*" > /dev/null; then
            remote 'install -d -m 0755 /etc/cron.d'
            rcopy -a "${CRON_PARKED}/" "${TARGET}:/etc/cron.d/"
        fi
    fi
}

step_sync() {
    load_plan; connect
    step "Copying site files and state while everything is live"
    sync_files no
    ok "copied (the cut-over copies only what changes from here on)"
}

freeze() {
    step "Freezing this server"
    printf '{"since":"%s","reason":"moving to a new server"}\n' "$(date -u +%FT%TZ)" > "${MH_STATE}/maintenance"
    chmod 0644 "${MH_STATE}/maintenance"
    svc stop managehost-worker > /dev/null 2>&1 || true
    svc stop managehost-agent > /dev/null 2>&1 || true
    svc stop managehost-backup.timer managehost-heartbeat managehost-probe > /dev/null 2>&1 || true
    install -d -m 0700 "${CRON_PARKED}"
    find /etc/cron.d -maxdepth 1 -type f -name 'managehost-*' -exec mv -t "${CRON_PARKED}/" {} +
    supervisorctl stop all > /dev/null 2>&1 || true   # queue workers; Redis saves its data as it stops
    mysql -e "SET PERSIST read_only = ON; SET PERSIST super_read_only = ON;"
    save_state FROZEN=yes
    ok "panel in maintenance; databases read-only (sites still serve pages); cron, queue workers and jobs stopped"
}

dump_databases() {
    step "Dumping databases and accounts"
    local out="$1" dbs u h
    mapfile -t dbs < <(mysql -Nse "SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ('mysql','information_schema','performance_schema','sys') ORDER BY schema_name")
    mysqldump --single-transaction --quick --routines --triggers --events --hex-blob --set-gtid-purged=OFF \
        --add-drop-database --databases "${dbs[@]}" | gzip > "${out}/databases.sql.gz"
    : > "${out}/mysql-users.sql"; : > "${out}/mysql-users.list"
    while IFS=$'\t' read -r u h; do
        printf "DROP USER IF EXISTS '%s'@'%s';\n" "${u}" "${h}" >> "${out}/mysql-users.sql"
        mysql -N --raw -e "SET SESSION print_identified_with_as_hex = ON; SHOW CREATE USER '${u}'@'${h}';" | sed 's/$/;/' >> "${out}/mysql-users.sql"
        mysql -N --raw -e "SHOW GRANTS FOR '${u}'@'${h}';" | sed 's/$/;/' >> "${out}/mysql-users.sql"
        echo "${u}@${h}" >> "${out}/mysql-users.list"
    done < <(mysql -N -e "SELECT user, host FROM mysql.user WHERE user NOT IN (${MYSQL_SYSTEM_USERS}) AND user NOT LIKE 'mysql.%' AND user <> '' ORDER BY user, host")
    ok "${#dbs[@]} database(s) ($(du -h "${out}/databases.sql.gz" | cut -f1) compressed), $(wc -l < "${out}/mysql-users.list") account(s)"
}

export_users() {
    local out="$1" u uid gid gecos home shell hash groups
    : > "${out}/users.txt"
    while IFS=: read -r u _ uid gid gecos home shell; do
        (( uid >= 100000 )) || continue
        [[ "${home}" == "${SITES_ROOT}/${u}" ]] || continue
        hash="$(getent shadow "${u}" | cut -d: -f2)"
        groups="$(id -nG "${u}" | tr ' ' '\n' | { grep -vx "${u}" || true; } | paste -sd, -)"
        printf '%s:%s:%s:%s:%s:%s:%s:%s\n' "${u}" "${uid}" "${gid}" "${gecos}" "${home}" "${shell}" "${hash}" "${groups}" >> "${out}/users.txt"
    done < <(getent passwd)
    chmod 0600 "${out}/users.txt"
}

step_cutover() {
    load_plan; connect
    [[ -n "${NEW4:-}" ]] || die "run --step check first"
    require_target
    if [[ "${YES}" != "yes" ]]; then
        echo
        echo "  The cut-over freezes this server: the panel goes into maintenance and every database"
        echo "  becomes read-only (sites keep serving pages, but can't save anything) until DNS points"
        echo "  at ${NEW4}. With ${SITE_COUNT} site(s) this usually takes a few minutes."
        read -r -p "  Start the cut-over now? [y/N] " a
        [[ "${a}" =~ ^[Yy] ]] || die "stopped before the cut-over; nothing was changed"
    fi
    local x="${WORK}/transfer"
    install -d -m 0700 "${x}"
    # Ask every site for its home page here, still live, so the new server can be held to the same answers.
    "${MH[@]}" move probe > "${x}/probe-old.json"
    freeze
    trap 'echo; warn "the cut-over stopped part-way. This server is still frozen: fix the problem and run --step cutover again, or undo the freeze with: $0 --rollback"' ERR

    dump_databases "${x}"
    export_users "${x}"
    {
        printf 'OLD4=%q\nOLD6=%q\nNEW4=%q\nNEW6=%q\n' "${OLD4}" "${OLD6}" "${NEW4}" "${NEW6}"
        printf 'PHP_VERSIONS=%q\nFIREWALL=%q\nINSTALL_DIR=%q\n' "${PHP_WANT}" "${FIREWALL}" "${INSTALL_DIR}"
        printf 'SSH_PORT_RULE=%q\n' "$( (sshd -T 2> /dev/null || true) | awk '/^port / {print $2; exit}')"
    } > "${x}/migration.env"

    step "Copying the last changes"
    sync_files yes
    remote "install -d -m 0700 ${WORK}/transfer"
    rcopy -a --delete "${x}/" "${TARGET}:${WORK}/transfer/"
    ok "files, databases and accounts copied"

    step "Bringing the platform up on the new server"
    remote "cd $(printf '%q' "${REPO_DIR}") && ./installer/migrate.sh --receive ${WORK}/transfer" 2>&1 | sed 's/^/  /' || die "the new server could not take over (see above). This server is still frozen: fix it and run --step cutover again, or: $0 --rollback"

    step "Checking every site on the new server"
    local tries=0
    while :; do
        remote "/usr/bin/php${PHP_WANT%% *} ${INSTALL_DIR}/bin/mh move probe" > "${x}/probe-new.json" 2> /dev/null || echo '[]' > "${x}/probe-new.json"
        if "${MH[@]}" move compare "${x}/probe-old.json" "${x}/probe-new.json" > "${x}/compare.txt"; then
            break
        fi
        tries=$((tries + 1))
        # Shared paths on network storage are bound into site homes within a minute of the agent starting.
        (( tries < 12 )) || { cat "${x}/compare.txt"; die "some sites don't answer on the new server as they do here (above). DNS is unchanged and this server is still frozen: fix the new server and run --step cutover again, or: $0 --rollback"; }
        sleep 10
    done
    cat "${x}/compare.txt"
    trap - ERR
    save_state CUTOVER=yes
    ok "every site answers on the new server as it did here"
}

step_dns() {
    load_plan; connect
    [[ "${CUTOVER:-no}" == "yes" ]] || die "the cut-over hasn't finished: run --step cutover first"
    step "Switching DNS to the new server"
    remote "/usr/bin/php${PHP_WANT%% *} ${INSTALL_DIR}/bin/mh move dns --dry-run --old-ipv4=${OLD4} --new-ipv4=${NEW4}${OLD6:+ --old-ipv6=${OLD6}}${NEW6:+ --new-ipv6=${NEW6}}"
    if [[ "${YES}" != "yes" ]]; then
        read -r -p "  Point these records at the new server now? [y/N] " a
        [[ "${a}" =~ ^[Yy] ]] || die "DNS unchanged. This server stays frozen; run --step dns when ready, or $0 --rollback"
    fi
    remote "/usr/bin/php${PHP_WANT%% *} ${INSTALL_DIR}/bin/mh move dns --old-ipv4=${OLD4} --new-ipv4=${NEW4}${OLD6:+ --old-ipv6=${OLD6}}${NEW6:+ --new-ipv6=${NEW6}}"
    save_state DNS_SWITCHED=yes
    ok "DNS points at ${NEW4}${NEW6:+ and ${NEW6}} (proxied records take effect within seconds)"
}

step_finish() {
    step "Finishing"
    PANEL_DOMAIN="$(cfg app.panel_domain)"
    # This server must never run jobs, cron or backups again alongside the new one.
    for u in managehost-worker managehost-agent managehost-heartbeat managehost-dbagent managehost-backup.timer managehost-probe managehost-update-check.timer managehost-cloudflare-ips.timer; do
        svc disable "${u}" > /dev/null 2>&1 || true
        svc stop "${u}" > /dev/null 2>&1 || true
    done
    # The new server is live now: it must never be taken for a fresh migration target again.
    if ( connect ) > /dev/null 2>&1; then
        remote "rm -f ${MH_STATE}/migration-target" || true
    fi
    if [[ "${KEY}" == "${MKEY}" ]] && ( connect ) > /dev/null 2>&1; then
        rsh "sed -i '/ managehost-migration\$/d' ~/.ssh/authorized_keys" 2> /dev/null || true
        ssh -O exit "${SSH_OPTS[@]}" "${TARGET}" 2> /dev/null || true
        ok "migration key removed from ${TARGET}"
    fi
    cat <<DONE

${c_ok}ManageHost now runs on ${NEW4}.${c_off}

  Panel:   https://${PANEL_DOMAIN} (same logins, passkeys and 2FA)
  SFTP:    customers connect to ${NEW4} now if they used this server's address
  Here:    frozen (read-only databases, panel in maintenance, services disabled).
           Keep it for a few days as a fallback, then shut it down.
DONE
}

case "${ONLY_STEP}" in
    "")
        step_check
        step_backup
        step_prepare
        step_sync
        step_cutover
        step_dns
        step_finish ;;
    check|backup|prepare|sync|cutover|dns|finish)
        [[ "${ONLY_STEP}" == check ]] || [[ -n "${NEW4:-}" ]] || die "run --step check first"
        "step_${ONLY_STEP}" ;;
    *) die "unknown step: ${ONLY_STEP}" ;;
esac
