#!/usr/bin/env bash
#
# Update an installed ManageHost server to the code in this checkout.
#
#   sudo ./installer/update.sh              # pull the current branch, then update
#   sudo ./installer/update.sh --ref v0.3.0 # update to a specific release tag
#   sudo mh self-update [same options]      # same thing, from anywhere
#
# What it does:
#   1. Pre-flight: root, clean checkout, version moves forward, PHP lint of the new code,
#      no backup currently running.
#   2. Snapshot: panel database dump, current code and every managed system file,
#      in /var/backups/managehost/updates/<timestamp>/ (last 5 kept).
#   3. Maintenance mode for the panel and the worker is stopped (hosted sites keep running).
#   4. Deploy code, ensure new directories/secrets, re-render system config from the
#      templates (nginx, PHP-FPM, sshd, fail2ban, systemd) and validate it,
#      run database migrations, reload services.
#   5. Health check. Any failure from step 3 onwards restores the snapshot automatically.
#
# Your settings are never rewritten: /etc/managehost/config.php and secrets.php are
# kept as they are; new settings get their values from panel/config/defaults.php.
#
# Options:
#   --ref REF      git tag/branch/commit to update to (default: fast-forward the current branch,
#                  or switch a detached checkout to the remote's default branch)
#   --no-fetch     use the checkout exactly as it is (no git fetch/pull)
#   --force        allow re-installing the same version, a downgrade, or a dirty checkout
#   --allow-unsigned
#                  update even though the release isn't signed by a key in
#                  /etc/managehost/release-signers (only matters once that file exists)
#
# Signed releases: once /etc/managehost/release-signers lists the release keys, updates
# only go to a release tag (vX.Y.Z) signed by one of them: the newest such tag, or --ref.
#
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=installer/lib.sh
. "${SCRIPT_DIR}/lib.sh"
# shellcheck source=installer/release-verify.sh
. "${SCRIPT_DIR}/release-verify.sh"

ORIG_ARGS=("$@")
REF=""; FETCH=yes; FORCE=no; ALLOW_UNSIGNED=no
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref) REF="$2"; shift 2 ;;
        --ref=*) REF="${1#--ref=}"; shift ;;
        --no-fetch) FETCH=no; shift ;;
        --force) FORCE=yes; shift ;;
        --allow-unsigned) ALLOW_UNSIGNED=yes; shift ;;
        -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

export MH_CONFIG="${MH_ETC}/config.php"
git_() { git -c "safe.directory=${REPO_DIR}" -C "${REPO_DIR}" "$@"; }

# ------------------------------------------------------------------ pre-flight
step "Checking"
[[ ${EUID} -eq 0 ]] || die "run as root (sudo)"
[[ -f "${MH_CONFIG}" ]] || die "${MH_CONFIG} not found — is ManageHost installed on this server?"

# How was this server installed? install.env is written by install.sh/update.sh;
# servers installed before it existed are detected from what is on disk.
INSTALL_DIR=""; PANEL_PHP=""; FIREWALL=""
if [[ -f "${MH_ETC}/install.env" ]]; then
    # shellcheck disable=SC1091
    . "${MH_ETC}/install.env"
    REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"   # always update from the checkout being run
fi
if [[ -z "${INSTALL_DIR}" ]]; then
    INSTALL_DIR="$(dirname "$(dirname "$(readlink -f /usr/local/bin/mh 2>/dev/null || echo /opt/managehost/bin/mh)")")"
fi
[[ -f "${INSTALL_DIR}/bin/mh" ]] || die "could not find the installed panel (looked in ${INSTALL_DIR})"

if [[ "${FETCH}" == "yes" ]] && git_ rev-parse --git-dir > /dev/null 2>&1; then
    BEFORE="$(git_ rev-parse HEAD)"
    git_ fetch --tags --quiet origin || die "git fetch failed (network or credentials?) — use --no-fetch to update from the checkout as it is"
    if release_signing_required && [[ "${ALLOW_UNSIGNED}" != "yes" ]]; then
        # Signed releases only: check the tag before any of its code runs (this script included).
        TAG="${REF}"
        if [[ -z "${TAG}" ]]; then
            TAG="$(release_newest_verified)" || die "no release tag is signed by a key in ${RELEASE_SIGNERS}: nothing to update to (docs/OPERATIONS.md, Signed releases)"
        fi
        SIGNER="$(release_tag_verified "${TAG}")" || die "${TAG} isn't a release tag signed by a key in ${RELEASE_SIGNERS}: not updating. If the git host was tampered with, this is what stopped it."
        TARGET="$(git_ rev-parse "refs/tags/${TAG}^{commit}")"
        git_ checkout --quiet --detach "${TARGET}" || die "cannot check out ${TAG}"
        ok "${TAG} is signed by ${SIGNER}"
    elif [[ -n "${REF}" ]]; then
        git_ checkout --quiet "${REF}" || die "cannot check out ${REF}"
    elif git_ symbolic-ref -q HEAD > /dev/null; then
        git_ pull --ff-only --quiet || die "cannot fast-forward the current branch"
    else
        # A detached checkout (a migration or an earlier --ref leaves one) would never move:
        # follow the remote's default branch. Pass --ref to stay pinned to a release.
        DEFAULT_BRANCH="$(git_ symbolic-ref -q --short refs/remotes/origin/HEAD 2>/dev/null | sed 's#^origin/##')"
        DEFAULT_BRANCH="${DEFAULT_BRANCH:-main}"
        git_ rev-parse --verify --quiet "origin/${DEFAULT_BRANCH}" > /dev/null || die "the checkout is detached and origin/${DEFAULT_BRANCH} doesn't exist: use --ref"
        echo "  · the checkout was detached at $(git_ rev-parse --short HEAD); switching to ${DEFAULT_BRANCH}"
        git_ checkout --quiet -B "${DEFAULT_BRANCH}" "origin/${DEFAULT_BRANCH}" || die "cannot check out ${DEFAULT_BRANCH}"
    fi
    if [[ "$(git_ rev-parse HEAD)" != "${BEFORE}" && -z "${MH_UPDATE_REEXEC:-}" ]]; then
        # This script and lib.sh were loaded from the old code: start again with the new ones,
        # so the helpers and the templates they render always come from the same version.
        echo "  ✓ fetched $(git_ describe --tags --always 2>/dev/null); continuing with its updater"
        ARGS=(); skip=no
        for a in "${ORIG_ARGS[@]}"; do
            if [[ "${skip}" == yes ]]; then skip=no; continue; fi
            case "${a}" in
                --ref) skip=yes ;;              # its value follows
                --ref=*|--no-fetch) ;;
                *) ARGS+=("${a}") ;;
            esac
        done
        export MH_UPDATE_REEXEC=1
        exec bash "${SCRIPT_DIR}/update.sh" --no-fetch "${ARGS[@]}"
    fi
fi
if git_ rev-parse --git-dir > /dev/null 2>&1 && [[ -n "$(git_ status --porcelain -- panel installer)" && "${FORCE}" != "yes" ]]; then
    die "the checkout has local changes in panel/ or installer/ (commit/stash them, or use --force)"
fi
# Nothing from the new code runs before this point.
if release_signing_required; then
    if [[ "${ALLOW_UNSIGNED}" == "yes" ]]; then
        warn "updating WITHOUT checking the release signature (--allow-unsigned)"
    else
        git_ rev-parse --git-dir > /dev/null 2>&1 || die "signed releases are required (${RELEASE_SIGNERS}) but ${REPO_DIR} isn't a git checkout"
        [[ -z "$(git_ status --porcelain -- panel installer edge-firewall)" ]] || die "signed releases are required: the checkout has local changes in panel/, installer/ or edge-firewall/, which no signature covers"
        HEAD_TAG="$(release_head_verified)" || die "this checkout isn't at a release tag signed by a key in ${RELEASE_SIGNERS} (update to a signed tag, or --allow-unsigned if you must)"
        ok "the checkout is ${HEAD_TAG}, signed by an allowed release key"
    fi
else
    warn "releases aren't signature-checked: list your release keys in ${RELEASE_SIGNERS} (docs/OPERATIONS.md, Signed releases)"
fi

# The new code reads the server's config (with new defaults) to tell us its settings.
PHP_BIN="${MH_PHP:-}"
if [[ -z "${PHP_BIN}" ]]; then
    PHP_BIN="/usr/bin/php${PANEL_PHP}"
    [[ -n "${PANEL_PHP}" && -x "${PHP_BIN}" ]] || PHP_BIN="$(command -v php)"
fi
NEW_MH=("${PHP_BIN}" "${REPO_DIR}/panel/bin/mh")
cfg() { "${NEW_MH[@]}" config-get "$1"; }
read -r -a PHP_LIST <<< "$(cfg php.versions)"
PANEL_PHP="${PANEL_PHP:-${PHP_LIST[0]}}"
[[ -n "${MH_PHP:-}" ]] || PHP_BIN="/usr/bin/php${PANEL_PHP}"
NEW_MH=("${PHP_BIN}" "${REPO_DIR}/panel/bin/mh")
INSTALLED_MH=("${PHP_BIN}" "${INSTALL_DIR}/bin/mh")
if [[ -z "${FIREWALL}" ]]; then
    FIREWALL=no
    grep -q -- '--firewall' /etc/systemd/system/managehost-cloudflare-ips.service 2>/dev/null && FIREWALL=yes
fi
ALLOWLIST="$(cfg firewall.allowlist)"
BACKUP_SCHEDULE="$(cfg backups.schedule)"
BACKUPS_ENABLED="$(cfg backups.enabled)"
DB_NAME="$(cfg db.name)"
[[ "${DB_NAME}" =~ ^[A-Za-z0-9_]+$ ]] || die "unexpected database name: ${DB_NAME}"

OLD_VERSION="$(cat "${INSTALL_DIR}/VERSION" 2>/dev/null || echo 0.1.0)"
NEW_VERSION="$(cat "${REPO_DIR}/panel/VERSION")"
ok "installed: v${OLD_VERSION} in ${INSTALL_DIR} · checkout: v${NEW_VERSION}$(git_ describe --tags --always 2>/dev/null | sed 's/^/ (/;s/$/)/')"
if [[ "${OLD_VERSION}" == "${NEW_VERSION}" && "${FORCE}" != "yes" ]]; then
    ok "already up to date (use --force to re-apply)"
    exit 0
fi
if [[ "$(printf '%s\n%s\n' "${OLD_VERSION}" "${NEW_VERSION}" | sort -V | head -1)" == "${NEW_VERSION}" && "${OLD_VERSION}" != "${NEW_VERSION}" && "${FORCE}" != "yes" ]]; then
    die "v${NEW_VERSION} is older than the installed v${OLD_VERSION} (use --force to downgrade)"
fi

install -d -m 0700 /var/backups/managehost
# Hold the backup lock for the whole update so a scheduled backup can't start mid-way.
exec 9> /var/backups/managehost/.lock
flock -n 9 || die "a backup is running right now; try again when it finishes"

lint_errors="$(find "${REPO_DIR}/panel" -name '*.php' -print0 | xargs -0 -n1 "${PHP_BIN}" -l 2>&1 | grep -v '^No syntax errors' || true)"
[[ -z "${lint_errors}" ]] || die "the new code does not pass PHP ${PANEL_PHP} lint:"$'\n'"${lint_errors}"
"${PHP_BIN}" -l "${REPO_DIR}/panel/bin/mh" > /dev/null || die "panel/bin/mh does not pass lint"
ok "new code passes PHP ${PANEL_PHP} lint"


# -------------------------------------------------------------------- snapshot
step "Snapshotting the current installation"
SNAP="/var/backups/managehost/updates/$(date -u +%Y%m%d-%H%M%S)-v${OLD_VERSION}-to-v${NEW_VERSION}"
install -d -m 0700 "${SNAP}"
mysqldump --single-transaction --set-gtid-purged=OFF --add-drop-database --routines --databases "${DB_NAME}" | gzip > "${SNAP}/panel-db.sql.gz"
tar -czf "${SNAP}/code.tar.gz" -C "${INSTALL_DIR}" .
mapfile -t MANAGED < <(managed_paths)
existing=()
for f in "${MANAGED[@]}" "${MH_ETC}/install.env"; do [[ -e "${f}" ]] && existing+=("${f#/}"); done
tar -czf "${SNAP}/system.tar.gz" -C / "${existing[@]}"
printf '%s\n' "${existing[@]}" > "${SNAP}/system-files.txt"
ok "saved to ${SNAP}"

# ---------------------------------------------------------------- rollback
rollback() {
    local reason="$1"
    trap - ERR
    die() { echo "${c_err}error:${c_off} $*" >&2; exit 1; }
    set +e
    echo
    echo "${c_err}Update failed:${c_off} ${reason}"
    step "Rolling back to v${OLD_VERSION}"
    find "${INSTALL_DIR}" -mindepth 1 -delete
    tar -xzf "${SNAP}/code.tar.gz" -C "${INSTALL_DIR}" && ok "code restored"
    gunzip -c "${SNAP}/panel-db.sql.gz" | mysql && ok "panel database restored"
    for f in "${MANAGED[@]}"; do
        grep -qxF "${f#/}" "${SNAP}/system-files.txt" || rm -f "${f}"   # files the update created
    done
    tar -xzf "${SNAP}/system.tar.gz" -C / && ok "system configuration restored"
    # The update that first added the CIS settings: put back the files it commented out.
    if ! grep -qxF etc/sysctl.d/60-managehost-cis.conf "${SNAP}/system-files.txt"; then
        for f in /etc/sysctl.conf.mh-pre-cis /etc/sysctl.d/*.mh-pre-cis /etc/ufw/sysctl.conf.mh-pre-cis /etc/default/grub.mh-pre-cis; do
            [[ -f "${f}" ]] && mv -f "${f}" "${f%.mh-pre-cis}"
        done
        [[ -f /etc/default/grub ]] && command -v update-grub > /dev/null && update-grub > /dev/null 2>&1
        sysctl -q --system > /dev/null 2>&1
    fi
    reload_services > /dev/null 2>&1
    svc start managehost-worker > /dev/null 2>&1
    svc start managehost-agent > /dev/null 2>&1 || true
    rm -f "${MH_STATE}/maintenance"
    "${INSTALLED_MH[@]}" audit panel.update_failed "v${OLD_VERSION} -> v${NEW_VERSION}: ${reason}" > /dev/null 2>&1
    echo
    echo "Rolled back to v${OLD_VERSION}. The panel is back online. Snapshot kept at ${SNAP}."
    exit 1
}
trap 'rollback "command failed at line ${LINENO}: ${BASH_COMMAND}"' ERR
# From here on, any fatal error (including validation failures inside lib.sh) rolls back.
die() { rollback "$*"; }
fail_point() { [[ "${MH_UPDATE_SIMULATE_FAILURE:-}" == "$1" ]] && rollback "simulated failure at ${1} (test)"; return 0; }

# ------------------------------------------------------------------ update
step "Updating v${OLD_VERSION} → v${NEW_VERSION}"
ensure_packages supervisor redis-server acl python3 nftables dnsmasq-base
install_waf_packages
MH_ROLE="$("${INSTALLED_MH[@]}" config-get node.role 2>/dev/null || echo control)" install_security_tools
ensure_composer
ensure_wpcli
ensure_php_optional "${PHP_LIST[@]}"
ensure_runtime_dirs
printf '{"since":"%s","from":"%s","to":"%s"}\n' "$(date -u +%FT%TZ)" "${OLD_VERSION}" "${NEW_VERSION}" > "${MH_STATE}/maintenance"
chmod 0644 "${MH_STATE}/maintenance"
ok "panel in maintenance mode (hosted sites are not affected)"
svc stop managehost-worker
svc stop managehost-agent > /dev/null 2>&1 || true
ok "worker stopped (any running job was allowed to finish)"

deploy_code "${REPO_DIR}/panel" "${INSTALL_DIR}"
ok "code deployed to ${INSTALL_DIR}"
NEW_BACKUP_KEY=""
ensure_secrets "${PHP_BIN}"
apply_system_config
ok "system configuration re-applied and validated"
repair_percona_tuning
ensure_mysql_table_cache
configure_binlog
configure_connect_errors
fail_point after-config
"${INSTALLED_MH[@]}" migrate | sed 's/^/  /'
fail_point after-migrate
"${INSTALLED_MH[@]}" sites refresh-vhosts | sed 's/^/  /'
"${INSTALLED_MH[@]}" vault --ensure > /dev/null
if [[ "$("${INSTALLED_MH[@]}" config-get node.role 2>/dev/null)" != "node" ]]; then
    "${INSTALLED_MH[@]}" panel-ssl --vhost-only | sed 's/^/  /'
    # New or changed Cloudflare rules reach every zone now (a failure here never fails the update).
    { "${INSTALLED_MH[@]}" security sync --all 2>&1 || echo "could not re-apply Cloudflare rules now: run 'mh security sync --all' later"; } | sed 's/^/  /'
    { "${INSTALLED_MH[@]}" tls sync --all 2>&1 || echo "could not check TLS 1.3 on every zone now: run 'mh tls sync --all' later"; } | sed 's/^/  /'
    { "${INSTALLED_MH[@]}" origin-pulls --all 2>&1 || echo "could not check Authenticated Origin Pulls now: run 'mh origin-pulls --all' later"; } | sed 's/^/  /'
    # The control database's certificate from the platform CA (renewed when due); nodes then verify it.
    { "${INSTALLED_MH[@]}" db-tls setup 2>&1 || echo "could not set up the database certificate now: run 'mh db-tls setup' later"; } | sed 's/^/  /'
    build_edge_firewall "${REPO_DIR}/edge-firewall" "$("${INSTALLED_MH[@]}" config-get edge_firewall.katapult.build_dir 2>/dev/null || true)" || warn "could not build the WILDYE Firewall for edge servers"
fi
# App database users: table changes only in deploy windows unless a database is set to 'always'.
{ "${INSTALLED_MH[@]}" db-grants 2>&1 || echo "could not re-apply database rights now: run 'mh db-grants' later"; } | sed 's/^/  /'
if [[ "$("${INSTALLED_MH[@]}" config-get node.role 2>/dev/null)" == "node" ]]; then
    # Backups go through the control server now: no storage credentials stay on this server.
    "${INSTALLED_MH[@]}" backup scrub-credentials | sed 's/^/  /'
fi
reload_services
svc start managehost-worker
[[ -f /etc/systemd/system/managehost-agent.service ]] && svc start managehost-agent
ok "services reloaded, worker started"

# ------------------------------------------------------------------- health
step "Health check"
fail_point health
"${INSTALLED_MH[@]}" health | sed 's/^/  /' || rollback "health check failed"
for unit in nginx "php${PANEL_PHP}-fpm" managehost-worker; do
    svc is-active --quiet "${unit}" || rollback "${unit} is not running"
done
ok "nginx, php${PANEL_PHP}-fpm and managehost-worker are running"

trap - ERR
die() { echo "${c_err}error:${c_off} $*" >&2; exit 1; }   # the update succeeded; no rollback past this point
rm -f "${MH_STATE}/maintenance"
write_install_env
"${INSTALLED_MH[@]}" audit panel.update "v${OLD_VERSION} -> v${NEW_VERSION}" > /dev/null
"${INSTALLED_MH[@]}" update-check > /dev/null 2>&1 || true
# The update changed the panel's code and configuration: that's the new integrity baseline.
if command -v aide > /dev/null; then
    echo "  taking a new file integrity baseline (a minute or two)"
    "${INSTALLED_MH[@]}" integrity accept --reason="update to v${NEW_VERSION}" > /dev/null 2>&1 || warn "could not take a new integrity baseline: run 'mh integrity accept' before the daily check"
fi
# Keep the five most recent snapshots.
find /var/backups/managehost/updates -mindepth 1 -maxdepth 1 -type d | sort | head -n -5 | xargs -r rm -rf

cat <<DONE

${c_ok}ManageHost updated to v${NEW_VERSION}.${c_off}
  Snapshot (for manual rollback): ${SNAP}
DONE
if [[ -n "${NEW_BACKUP_KEY}" ]]; then
    cat <<KEY

${c_warn}A backup encryption key was created (backups are new in this version):${c_off}
  ${NEW_BACKUP_KEY}
Store it in your password manager. Configure S3 in ${MH_ETC}/secrets.php and set
backups.enabled in ${MH_ETC}/config.php to turn off-site backups on.
KEY
fi
