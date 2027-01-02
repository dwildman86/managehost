#!/usr/bin/env bash
# ManageHost on an API email server (GhostParse). A small agent only: it reports health,
# checks the mail stack, sends the logs to the control server, and runs OS updates and
# GhostParse release installs that are started from the panel.
#
# It does not install or change Nginx, MySQL, Postfix or the firewall: GhostParse's own
# installer set those up and keeps them. Sites can't be placed on this server.
#
#   In place, one command:  sudo mh email agent mail1 --ipv4=<public IPv4>   (on control; prints a curl | sudo bash for the email server)
#   Or by hand:
#   On the control server:  sudo mh node add --kind=email --name=mail1 --ipv4=<public IPv4> [--private-ip=<private>]
#   On the email server:    sudo bash installer/email-agent.sh --join=<bundle>
#   Then approve it:        Servers → mail1 → paste the key it printed (or mh node approve <id> --key=<key>)
#
#   Updating the agent later (from a newer ManageHost release on this server):
#                           sudo bash installer/email-agent.sh --update
set -euo pipefail

JOIN=""
UPDATE="no"
APP_DIR=""
REGISTER=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --join) JOIN="$2"; shift 2 ;;
        --join=*) JOIN="${1#--join=}"; shift ;;
        --register) REGISTER="$2"; shift 2 ;;
        --register=*) REGISTER="${1#--register=}"; shift ;;
        --update) UPDATE="yes"; shift ;;
        --app-dir) APP_DIR="$2"; shift 2 ;;
        --app-dir=*) APP_DIR="${1#--app-dir=}"; shift ;;
        -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=installer/lib.sh
. "${SCRIPT_DIR}/lib.sh"
INSTALL_DIR="${INSTALL_DIR:-/opt/managehost}"
CONFIG="${MH_ETC}/config.php"
export DEBIAN_FRONTEND=noninteractive
trap 'die "stopped at line ${LINENO}: ${BASH_COMMAND}"' ERR

[[ ${EUID} -eq 0 ]] || die "run this as root (sudo)"
. /etc/os-release
[[ "${ID}" == "ubuntu" ]] || die "Ubuntu is required (found ${PRETTY_NAME})"
if [[ "${UPDATE}" == "no" && -z "${JOIN}" ]]; then
    die "pass --join=<bundle> (from: mh node add --kind=email on the control server), or --update"
fi
if [[ "${UPDATE}" == "yes" && ! -f "${CONFIG}" ]]; then
    die "${CONFIG} is missing: this server hasn't joined yet (use --join)"
fi
if [[ -f "${CONFIG}" && "${UPDATE}" == "no" ]] && grep -q "'role' => 'control'" "${CONFIG}"; then
    die "this is a ManageHost control server, not an email server"
fi

step "Installing what the agent needs (PHP command line only)"
apt-get update -qq
# Ubuntu's own PHP: no web server, no PHP-FPM, nothing that listens.
apt-get install -y -qq php-cli php-mysql php-curl php-mbstring php-xml rsync ca-certificates chrony auditd openscap-scanner xz-utils > /dev/null
command -v php > /dev/null || die "php didn't install"
php -r 'exit(function_exists("sodium_crypto_box_seal") && extension_loaded("pdo_mysql") ? 0 : 1);' || die "PHP is missing sodium or pdo_mysql"
ok "$(php -r 'echo "PHP ", PHP_VERSION;')"
systemctl enable --now chrony > /dev/null 2>&1 || warn "chrony did not start"
systemctl enable --now auditd > /dev/null 2>&1 || true
configure_audit_retention

step "CIS Level 1 hardening (docs/CIS-PLAN.md)"
cis_agent_server
ok "Phases A, D and E applied"

step "Installing the agent to ${INSTALL_DIR}"
id managehost > /dev/null 2>&1 || useradd --system --home-dir /var/lib/managehost --shell /usr/sbin/nologin managehost
install -d -m 0750 -o root -g managehost "${MH_ETC}"
install -d -m 0700 -o root -g root /var/lib/managehost /var/lib/managehost/email-agent
deploy_code "${REPO_DIR}/panel" "${INSTALL_DIR}"
ok "ManageHost $(cat "${INSTALL_DIR}/VERSION")"
# `sudo mh …` on this server too (CIS Phase B's automatic SSH revert runs /usr/local/bin/mh).
ln -sf "${INSTALL_DIR}/bin/mh" /usr/local/bin/mh

if [[ -n "${JOIN}" ]]; then
    step "Joining the control server"
    JOIN_OUTPUT="$(MH_CONFIG="${CONFIG}" php "${INSTALL_DIR}/bin/mh" node join "${JOIN}" --force)"
    grep -q "'kind' => 'email'" "${CONFIG}" || die "that bundle isn't for an email server: run mh node add --kind=email on the control server"
    echo "${JOIN_OUTPUT}" | sed 's/^/  /'
fi
if [[ -n "${APP_DIR}" ]]; then
    [[ -f "${APP_DIR}/package.json" ]] || die "${APP_DIR} doesn't hold GhostParse (no package.json)"
    php -r '$f = $argv[1]; $c = require $f; $c["email"]["app_dir"] = $argv[2]; file_put_contents($f, "<?php\n// ManageHost node agent. Written by `mh node join`; holds no Cloudflare credentials.\nreturn " . var_export($c, true) . ";\n");' "${CONFIG}" "${APP_DIR}"
fi

if [[ -n "${REGISTER}" ]]; then
    step "Registering with the control server"
    KEY=""
    for i in $(seq 1 40); do
        if OUT="$(MH_CONFIG="${CONFIG}" php "${INSTALL_DIR}/bin/mh" vault 2>&1)"; then
            KEY="$(sed -n 's/^node public key: *//p' <<< "${OUT}")"
            [[ -n "${KEY}" ]] && break
        fi
        echo "  control database not reachable yet (${i}): $(tail -n 1 <<< "${OUT}")"; sleep 15
    done
    [[ -n "${KEY}" ]] || die "could not reach the control database: check port 3306 from this server to control (ufw on control, Katapult firewall)"
    curl -fsS --retry 3 -X POST --data-urlencode "key=${KEY}" "${REGISTER}/key" > /dev/null
    ok "approved"
fi

step "Starting the agent"
render managehost-email-agent.service /etc/systemd/system/managehost-email-agent.service "PANEL_DIR=${INSTALL_DIR}"
systemctl daemon-reload
systemctl enable managehost-email-agent.service > /dev/null 2>&1
systemctl restart managehost-email-agent.service
sleep 3
if systemctl is-active --quiet managehost-email-agent.service; then
    ok "managehost-email-agent is running"
else
    warn "managehost-email-agent isn't running yet: journalctl -u managehost-email-agent (approve the server first if it can't reach the control database)"
fi
MH_CONFIG="${CONFIG}" php "${INSTALL_DIR}/bin/mh" email-agent --once > /dev/null 2>&1 && ok "mail stack checked" || warn "the first check failed (the control database may not accept this server until it's approved)"
trap - ERR
echo
echo "${c_ok}Done.${c_off} This server reports to the control panel as an API email server."
[[ -n "${JOIN}" && -z "${REGISTER}" ]] && echo "Approve it on the control server with the key printed above."
exit 0
