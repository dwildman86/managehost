#!/usr/bin/env bash
# ManageHost on a WILDYE edge server (wildye-firewall), added in place: the edge keeps serving.
# A small agent only: it reports health, checks the edge program and the kernel rules, makes
# sure security updates install by themselves, sends the logs to the control server, and runs
# OS updates (never a reboot) and administrators' logins that are started from the panel.
#
# It does not change the edge's config, keys, nftables rules or the edge program: those stay
# with wildye-firewall and ManageHost's signed config. Sites can't be placed on this server.
#
#   On the control server:  sudo mh edge agent <edge name>     (prints the command below)
#   On the edge server:     curl -fsS https://<panel>/enrol/<id>/<token>/edge-agent | sudo bash
#
#   Updating the agent later (from a newer ManageHost release on this server):
#                           sudo bash installer/edge-agent.sh --update
set -euo pipefail

JOIN=""
UPDATE="no"
REGISTER=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --join) JOIN="$2"; shift 2 ;;
        --join=*) JOIN="${1#--join=}"; shift ;;
        --register) REGISTER="$2"; shift 2 ;;
        --register=*) REGISTER="${1#--register=}"; shift ;;
        --update) UPDATE="yes"; shift ;;
        -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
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
    die "pass --join=<bundle> (from: mh edge agent <name> on the control server), or --update"
fi
if [[ "${UPDATE}" == "yes" && ! -f "${CONFIG}" ]]; then
    die "${CONFIG} is missing: this server hasn't joined yet (use --join)"
fi
command -v wfw > /dev/null || die "wildye-firewall isn't installed here: this installer is for WILDYE edge servers"
if [[ -f "${CONFIG}" && "${UPDATE}" == "no" ]] && grep -q "'role' => 'control'" "${CONFIG}"; then
    die "this is a ManageHost control server, not an edge server"
fi

step "Installing what the agent needs (PHP command line only)"
apt-get update -qq
# Ubuntu's own PHP: no web server, no PHP-FPM, nothing that listens.
apt-get install -y -qq php-cli php-mysql php-curl php-mbstring php-xml rsync ca-certificates chrony auditd openscap-scanner xz-utils unattended-upgrades > /dev/null
command -v php > /dev/null || die "php didn't install"
php -r 'exit(function_exists("sodium_crypto_box_seal") && extension_loaded("pdo_mysql") ? 0 : 1);' || die "PHP is missing sodium or pdo_mysql"
ok "$(php -r 'echo "PHP ", PHP_VERSION;')"
systemctl enable --now chrony > /dev/null 2>&1 || warn "chrony did not start"
systemctl enable --now auditd > /dev/null 2>&1 || true
configure_audit_retention

step "Security updates by themselves"
# Edges set up before December 2026 never had these turned on. No automatic reboots: the
# Edge page restarts edges one at a time, out of DNS, so visitors aren't cut off.
printf '%s\n' '// Written by ManageHost: security fixes install by themselves each day (no automatic reboots).' 'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Unattended-Upgrade "1";' > /etc/apt/apt.conf.d/20auto-upgrades
chmod 0644 /etc/apt/apt.conf.d/20auto-upgrades
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer > /dev/null 2>&1 || warn "the apt timers didn't start"
ok "unattended-upgrades on"

step "CIS Level 1 hardening (docs/CIS-PLAN.md)"
cis_agent_server
ok "Phases A, D and E applied"

step "Installing the agent to ${INSTALL_DIR}"
id managehost > /dev/null 2>&1 || useradd --system --home-dir /var/lib/managehost --shell /usr/sbin/nologin managehost
install -d -m 0750 -o root -g managehost "${MH_ETC}"
install -d -m 0700 -o root -g root /var/lib/managehost /var/lib/managehost/edge-agent
deploy_code "${REPO_DIR}/panel" "${INSTALL_DIR}"
ok "ManageHost $(cat "${INSTALL_DIR}/VERSION")"
# `sudo mh …` on this server too (CIS Phase B's automatic SSH revert runs /usr/local/bin/mh).
ln -sf "${INSTALL_DIR}/bin/mh" /usr/local/bin/mh

if [[ -n "${JOIN}" ]]; then
    step "Joining the control server"
    JOIN_OUTPUT="$(MH_CONFIG="${CONFIG}" php "${INSTALL_DIR}/bin/mh" node join "${JOIN}" --force)"
    grep -q "'kind' => 'edge'" "${CONFIG}" || die "that bundle isn't for an edge server: run mh edge agent <name> on the control server"
    echo "${JOIN_OUTPUT}" | sed 's/^/  /'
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
render managehost-edge-agent.service /etc/systemd/system/managehost-edge-agent.service "PANEL_DIR=${INSTALL_DIR}"
systemctl daemon-reload
systemctl enable managehost-edge-agent.service > /dev/null 2>&1
systemctl restart managehost-edge-agent.service
sleep 3
if systemctl is-active --quiet managehost-edge-agent.service; then
    ok "managehost-edge-agent is running"
else
    warn "managehost-edge-agent isn't running yet: journalctl -u managehost-edge-agent (approve the server first if it can't reach the control database)"
fi
MH_CONFIG="${CONFIG}" php "${INSTALL_DIR}/bin/mh" edge-agent --once > /dev/null 2>&1 && ok "edge checked" || warn "the first check failed (the control database may not accept this server until it's approved)"
trap - ERR
echo
echo "${c_ok}Done.${c_off} This edge reports to the control panel. The edge program was not restarted."
[[ -n "${JOIN}" && -z "${REGISTER}" ]] && echo "Approve it on the control server with the key printed above."
exit 0
