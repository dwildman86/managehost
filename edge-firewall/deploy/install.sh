#!/bin/sh
# Installs the edge on a fresh Ubuntu server, as root:
#   sh install.sh ./wfw-linux-amd64
# Leaves an existing config and keys alone, so it's safe to run again to upgrade.
set -eu
bin=${1:?usage: install.sh path/to/wfw}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

id wfw >/dev/null 2>&1 || useradd --system --home-dir /var/lib/wildye-firewall --shell /usr/sbin/nologin wfw
install -d -o wfw -g wfw -m 0700 /var/lib/wildye-firewall
install -d -o wfw -g wfw -m 0700 /etc/wildye-firewall
# In-place updates: the edge stages requests here; root keeps results and state apart.
install -d -o wfw -g wfw -m 0700 /var/lib/wildye-firewall/update
install -d -o root -g root -m 0755 /var/lib/wildye-firewall-update
# ManageHost's update key (base64 Ed25519), if given: WFW_UPDATE_PUB=... sh install.sh ...
if [ -n "${WFW_UPDATE_PUB:-}" ]; then
	printf '%s\n' "$WFW_UPDATE_PUB" > /etc/wildye-firewall-update.pub
	chmod 0644 /etc/wildye-firewall-update.pub
fi

# Check the new program before swapping it in.
"$bin" version >/dev/null
install -m 0755 "$bin" /usr/local/bin/wfw.new
mv /usr/local/bin/wfw.new /usr/local/bin/wfw

if [ ! -f /etc/wildye-firewall/config.json ]; then
	install -o wfw -g wfw -m 0600 "$here/config.example.json" /etc/wildye-firewall/config.json
	echo "Edit /etc/wildye-firewall/config.json (or let ManageHost write it), then: systemctl start wildye-firewall"
fi

install -m 0644 "$here/sysctl.conf" /etc/sysctl.d/90-wildye-firewall.conf
modprobe nf_conntrack 2>/dev/null || true
sysctl -q --system

apt-get install -y -q nftables unattended-upgrades >/dev/null
# Security fixes install by themselves each day. No automatic reboots: ManageHost shows when one is
# needed, and the edge is replaced (or rebooted) one at a time so the other keeps serving.
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
install -m 0644 "$here/nftables.conf" /etc/nftables.conf
nft -c -f /etc/nftables.conf
systemctl enable --now nftables >/dev/null
nft -f /etc/nftables.conf

install -m 0644 "$here/wildye-firewall.service" /etc/systemd/system/wildye-firewall.service
install -m 0644 "$here/wildye-firewall-update.service" /etc/systemd/system/wildye-firewall-update.service
install -m 0644 "$here/wildye-firewall-update.path" /etc/systemd/system/wildye-firewall-update.path
systemctl daemon-reload
systemctl enable wildye-firewall >/dev/null
systemctl enable --now wildye-firewall-update.path >/dev/null
if wfw check -config /etc/wildye-firewall/config.json >/dev/null 2>&1 && systemctl is-active -q wildye-firewall; then
	systemctl restart wildye-firewall
fi
echo "installed: $(wfw version)"
