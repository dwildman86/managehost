#!/usr/bin/env bash
#
# End-to-end test of installer/update.sh, upgrading a server laid out like the
# FIRST release (commit 378b744, v0.1.0) to the current checkout.
#
#   sudo bash panel/tests/update-test.sh
#
# Needs root, MySQL/Percona (root over auth_socket), nginx, php-fpm, sshd and
# fail2ban. It writes to /etc/nginx, /etc/ssh, /etc/fail2ban, /etc/php and /opt:
# run it only in a throwaway VM or container. systemctl is replaced by a stub.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OLD_REF="${OLD_REF:-378b744}"
WORK="$(mktemp -d /tmp/mh-update-test.XXXX)"
INSTALL_DIR=/opt/mh-update-test
export MH_ETC="${WORK}/etc"
export MH_SYSTEMCTL="${WORK}/systemctl"
export MH_CONFIG="${MH_ETC}/config.php"
DB=managehost_updtest
PHP_V="$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;')"
PASS=0; FAIL=0

check() { # check "description" command...
    local desc="$1"; shift
    if "$@" > /dev/null 2>&1; then PASS=$((PASS + 1)); echo "  ✓ ${desc}"; else FAIL=$((FAIL + 1)); echo "  ✗ ${desc}"; fi
}
mysql_q() { mysql -N -e "$1" "${DB}" 2>/dev/null; }

# systemctl stub: records calls, reports every unit as active.
cat > "${MH_SYSTEMCTL}" <<EOF
#!/bin/sh
echo "\$*" >> "${WORK}/systemctl.log"
exit 0
EOF
chmod +x "${MH_SYSTEMCTL}"

managed_cleanup() {
    rm -f /etc/nginx/conf.d/managehost.conf /etc/ssh/sshd_config.d/10-managehost.conf \
          /etc/fail2ban/jail.d/managehost.conf /etc/fail2ban/filter.d/managehost-*.conf /etc/fail2ban/action.d/managehost-cloudflare.conf \
          /etc/systemd/system/managehost-*.service /etc/systemd/system/managehost-*.timer /etc/logrotate.d/managehost \
          /etc/php/*/fpm/pool.d/managehost-panel.conf /var/lib/managehost-state/maintenance
}

# Lay out a server exactly as the v0.1.0 installer left it.
setup_old_install() {
    managed_cleanup
    rm -rf "${INSTALL_DIR}" "${MH_ETC}" /var/backups/managehost/updates
    mkdir -p "${INSTALL_DIR}" "${MH_ETC}"
    git -C "${REPO}" archive "${OLD_REF}" panel | tar -x -C "${WORK}"
    cp -a "${WORK}/panel/." "${INSTALL_DIR}/" && rm -rf "${WORK}/panel"
    ln -sf "${INSTALL_DIR}/bin/mh" /usr/local/bin/mh
    # v0.1.0's nginx drop-in (so rollback has an old file to restore).
    git -C "${REPO}" show "${OLD_REF}:installer/templates/nginx-managehost.conf" \
        | sed -e '/^ssl_protocols/d' -e '/^ssl_prefer_server_ciphers/d' -e '/^gzip on;/d' > /etc/nginx/conf.d/managehost.conf
    echo "# v0.1.0 marker" >> /etc/nginx/conf.d/managehost.conf
    cat > "${MH_CONFIG}" <<PHP
<?php
// Config as written by the v0.1.0 installer (no ssh/backup/firewall keys).
return [
    'app' => ['name' => 'ManageHost', 'panel_domain' => 'panel.update-test.example', 'timezone' => 'UTC', 'debug' => false, 'secure_cookies' => true, 'session_lifetime' => 7200],
    'db' => ['host' => '127.0.0.1', 'port' => 3306, 'socket' => '/var/run/mysqld/mysqld.sock', 'name' => '${DB}', 'user' => 'root', 'password' => ''],
    'provisioner' => ['mysql_socket' => '/var/run/mysqld/mysqld.sock', 'mysql_user' => 'root', 'mysql_password' => ''],
    'cloudflare' => ['account_id' => 'acct', 'api_token' => 'token', 'origin_ca_key' => '', 'authenticated_origin_pulls' => true],
    'server' => ['ipv4' => '203.0.113.10', 'ipv6' => ''],
    'php' => ['versions' => ['${PHP_V}'], 'max_children' => 10],
    'sites' => ['backup_on_delete' => true],
    'paths' => ['sites_root' => '/home/sites', 'nginx_sites' => '/etc/nginx/managehost/sites', 'ssl' => '${MH_ETC}/ssl', 'backups' => '/var/backups/managehost'],
];
PHP
    mysql -e "DROP DATABASE IF EXISTS ${DB}; CREATE DATABASE ${DB};"
    "php${PHP_V}" "${INSTALL_DIR}/bin/mh" migrate > /dev/null
    "php${PHP_V}" "${INSTALL_DIR}/bin/mh" create-admin --email=keep-me@example.test --name="Existing Admin" --password=correcthorse123 > /dev/null
    mysql_q "INSERT INTO sites (user_id, domain, system_user, php_version, status, created_at) VALUES (1, 'existing.example', 'mh_site1', '${PHP_V}', 'active', UTC_TIMESTAMP())"
    : > "${WORK}/systemctl.log"
}

echo "== Scenario 1: v0.1.0 → current, success"
setup_old_install
check "old install reports no VERSION file (v0.1.0)" test ! -f "${INSTALL_DIR}/VERSION"
bash "${REPO}/installer/update.sh" --no-fetch --force > "${WORK}/update1.log" 2>&1
code=$?
[[ ${code} -eq 0 ]] || { echo "--- update log ---"; cat "${WORK}/update1.log"; }
check "update exits 0" test "${code}" -eq 0
check "new code deployed (VERSION = $(cat "${REPO}/panel/VERSION"))" grep -qx "$(cat "${REPO}/panel/VERSION")" "${INSTALL_DIR}/VERSION"
check "migration 002 applied" test "$(mysql_q "SELECT COUNT(*) FROM migrations WHERE name='002_access_backups_security.sql'")" = 1
check "existing admin kept" test "$(mysql_q "SELECT COUNT(*) FROM users WHERE email='keep-me@example.test'")" = 1
check "existing site kept, gains ssh_mode column" test "$(mysql_q "SELECT ssh_mode FROM sites WHERE domain='existing.example'")" = disabled
check "config.php untouched" grep -q "v0.1.0 installer" "${MH_CONFIG}"
check "secrets.php created with mode 600" test "$(stat -c %a "${MH_ETC}/secrets.php")" = 600
check "install.env written" grep -q "^INSTALL_DIR=${INSTALL_DIR}" "${MH_ETC}/install.env"
check "sshd drop-in installed and valid" sshd -t
check "fail2ban jails installed" test -f /etc/fail2ban/jail.d/managehost.conf
check "nginx drop-in replaced by current template" bash -c "! grep -q 'v0.1.0 marker' /etc/nginx/conf.d/managehost.conf"
check "nginx config valid" nginx -t -q
check "panel PHP-FPM pool valid" "php-fpm${PHP_V}" -t
check "backup + update-check timers installed" test -f /etc/systemd/system/managehost-update-check.timer -a -f /etc/systemd/system/managehost-backup.timer
check "worker stopped before deploy, started after" bash -c "grep -n 'stop managehost-worker' '${WORK}/systemctl.log' | head -1 | cut -d: -f1 | xargs -I{} sh -c 'test {} -lt \$(grep -n \"start managehost-worker\" \"${WORK}/systemctl.log\" | tail -1 | cut -d: -f1)'"
check "maintenance mode switched off" test ! -e /var/lib/managehost-state/maintenance
check "snapshot taken (db + code + system)" bash -c "ls /var/backups/managehost/updates/*/panel-db.sql.gz /var/backups/managehost/updates/*/code.tar.gz /var/backups/managehost/updates/*/system.tar.gz"
check "update recorded in the audit log" test "$(mysql_q "SELECT COUNT(*) FROM audit_log WHERE action='panel.update'")" = 1
check "health check passes on the result" "php${PHP_V}" "${INSTALL_DIR}/bin/mh" health

echo "== Scenario 2: same version again is a no-op"
bash "${REPO}/installer/update.sh" --no-fetch > "${WORK}/update2.log" 2>&1
check "exits 0 with 'already up to date'" grep -q "already up to date" "${WORK}/update2.log"

echo "== Scenario 3: failure after migrations → automatic rollback"
setup_old_install
MH_UPDATE_SIMULATE_FAILURE=after-migrate bash "${REPO}/installer/update.sh" --no-fetch --force > "${WORK}/update3.log" 2>&1
code=$?
check "update exits 1" test "${code}" -eq 1
check "old code restored" test ! -f "${INSTALL_DIR}/VERSION"
check "database restored (no ssh_keys table, migration 002 gone)" test "$(mysql_q "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='${DB}' AND table_name='ssh_keys'")" = 0
check "data still there" test "$(mysql_q "SELECT COUNT(*) FROM sites WHERE domain='existing.example'")" = 1
check "old nginx drop-in restored" grep -q "v0.1.0 marker" /etc/nginx/conf.d/managehost.conf
check "files added by the update removed (sshd drop-in)" test ! -e /etc/ssh/sshd_config.d/10-managehost.conf
check "maintenance mode switched off" test ! -e /var/lib/managehost-state/maintenance
check "worker started again" grep -q "start managehost-worker" "${WORK}/systemctl.log"
check "log explains the rollback" grep -q "Rolled back to v0.1.0" "${WORK}/update3.log"

echo "== Scenario 4: invalid system config (nginx -t fails) → rollback"
setup_old_install
echo "this is not nginx syntax" > /etc/nginx/managehost/panel-broken.conf
bash "${REPO}/installer/update.sh" --no-fetch --force > "${WORK}/update4.log" 2>&1
code=$?
rm -f /etc/nginx/managehost/panel-broken.conf
check "update exits 1" test "${code}" -eq 1
check "reason reported" grep -q "nginx rejected the configuration" "${WORK}/update4.log"
check "old code restored" test ! -f "${INSTALL_DIR}/VERSION"
check "old nginx drop-in restored" grep -q "v0.1.0 marker" /etc/nginx/conf.d/managehost.conf

echo "== Scenario 5: refuses to run while a backup holds the lock"
setup_old_install
flock /var/backups/managehost/.lock sleep 5 &
sleep 0.5
bash "${REPO}/installer/update.sh" --no-fetch --force > "${WORK}/update5.log" 2>&1
code=$?
wait
check "update exits 1 without touching anything" test "${code}" -eq 1 -a ! -f "${INSTALL_DIR}/VERSION"
check "reason reported" grep -q "a backup is running" "${WORK}/update5.log"

# Clean up.
managed_cleanup
rm -rf "${INSTALL_DIR}" /var/backups/managehost/updates
rm -f /usr/local/bin/mh
mysql -e "DROP DATABASE IF EXISTS ${DB}"
echo
echo "${PASS} passed, ${FAIL} failed   (logs: ${WORK})"
[[ ${FAIL} -eq 0 ]]
