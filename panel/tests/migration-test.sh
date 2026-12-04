#!/usr/bin/env bash
#
# End-to-end test of installer/migrate.sh: a real ManageHost control server with
# four sites (a database-backed shop, SFTP + cron + a queue worker, a 404 API,
# a suspended site) is moved to a fresh Ubuntu 26.04 server over SSH, logging in
# with a password as a sudo user. The cut-over is rolled back once and run
# again, then DNS is switched and both servers are checked.
#
#   sudo bash panel/tests/migration-test.sh
#
# Needs Docker with the ubuntu:26.04 image, php and moto_server (S3 stand-in) on
# the host. Cloudflare is the in-memory fake served over HTTP. Behind an HTTPS
# proxy, set MH_E2E_PROXY (reachable from containers) and MH_E2E_CA (its CA).
# Network storage (NFS) is not covered: it needs NFS in the kernel.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d /tmp/mh-migration-test.XXXX)"
GW="$(ip -4 addr show docker0 | awk '/inet / {sub("/.*", "", $2); print $2; exit}')"
GW="${GW:-172.17.0.1}"
export GW
CF="http://${GW}:8787/client/v4"
PASS=0; FAIL=0
check() { # check "description" command...
    local desc="$1"; shift
    if "$@" > /dev/null 2>&1; then PASS=$((PASS + 1)); echo "  ✓ ${desc}"; else FAIL=$((FAIL + 1)); echo "  ✗ ${desc}"; fi
}
on() { local c="$1"; shift; docker exec "${c}" bash -c "$*"; }
dns() { curl -s "http://${GW}:8787/__dump" | php -r '$d = json_decode(stream_get_contents(STDIN), true); foreach ($d["records"] as $z => $rs) foreach ($rs as $r) echo $r["type"], " ", $r["name"], " ", $r["content"], "\n";'; }
export -f dns
cleanup() {
    if [[ ${FAIL} -gt 0 || -n "${MH_E2E_KEEP:-}" ]]; then
        echo "  (containers mhm-src and mhm-dst kept for inspection)"
    else
        docker rm -f mhm-src mhm-dst > /dev/null 2>&1
    fi
    [[ -n "${CF_PID:-}" ]] && kill "${CF_PID}" 2> /dev/null
    [[ -n "${S3_PID:-}" ]] && kill "${S3_PID}" 2> /dev/null
}
trap cleanup EXIT

echo "== Setting up (fake Cloudflare, S3, two Ubuntu 26.04 containers); logs in ${WORK}"
MH_FAKE_CF_STATE="${WORK}/cf.state" php -S "${GW}:8787" "${REPO}/panel/tests/migration/fake-cloudflare.php" > "${WORK}/cf.log" 2>&1 &
CF_PID=$!
if ! curl -s -o /dev/null "http://${GW}:9000/"; then
    moto_server -H 0.0.0.0 -p 9000 > "${WORK}/s3.log" 2>&1 &
    S3_PID=$!
fi
sleep 3
curl -s -X POST "http://${GW}:8787/__seed/zone?name=host.example" > /dev/null
curl -s -X PUT "http://${GW}:9000/mh-migrate" > /dev/null
ENVS=(-e "no_proxy=${GW},localhost,127.0.0.1")
VOLS=(-v "${REPO}:/src:ro")
if [[ -n "${MH_E2E_PROXY:-}" ]]; then ENVS+=(-e "https_proxy=${MH_E2E_PROXY}" -e "HTTPS_PROXY=${MH_E2E_PROXY}"); fi
if [[ -n "${MH_E2E_CA:-}" ]]; then VOLS+=(-v "${MH_E2E_CA}:/e2e-ca.crt:ro"); fi
for c in mhm-src mhm-dst; do
    docker rm -f "${c}" > /dev/null 2>&1
    docker run -d --name "${c}" --hostname "${c}" --privileged "${ENVS[@]}" "${VOLS[@]}" ubuntu:26.04 sleep infinity > /dev/null
    on "${c}" '
        export DEBIAN_FRONTEND=noninteractive
        [ -n "${HTTPS_PROXY:-}" ] && echo "Acquire::https::Proxy \"${HTTPS_PROXY}\";" > /etc/apt/apt.conf.d/90proxy
        apt-get update -qq && apt-get install -y -qq ca-certificates curl git rsync openssh-server openssh-client sudo iproute2 > /dev/null
        if [ -f /e2e-ca.crt ]; then cp /e2e-ca.crt /usr/local/share/ca-certificates/e2e.crt && update-ca-certificates > /dev/null 2>&1; fi
        install -m 0755 /src/panel/tests/migration/systemctl /usr/local/sbin/systemctl
        install -d -m 0755 /run/sshd' > "${WORK}/${c}-prep.log" 2>&1 || { echo "  could not prepare ${c} (see ${WORK}/${c}-prep.log)"; exit 1; }
done
SRC_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mhm-src)"
DST_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' mhm-dst)"
on mhm-dst 'useradd -m -s /bin/bash admin && echo "admin:Migr8-Test-Pass" | chpasswd
    echo "admin ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/admin && chmod 440 /etc/sudoers.d/admin && systemctl start ssh'

echo "== Installing the source control server (${SRC_IP}) and its sites"
on mhm-src "cp -a /src /root/managehost && cd /root/managehost && MH_CF_API_BASE=${CF} ./installer/install.sh \
    --panel-domain panel.host.example --admin-email admin@example.test --cf-account-id acct --cf-api-token test-token \
    --php-versions 8.4 --s3-endpoint http://${GW}:9000 --s3-region us-east-1 --s3-bucket mh-migrate \
    --s3-access-key testing --s3-secret-key testing" > "${WORK}/install.log" 2>&1
check "source installed (PHP 8.4 from packages.sury.org)" grep -q 'ManageHost is installed' "${WORK}/install.log"
on mhm-src 'cd /root/managehost/panel && php8.4 tests/migration/source-sites.php /opt/managehost' > "${WORK}/sites.json" 2> "${WORK}/sites.err"
check "four sites provisioned through the panel's worker" grep -q '"docs.example":"mh_site4"' "${WORK}/sites.json"
HASH_BEFORE="$(on mhm-src 'getent shadow mh_site2 | cut -d: -f2')"

echo "== Migrating up to the cut-over, then rolling back"
M="cd /root/managehost && MH_MIGRATE_PASSWORD=Migr8-Test-Pass ./installer/migrate.sh"
on mhm-src "${M} --step check --to admin@${DST_IP}" > "${WORK}/m-check.log" 2>&1
check "check: new server reachable with a password, as a sudo user" grep -q 'PHP for the new server: 8.4 8.6' "${WORK}/m-check.log"
on mhm-src "${M} --step backup && ${M} --step prepare && ${M} --step sync" > "${WORK}/m-prepare.log" 2>&1
check "backup: every site and the panel backed up off-site" grep -q 'every site and the panel are backed up' "${WORK}/m-prepare.log"
check "prepare: PHP 8.4 and 8.6 from packages.sury.org on the new server" on mhm-dst 'php8.6 -v && php8.4 -v'
check "prepare: OpenSSL 3.5 on the new server" on mhm-dst 'openssl version | grep -q "OpenSSL 3\.5"'
check "sync: site files copied while live" on mhm-dst 'test -f /home/sites/mh_site1/public/uploads.txt'
on mhm-src "${M} --step cutover --yes" > "${WORK}/m-cutover1.log" 2>&1
check "cut-over: every site answers on the new server as on the old" grep -q 'every site answers on the new server' "${WORK}/m-cutover1.log"
check "cut-over: old server frozen (read-only)" on mhm-src '[ "$(mysql -Nse "SELECT @@super_read_only")" = 1 ]'
on mhm-src "${M} --rollback" > "${WORK}/m-rollback.log" 2>&1
check "rollback: old databases writable again" on mhm-src '[ "$(mysql -Nse "SELECT @@super_read_only, @@read_only")" = "0	0" ]'
check "rollback: old cron and queue worker back" on mhm-src 'ls /etc/cron.d/managehost-mh-site2 && supervisorctl status | grep -q RUNNING'
check "rollback: old panel out of maintenance, worker running" on mhm-src '! test -f /var/lib/managehost-state/maintenance && systemctl is-active managehost-worker'
check "rollback: DNS untouched" bash -c "dns | grep -q 'A shop.example ${SRC_IP}'"
# A change made on the old server after the rollback must reach the new one on the next cut-over.
on mhm-src "mysql u2_store -e \"INSERT INTO orders VALUES (3, 'teacup')\""

echo "== Cut-over again, DNS switch and finish"
on mhm-src "${M} --step cutover --yes && ${M} --step dns --yes && ${M} --step finish" > "${WORK}/m-final.log" 2>&1
check "second cut-over and DNS switch completed" grep -q 'ManageHost now runs on' "${WORK}/m-final.log"
check "DNS: every A record for the old address moved" bash -c "dns | grep -q 'A shop.example ${DST_IP}' && dns | grep -q 'A panel.host.example ${DST_IP}' && ! dns | grep -q ' ${SRC_IP}\$'"
check "DNS: the www CNAME left as it was" bash -c "dns | grep -q 'CNAME www.shop.example shop.example'"
check "new: the row added after the rollback arrived" on mhm-dst '[ "$(mysql -Nse "SELECT COUNT(*) FROM u2_store.orders")" = 3 ]'
check "new: site users keep their IDs, groups and SFTP password" on mhm-dst "[ \"\$(id -u mh_site2)\" = 100002 ] && id -nG mh_site2 | grep -q mh-sftp && [ \"\$(getent shadow mh_site2 | cut -d: -f2)\" = '${HASH_BEFORE}' ]"
check "new: shop reads its database over its own account" on mhm-dst 'php8.4 /opt/managehost/bin/mh move probe | grep -q "\"shop.example\",\"status\":200"'
check "new: scheduler cron entry in place" on mhm-dst 'test -f /etc/cron.d/managehost-mh-site2'
check "new: queue worker running" on mhm-dst 'supervisorctl status | grep -q "queue.*RUNNING"'
check "new: suspended site stays suspended" on mhm-dst '[ "$(mysql -Nse "SELECT status FROM managehost.sites WHERE domain = \"docs.example\"")" = suspended ]'
check "new: config and server row carry the new address; PHP 8.6 listed" on mhm-dst "grep -q \"'ipv4' => '${DST_IP}'\" /etc/managehost/config.php && grep -q \"'8.6'\" /etc/managehost/config.php && [ \"\$(mysql -Nse 'SELECT public_ipv4 FROM managehost.servers WHERE id = 1')\" = ${DST_IP} ]"
check "new: post-quantum TLS at the origin" on mhm-dst 'grep -q X25519MLKEM768 /etc/nginx/managehost/tls.conf && nginx -t'
check "new: provisioning worker running, panel out of maintenance" on mhm-dst 'systemctl is-active managehost-worker && ! test -f /var/lib/managehost-state/maintenance'
check "new: backups work from the new server" on mhm-dst 'php8.4 /opt/managehost/bin/mh backup site 1'
check "new: no longer accepts a migration" on mhm-dst '! test -f /var/lib/managehost-state/migration-target'
check "new: the migration key removed" on mhm-dst '! grep -q managehost-migration /home/admin/.ssh/authorized_keys'
check "old: stays frozen, worker and cron off" on mhm-src '[ "$(mysql -Nse "SELECT @@super_read_only")" = 1 ] && ! ls /etc/cron.d/managehost-* && ! systemctl is-active managehost-worker'
check "old: a cut-over can't run again over the live new server" bash -c "! docker exec mhm-src bash -c '${M} --step cutover --yes' > '${WORK}/m-again.log' 2>&1"

echo
echo "${PASS} passed, ${FAIL} failed   (logs: ${WORK})"
[[ ${FAIL} -eq 0 ]]
