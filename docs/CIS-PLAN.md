# Plan: CIS Ubuntu Linux Benchmark, Level 1 – Server

Status: **plan only**. Nothing in this document has been applied to any server yet.

This plan covers bringing every ManageHost server (control, web nodes, database nodes, storage) to the CIS Ubuntu Linux Benchmark, Level 1 – Server profile. The GhostParse server is planned separately, on its own date, so that two platforms are never being changed at the same time.

The aim is to **measure, fix in small reversible steps, one server at a time, and keep proving it**. Score is not the aim in itself. Every rule we don't follow is written down with its reason.

---

## 1. Where we start

Many controls already exist in the installer (`installer/lib.sh`, `install.sh`) or in the panel:

| Area | Today | CIS L1 position |
|---|---|---|
| Time sync | chrony enabled | Meets (2.3.x) once sources and the `_chrony` user are checked |
| Audit | auditd on, `audit-managehost.rules` (41 rules), destructive-command tripwire | Partly meets: CIS wants its full rule set (4.1.3.x), log size, and actions when the disk is full |
| File integrity | AIDE with our own config, daily, alerting | Meets 6.3.x (CIS wants a daily check: we have one) |
| Firewall | ufw default deny in, allow OpenSSH; nftables egress table for sites; Katapult security group in front | Meets, with one documented exception (§4) |
| SSH | Site users: keys only, chrooted SFTP, no forwarding (v0.75.0). Port 22 only from the Katapult address list | Global settings still at Ubuntu defaults: biggest gap |
| Brute force | fail2ban; panel sign-in hardening | Not a CIS item; keep |
| Malware / IDS | ClamAV, Suricata, host scans, OVAL vulnerability scans (`oscap oval eval`) | Beyond L1 |
| Patching | `Patching.php`, update checks | Meets 1.2.x once unattended security updates are confirmed on every server |
| Logs | Shipped off-server (`LogShipper`), packed to S3 hourly, daily review (v0.74.0) | Meets intent of 4.2.x; journald/rsyslog file settings to check |
| umask | Installer sets 022/027/077 where it writes | System-wide default (login.defs, `/etc/profile.d`) not yet 027 |

**Unknown until measured:** kernel parameters, mount options, unused filesystems and modules, PAM/password policy, cron permissions, banners, permissions on system files, unowned files, legacy services.

---

## 2. Measure first (week 1, no changes)

1. **The tool.** Use OpenSCAP with the ComplianceAsCode content, profile `xccdf_org.ssgproject.content_profile_cis_level1_server`. OpenSCAP is already installed for the OVAL scans.
   - Ubuntu's own `usg` tool needs Ubuntu Pro; that's an alternative if we subscribe.
   - **Check before starting:** a published CIS benchmark and ComplianceAsCode profile must exist for the release we run. CIS publishes for LTS releases some months after they ship. A 24.04 benchmark exists. Until a 26.04 benchmark is published, 26.04 servers are scored against the 24.04 profile and differences are noted.
2. **Add `mh security cis-scan`.** It runs `oscap xccdf eval --profile … --results-arf` read-only, at idle priority like the vulnerability scan. It stores the pass/fail list and score per server, and shows them on the Security page next to the checkup. It changes nothing.
3. **Scan every server.** Export the failures into a spreadsheet: rule, servers affected, fix, risk to customers, phase. This is the working list for everything below.
4. **Baseline in the log review.** Note the score per server. A later drop (for example a package re-adding a world-writable file) is an alert, the same way AIDE changes are.

---

## 3. Phases

Each phase ships as an installer/update change with a panel version bump. That keeps it reproducible on new servers and reversible by a normal rollback. Nothing is changed by hand on one server only.

### Phase A: low-risk, no service impact

- **Unused filesystems and protocols** off with `/etc/modprobe.d/managehost-cis.conf`: cramfs, freevxfs, hfs, hfsplus, jffs2, udf, usb-storage, dccp, sctp, rds, tipc.
  - *Check:* NFS for network storage still loads (nfs/nfsv4 are not on the list).
  - *Check:* squashfs is used by snaps. Remove snapd if unused, otherwise record an exception.
- **Kernel parameters** in `/etc/sysctl.d/60-managehost-cis.conf`:
  - `kernel.randomize_va_space=2`, `fs.suid_dumpable=0`, `kernel.yama.ptrace_scope=1`;
  - `net.ipv4.conf.*.accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`, `log_martians=1`, `rp_filter=1`;
  - `net.ipv4.icmp_echo_ignore_broadcasts=1`, `icmp_ignore_bogus_error_responses=1`, `tcp_syncookies=1`;
  - `net.ipv6.conf.*.accept_ra=0` (*only after checking* Katapult's IPv6 doesn't rely on router advertisements: test on one node first), `accept_redirects=0`;
  - `net.ipv4.ip_forward=0` (*check:* no server routes traffic; the DB proxy is userspace).
- **Core dumps** off: `limits.d` hard core 0, and `systemd-coredump` `Storage=none`.
- **Banners:** `/etc/issue`, `/etc/issue.net` and `/etc/motd` get a neutral authorised-use notice with no OS version. Set `Banner /etc/issue.net` in sshd.
- **Cron and at:** `/etc/crontab` and `cron.*` folders owned by root, 0600/0700. Create `cron.allow` and `at.allow` (root only).
  - *Check first:* site schedulers run as site users through systemd timers or Supervisor, not user crontabs. If any site uses `crontab -u`, add those users or record an exception.
- **File permissions:** `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` and their backups set as CIS asks. Run the world-writable and unowned-file sweep and fix findings.
- **Legacy packages** removed if present: telnet, rsh-client, talk, nis, ldap-utils, ftp. Also no avahi, cups or rpcbind (unless NFS needs rpcbind: exception).
- **AppArmor** enabled and enforcing for the profiles Ubuntu ships. Record any complain-mode profiles.

*Rollout:* one web node first. Watch the probe monitor, the error rate and the log review for 24 hours. Then the rest, one at a time. Control server last.

### Phase B: SSH, the main lockout risk

Global settings in `10-managehost.conf`, above the Match blocks:

```
PermitRootLogin prohibit-password    # CIS wants "no"; see below
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
MaxAuthTries 4
MaxSessions 10
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
LogLevel VERBOSE
DisableForwarding yes                # admins who need tunnels re-enable per Match User
Ciphers / MACs / KexAlgorithms       # CIS-approved lists, post-quantum KEX kept first
Banner /etc/issue.net
AllowGroups root mh-sftp mh-ssh       # + mh-admin once Phase D creates it
```

**Lockout safeguards:**

- **Pre-flight in the update script.** Refuse to apply unless root (and, after Phase D, every `mh-admin` member) has an authorised key on that server, and the control server's address is on the Katapult list. Run `sshd -t`.
- **Keep the console.** Apply while a second SSH session is open, and with the Katapult console available.
- **Automatic revert.** A systemd timer restores the previous drop-in after 10 minutes unless `mh security confirm-ssh` is run from a new session.
- **Root login.** Moving root login to `no` means admins sign in as themselves and use `sudo`. This needs personal admin accounts on every server first (task in Phase D). Until then, `prohibit-password` is a recorded exception.

The `ssh_password` host check and Checkup already warn about password logins. They become a failure once Phase B is live.

### Phase C: mounts

- **`/dev/shm`** with `nodev,nosuid,noexec`. Low risk.
- **`/tmp`** as tmpfs, or its own partition, with `nodev,nosuid,noexec`. **Risk:** our installer and updates download and run `.deb` files from `/tmp`, and some Composer and PHP builds execute from `/tmp`.
  - Fix ours first: download to `/var/lib/managehost/tmp`.
  - Set `TMPDIR` for PHP-FPM pools to the site's own `tmp` (already per-site).
  - Test a deploy with Composer post-install scripts on staging.
- **`/var/tmp`**: same options, bind or tmpfs.
- **`/home`** `nodev`. Site homes are under `/srv`, so check our paths too: `/srv` with `nodev,nosuid`, not `noexec` (sites run code there).
- **Separate partitions** for `/var`, `/var/log`, `/var/log/audit` and `/home` are Level 2 in the 24.04 benchmark, so they're not required here. Note: for new Katapult servers, a separate `/var/log/audit` disk is cheap and stops a log flood from filling `/`. Decide when we next resize the disk layout.

*Rollout:* a full remount needs a reboot window. Do one server at a time behind the cluster: drain it from the pool, reboot, check, put it back. Database nodes go after a failover check. The control server goes in a maintenance window, with email alerts paused and GhostParse untouched.

### Phase D: accounts and passwords

- **Personal admin accounts.** Each team member gets their own account in `mh-admin`, with a key. Then `PermitRootLogin no` and `sudo` with `use_pty` and a log file (`Defaults logfile=/var/log/sudo.log`). The existing audit rules already watch `sudo`.
- **`login.defs`:** `PASS_MAX_DAYS 365`, `PASS_MIN_DAYS 1`, `PASS_WARN_AGE 7`, `UMASK 027`, `ENCRYPT_METHOD YESCRYPT`. These only affect local passwords. Team accounts use keys, and site users are locked with no password, so the impact is small.
- **pam_pwquality** (minlen 14, all classes) and **pam_faillock** (deny 5, unlock 900). Configure with `pam-auth-update` profiles, not by editing files, so upgrades don't undo them.
- **Inactive accounts:** `useradd -D -f 30`. Check that site system users are created with no password and a nologin shell, or chrooted SFTP. They are today; the check stays in the installer test.
- **`su` restricted** to the `sudo` group (`pam_wheel`).
- **Default umask 027** for interactive shells (`/etc/profile.d`). Site PHP-FPM pools keep their own explicit umask, so nginx can still read uploads.

### Phase E: logging and audit

- **auditd:**
  - `max_log_file_action = keep_logs`, `space_left_action = email`, `admin_space_left_action = single`. **Exception:** use `suspend` rather than `single` on web nodes. Dropping a node to single-user mode takes customer sites offline. The log shipper alerts long before that point.
  - Add the CIS rule set (time changes, identity files, network config, MAC policy, logins, session, permission changes, unsuccessful access, mounts, deletions, sudoers, kernel modules) alongside our own rules.
  - **Last:** `-e 2` (immutable). After this, rule changes need a reboot. The destructive-command tripwire's rule reloads must move to boot time first. Do this last, and only once the rule set has been stable for a month.
- **journald:** `Storage=persistent`, `Compress=yes`, size limits. Logs still go off-server through the shipper, which meets "logs sent to a remote host".
- **Log file permissions:** files in `/var/log` 0640 or tighter. Check that the shipper still reads them; it runs as root.

### Phase F: prove and keep it

- Run `mh security cis-scan` weekly on every server. Show the score and failures on the Security page and in the daily log review. A new failure gets the same treatment as an AIDE change.
- Run the Checkup on every new server before it takes sites. New Katapult servers come from the installer already hardened, so they don't need fixing afterwards.
- Integration test: the installer test container runs the CIS scan and fails if the score drops below the agreed level.

---

## 4. Expected exceptions

These are recorded with their reason and reviewed every six months.

| Rule | Why | Compensating control |
|---|---|---|
| Single firewall (ufw *or* nftables) | ufw is the host firewall; the per-site egress lock is its own nftables table | Both managed by the installer and tested; Katapult security group in front |
| `PermitRootLogin no` (until Phase D) | Admin access is root with keys today | Keys only, port 22 only from the address list, fail2ban, audit of every root session |
| auditd `admin_space_left_action = single` | Would take customer sites offline | `suspend` plus disk alerts; audit logs shipped off-server |
| `/tmp` `noexec` | Only if a customer build step can't be moved off `/tmp` | Per-site `TMPDIR`; AIDE and ClamAV on `/tmp` |
| Separate partitions (`/var` etc.) | Level 2 in the 24.04 benchmark; single-disk VMs | Disk-usage alerts; logs off-server |
| `squashfs` / `rpcbind` | Snaps / NFS for network storage | Only where used |

---

## 5. Order and timing

The phases run one platform at a time, one server at a time. GhostParse and email are never changed in the same window as ManageHost.

| Week | Work |
|---|---|
| 1 | §2: build `mh security cis-scan` (read-only), scan everything, working list |
| 2 | Phase A on one web node → 24 h → other nodes → control |
| 3 | Phase B: lockout safeguards first, then one server per day |
| 4 | Phase D: personal admin accounts, sudo; then `PermitRootLogin no` |
| 5–6 | Phase C: mounts, one reboot per server, drained from the pool |
| 6 | Phase E: auditd and journald (immutable audit last, a month later) |
| 7 | Re-scan; record the exceptions; Phase F checks running |
| Later | GhostParse server, as its own project and window |

**Rollback for every phase:** the change is an installer step behind a version number. Rolling back is `update.sh` to the previous release. That restores the previous drop-ins (`sysctl.d`, `modprobe.d`, `sshd_config.d`, PAM profiles), and each phase only adds its own files. Mount changes keep the old `fstab` as `fstab.mh-pre-cis`.

## 6. What we need to decide

1. **Ubuntu Pro (`usg`) or ComplianceAsCode.** Pro gives Canonical's own CIS tooling and support; ComplianceAsCode is free and works with the oscap we already run.
2. **Root login.** Accept the `prohibit-password` exception for now, or do Phase D before Phase B.
3. **Audit disk layout.** Whether new servers get a separate disk for `/var/log/audit`.
4. **Target.** A full Level 1 pass with documented exceptions, or a score threshold. The recommendation is pass with exceptions: it's what auditors and customers ask for.
