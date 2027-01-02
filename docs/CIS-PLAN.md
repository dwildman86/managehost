# Plan: CIS Ubuntu Linux Benchmark, Level 1 – Server

Status: **§2 (measure) is built** (v0.78.0). **Phase A is built** (v0.79.0) and applies to each server as it is updated; its sign-in banners were added in 0.103.0. **Phase B is built** (0.103.0) and was applied and confirmed on every server (ManageHost, edge and email) on 31 December 2026; updates keep it current. **Phase C is built** (0.103.1) and is applied by hand, one server at a time, each taking effect at its next reboot. It was applied and confirmed after a reboot on both edges and on control (the only ManageHost server) on 31 December 2026. The email server is still to do, on its own day. **Phases D and E are built** (0.103.7) and apply to each ManageHost server at its next update. **Edge and email servers** get Phases A, D and E and the chrony servers from the same release, at their next agent update (`sudo mh edge agent <name> --update`, `sudo mh email agent <name> --update`; `cis_agent_server` in `installer/lib.sh`). Their agent installers have no update snapshot, so each step keeps its own copy: PAM is tested and put back, and settings files it comments out keep a `.mh-pre-cis` copy. On edges, `90-wildye-firewall.conf` is left alone: it sets the same kernel values, and it loads after ours. `CIS_HARDENING=no` leaves a server out. **Phase F is built** (0.103.13): the CIS scan, weekly and from the Security page, now measures edge and email servers too, through their agents. Each runs the scan as its own process at idle priority and keeps sending heartbeats meanwhile, so the NOC never shows it late; their agent installers add OpenSCAP.

**umask and sudo:** Ubuntu's PAM applies `login.defs`' UMASK (027) to sudo, su and cron sessions too, not just shells. The sudo settings keep commands run with sudo at umask 022 (`Defaults umask=0022`, `umask_override`), so installers and config edits run by an administrator still write files services can read; `sudo -i` and other login shells get 027. **Ubuntu 26.04 (control) uses sudo-rs,** which has no `logfile`, `umask` or `umask_override` settings: each sudo setting is tried on its own against the server's own `visudo` and left out, with a note in the file, if refused. There, sudo commands typed by hand get 027; the installers and `mh` set 022 themselves, so they are unaffected. sudo-rs logs every command to the journal and auth.log, which go off the server with the other logs, so the CIS `sudo_custom_logfile` rule is a recorded exception. `runuser -u`, which the panel uses to act as site users, is unaffected (022). Cron jobs get 027: site scheduler files stay readable by nginx through the setgid `www-data` group, and the GhostParse backup job writes root-only files.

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

## 2. Measure first (week 1, no changes) — built in v0.78.0

1. **The tool.** OpenSCAP (`oscap xccdf eval`, already installed for the OVAL scans) with ComplianceAsCode's Ubuntu 24.04 data stream, profile `xccdf_org.ssgproject.content_profile_cis_level1_server` (CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0, Level 1 – Server).
   - **What we found when checking:** Ubuntu's own `ssg-debderived` package (0.1.71 on 24.04) has **no Ubuntu content at all**, and ComplianceAsCode 0.1.83's 26.04 data stream has **no CIS profile yet**. So the 24.04 content from release 0.1.83 is bundled in the panel (`panel/resources/cis`, 430 KB compressed, checksum-pinned; see its README). Each release carries it, covered by the release signature.
   - **26.04 servers** are scored against the 24.04 benchmark, as planned. The data stream's own "is this 24.04?" check would otherwise mark every rule "not applicable", so a copy without that one line is used, and the result says it was scored against 24.04. Tested: the same rules are evaluated.
   - Ubuntu Pro's `usg` stays the alternative if we subscribe (decision 1, §6).
2. **`mh security cis-scan`** — built.
   - `mh security cis-scan` (control) queues a scan of every ManageHost server: control, web, database and storage. **Not** API email servers: GhostParse is planned separately.
   - Each server runs `nice -n 19 ionice -c 3 oscap xccdf eval --profile …` without `--remediate`. It **changes nothing**. It takes about a minute and records the score, the pass and fail counts and every failing rule, with its CIS section, through the node's own database views.
   - `mh security cis-scan here` runs it on the server you are on and prints the result, without the database.
   - `mh security cis-scan list | show <id>`.
   - **Score** = rules passed ÷ rules checked (pass + fail). Rules that don't apply to the machine (for example GDM on a server) aren't counted. oscap's own weighted score is different; ours is the one in the panel.
   - **Panel:** Security → *CIS benchmark* shows each server's latest score, failures and change since its previous scan, with *Scan now*. Each scan has its own page.
3. **The working list** — built.
   - The scan page lists each failing rule once, with the servers it fails on and the phase of §3 that fixes it. Rules already expected as exceptions (§4) are marked with the reason.
   - *Working list (CSV)* downloads it as a spreadsheet: CIS section, rule, title, severity, servers, phase, expected exception, and empty *Fix* and *Risk to customers* columns to fill in. Each download is in the audit log.
4. **Baseline and drift** — built.
   - The first scan of a server is its baseline. Each later scan counts the rules that **started failing** and those **fixed** since that server's previous scan.
   - A rule that starts failing raises a security alert and appears in that day's log review, the same way AIDE changes do.
   - Scans run every `security.cis_scan_days` (default **7**; 0 turns them off) and are kept for two years.

**First measurement (the build sandbox, a 24.04 container, so the mount and kernel rules mostly don't apply):** 130 of 152 checked rules pass (85.5%). The 22 failures:
- **Phase A:** AppArmor, nftables (expected: ufw), world-writable and unowned files, user dotfile modes, and nginx installed (expected).
- **Phase C:** `/dev/shm` options and `/tmp` partition.
- **Phase D:** pam_pwquality, `pam_wheel` for `su`, umask.
- **Phase E:** `/var/log` permissions.

**First scan of the control server (24 Dec):** 109 failing rules. v0.78.1 records 12 as expected exceptions (above), fixes the phase of three rules, and marks 12 as **check or decide first**:
- AIDE's database path and timer (ours differ from Ubuntu's defaults);
- the "empty passwords" rule, most likely Ubuntu's `nullok` in PAM;
- a GRUB password (not in the plan yet);
- the ufw rules: default deny, loopback, a rule for every open port. Check `ufw status verbose` first;
- IP forwarding and IPv6 router advertisements (both now set: forwarding off everywhere, router advertisements off where IPv6 is static).

That leaves 85 to fix: A 39, B 18, C 4, D 21, E 3.

**Control after Phases A–C (31 Dec, scan 4):** 63 rules left, none from Phase C. Fixes from 0.103.6: the SSH settings files in `sshd_config.d` are made `0600` (the check covers every file there, Ubuntu's and cloud-init's too); `/etc/cron.allow` is group `crontab`, which the `crontab` command needs to read it; `rsync.service` is masked as well as disabled. Recorded as exceptions: the SSH key exchange list (post-quantum ML-KEM leads, newer than the benchmark's list) and `LogLevel VERBOSE` (which the benchmark allows; the check takes only INFO). Control's root-login and core-dump failures were other files the check reads too: a server image's `sshd_config.d/10-template-spec.conf` (`PermitRootLogin yes`) and systemd-coredump's `limits.d/10-coredump-debian.conf` (`hard core infinity`). Ours are read first and last respectively and already win, so sshd and the limits were right; those lines are now commented out (copies kept as `.mh-pre-cis`). `ftp` stayed because control has `ftp-ssl` (an FTP client providing `ftp`), now in the removal list too. The rules shown as *error* (the ufw checks and the file sweeps) are script checks oscap doesn't run, not failures.

Real servers will check more rules. **Next:** run *Scan now* on production, download the working list, and fill in *Fix* and *Risk*.

---

## 3. Phases

Each phase ships as an installer/update change with a panel version bump. That keeps it reproducible on new servers and reversible by a normal rollback. Nothing is changed by hand on one server only.

### Phase A: low-risk, no service impact — built in v0.79.0

**What `update.sh` now does on each server** (`cis_phase_a` in `installer/lib.sh`):
- **Unused filesystems and protocols** off: `/etc/modprobe.d/managehost-cis.conf`. squashfs, NFS and overlay stay available.
- **Kernel settings:** `/etc/sysctl.d/60-managehost-cis.conf`, applied at once. Other `/etc` settings files that set the same keys are commented out, with a copy kept as `<file>.mh-pre-cis`; Ubuntu's `10-network-security.conf` sets `rp_filter=2`. IPv6 `accept_ra=0` goes in its own `/etc/sysctl.d/61-managehost-cis-ra.conf`, and only where IPv6 doesn't rely on router advertisements: the default route isn't `proto ra` and no global address is `dynamic` (SLAAC). Checked on 2 January 2027: all four servers' IPv6 default route is `proto static` via Katapult's gateway. A server that does use them keeps them, with a warning, and the scan lists it.
- **Core dumps** off (`limits.d`, systemd-coredump). Apport stopped and masked.
- **The rsync daemon** off. The `rsync` command stays.
- **cron and at:** `/etc/crontab` and the `cron.*` folders root-only; `cron.allow` and `at.allow` (root). An account that already has a crontab is added to `cron.allow`, with a warning, so it keeps working.
- **Account files** (`passwd`, `shadow`, `group`, `gshadow` and their backups) with CIS ownership and modes.
- **Shell start-up files** of accounts that can sign in: not writable by group, nothing for others.
- **Legacy packages** purged if present: telnet, ftp, rsh, talk, nis, ldap-utils, avahi, cups. The removal is simulated first and skipped if anything else would go with them.
- **AppArmor:** `apparmor-utils` installed, and `apparmor=1 security=apparmor` on the kernel command line from the next reboot. `/etc/default/grub` is kept as `grub.mh-pre-cis`, and is put back if `update-grub` fails.

**Not changed automatically** (marked *check or decide first* on the scan page):
- world-writable and group-less files, as customer files may be among them;
- AppArmor profiles in another mode;
- chrony's server line;
- the ufw rules;

The banners already pass.

**Rollback:** the four drop-in files are managed paths. A failed update removes them, and if that update was the one that first added them, it puts the commented-out files and `/etc/default/grub` back and reloads the kernel settings. Package removals and permission changes stay; nothing depends on them.

**Leaving a server out:** set `CIS_HARDENING=no` in `/etc/managehost/install.env` before updating it. The setting is kept across updates.

**Tested:** in the build container (24.04), Phase A ran cleanly under the update script's `set -e` and error trap, twice; the second run changed nothing. The scan went from 130 to 133 passing. Most Phase A rules don't apply inside a container, so the real measure is the scan on each server after its update.

The plan as written:


- **Unused filesystems and protocols** off with `/etc/modprobe.d/managehost-cis.conf`: cramfs, freevxfs, hfs, hfsplus, jffs2, udf, usb-storage, dccp, sctp, rds, tipc.
  - *Check:* NFS for network storage still loads (nfs/nfsv4 are not on the list).
  - *Check:* squashfs is used by snaps. Remove snapd if unused, otherwise record an exception.
- **Kernel parameters** in `/etc/sysctl.d/60-managehost-cis.conf`:
  - `kernel.randomize_va_space=2`, `fs.suid_dumpable=0`, `kernel.yama.ptrace_scope=1`;
  - `net.ipv4.conf.*.accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`, `log_martians=1`, `rp_filter=1`;
  - `net.ipv4.icmp_echo_ignore_broadcasts=1`, `icmp_ignore_bogus_error_responses=1`, `tcp_syncookies=1`;
  - `net.ipv6.conf.*.accept_ra=0` (only where IPv6 is static, checked on each run), `accept_redirects=0`;
  - `net.ipv4.ip_forward=0` (*check:* no server routes traffic; the DB proxy is userspace).
- **Core dumps** off: `limits.d` hard core 0, and `systemd-coredump` `Storage=none`.
- **Banners:** `/etc/issue`, `/etc/issue.net` and `/etc/motd` get a neutral authorised-use notice with no OS version. Set `Banner /etc/issue.net` in sshd.
- **Cron and at:** `/etc/crontab` and `cron.*` folders owned by root, 0600/0700. Create `cron.allow` and `at.allow` (root only).
  - *Check first:* site schedulers run as site users through systemd timers or Supervisor, not user crontabs. If any site uses `crontab -u`, add those users or record an exception.
- **File permissions:** `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` and their backups set as CIS asks. Run the world-writable and unowned-file sweep and fix findings.
- **Legacy packages** removed if present: telnet, rsh-client, talk, nis, ldap-utils, ftp. Also no avahi, cups or rpcbind (unless NFS needs rpcbind: exception).
- **AppArmor** enabled and enforcing for the profiles Ubuntu ships. Record any complain-mode profiles.

*Rollout:* one web node first. Watch the probe monitor, the error rate and the log review for 24 hours. Then the rest, one at a time. Control server last.

### Phase B: SSH, the main lockout risk — built in 0.103.0

**Applying it to a server** (as an administrator, signed in with your own login):

1. Keep this SSH session open, and have the Katapult console to hand.
2. `sudo mh security ssh-harden`. It refuses if nobody could sign in afterwards (no administrator login with a key on the server, and no key for root). It writes the settings, has `sshd -t` check them (putting the old files back if sshd objects), reloads sshd, and starts a 10-minute timer.
3. Open a **new** SSH session to the server and run `sudo mh security confirm-ssh`. It only accepts a session that started after the change, which proves a fresh login works. Without it, the timer puts the previous settings back by itself.
4. `sudo mh security ssh-status` shows where a server is.

**What it sets** (`/etc/ssh/sshd_config.d/05-managehost-cis.conf`, read before our other files so it wins): everything listed below. Key exchange, ciphers and MACs are the ones listed that the server's OpenSSH knows, post-quantum key exchange first; no CBC ciphers and no SHA-1 MACs, so very old SFTP clients can no longer connect. `95-managehost-cis-admins.conf` lets administrators (`mh-admins`) use local port forwarding, such as a database client through SSH; nobody else can forward anything. `sshd_config` and the host keys are made owner-only.

**Root login** is off once an administrator login with a key (Account page, Server login) is on the server, and only then: administrators sign in as themselves and use `sudo`. That decision is made again whenever the admin logins change and at every update, so if the last admin login were removed, root login (by key) comes back rather than leaving nobody able to get in. Root's own keys are left in place.

**Edge and email servers** get Phase B the same way: their agent installers put `mh` on them, and their agents apply admin-login changes, which keeps confirmed settings current there too. Do them on their own days, never alongside a ManageHost server: one edge at a time (the others keep serving), and the email server in a quiet window, with GhostParse's own SSH settings checked by the step below.

**Checks before and after applying:**

- *Something else overriding ours.* After writing, `ssh-harden` reads what sshd will really use (`sshd -T`). If another file wins on any of our settings (GhostParse's server, or a cloud image's `50-cloud-init.conf` read before ours, or a main `sshd_config` without its `Include` at the top), or if `AllowUsers`, `DenyUsers` or `DenyGroups` are set elsewhere, the old settings are put back and it names the setting.
- *Who stops working.* It names any other account with SSH keys (it can no longer sign in) and, where root login turns off, root's keys by their comment (for example a deploy key). These are told, not refused: only administrators use SSH.

**After confirming,** updates (`update.sh`) and admin-login changes keep the settings current. A server never confirmed, or reverted, is left alone.

**Tested** in the build container with Ubuntu 24.04's OpenSSH 9.6 (a file that turned password logins back on and set `AllowUsers` was caught and the settings put back; the lock-out notes named an extra account and root's keys): `sshd -t` accepts it; `sshd -T` gives root `PermitRootLogin no`, an admin local forwarding, and a site SFTP user its chroot and forced SFTP as before; a real admin key login worked, root and a CBC-only client were refused, and the banner was shown; `confirm-ssh` recognised a new session and refused one from outside SSH.

**Break-glass:** administrator logins and root have no passwords, so the Katapult console's login prompt can't be used. If SSH is lost and the timer has already been confirmed, use Katapult's rescue boot (or console with a root password set beforehand) to remove `05-managehost-cis.conf`.

The plan as written:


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

### Phase C: mounts — built in 0.103.1

**Applied:** both edges and control, 31 December 2026. Each was checked after its reboot: all three folders mounted `nodev,nosuid,noexec`, no failed services, and nothing running from them. Control's `/var/log/audit` disk was unaffected. **To do:** the email server.

**Applying it to a server:** `sudo mh security mounts --apply`, then reboot that server when it suits, one at a time (web nodes out of the pool first, database nodes after a failover check, control in a quiet window, the email server on its own day). `sudo mh security mounts` shows where a server stands; `--revert` takes it out again (at the next reboot for `/tmp` and `/var/tmp`).

**What it does:** a marked block in `/etc/fstab` gives `/dev/shm`, `/tmp` and `/var/tmp` `nodev,nosuid,noexec`. `/tmp` and `/var/tmp` become bind mounts of `/var/lib/managehost-mounts/tmp` and `var-tmp` on the same disk, not tmpfs: SQL imports and exports can be large, and memory is better spent on PHP and MySQL. `/var/tmp`'s contents are brought along, as it's meant to survive reboots. `/dev/shm` changes at once; the other two at the next reboot, so nothing in use is pulled from under a running program. `findmnt --verify` checks the new fstab and the old one is put back if our lines add an error (a copy is kept as `/etc/fstab.managehost-before-cis`). A target that another fstab line already mounts is left alone and named. Before and after, it lists anything running from those folders: ours never do, an intruder's often do.

**What we changed first so nothing of ours runs from `/tmp`:** deploy builds and the site console get `TMPDIR` set to the site's own `tmp` (site PHP pools already had it); the WILDYE Firewall build on control works in `/var/lib/managehost-state/tmp`. Scripts run as `sh script` or `bash script` still work from a noexec folder, and `dpkg -i /tmp/x.deb` only reads the file, so the installers need nothing else.

**Tested** in the build container: a program copied into the bind mount was refused, `sh` on a script there still ran, `/dev/shm` took the options at once, a second `--apply` changed nothing, and `--revert` left the original fstab exactly as it was.

`/home` and `/srv` aren't mounts of their own here, so their options (`nodev`, and `nodev,nosuid` for `/srv`) only apply if they're ever split out, which is Level 2.

The plan as written:


- **`/dev/shm`** with `nodev,nosuid,noexec`. Low risk.
- **`/tmp`** as tmpfs, or its own partition, with `nodev,nosuid,noexec`. **Risk:** our installer and updates download and run `.deb` files from `/tmp`, and some Composer and PHP builds execute from `/tmp`.
  - Fix ours first: download to `/var/lib/managehost/tmp`.
  - Set `TMPDIR` for PHP-FPM pools to the site's own `tmp` (already per-site).
  - Test a deploy with Composer post-install scripts on staging.
- **`/var/tmp`**: same options, bind or tmpfs.
- **`/home`** `nodev`. Site homes are under `/srv`, so check our paths too: `/srv` with `nodev,nosuid`, not `noexec` (sites run code there).
- **Separate partitions** for `/var`, `/var/log`, `/var/log/audit` and `/home` are Level 2 in the 24.04 benchmark, so they're not required here. A separate `/var/log/audit` disk is cheap and stops a log flood from filling `/`: control has one (20 GB, ext4, label `audit`, mounted `nodev,nosuid,noexec,nofail` by UUID, added on 31 December 2026 without a reboot). To add one: attach the disk in Katapult, stop auditd (`service auditd stop`; `systemctl` refuses), copy `/var/log/audit` across with `rsync -aHAX`, add the fstab line, mount, start auditd.

**Audit log retention** (from 0.103.1, every server at its next update, edges and the email server at their next agent update): Ubuntu keeps 5 files of 8 MB, a few hours on a busy server. The installer now keeps up to half of `/var/log/audit` when it's its own disk (99 files of 100 MB on a 20 GB disk, two to three weeks on control), otherwise up to 2% of the shared disk, at most 2 GB. Old files are rotated away rather than stopping the server when full (`max_log_file_action = ROTATE`): CIS's `keep_logs` and halting when full are Level 2, and a halt would be an outage.

*Rollout:* a full remount needs a reboot window. Do one server at a time behind the cluster: drain it from the pool, reboot, check, put it back. Database nodes go after a failover check. The control server goes in a maintenance window, with email alerts paused and GhostParse untouched.

### Phase D: accounts and passwords

**Built in 0.103.7** (`cis_phase_d` in `installer/lib.sh`, every update of a ManageHost server):
- **Passwords** (`login.defs`): at most 365 days, at least 1 day between changes, 7 days' warning, yescrypt. Existing local passwords get the 365-day maximum; any over a year old are named in the update's output (they must be changed at the next password sign-in). New accounts are disabled 30 days after a password expires (`useradd -D -f 30`). Only live lines are changed: Ubuntu's file explains each setting in comments that start with the key.
- **Quality, history and lockout** through `pam-auth-update` profiles (`/usr/share/pam-configs/mh-faillock`, `mh-faillock-notify`, `mh-pwhistory`, and Ubuntu's `pwquality`): 14 characters from all four classes; the last 24 passwords refused, root included; 4 failed attempts lock the account for 15 minutes (`faillock --user <name> --reset` unlocks). `nullok` is taken out of `pam_unix`, so an empty password never signs in (a `libpam-runtime` upgrade puts it back; the next update takes it out again).
- **Safety:** a copy of `/etc/pam.d` and `/usr/share/pam-configs` is kept once in `/var/lib/managehost-state/cis-phase-d-before`. After each PAM change root must still be able to `runuser`, `sudo` and `su`; if not, the previous files are put back (the failed set is kept as `/etc/pam.d.mh-failed`) and the update says so. Key sign-ins don't use the password stack at all, and administrators' sudo asks for no password, so none of this can lock them out.
- **su** only for root: `pam_wheel.so use_uid group=sugroup` with an empty `sugroup`, after `pam_rootok`. Administrators use sudo.
- **sudo** (`/etc/sudoers.d/60-managehost-cis`, checked by `visudo` first): `use_pty`, its own log at `/var/log/sudo.log`, and `timestamp_timeout=15`.
- **Shells:** umask 027 (`login.defs`, `/etc/profile`, `/etc/bash.bashrc`, `/etc/profile.d/60-managehost-cis.sh`) and a 15-minute idle sign-out (`TMOUT=900`, read-only). Site files keep group `www-data` in setgid folders, so nginx still reads what a site user creates; SFTP keeps its own `-u 0022`; the installer, updates and `mh` set umask 022 for what they write.
- **Root's PATH** (`root_path_all_dirs` reads the scanning process's own PATH): the scan is given only folders that exist and aren't links.
- Personal admin logins and `PermitRootLogin no` were already done in Phase B.

**Tested** in an Ubuntu 24.04 container with a user holding a password: the PAM files came out as the CIS checks expect; the right password worked; 4 wrong ones locked the account and the right one was then refused until `faillock --reset`; `su` by a non-root user was refused, by root allowed; sshd's account and session stack passed; an empty password and a weak new password were refused; sudo logged; a login shell had umask 0027 and a read-only TMOUT of 900; a second run changed nothing.

- **Personal admin accounts.** Each team member gets their own account in `mh-admin`, with a key. Then `PermitRootLogin no` and `sudo` with `use_pty` and a log file (`Defaults logfile=/var/log/sudo.log`). The existing audit rules already watch `sudo`.
- **`login.defs`:** `PASS_MAX_DAYS 365`, `PASS_MIN_DAYS 1`, `PASS_WARN_AGE 7`, `UMASK 027`, `ENCRYPT_METHOD YESCRYPT`. These only affect local passwords. Team accounts use keys, and site users are locked with no password, so the impact is small.
- **pam_pwquality** (minlen 14, all classes) and **pam_faillock** (deny 5, unlock 900). Configure with `pam-auth-update` profiles, not by editing files, so upgrades don't undo them.
- **Inactive accounts:** `useradd -D -f 30`. Check that site system users are created with no password and a nologin shell, or chrooted SFTP. They are today; the check stays in the installer test.
- **`su` restricted** to the `sudo` group (`pam_wheel`).
- **Default umask 027** for interactive shells (`/etc/profile.d`). Site PHP-FPM pools keep their own explicit umask, so nginx can still read uploads.

### Phase E: logging and audit

**Built in 0.103.7** (`cis_phase_e`): the journal is kept on disk, compressed, at most 1 GB, and passed to rsyslog (`/etc/systemd/journald.conf.d/60-managehost-cis.conf`). Files in `/var/log` are made 0640 or less with nothing executable, at each update and daily (`managehost-cis-logmodes.timer`), as rotation makes new files with each program's own mode; `wtmp`, `btmp`, `lastlog` and the journal are left as they are. Log files whose group is a login account's are named in the update's output, not changed. auditd's retention was set in Phase C (`ROTATE`, not halting); the CIS audit rule set and immutable rules (`-e 2`) are still to do, as planned, once the rules have been stable for a month.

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
| timesyncd installed, chrony disabled (2.3.1.1) | The benchmark accepts chrony *or* timesyncd; the profile checks both | chrony, already configured and monitored |
| ufw removed, nftables enabled (4.3.2, 4.3.9) | The benchmark accepts ufw *or* nftables; the profile checks both | ufw's own rules are checked (4.2.x) |
| rsync removed (2.1.13) | Deploys, backups and migrations use rsync | The rsync daemon stays disabled |
| nginx installed and running (2.1.18) | Web servers and the control panel serve with it | WAF, TLS 1.3, egress lock |

---

## 5. Order and timing

The phases run one platform at a time, one server at a time. GhostParse and email are never changed in the same window as ManageHost.

| Week | Work |
|---|---|
| 1 | §2: ~~build `mh security cis-scan` (read-only)~~ (done, v0.78.0); scan everything; working list |
| 2 | Phase A on one web node → 24 h → other nodes → control |
| 3 | Phase B: lockout safeguards first, then one server per day |
| 4 | Phase D: personal admin accounts, sudo; then `PermitRootLogin no` |
| 5–6 | Phase C: mounts, one reboot per server, drained from the pool |
| 6 | Phase E: auditd and journald (immutable audit last, a month later) |
| 7 | Re-scan; record the exceptions; Phase F checks running |
| Later | GhostParse server, as its own project and window |

**Rollback for every phase:** the change is an installer step behind a version number. Rolling back is `update.sh` to the previous release. That restores the previous drop-ins (`sysctl.d`, `modprobe.d`, `sshd_config.d`, PAM profiles), and each phase only adds its own files. Mount changes keep the old `fstab` as `fstab.mh-pre-cis`.

## 6. What we need to decide

**Rules marked "check or decide first": decided 31 Dec (all as recommended); router advertisements checked 2 Jan**

| Rule | Recommendation |
|---|---|
| AppArmor profiles not in enforce or complain | Record an exception. Ubuntu's `unconfined` profiles only let named desktop apps use user namespaces; none of those apps are installed. |
| GRUB / UEFI boot password | Record an exception. The console is behind the Katapult account and its 2FA; a password with `--unrestricted` only guards editing boot entries, and a mistake stops an unattended reboot. |
| chrony `server` line | Add `server time.cloudflare.com iburst nts` next to Ubuntu's pool: authenticated time, one line. Needs outbound UDP 123 and TCP 4460. |
| IPv4 and IPv6 forwarding | Turn off on ManageHost servers. Nothing of ours routes traffic (no Docker, WireGuard or NAT); the edges already have it off. |
| IPv6 router advertisements | **Done.** `ip -6 route show default` on control, both edges and the email server: `proto static` via `2a03:2800:500::1`. Turned off, with a check on every run that keeps them on for any server whose route or address comes from them. |
| ufw rules (loopback, default deny, rule per open port) | These show *error* because they're script checks oscap doesn't run. Add our own check to the scan: `ufw status verbose` plus listening ports. |
| World-writable files, files without an owner or group | Also script checks. Add our own read-only check that lists them (outside site folders) on the Security page; fix each by hand. |
| AIDE database and timer | Record an exception. Ours runs daily with its own config and database and alerts in the panel, which Ubuntu's timer doesn't. |

**Done (0.103.7):** AppArmor, GRUB/UEFI password and AIDE are recorded exceptions in the scan. chrony gets `server time.cloudflare.com iburst nts` and `server 3.ubuntu.pool.ntp.org iburst` (the check only accepts the Ubuntu pool's names). IPv4 and IPv6 forwarding are off in Phase A's sysctl file. The ufw, world-writable and unowned-file rules are recorded as checked by our own host checks, which run with each server's update check and show in the Security checkup: *firewall lets traffic in by default* (fail), *ports listening without a firewall rule* (info: the default deny blocks them, CIS wants the intent written down), and *files anyone can write, or with no owner* (warn; listed, never changed automatically). Outgoing traffic stays allowed in ufw: servers fetch updates and call APIs, and sites have the egress lock.

1. **Ubuntu Pro (`usg`) or ComplianceAsCode.** Pro gives Canonical's own CIS tooling and support; ComplianceAsCode is free and works with the oscap we already run.
2. **Root login.** Accept the `prohibit-password` exception for now, or do Phase D before Phase B.
3. **Audit disk layout.** Whether new servers get a separate disk for `/var/log/audit` (control has one).
4. **Target.** A full Level 1 pass with documented exceptions, or a score threshold. The recommendation is pass with exceptions: it's what auditors and customers ask for.
