# Cloud servers on Katapult

The control server can create servers at **Katapult** (Krystal Cloud): shared hosts as more sites join ([Shared hosting that grows](#shared-hosting-that-grows)), and pool servers when autoscaling needs room, removed when they're no longer needed. Each new server installs and enrols itself as a node with no one at the keyboard, then joins the autoscaling pool. The *Servers* page also has a **Create a pool server** button.

## What happens

```
busy site, no room in the pool
        │
        ▼
control: cloud.provision ─▶ Katapult API: build VM (4 GB package, Ubuntu 26.04 or 24.04, cloud-init script)
        │                                       │
        │  every 30 s: build complete? ◀────────┘
        ▼
record the VM's addresses · create its database user · open the control database port to it
· allow it on the file storage volume · add it to the security groups and its address to the address lists · prepare its install package
        │
        ▼                                   new VM (cloud-init, as root)
panel /enrol/<id>/<token>/package ◀──────── download installer + panel code
panel /enrol/<id>/<token>/bundle  ◀──────── download join bundle
                                             install.sh --join (nginx, PHP, WAF, agent…)
                                             mount network storage
panel /enrol/<id>/<token>/key     ◀──────── register its public key  → approved, token spent
        │
        ▼
first heartbeat ─▶ ready: in the autoscaling pool ─▶ the busy site scales onto it
        …
empty for idle_minutes ─▶ cloud.stop: graceful shutdown at Katapult (VM, disk, addresses and access kept)
needed again ─▶ start · same address? · refresh (OS updates, PHP versions, current ManageHost, checks) ─▶ pool
stopped for stopped_days ─▶ cloud.destroy: retire · close firewall · remove storage, security group and address list entries · delete VM
```

A new server usually takes **5–10 minutes** from request to taking traffic. Katapult builds the VM, the installer sets up nginx, PHP and the WAF, then the site is deployed to it. Until then the site's Autoscaling card says *creating a new pool server at Katapult*. Set autoscaling thresholds a little lower when the pool relies on new servers.

**When a server is no longer needed:** sites leave it through the usual scale-in. Each is drained, then removed from the server entirely: its user, files, vhost and PHP pool. No archive copy is kept there, because the site still runs elsewhere and its uploads live on shared storage. Once a cloud server has served no sites for `idle_minutes` (60 by default), it is taken out of the pool and **shut down** at Katapult rather than deleted (`idle_action = 'stop'`). Its disk, addresses and database access stay. `min_nodes` servers are always kept running.

**When it's needed again,** autoscaling, or *Create a pool server*, starts the most recently stopped server instead of building a new one:

1. **Start:** the VM is started at Katapult and must come back with the same public address. If it doesn't, it is not trusted: it fails and is removed, and a new one is built next time.
2. **Refresh:** the control server sends it a refresh script, sealed to the server's own key and run by its own agent. The script:
   - installs all OS updates;
   - installs any PHP version the platform has added since the server stopped, and records it in the node's config;
   - downloads the control server's current ManageHost with a one-time token and runs `update.sh`, which re-applies and validates every managed config file (nginx, PHP-FPM, WAF, fail2ban, …);
   - checks `nginx -t` and each `php-fpm -t`;
   - reports back with its token, then reboots if the updates need it.

   The log is `/var/log/managehost-refresh.log` on the server.
3. **Back in the pool:** once it has reported in, is running the control server's ManageHost version, and has heartbeated since (after its reboot, if there was one). A wrong version, or no report within `enrol_timeout_minutes`, fails it.
4. **The busy site** is then installed on it and given its live release, as on any new server. Changes to the site while the server was stopped (new code, variables, workers, PHP version) arrive this way, because the site was removed rather than left behind.

Usually 3–8 minutes from start to taking traffic, depending on how many updates are waiting.

A server stopped for `stopped_days` (30) is deleted for good. With `idle_action = 'destroy'`, empty servers are deleted straight away, as before. Stopped servers count towards `max_nodes`, and don't raise "server offline" alerts.

## Shared hosting that grows

Customers without a server of their own share the **shared hosts**: the control server at first, then servers built at Katapult as more sites join. Nobody has to plan it.

- **A new site goes to the shared host with the most room.** A host has room while it has fewer than `hosting.sites_per_server` sites (40), its disk is under `hosting.disk_percent` (75%) and its memory under `hosting.memory_percent` (85%). The site's databases go with it. A customer with a server of their own still gets that server.
- **Another host is built before they fill up.** Every five minutes the control server adds up the room left. When fewer than `hosting.spare_sites` (10) new sites would fit, it builds one more host at Katapult, named `host-<id>`. It sets itself up like any cloud server, in about ten minutes, and new sites go to it once it's ready. Only one is built at a time, and admins get an alert: *Shared hosting is growing*.
- **Hosts stay.** An empty host isn't stopped or removed for being idle, unlike autoscaling's servers: it's kept for the next sites. To retire one, move its sites and remove it from its page.
- **Sites don't move by themselves.** A full host just stops taking new sites. To spread an existing customer out, move their site to another server (**Move to server** on its page, or `mh sites move`; see [CLUSTER.md](CLUSTER.md#moving-a-site-to-another-server)).
- **The Katapult limit is shared** with autoscaling. `katapult.max_nodes` counts hosts and autoscaling's servers together, and hosts always leave `hosting.keep_for_bursts` (2) of them for busy sites. Set `max_nodes` to what your Katapult account allows minus any VMs you use for other things there, such as the control server. With a 20-VM allowance and the control server on it, that's `19`: up to 17 hosts, and 2 spare for spikes.
- **When it can't grow** (Katapult off, `hosting.auto_grow` off, or the limit reached), admins get a warning, *Shared hosting has room for N more sites*, which turns critical when it's full. New sites still go to the least busy host, so sign-ups never fail.

The *Servers* page shows the room left on each host. Tick **New sites can go here** on any server's page to make it a shared host by hand, or untick it to stop it taking new sites (for example, the control server once there are a few hosts).

### Fair shares on a shared host

Each site on a shared host is held to its own share, so one busy or broken site can't slow its neighbours down. The defaults are in `hosting.site_limits`. An admin can give a customer their own figures on the customer's edit page, under **Each site's limits** (blank means the default):

| Limit | Default | How it's held |
| --- | --- | --- |
| PHP workers | 4 | The site's PHP pool (`pm.max_children`). On a customer's own server it's `php.max_children`, as before. |
| PHP memory per request | 256 MB | `php_admin_value`, so the app can't raise it with `ini_set`. |
| Workers and scheduler: memory, CPU, processes | 1 GB, one core, 256 | Its queue workers, Redis and scheduler run in a systemd slice of their own (`mh-site-<user>.slice`). |
| Disk | 10 GB (100,000 files a GB) | Measured every hour (the site's files; its databases are counted separately). With quotas on, a hard limit 10% above. Admins get an alert at 90% and when it's over. |
| Database connections | 20 | `MAX_USER_CONNECTIONS` on the site's database users, set on create, by `mh db-grants` and every hour. |
| Mail | 200 messages an hour | `hosting.mail_per_hour`, in the mail relay (see below). |

A change to a customer's figures reaches their sites within a minute.

**Disk quotas** need the `usrquota` mount option on the filesystem the sites are on. On each shared host, once, run `sudo mh quotas status` and then `sudo mh quotas enable`: it adds the option to `/etc/fstab` (keeping `/etc/fstab.before-quotas`), remounts, and builds the quota files. It works on ext4 and needs no restart. Without quotas, use is still measured and alerted on.

**Site mail.** PHP's `mail()` runs `/usr/sbin/sendmail`. On ManageHost servers that's a relay (`bin/mh-sendmail`) which sends through the GhostParse API as the site, with the site's own `GHOSTPARSE_API_KEY` and `GHOSTPARSE_FROM` (its **Environment** tab, as for [WordPress](WORDPRESS.md#email-ghostparse)). A different From address, such as a contact form visitor's, becomes the Reply-To. Each site's `logs/mail.log` records what was sent and what wasn't, and why. With the outbound allowlist on, tick **GhostParse**. A server with a mail server of its own (a real sendmail, such as Postfix) is left alone.

**Port 25 is closed to sites on shared hosts.** Site users' outbound connections to port 25 are refused (nftables table `inet managehost_smtp`), so a compromised site can't send spam directly and get the host's address blocklisted. Submission ports (587 and 465) stay open for apps that sign in to their own mail provider. Turn it off with `hosting.block_smtp` set to false.

**No file manager.** Customers deploy with git (push to deploy, with atomic releases and rollback) or upload over SFTP/SSH with their key. There's no file manager in the panel, on purpose: it's one less way in.

## Security

- **Single-use enrolment token.** Each server gets a random 192-bit token in its cloud-init script. The panel stores only its SHA-256 hash; the control worker keeps it sealed to its vault.
- **Three checks on every enrolment request:** the token must match, the request must come from the VM's own public address (as Katapult reported it, restored from Cloudflare's `CF-Connecting-IP`), and the server must be in the enrolling state. The token is spent as soon as the server registers its key, and expires after `enrol_timeout_minutes`.
- **Nothing served is secret on its own.** The node's database password is derived from the token (HMAC), so the join bundle the panel serves doesn't contain it. The bundle never carries backup credentials either: pool servers never run site backups, because a site's backups run on its primary server.
- **The node gets the same least-privilege access as any other.** Its own row-filtered database views, over TLS, from its own address only. The control database port is opened in the firewall to that address alone.
- **The Katapult API token is only on the control server**, in `secrets.php`, readable by root only. The panel's web process can't read it. Restrict the token to the control server's IP address in Katapult.

## Setting it up

1. **In Katapult, create an API token** for your organisation, restricted to the control server's IP, with these scopes:
   - `virtual_machines` and `virtual_machine_packages:read`
   - `disk_templates:read` and `tasks:read`
   - `file_storage_volumes`, only if you use a file storage volume
   - `security_groups`, only if new servers join security groups
   - `address_lists`, only if new servers' addresses go on address lists
   - `trash_objects:purge`, only with `purge_trash`
   - `dns`, only if zones' DNS moves to Katapult ([DNS-KATAPULT.md](DNS-KATAPULT.md))
2. **On the control server**, add the token to `/etc/managehost/secrets.php`:
   ```php
   'katapult' => ['api_token' => '…'],
   ```
3. **Turn it on in `/etc/managehost/config.php`:**
   ```php
   'cluster' => ['db_host' => '<control server public IP>'],   // where nodes reach the database
   'katapult' => [
       'enabled' => true,
       'organization' => 'acme',          // your organisation's sub-domain
       'data_center' => 'uk-lon-01',      // data centre permalink
       'memory_gb' => 4,                  // or 'package' => '<package permalink>'
       'max_nodes' => 4,
       'file_storage_volume' => 'fsv_…',  // if sites use network storage (see STORAGE.md)
       'security_groups' => ['sg_…'],     // if your servers use Katapult security groups
       'address_lists' => ['adlst_…'],    // address lists your group's rules allow MySQL from
   ],
   ```
   `cluster.db_host` is the address the *new servers* use to reach the database on the control server, so it's never `127.0.0.1` or `localhost`: on a new server those mean the new server itself. Use the control server's public IP, or its private IP if Katapult gives the servers a private network that reaches it (then also set `'private_network' => true`). The database listens on all addresses, and its port is opened in the firewall to each server's own address only, over verified TLS. After setting or changing it, run `sudo mh db-tls setup` so the database certificate names the address.
4. **Check it** with **Create a pool server** on the *Servers* page. Then watch the job on the Activity page. If the server doesn't come up, look at `/var/log/managehost-bootstrap.log` on the VM. A new server keeps trying the control database for ten minutes after installing (*control database not reachable yet* in that log). If it never connects, port 3306 is blocked between it and the control server: check the security group, the address list and `sudo ufw status` on the control server.

### All settings

| Setting | Default | |
| --- | --- | --- |
| `enabled` | `false` | Master switch |
| `organization`, `data_center` | — | Required |
| `package` / `memory_gb` | — / `4` | A package permalink, or the smallest shared-CPU package with at least this much memory |
| `disk_template` | Ubuntu 26.04, else 24.04 | A disk template permalink, if the lookup by name picks the wrong one |
| `min_nodes` / `max_nodes` | `0` / `4` | Cloud servers always kept / never exceeded (shared hosts and autoscaling together) |
| `host_prefix` | `host` | Shared hosts are named `host-<id>` |
| `auto_provision` | `true` | Whether autoscaling may create servers (`false`: only the button does) |
| `idle_minutes` | `60` | How long an empty cloud server keeps running |
| `idle_action` | `stop` | `stop`: shut it down and start it again when needed · `destroy`: delete it |
| `stopped_days` | `30` | Delete a server stopped this long (`0`: never) |
| `enrol_timeout_minutes` | `45` | Give up on a server that hasn't set itself up by then |
| `destroy_failed` | `true` | Remove servers that fail to set up (`false` keeps the VM for inspection) |
| `purge_trash` | `false` | Also purge removed VMs from Katapult's trash |
| `file_storage_volume`, `storage_path` | — / `/mnt/managehost-files` | Share a Katapult file storage volume with every new server and mount it |
| `security_groups` | — | Katapult security group IDs every new server joins (see [Security groups](#security-groups)) |
| `address_lists` | — | Katapult address list IDs each new server's address is added to, and removed from when it's deleted |
| `private_network` | `false` | Use the VM's private address for the database connection (only if Katapult gives it one that reaches the control server) |
| `manage_firewall` | `true` | Open and close the control database port per server (ufw) |
| `source_dir` | the update checkout | Where `installer/` and `panel/` are, for the install package |

## Network storage

Sites using network storage can only scale onto servers that have it mounted. With `file_storage_volume` set:

- The VM is added to the volume's allowed list (`associations`) as soon as Katapult has built it.
- The volume's NFS location goes into the install package, and the server mounts it after installing.
- The server's storage path is set when it becomes ready. Its heartbeat then confirms the mount before autoscaling uses it.

On removal, the VM is taken off the volume's allowed list.

## Security groups

With `security_groups` set, each new server is added to those groups as soon as Katapult has built it, before it installs anything. It stays in them while it's stopped, and is taken out when it's deleted. Katapult can't put a VM in a group while building it, so the panel adds the VM to each group's list of VMs (`associations`). It reads the list first and adds only the new VM, so servers you added yourself stay in the group.

If a group can't be found, or the token lacks the `security_groups` scope, the build fails with Katapult's message rather than leaving a server outside its group.

**Address lists keep the database closed to everyone else.** With `address_lists` set, each new server's address is added to those lists once Katapult has built it, named `ManageHost <server name>`. It's the address the server reaches the databases from: its public IPv4, or its private IP with `private_network`. It stays while the server is stopped, because a restarted server must keep its address, and is removed when the server is deleted. Entries you added yourself are left alone. The panel only adds an address that isn't already on the list.

Point the security group's MySQL rules at the address list rather than at everyone:

| Direction | Port | From / to | Why |
| --- | --- | --- | --- |
| Inbound | 3306 | The address list | Servers that hold databases (the control server included): new servers connect to them, over verified TLS |
| Outbound | 3306 | The address list | Servers connecting to the control server's and other servers' databases, if outbound is restricted (the control server must be on the list) |
| Inbound | 20000–29999 | The address list | Redis replication between a site's servers |
| Inbound | 80, 443 | Cloudflare (or anywhere) | Web traffic. ufw accepts Cloudflare's edge only |
| Inbound | 22 | Your admin addresses | SSH |
| Outbound | the rest | anywhere | The panel (enrolment, HTTPS), network storage (NFS, 2049), package mirrors, Cloudflare, backups. Leave these open unless you list each one |

**Add your existing servers' addresses to the list by hand**, the control server's included, so the servers you already have can reach each other's databases. Only the servers the panel builds are added for you. Each server's own firewall (ufw) still opens 3306 and Redis only to the servers that need them, so the address list and ufw both have to allow a connection.

**Order matters for a new server.** Its address goes on the list before it installs anything, so it can reach the control database by the time it enrols. If the token lacks the `address_lists` scope, or a list can't be found, the build fails with Katapult's message rather than leaving a server that can't connect.

## SSH allowlist (since v0.75.0)

Only addresses on one Katapult address list can reach SSH and SFTP on your servers. The list is set by `katapult.ssh_address_list` (default `adlst_Z2WOiHZHLfNH8DaK`).

**How customers use it.** In the SSH section of a site's page, a customer sees the address they're browsing from and can allow it with one click. They can also add other addresses, such as an office network up to a /24, and choose how long each stays: until removed, 30 days or 24 hours.

- The control worker adds each address to the list within a minute and removes it when it's deleted or expires.
- If Katapult refuses an address, or the list can't be read (Katapult unreachable, the token refused, the list not found), the address shows **Couldn't add it** with Katapult's reason on the site page, and is tried again every 10 minutes.
- Each account can have up to 10 addresses, and they apply to all of that account's sites.
- Administrators see and manage the customer's list from the customer's site page.

**What the worker changes at Katapult.** It only touches entries it created itself, named `ManageHost SSH #<id> (account <id>)`. Your own entries on the list are never changed: the team's addresses and the control server stay as they are. Once an hour it also removes any entries of its own that nothing asks for any more.

**Getting past the firewall isn't getting in.** Since v0.75.0, site accounts sign in with SSH keys only; any passwords set before then are cleared automatically. A customer whose address is on the list still needs one of that site's own keys.

**Setting it up at Katapult, once:**

1. In the security group your servers use, add an inbound rule: TCP port 22 from address list `adlst_Z2WOiHZHLfNH8DaK`.
2. Add your own addresses to the same list, by hand or from a site page. Do this before step 3, or you'll lock yourself out.
3. Remove any rule that allows port 22 from anywhere (`0.0.0.0/0` or `::/0`).
4. The API token needs permission to manage address lists. It already has this if new servers are being added to `katapult.address_lists`.

**Things to know:**

- SSH connects to each server's IPv4 address. A customer whose browser uses IPv6 is shown this and asked to add their IPv4 address.
- The list is shared by every server in the security group. An allowed address can reach port 22 on all of them, but can only sign in to the sites whose keys it holds.

## Checks before production use

The client follows Katapult's published Core API v1 documentation. These points could not be confirmed against the live API while building it:

- **Path form.** The client uses the documented placeholder form: `/organizations/_/virtual_machines/build`, with the object in the body or query (`organization[sub_domain]`, `virtual_machine[id]`). The client keeps this in one place, so it can be changed easily if needed.
- **The meaning of `associations`** on file storage volumes and security groups. The client assumes they hold VM IDs (Katapult documents them as references to VMs, VM groups or tags). If not, leave `file_storage_volume` or `security_groups` empty and add new servers in Katapult's console instead.
- **The Ubuntu template** is found by name: 26.04 when Katapult offers it, otherwise 24.04 (end-of-life templates are skipped). If the lookup picks the wrong one, set `disk_template` to its permalink.
- **The VM's outbound address.** The VM must reach the panel from the IPv4 address Katapult lists for it. The bootstrap forces IPv4 for this.

Shared hosting (`hosting.*`):

| Setting | Default | |
| --- | --- | --- |
| `sites_per_server` | `40` | A host takes no new sites once it has this many |
| `disk_percent` / `memory_percent` | `75` / `85` | ...or once its disk or memory is this full |
| `auto_grow` | `true` | Build another host at Katapult when room runs low |
| `spare_sites` | `10` | Keep room for at least this many new sites |
| `keep_for_bursts` | `2` | Of `max_nodes`, the servers hosts leave for autoscaling |

Run the first build with `destroy_failed = false`, so any problem can be inspected on the VM.

## Costs

`max_nodes` caps how many cloud servers exist, running or stopped. `idle_minutes` decides how quickly empty ones are shut down. **Check how Katapult bills a stopped VM** (its disk and reserved addresses may still be charged). Starting a stopped server is quicker than building a new one, and needs no new IP or file storage changes. But if stopped servers cost nearly as much as running ones, set `idle_action = 'destroy'` or a short `stopped_days`. Deleted VMs sit in Katapult's trash until purged (`purge_trash`).
