# PCI DSS hosting: plan

Status: **plan, nothing built yet.** This covers what we offer, how it's set up, the gaps
in today's platform measured against PCI DSS v4.0.1, and the order to close them. Check
the requirement numbers with a QSA before relying on them.

## 1. What we'd offer

**Decided: we only host merchants whose card details are taken entirely by the processor**:
a hosted payment page or the processor's iframe (Stripe Checkout, Stripe Payment Links,
Stripe Elements, PayPal's hosted buttons). Card numbers never reach a server we run. That
keeps the merchant on **SAQ A**, the shortest self-assessment, and keeps card data, and the
liability for it, with the processor.

| Merchant's payment setup | Their SAQ | Do we host it? |
|---|---|---|
| Hosted payment page or iframe | SAQ A | **Yes** |
| A page that posts card data or serves its own payment form script (direct post) | SAQ A-EP | No: move them to a hosted page or iframe first |
| Card numbers pass through or are stored by their app | SAQ D | No |

**What SAQ A still asks of the site.** Since January 2025 a merchant on SAQ A has to
confirm their site isn't open to script attacks that could affect the payment page. The
link or iframe to the payment page has to be the one the merchant meant, not one an
attacker swapped in. That's where we come in. We provide:

- their own server;
- the firewall in blocking mode;
- PHP that only runs the files that were deployed;
- file checksums;
- monitoring of the checkout page (section 3).

**Our role.** We're their **third-party service provider** (requirements 12.8 and 12.9). They
will ask for:

- **Our Attestation of Compliance (AOC).** We'd fill in SAQ D for Service Providers each year.
  A QSA is recommended for the first year.
- **A responsibility matrix (12.9.2).** For each requirement it says who does it: us, the
  merchant, or both.

**Onboarding check.** We record the merchant's processor and payment-page URLs. We check that
the checkout redirects to the processor, or loads its iframe. If it doesn't, we turn them
away or help them move to a hosted checkout before going live.

## 2. The decision: a node of their own isn't enough on its own

Their own server keeps other customers' **code** off the merchant's machine. But PCI scope
also takes in everything that can **affect** that machine, and today that includes:

- **The control server.** Every node runs, as root, the jobs it reads from the control
  server's database. So the control server can change anything on the PCI node. That puts it
  in scope, along with every customer site and database it hosts (it can't be dedicated).
- **The global backup encryption key and S3 credentials.** They sit on every node, so any
  node can read the PCI customer's backups.
- **The shared autoscaling pool.** A dedicated site with autoscaling or a warm standby can
  be placed on shared pool servers.
- **One Cloudflare account and token** for every zone.

There are two ways to deal with this.

**A. A dedicated node on the shared platform.** This is the cheapest to set up. But it pulls
the control server, and everything on it, into every PCI customer's assessment and into our
own. In practice the whole platform would have to meet PCI DSS.

**B. A separate PCI platform (recommended).** This is a second ManageHost install with its
own:

- control server, running no customer sites;
- dedicated node or nodes for each PCI customer;
- backup bucket and keys;
- Cloudflare account or token.

The installer already supports this. The shared platform stays out of scope and keeps its
current features. The PCI platform runs a stricter configuration (the PCI mode in section
4). Running two panels costs some operating effort, and the PCI plans are priced to cover it.

## 3. Gaps on today's platform

### Placement and isolation
| Gap | Fix |
|---|---|
| Autoscaling and warm standby can use shared pool servers | In PCI mode, only use pool servers dedicated to the same customer. Katapult nodes that join the pool get the customer's `user_id`. |
| A server can be dedicated while other customers' sites are still on it | Refuse to dedicate it until those sites have moved. |
| Changing a site's owner leaves it on another customer's own server | Refuse the change, or move the site first. |
| Customer databases share the control server's MySQL | Already avoided on the separate platform; in PCI mode, also refuse to create a database on the control server. |

### Node trust and secrets (requirements 3, 4 and 8)
| Gap | Fix |
|---|---|
| ~~Nodes connect to the control database with `ssl_verify => false`~~ | **Done:** the control database serves a certificate from the platform CA, and nodes verify the CA and the name (`mh db-tls`, docs/CLUSTER.md). **Still to consider:** X.509 client certificates (`REQUIRE X509`) instead of passwords. |
| One global backup key and one set of S3 credentials, copied to every node | **Keys done:** each account's backups use its own key, sealed only to the servers hosting it; new nodes get no platform key (docs/OPERATIONS.md). **Still to do:** per-customer bucket or prefix with S3 credentials limited to it (depends on the storage provider's access policies). |
| ~~Deleting a site leaves an unencrypted tar in `/var/backups/managehost`~~ | **Done:** encrypted as it's written, and expires after 30 days (docs/OPERATIONS.md). |
| The `egress_peers` view shows every node every server's IP | Limit it to the node's own customer and the control server. |
| Katapult nodes approve themselves with a single-use token | In PCI mode, an admin approves every node. |

### Access (requirement 8)
| Requirement | Today | Change |
|---|---|---|
| 8.4.2: MFA for all access into the cardholder data environment (CDE) | Admins must use MFA. SSH and SFTP accept passwords. | SSH: keys only, no root login. MFA for admin SSH, or SSH only through the panel's console. SFTP: keys only. |
| 8.2.8: sign out after 15 minutes idle | 2 hours | 900 seconds in PCI mode |
| 8.3.4: lock out after 10 or fewer failures, for 30 minutes or more | 10 failures counted over 15 minutes | Lock out for 30 minutes |
| 8.3.9 / 8.4: single-factor passwords must be changed every 90 days | Customers can choose whether to use 2FA | Make MFA compulsory for everyone, which removes the 90-day rule. Customer sign-in is off anyway. |

### Logging (requirement 10)
| Requirement | Today | Change |
|---|---|---|
| 10.2: log admin actions, logins and changes on every system | `audit_log` table, nginx and PHP logs. **auditd on every server (done):** accounts, sudo, SSH, root commands, keys, time, programs started by sites, destructive commands (docs/OPERATIONS.md) | **Done:** the panel's audit trail is shipped as JSON lines with the rest |
| 10.3: protect logs from changes | **Done:** every server sends its logs to the control server within seconds; its database account can only add them. Hourly encrypted archives in the backup bucket, which servers can't delete; each chunk is hashed (docs/OPERATIONS.md, *Logs off the server*) | Log archives are copied to a second provider under S3 Object Lock when the locked copy is set up (docs/OPERATIONS.md, *Locked copy at a second provider*) |
| 10.4.1: review logs daily (automation is allowed) | Alerts cover WAF, probes and egress only | Alert rules in the SIEM, plus a daily summary to admins |
| 10.5.1: keep 12 months, with 3 months immediately available | **Done:** 12 months in the archive (`logs.retention_days`), read back with `mh logs fetch` | |
| 10.6: synchronised time | **Done:** chrony on every server; the checkup flags a clock that isn't synchronised | Point chrony at set time sources in the hardening standard |

### Malware, integrity and the firewall (requirements 5, 6 and 11)
| Requirement | Today | Change |
|---|---|---|
| 5.2 / 5.3: anti-malware | **Done:** ClamAV scans sites' files daily (changed files) and weekly (everything), with signatures kept current; findings go to the checkup and alerts | Record the scan schedule and the response steps in the policies |
| 6.4.1 / 6.4.2: protect public web apps | ModSecurity, defaulting to detect | Blocking mode, always, in PCI mode |
| SAQ A eligibility: the site can't be used to attack the payment page (6.4.3 and 11.6.1 are the model for this) | **Done: checkout monitoring** (docs/OPERATIONS.md): daily checks of each checkout page's scripts, hashes, security headers and payment targets against an approved baseline, with alerts; a per-page Content-Security-Policy with on-site reporting | Was: **New feature: checkout monitoring.** For each site, list the pages that link to or frame the payment page. A check fetches them at least weekly, records every script, its hash, the security headers and where the payment link or iframe points, and alerts if any of these change or the payment target isn't the processor. It also sends a Content-Security-Policy with a report endpoint. This is the evidence an SAQ A merchant needs, and it's worth selling. |
| 11.5.2: detect changes to critical files | PhpLock and WordPress checksums, both optional. **AIDE for system files (done):** daily, with alerts | PhpLock and WordPress checksums always on in PCI mode |
| 1.2 / 1.4: firewall and network | ufw default deny; outbound allowlist optional and doesn't cover DNS | Outbound allowlist always on; DNS restricted to the platform resolver; network and data-flow diagrams written up (1.2.3, 1.2.4) |
| 2.2: hardening standards | The installer does it, but it isn't written down | A written hardening standard, checked against CIS Ubuntu Level 1 |
| 6.3.3: critical patches within a month | Weekly security updates, rolling | Already meets it; record it as evidence |

### Testing (requirement 11)
- ~~**11.3.1:** internal vulnerability scans every quarter~~ **Done:** authenticated package scans
  against Ubuntu's notices, Composer dependency audits, and a network scan from the control server,
  every 30 days and on demand, with ranked findings, rescans and alerts (docs/OPERATIONS.md).
- **11.3.2:** external scans every quarter by an Approved Scanning Vendor (ASV), for each
  PCI customer's IPs and domains.
- **11.4:** a penetration test every year, and after big changes.
- **11.4.5 / 11.4.6:** segmentation testing every six months, because we're a service
  provider. It proves the PCI platform can't be reached from the shared one.

### Policies and suppliers (requirement 12, plus 9)
- **12.1:** a security policy.
- **12.3:** a risk assessment.
- **12.6:** staff security training.
- **12.10:** an incident response plan, tested every year.
- **12.5.2.1:** confirm the PCI scope every six months.
- **Our suppliers' AOCs.** Cloudflare has one. We also need one from the **datacentre or
  server provider (Katapult)**, because requirement 9 (physical security) is passed to them.
  **If our provider can't supply an AOC, this is a blocker. Check it first.**

## 4. "PCI mode" in the panel

The **Security checkup** page (`/security`, docs/OPERATIONS.md) is the start of this: it
already shows most of these gaps live. In PCI mode it becomes the Compliance page.

A setting on the install (`pci.enabled`) that turns the above into rules rather than
choices:

- the WAF, PhpLock, outbound allowlist and probe monitor can't be switched to observe or off;
- dedicated placement rules (section 3) are enforced;
- a 15-minute idle timeout and the stricter lockout;
- MFA for everyone;
- no SSH passwords;
- per-customer backup keys;
- checkout monitoring available (done: the Checkout tab on each site);
- a **Compliance** page that shows each control's state and exports evidence: settings,
  scan results, patch history, audit log extracts.

## 5. Order of work

1. **Check the blockers (a week):**
   - Does the server provider have an AOC?
   - Choose a QSA, or decide to self-assess.
   - ~~Confirm the merchants offered~~ **decided: SAQ A only (hosted or iframe checkouts)**.
   - Agree option B.
2. **Platform code (about 3–4 weeks):**
   - PCI mode and the placement rules;
   - ~~per-customer backup keys~~ (done);
   - ~~node certificate verification~~ (done);
   - SSH hardening;
   - session and lockout settings;
   - fixing the deletion tar.
3. **Operations (about 2–3 weeks):**
   - ~~chrony, auditd, AIDE and ClamAV in the installer~~ (done);
   - log shipping to write-once storage and the SIEM;
   - ~~internal scanning~~ (done).
4. ~~**Checkout monitoring (about 2 weeks):** the script, header and payment-target watcher, and CSP
   reporting.~~ (done)
5. **Paperwork (alongside the above):**
   - policies;
   - the hardening standard;
   - network and data-flow diagrams;
   - the responsibility matrix;
   - the incident response plan.
6. **Build the PCI platform:**
   - run the ASV scan;
   - run the penetration test and segmentation test;
   - assessment, then our AOC.
7. **Launch:**
   - the PCI plan on the website;
   - onboarding records the merchant's processor and checkout pages, and checks the checkout is hosted or an iframe.
