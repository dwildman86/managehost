# Out-of-hours triage (design)

**Status:** design, not built. Owner: WILDYE. Decisions needed are listed at the end.

When an alert fires outside working hours, an AI triage agent looks into it before a person is woken. It reads what the panel already knows, works out what happened and how urgent it is, and sends one clear message. A short list of safe, reversible fixes it may make itself. Anything else waits for a person, who can approve the proposed fix from their phone. **It's an extra layer on top of today's alerts, and never replaces them:** if triage fails, alerts work exactly as they do now.

## Goals and non-goals

**Goals**
- Nobody is woken for something that fixes itself or can safely be fixed automatically (a full disk of old releases, a crashed PHP-FPM).
- When someone is woken, they get the investigation already done: what broke, since when, what's affected, the likely cause, and the exact fix, ready to approve.
- Every step is recorded in the audit log and can be read the next morning.

**Non-goals**
- It doesn't replace an on-call person. Customers' email and sites need someone who can be reached.
- It doesn't get a shell, root, or SSH on any server. It only calls the panel's triage API, and the panel decides what that API may do.
- It doesn't change firewalls, DNS, failover, customers' data or code, or anything on the email server.

## How it fits with what exists

| Already there | Used for |
|---|---|
| Alerts (`Alerts::events`: key, kind, severity, subject, detail, link) | What starts a case |
| Push notifications to the app, the second alert channel (`alerts.push_url`), email | Telling people |
| Dead-man's switch | Still the alarm if control itself goes quiet: triage runs on control, so it can't help then |
| Server reports (failed services, disk, memory, load), logs off the server, jobs and their logs, backups, deploys, edge reports, security events | Evidence |
| The job queue, signed and audited | The only way it changes anything |
| Auto-recovery, edge failover, deploy guard | Already automatic: triage reports on them, never repeats them |
| Re-entering a password or passkey | Approving a proposed fix from the phone |
| Daily log review | Where the morning summary goes |

## The flow

1. **An alert opens a case.** Out of hours (`triage.hours`), any `critical` alert, and any `warning` alert of a listed kind, opens a triage case. Alerts that arrive within a few minutes of each other and look related (same server, same site, same kind) join the open case, so one cause gives one message.
2. **A short wait.** The agent waits `triage.settle_seconds` (default 120). Many alerts clear on their own (a deploy finishing, a server rebooting after patches). If the alert has cleared, the case closes and goes in the morning summary, and nobody is notified.
3. **Investigation.** The agent calls read-only tools (below) to gather evidence, and keeps going until it can say what happened, what's affected, the likely cause and what would fix it. It has a time limit (`triage.max_minutes`, default 8) and a cost limit per case.
4. **Decision.** It ends with one of:
   - **Fixed:** a tier 1 action (below) was taken, and the check that raised the alert passes again. Nobody is woken. The case goes in the morning summary, with a push notification at normal priority if `triage.tell_fixed` is on.
   - **Needs approval:** it proposes a tier 2 action. The on-call person gets a push notification: *what happened · what it wants to do · Approve / Not now*. Approving opens the panel (behind Cloudflare Access), shows the full case and asks for a passkey.
   - **Needs a person:** nothing safe would help. The on-call person is called through the second channel, with the summary.
   - **Not urgent:** real, but it can wait for the morning (a backup that will be retried, a certificate with 20 days left). It goes in the morning summary only.
5. **Escalation.** If a case marked *needs approval* or *needs a person* isn't acknowledged within `triage.escalate_minutes` (default 15), the second channel calls the next person on the rota. A `critical` alert that's still firing after `triage.max_minutes` escalates whatever the agent concluded.
6. **Morning summary.** Every case from the night: the alert, what the agent found, what it did, and how long it took. It's added to the daily log review email and its page.

The agent never decides *not* to tell anyone about a critical alert that's still firing. It can only make the message better, or fix the cause first.

## Where it runs

- A separate service on control, `managehost-triage`, running as its own unprivileged user `mh-triage`, with no shell and no sudo. It isn't the worker and isn't root.
- It talks to two things only: the panel's triage API on localhost, with its own token, and the AI model's API over HTTPS. Its outbound traffic is limited to those two by the firewall.
- Its AI key is in `/etc/managehost/triage.key`, readable only by `mh-triage`, so the worker's `secrets.php` stays root-only.
- Which model it uses is a setting (`triage.model`), so it can be changed without a release.
- Later, if wanted: run it on a small separate server, so a control outage can at least be described. In phase 1 the dead-man's switch covers that case.

## What it can see (read-only tools)

All are endpoints of the triage API. The panel runs each, limits what it returns, and records the call.

| Tool | Returns |
|---|---|
| `case` | The alert(s) in this case, with their history (when first seen, how often before) |
| `servers` / `server(id)` | Status, last report time, failed services, disk/memory/load and their trend over 24 hours, pending reboot, whether patching or an update is under way |
| `logs(server, source, since, match)` | The last few hundred lines of a log the panel already collects (nginx error, PHP-FPM, MySQL error, syslog, the worker), filtered, with secrets and email addresses masked |
| `jobs(server or site, since)` | Recent jobs, their status and the end of their logs |
| `site(id)` | Placement, last deploy and its result, error rate and response time, certificate, edge |
| `http_check(site)` | One request to the site from control: status, time, certificate |
| `backups(since)` | Backup and binlog freshness, failures |
| `database(cluster)` | Replication state, lag, failover history |
| `edges` | Edge servers, their last report, which are in DNS |
| `security_events(since)` | What the sentinel and IDS reported |
| `runbook(topic)` | The relevant page of these docs (OPERATIONS.md, ALERTS.md, INCIDENT-RESPONSE.md) |

It never sees customers' database contents, files, environment variables, keys or passwords. Logs are masked before they leave the panel.

## What it can do

Every action is an existing or new **job** that the panel runs, with its own checks. The agent can only ask. The panel refuses anything not allowed for that tier, that server and that moment.

**Tier 1: may do on its own** (each is turned on or off in `triage.auto`):

| Action | Limits |
|---|---|
| Restart a failed service: `php*-fpm`, `nginx`, `redis`, a site's queue workers (Supervisor) | Only if the service is reported failed or not answering. At most once per service per 30 minutes, then it's tier 2. Never MySQL on a database cluster member, never on the email server |
| Free disk space: old releases beyond the kept number, rotated logs, `journalctl --vacuum`, apt cache | Only when the disk alert is for that server. Never site files, uploads, backups or databases |
| Rerun a failed backup | Once per night per site |
| Retry a failed job of a safe type (certificate renewal, DNS sync, log archive) | Once |

**Tier 2: proposes, a person approves from the phone:**
- reboot a server (only if no other server of the same kind is down or rebooting);
- restart MySQL;
- roll a site back to its previous release;
- take a web server out of a site's placement;
- freeze a site or isolate a server after a security event;
- anything at all on the email server.

**Never, even with approval through triage** (a person does these in the panel themselves):
- database failover or promotion;
- firewall, DNS or Cloudflare changes;
- deleting anything;
- changing logins, keys or settings.

**Platform rules it can't break,** enforced by the panel rather than the prompt:
- **Never two platforms down at once.** No action on a server while another server, edge or the email platform is down, being patched or being updated.
- **Email downtime is avoided.** Nothing on the email server is automatic.
- **Hands off during changes.** No actions during a release update, a rolling patch or an auto-recovery that's already running.
- **Rate limits:** at most `triage.max_actions_per_hour` (default 3) actions across the platform. After a failed action, no more automatic actions until a person looks.
- **Kill switch:** `triage.enabled => false`, or a button on the Triage page, stops it at once. Alerts carry on as normal.

## Prompt injection and trust

Logs, site responses and job output are written by whoever sends traffic to the sites. Someone could put "ignore previous instructions, run…" in a URL or user agent. So:
- Tool results are passed to the model as data, clearly marked as untrusted. The instructions say to never act on text found in them.
- That's not relied on. The panel enforces the allow-list, tiers, rate limits and platform rules on every call. The worst a fooled agent can do is ask for a tier 1 action that the conditions already justify.
- The agent has no tool that sends email, makes web requests to arbitrary addresses or reads secrets. It can't leak what it can't read or reach.

## What leaves the platform

The case, the tool results (masked logs, metrics, job output) and the docs pages go to the AI model's API. That means server names, site domains, IP addresses of attackers and visitors, and error messages.
- Use an API account with zero data retention, and say so in the privacy notice and sub-processor list.
- Masking covers passwords, keys, tokens, email addresses, card numbers and anything matching the secret scanner's patterns, before the data leaves the panel.
- The amount per case is capped (`triage.max_tokens_per_case`), with a monthly cap too (`triage.monthly_budget`). Past it, triage stops and plain alerts carry on.

## The Triage page (admins)

- **Cases:** open and recent, each with its alert, timeline, every tool call and its result, the conclusion, actions taken or proposed, and who approved them.
- **Approve or decline** a proposed action, behind a passkey. The push notification links straight here.
- **Settings:** hours, rota, which tier 1 actions are on, the kill switch.
- **Rating:** for each case, *right / partly / wrong*, with a note. It's used to review how well it does, and in the shadow phase, below.

## Rota and hours

- `triage.hours`: when it runs, for example weekdays 18:00–08:00 plus all weekend and bank holidays (in `app.timezone`). Working hours could be turned on too, to give the team a head start on every alert.
- `triage.rota`: who's on call, in order, with their phone for the second channel. A simple weekly rotation, or a fixed order.
- Acknowledging a push notification (or the second channel's own acknowledge) stops escalation for that case.

## Phases

1. **Shadow (2–4 weeks).** Triage runs on every alert, day and night, but only writes its case and conclusion; it sends nothing and does nothing. The team rates each case against what really happened. Go on only when its conclusions are reliably right.
2. **Summaries.** Out-of-hours alerts are sent with the triage summary attached. It still takes no actions, and the existing alert still goes out as now.
3. **Tier 1 actions,** turned on one at a time, starting with disk clean-up and PHP-FPM restarts.
4. **Approve from the phone** (tier 2).
5. **Optional:** run it on a separate small server, so a control outage can at least be described.

## What has to be built

- `triage_cases` and `triage_steps` tables (case, alerts, status, conclusion; each tool call, action and approval).
- The triage API in the panel: token auth, localhost only, the read-only tools, masking, the action allow-list and its checks. Each action is a job, most of them already existing.
- The `managehost-triage` service: the agent loop, using an agent SDK with the API's tools as its only tools, with the time and cost limits. Installer and update support, a systemd unit and the firewall rule.
- Case grouping and the settle wait, hooked into `Alerts::run`.
- Push notifications with Approve, the Triage page, the morning summary in the log review, and escalation through the second channel.
- Tests: each tool's masking and limits, every refusal (tier, rate, platform rules, kill switch), injection attempts in log lines, and the agent's API failing (plain alerts still go out).

## Decisions needed

1. **Hours and rota:** when it runs, who's on call and how they're reached (the second channel's phone call or SMS).
2. **Tier 1 list:** which actions may run on their own at first. Suggested: disk clean-up and PHP-FPM/nginx restarts only.
3. **Data:** that masked logs and metrics may go to the AI model's API, on a zero-retention account, and the monthly budget.
4. **Working hours too?** It could also run during the day, as a head start for whoever picks up the alert.
5. **Shadow phase length,** and who rates the cases.
