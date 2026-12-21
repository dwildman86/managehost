# Applications

Everything a bespoke PHP application needs beyond a document root: git deployments, queue workers, a scheduler, Redis, environment variables, staging, logs and metrics. Each site has tabs for these in the panel.

## Git deployments

Connect a repository on the site's **Deployments** tab (administrators). The panel generates an Ed25519 **deploy key**. Add it to the repository as a read-only deploy key. The private half is sealed to the control server's vault the moment it's created, and the panel can't read it back.

A deployment:

1. **Resolves the commit once** on the control server, so every server builds exactly the same code.
2. **Builds a new release on every server**, in parallel, while the live site keeps serving:
   - `git archive` of that commit into `releases/<id>/`, so there's no `.git` and no repository hooks run;
   - shared paths linked in;
   - the **build commands** run as the site user, with the site's PHP version first on `PATH`.
3. **Runs the release commands once**, on one server, before anything switches. These are typically `php artisan migrate --force`.
4. **Switches every server together.** `current` is a relative symlink replaced with `rename(2)`, so there's never a half-switched site. Queue workers restart gracefully.
5. **Keeps the last _N_ releases** for rollback (5 by default).

If a build fails on any server, nothing goes live anywhere and the half-built release is removed. If switching fails on one server, every server goes back to the previous release. Each server's build log is on the deployment's page.

**Rollback** switches every server to a kept release straight away, with no rebuild.

**Shared paths** persist between releases in `shared/` (for example `storage` and `public/uploads`). On the first deploy they are seeded from the repository. `.env` is linked automatically when environment variables are set.

**Document root:** before the first deploy, a site serves `public/`. From the first deploy it serves `current/<web root>` (`public` by default). Nginx resolves `$realpath_root`, so OPcache never serves code from an old release.

### Deploy on push

The Deployments tab shows a webhook URL and secret.

- **GitHub:** content type `application/json`, the secret as the webhook secret. Requests are verified with `X-Hub-Signature-256`.
- **GitLab:** use the secret as the token.

Only pushes to the configured branch deploy, and the pushed commit must exist on that branch. The endpoint ignores sessions and CSRF; the signature is the authentication.

> If the panel's zone uses the *website* security profile, Cloudflare may challenge webhook deliveries. Use the *API* profile for the panel's zone, or put the panel on a hostname without challenges.

### Application presets

The **Application** choice on the Deployments tab applies settings for an application ManageHost knows. The presets are
[GhostParse Desk](DESK.md), [GhostParse Desk cloud](DESK-CLOUD.md) (many organisations), [WordPress and WordPress (Bedrock)](WORDPRESS.md): web root, private paths, shared paths, scheduler,
PHP environment and WAF exclusions in one go.

## Database users and table changes

An app's database user can read and change rows, but it can't create, change or drop tables. Someone who gets into the app's code can damage data but can't wipe the schema. Only these rights are given: `SELECT, INSERT, UPDATE, DELETE, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, SHOW VIEW`.

Tables can be changed **during a window**, and only for that window:

- **Deploys.** If the site has release commands (migrations), each of its databases is opened for up to an hour before they run. It closes again when the deploy ends, whether it succeeded or failed.
- **Console.** A command waits until its databases are open. They stay open for the command's time limit plus 5 minutes.
- **Closing on time.** Any window that is still open when its time is up is closed within a minute.

Some apps change their own tables while they run. For these, a database can be set to **Any time** (Databases → ⋯ → Allow table changes any time):

- WordPress, Bedrock and GhostParse Desk databases, and databases not linked to a site, start as Any time.
- Everything else starts as **Deploys only**.
- The Security checkup warns about Any time databases on sites whose app doesn't need it.

On update, `mh db-grants` puts every existing database user on the right rights.

## Queue workers, scheduler and Redis

These live on the **Application** tab.

- **Workers** run under Supervisor as the site user, in the live release, with the site's PHP. Supervisor restarts them if they crash and they restart gracefully after every deploy or environment change. Each has its own log, `logs/worker-<name>.log`. Workers stop while a site is suspended.
- **The scheduler** is a cron entry that runs your command every minute, for example `php artisan schedule:run`. It runs on one server only, even when the site is served by several, so a scheduled task never runs twice.
- **Redis** is a private instance per site, under Supervisor, running as the site user:
  - password-protected and memory-capped, with `noeviction` so queued jobs are never dropped;
  - `CONFIG`, `DEBUG` and `MODULE` disabled, and replication commands renamed to a secret only the platform uses;
  - connection details published as `REDIS_HOST`, `REDIS_PORT` and `REDIS_PASSWORD`.

### Background jobs

Each server checks its sites' background work every minute, and the **Application** tab shows it in a **Background jobs** card:

- **the scheduler:** when it last ran and how it ended (the cron line records this in `logs/scheduler.state` after each run);
- **workers:** how many Supervisor processes are running of those configured, and which are failing (`FATAL`, `BACKOFF`, `EXITED`);
- **Laravel's queue** (on the server holding the site's database): jobs failed in the last hour and day with the latest exception, and, with the database queue driver, how many jobs are waiting and for how long.

Administrators are emailed when the scheduler hasn't run for 10 minutes, workers have been short for 3 minutes (so a restart isn't an alert), a job has waited 15 minutes, or 10 jobs failed in an hour. The thresholds are in the `app_health` settings.

### Redis high availability

When a site is served by several servers, **every one of them runs an instance**: one primary, the others replicating from it over the private network. The instances authenticate with the site's password and are firewalled to the site's servers only.

- **A stable endpoint.** Apps connect to `127.0.0.1:<45000 + site id>` (set as `REDIS_HOST`/`REDIS_PORT`). The local endpoint on each server health-checks every instance and sends traffic only to the one reporting `role:master`, trying the intended primary first. A stale primary that comes back never steals traffic, and promotions take effect within a second or two.
- **Planned moves lose nothing.** Patching a server that holds a Redis primary first promotes a replica live (no restart, data kept) and points the old primary at it.
- **Failover.** If the server holding the primary stops reporting for 45 seconds (`redis.failover_after`), a replica on a healthy server is promoted. There's no further automatic failover for that site within 5 minutes.
- **A returning primary.** When the failed server comes back, its agent turns its instance into a replica of the new primary, and it resyncs.
- **The scheduler follows the Redis primary,** so it keeps running through a failover and never runs twice.
- **What can be lost:** replication is asynchronous. Writes from the last moment before an unplanned failure, not yet copied to a replica, can be lost. Queues that must never lose a job should keep it in the database too, or use a database-backed queue.

## Environment variables and secrets

These live on the **Environment** tab.

- **Plain values** are stored as they are.
- **Secrets** are sealed to the control server's vault: the panel can replace a secret but can never show it again.

Publishing renders `.env`, seals it to each server's own key, and writes it to `shared/.env`:

- The file is written by the site user, so root never follows links in the customer's folders.
- The file is mode 0600.
- It is linked into every release, and workers restart.

**Editing in place.** Every variable on the Environment tab is an editable row: change names and values, tick or untick *Secret*, or tick *Remove*, then **Save changes**. Everything is checked before anything is saved, and the site is published once. A secret's value can't be shown, so its box starts empty: leave it empty to keep the secret, or type a new value to replace it. To turn a secret back into a plain variable, untick *Secret* and type its value. Platform variables (`REDIS_*`) can't be edited.

You can paste a whole `.env` file: names containing KEY, SECRET, TOKEN, PASSWORD and similar become secrets automatically.

If your framework caches configuration during the build (`config:cache`), deploy again after changing variables.

## Staging

**Create staging** on a production site makes a copy on its own hostname (`staging.example.com` by default). The copy:

- is password-protected and sends `X-Robots-Tag: noindex`;
- deploys its own branch (`staging` by default);
- copies the build settings, workers and variables. Secrets are copied still sealed, and `APP_ENV=staging` is set;
- has its own files, databases, Redis and release history.

Any site can be password-protected from the same tab.

### Staging data

A staging site's **Environment** tab can copy production's databases into staging, so you can try changes on real-looking data. The first time, staging gets its own databases (named `u<owner>_stg<id>a`, `…b`…) and its settings are pointed at them: WordPress's, and any variable whose value names a production database, with the matching `…_PASSWORD`. After that, each refresh **replaces** what is in them. Production is read with a consistent snapshot and never written.

Personal data is replaced as it is copied (tick off **Replace personal data** only when you're sure you need the real thing):

| Recognised by column name | Becomes |
| --- | --- |
| `email`, `user_email`, `billing_email`… | `user-<hash>@example.invalid`, still unique |
| `first_name`, `last_name`, `display_name`, `name` in tables of users, customers, members… | Test, User, Test user `<hash>` |
| `phone`, `mobile`, `telephone`… | 01632 960000 |
| `address`, `address_1`, `street`, `postcode`, `zip`… | 1 Test Street, AB1 2CD |
| `ip`, `ip_address`, `customer_ip_address`… | 192.0.2.1 |
| `date_of_birth`, `dob` | 1970-01-01 |
| `remember_token`, `api_token`, `two_factor_secret`… | empty |
| `password`, `user_pass`… | one new password for everyone, shown to you once |

Empty values and NULLs stay as they are. `sessions`, `password_resets`, `personal_access_tokens`, `failed_jobs`, `jobs`, `notifications` and similar are emptied; WordPress's user and order meta (`billing_*`, `shipping_*`, `session_tokens`) is cleared.

Add your own rules under **Your own anonymisation rules**, one per line:

```
orders.delivery_notes = text     # replace with "removed"
audit_log = empty                # empty a whole table
products.name = keep             # leave a column alone
```

Rules: `email`, `first_name`, `last_name`, `name`, `phone`, `address`, `postcode`, `ip`, `date`, `null`, `empty`, `text`, `password`, `keep`. Views, triggers and routines come across, owned by the account that imports them (production's account has no rights on staging's databases). Production's databases must all be on one server; files are copied separately (**Files from production**, or your git branch).

## Logs

The **Logs** tab shows recent lines from:

- web requests and web-server errors;
- PHP errors and slow requests (over 10 s);
- the scheduler, Redis and each worker.

Lines can be filtered. Logs are read by the server that wrote them, as the site user. The panel never touches customer folders, and the same viewer works for every server in a cluster.

`logs/` is owned by root (nginx and Supervisor open files there as root), with a default ACL so the site can read everything in it. The files the site writes itself, `php-error.log` and `scheduler.log`, are owned by the site.

## Console (PHP, Composer, Artisan)

Administrators can run a command for a site from the **Console** tab, or from the control server's shell:

```bash
sudo mh site-run shop.example -- composer install --no-dev --optimize-autoloader
sudo mh site-run shop.example -- artisan migrate --force
sudo mh site-run 12 --dir=public --timeout=120 -- php -r 'echo PHP_VERSION;'
```

- **What runs:** commands start with `php`, `composer` or `artisan`, which is short for `php artisan`. `php` is the site's own PHP version, and Composer runs with it too.
- **Where:** it runs on the server that hosts the site, as the site's user, with a clean environment: `HOME` is `tmp/`, Composer keeps its cache there, and it never asks questions.
- **Folder:** a git site runs in the live release (`current`), any other site in `public`. `--dir` (or the Folder field) picks another folder inside the site; folders outside it, links included, are refused.
- **No shell:** the line is split into arguments like a shell would, with quotes, but pipes, redirects, `;`, `&&` and `$(…)` are refused, not run. Nothing can be typed in while it runs, so pass `--force` where Artisan would ask.
- **Time limit:** 10 minutes by default (`console.timeout` in the config), up to 30 minutes. A command that runs longer is stopped. The server's other jobs wait while a command runs, so keep long tasks in queue workers.
- **Output** appears live, on the page and in `mh site-run`, which exits with the command's exit code. The last 256 KB are kept with the job. Each command is in the site's recent commands, the job list and the audit log.
- **Several servers:** it runs on one server, which you choose on the page or with `--server=ID`, so files on the others aren't changed. Deploy builds (git) are the way to change every server.
- **Stopped worker:** a command left running when the worker stopped is not run again.

## Metrics

Every server records per-minute numbers for each of its sites:

- requests and status classes;
- bytes sent;
- p50/p95 origin response time, from the access log;
- CPU, from the site user's process time;
- memory and disk.

The **Metrics** tab shows these over the last hour, 24 hours, 7 days or 30 days, combined across servers, with a data table under each chart. Metrics are kept for 30 days.
