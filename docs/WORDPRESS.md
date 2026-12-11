# WordPress

ManageHost hosts WordPress, including WooCommerce shops, on the same platform as bespoke applications. Most WordPress compromises follow the same pattern: a vulnerable plugin, or a stolen administrator password, is used to write PHP onto the server. ManageHost's approach is to make writing code from the web impossible. Code is changed from the panel, by WP-CLI, and nowhere else.

- [Layouts](#layouts)
- [New sites](#new-sites)
- [Existing sites](#existing-sites)
- [Plugins, themes, users and updates](#plugins-themes-users-and-updates)
- [Security](#security)
- [Email (GhostParse)](#email-ghostparse)
- [WooCommerce](#woocommerce)
- [Firewall (WAF)](#firewall-waf)
- [Outbound connections](#outbound-connections)
- [Command line](#command-line)
- [Installation and updates](#installation-and-updates)

## Layouts

Two application presets are available (Deployments tab, **Application**):

| Preset | For | Web root | Settings | wp-admin |
| --- | --- | --- | --- | --- |
| **WordPress** | Brochure sites and shops, new or moved in | `public/` (or the release's root for git sites) | `{home}/wp-config.php`, owned by root, read from the site's environment | `/wp-admin/` |
| **WordPress (Bedrock)** | Sites kept in git with Composer | `web/` | The site's `.env`, which Bedrock reads itself | `/wp/wp-admin/` |

For both presets:

- **Settings** (database, address, salts) are rows on the site's **Environment** tab. ManageHost manages them, publishes them as `shared/.env`, and keeps passwords and salts sealed.
- **New salts** (WordPress tab) replaces all eight, which signs everyone out: use it after a break-in or when someone with access leaves. Resetting the site's database password (**Databases → Reset password**) updates `DB_PASSWORD` here too.
- **wp-config.php** is not in the web root. It sits one folder above, where WordPress looks for it. It is owned by root and readable only by the site, so a compromised plugin can't rewrite it to load a backdoor.
- **Git sites with the classic layout** get a two-line `wp-config.php` in each release. It loads the one above the releases.
- **Uploads** (`wp-content/uploads`, or `web/app/uploads` for Bedrock) are shared between releases. PHP never runs from the uploads folder.
- **WP-Cron** runs from the platform's scheduler every minute (`wp cron event run --due-now`), not on visitors' page views.

## New sites

The quickest way is the **New site** form: choose **WordPress** under Application, then either:

- **Install a new WordPress:** enter the site name and the administrator's username and email, and tick WooCommerce if it's a shop. WordPress is queued straight after the site, and installs once the site is ready. The administrator's password is shown on the next page.
- **Move an existing site in:** the site is created empty, and its WordPress tab shows the steps (see [Existing sites](#existing-sites)).

An existing site in the panel can be given WordPress from its **WordPress** tab instead:

On the site's **WordPress** tab, choose **Install WordPress**:

1. Enter the site title, the administrator's username and email, and the language. Usernames like `admin` and `administrator` are refused, because they are the first ones guessed.
2. Tick **WooCommerce** to install it as well.

ManageHost then:

1. Creates a database (`u{owner}_wp`).
2. Writes the settings and salts.
3. Downloads WordPress, installs it and sets pretty permalinks.
4. Removes the sample plugin.

The administrator's password is shown **once**, on the next page. It isn't stored anywhere you can read it later. Reset it from the People table if it's lost.

## Existing sites

Use these steps for a site moved from another host:

1. Create the site in ManageHost, and a database on its **Databases** tab.
2. Copy the site's files into `public/` (SFTP), including its own `wp-config.php` if you have it.
3. Import the database dump (**Databases → Import**). Large dumps are fine.
4. On the **WordPress** tab, choose **Adopt WordPress**:
   - Pick the database.
   - Enter the table prefix (from the old `wp-config.php`, usually `wp_`).
   - Optionally enter the old address, for example `http://www.example.co.uk`.

Adopting a site:

- Gives the database a new password, and writes the settings and fresh salts into the site's environment. Everyone has to sign in again.
- Moves the old `wp-config.php` out of the web root, to `tmp/wp-config.original.php` (readable by the site only). Check it for any custom settings worth keeping, then delete it.
- Replaces the old address with `https://{domain}` throughout the database (`wp search-replace`, leaving post GUIDs alone), including both `http://` and `https://` links to the old host. Without an old address it uses the `home` and `siteurl` stored in the database.
- Turns on the PHP lock, the WordPress firewall exclusions, the scheduler and the outbound allowlist for WordPress.org.
- Runs an integrity check. On an old site this is the useful part: it lists every core file and WordPress.org plugin file that doesn't match the published original. See [Integrity checks](#integrity-checks).

If the prefix is wrong, or the tables aren't there yet, the job stops and says so. Nothing is changed until it can find WordPress's tables.

**Install** does the opposite check: it refuses a database that already has WordPress tables (it would keep that site's administrator), and points to Adopt.

**Plugins to review after adopting**:

- SMTP mailers (WP Mail SMTP, Post SMTP and similar): remove these, because email goes through GhostParse's API (see [Email](#email-ghostparse)) and outbound SMTP is blocked.
- Security plugins that write to `.htaccess` or `wp-config.php` (nginx doesn't read `.htaccess`, and `wp-config.php` isn't writable).
- Backup plugins: the platform backs up files and databases already.
- Caching plugins that write PHP into `wp-content` (`advanced-cache.php`).

## Plugins, themes, users and updates

wp-admin can't install, update or delete code: the **Plugins → Add New** and **Update** buttons are gone, and so are the theme and plugin file editors. These are managed on the site's **WordPress** tab, or with `mh wp`.

| What | From the panel |
| --- | --- |
| Plugins | Install by WordPress.org slug (`woocommerce`) or an `https://` link to a zip (premium plugins), update one or all, activate, deactivate, delete |
| Themes | Install, update, activate, delete |
| People | Add (WordPress emails them a link to set a password), change role, send a password reset, remove (their posts are given to another user) |
| WordPress | Update to the latest release (or only the latest minor release), then update the database; reinstall the current version's core files |

Each change:

- Runs as a job on the site's server, as the site's own user, using WP-CLI.
- Is recorded in the audit log.
- Refreshes the PHP lock's list of files (see [Security](#security)), so new code runs and nothing else does.

Content, settings, menus, widgets, orders and everything else stay in wp-admin as usual.

**Git sites** (Bedrock, or WordPress in a repository) manage code in the repository, with Composer (`wpackagist-plugin/…`). The WordPress tab shows their plugins, themes, users and integrity, and manages users. It refuses code changes, because the next deploy would undo them.

### Integrity checks

Once a day, and after each change, ManageHost compares WordPress's files with the checksums WordPress.org publishes:

- Core files (`wp core verify-checksums`).
- Plugins from WordPress.org (`wp plugin verify-checksums`). Premium plugins aren't listed there, so they're skipped.
- ManageHost's own must-use plugin.
- That there's no `wp-config.php` in the web root.

Anything changed, or added where it shouldn't be, marks the site **changed**, lists the files on the WordPress tab, and raises a critical alert. Look at the files first (SFTP): they may show how someone got in. Then:

- **Core files:** **Reinstall core files** on the WordPress tab (`mh wp core <site> reinstall`) puts back clean copies of the same version. Plugins, themes and uploads are left alone.
- **A plugin or theme:** install it again. Reinstalling goes into an empty folder, so files someone added to the old copy are removed. The old copy is kept aside until the new one is in, and put back if the install fails.

## Security

What's in place for every WordPress site, besides the platform's own protections (TLS, the edge firewall, Under Attack mode, isolation between sites, backups):

| Threat | Protection |
| --- | --- |
| Uploading a plugin or theme with a backdoor from wp-admin | `DISALLOW_FILE_MODS`: only WP-CLI can change code. `DISALLOW_FILE_EDIT` removes the file editors. |
| A vulnerable plugin writing a PHP file | The **PHP lock**: only PHP files that existed at the last refresh can run. Anything planted afterwards returns 404 (see [WAF.md](WAF.md#php-lock-planted-web-shells)). |
| PHP in uploads | Never runs, in `uploads`, `upgrade`, `cache`, `backups`, `languages`, `wflogs`. |
| Reading settings and backups | `wp-config.php` is outside the web root. `*.sql`, `*.zip`, `*.log`, `*.bak` and similar in `wp-content`, plus `debug.log`, `error_log`, `composer.json` and `wp-cli.yml`, return 403. |
| Calling `wp-includes` files directly | 404, except the editor's (TinyMCE) scripts. |
| `xmlrpc.php` (password guessing many at a time, pingback abuse) | 403. |
| Finding usernames | `?author=N` returns 403. The REST users list is hidden from visitors who aren't signed in. The users sitemap is removed. Sign-in errors don't say whether the username exists. |
| Version fingerprinting | `readme.html`, `license.txt` and the generator tag are gone. `wp-admin/install.php` and `setup-config.php` return 403. |
| SQL injection, XSS, remote code | The WAF with the Core Rule Set and its WordPress exclusions (see [Firewall](#firewall-waf)). |
| A compromised plugin sending data out | The outbound allowlist: WordPress.org plus the services you tick. |
| Automatic updates replacing files behind your back | `AUTOMATIC_UPDATER_DISABLED`. Updates are run, and recorded, from the panel. |

The must-use plugin `managehost.php` (in `wp-content/mu-plugins`) provides the email, sign-in and REST changes. It shows administrators a notice explaining where to manage plugins, and links to the WordPress tab. The integrity check reinstalls it if it's changed or removed. It can't be switched off from wp-admin.

## Email (GhostParse)

WordPress's `wp_mail()` (password resets, WooCommerce receipts, Contact Form 7, Gravity Forms and anything else that calls it) goes to the **GhostParse API** over HTTPS, not SMTP. Add these on the site's **Environment** tab:

| Name | Value | Secret |
| --- | --- | --- |
| `GHOSTPARSE_API_KEY` | The domain's API key from GhostParse | Yes |
| `GHOSTPARSE_FROM` | The sending address, on a domain verified in GhostParse, e.g. `hello@example.co.uk` | No |
| `GHOSTPARSE_FROM_NAME` | Optional sender name, e.g. `Example Ltd` | No |
| `GHOSTPARSE_API_URL` | Optional, defaults to `https://ghostparse.com` | No |

Then tick **GhostParse** in the site's outbound allowlist. The WordPress tab shows whether email is set up.

How messages are handled:

- When a message's From address isn't on the sending domain, for example a contact form that sets From to the visitor's address, it is sent **from** `GHOSTPARSE_FROM`, with the original sender as **Reply-To**. Replying still reaches the visitor, and the message passes SPF and DMARC.
- HTML and plain text, Cc, Bcc, custom headers and attachments (up to 20 MB in total) are supported.
- Messages to more than 50 recipients are split into batches.
- If GhostParse refuses a message, `wp_mail()` returns false and fires `wp_mail_failed` with GhostParse's error, so form plugins report the failure instead of claiming success.

## WooCommerce

WooCommerce works without extra steps:

- Tick it when installing, or install the `woocommerce` plugin later.
- The WAF exclusions cover product descriptions (wp-admin and the REST API), order notes, and checkout notes (classic and block checkout).
- **Payments:** tick **Stripe** or **PayPal** in the outbound allowlist. WooCommerce's own services (`woocommerce.com`, `wordpress.com` for extension updates and WooPayments) are a separate **WooCommerce** service in the allowlist.
- Webhooks from payment providers arrive at `/?wc-api=…` or `/wp-json/…`, which the WAF and PHP lock allow.
- Action Scheduler (WooCommerce's background jobs) runs from WP-Cron, so from the platform's scheduler every minute.

## Firewall (WAF)

WordPress sites get two layers of exclusions, so that normal editing doesn't trip the Core Rule Set:

1. The **Core Rule Set's own WordPress exclusions** (`crs_exclusions_wordpress`), switched on for the site. They cover the block editor, the customizer, signing in with passwords that look like attacks, comments and menus, among others.
2. **ManageHost's preset exclusions**, added when the preset is applied (`mh waf preset <site>` adds them again). They were found by replaying a set of normal WordPress and WooCommerce requests in detect mode:

| Path | Fields | Why |
| --- | --- | --- |
| `/wp-json/wp/v2/` | `json.content`, `json.excerpt` | Posts and pages saved from the block editor (HTML, code examples) |
| `/wp-json/wp/v2/widgets/` | `json.instance.raw.content` | Block widgets |
| `/wp-json/wp/v2/global-styles/` | `json.styles.css`, and rule 942100 | Custom CSS in the site editor |
| `/wp-json/wp/v2/media` | rule 920420 | Uploading images (raw file bodies) |
| `/wp-admin/post.php` | `ARGS:excerpt` | The classic editor |
| `/wp-json/wc/v3/products` | `json.description`, `json.short_description` | WooCommerce products |
| `/wp-admin/admin-ajax.php` | `ARGS:note` (942350, 932115) | WooCommerce order notes |
| `/wp-json/wc/store/v1/checkout` | `json.customer_note` (942350, 932115) | Block checkout notes |
| `/` | `ARGS:order_comments` (942350, 932115) | Classic checkout notes |

Except where a rule is named, these exclusions switch off the text-attack rule families (XSS, SQL injection, PHP and remote code injection) for **those fields only**. The rest of each request is still checked. Attacks in every other field are still blocked, as are SQL injection in search and sign-in, path traversal, and attacks from visitors who aren't signed in.

Some page builders send whole layouts in one field, and the CRS can't tell those from attacks:

- **Elementor** saves pages through `admin-ajax.php` as JSON in the `actions` field. If an Elementor site's saves are blocked, add on the Firewall tab: `mh waf exclude example.org attack-xss,attack-sqli,attack-rce,attack-injection-php --path=/wp-admin/admin-ajax.php --fields=ARGS:actions --note="Elementor"`.
- **Other builders:** run the site in **detect** mode for a few days of editing, then check the Firewall tab's events for blocked saves before switching to block.

## Outbound connections

Applying the WordPress preset adds **WordPress.org** (`wordpress.org`, `w.org`) to the site's outbound allowlist, for update checks, translations and the plugin directory. Code itself is downloaded by WP-CLI, which isn't subject to the allowlist. Tick other services as the site needs them:

| Service | For |
| --- | --- |
| WooCommerce | `woocommerce.com`, `wordpress.com`, `wp.com` (extensions, WooPayments, Jetpack) |
| Stripe, PayPal | Payments |
| GhostParse | Email |

Premium plugins that check licences, and other APIs a plugin calls, go under **Other hosts**. Blocked connections are listed on the site's Outbound tab, which is the quickest way to find the hosts a plugin needs.

## Command line

On the control server:

```
mh wp status example.org                                    # version, integrity, plugins, themes, users
mh wp install example.org --title="Example" --user=jane --email=jane@example.org [--locale=en_GB] [--woocommerce]
mh wp adopt example.org --database=u7_shop --prefix=wp_ --old-url=http://www.example.org
mh wp plugin example.org install woocommerce --activate
mh wp plugin example.org install https://vendor.example/premium.zip --activate
mh wp plugin example.org update --all
mh wp plugin example.org deactivate hello-dolly
mh wp theme example.org install astra --activate
mh wp user example.org create sam sam@example.org shop_manager
mh wp user example.org role 12 editor
mh wp user example.org reset 12
mh wp user example.org delete 12 --reassign=1
mh wp core example.org update [--minor]
mh wp core example.org reinstall                            # clean copies of the core files
mh wp verify example.org                                    # the integrity check, now
mh wp refresh example.org                                   # re-read plugins, themes and users
```

Changes are queued as jobs, one at a time per site. The WordPress tab shows their progress.

## Installation and updates

The installer's nginx settings (`conf.d/managehost.conf`) allow large PHP lock lists: a WordPress shop has thousands of PHP files with long paths (WooCommerce alone has over 5,000). The lock lists up to 60,000 files per site.

The installer and updater install WP-CLI (`/usr/local/bin/wp`) on every server. They download it from `raw.githubusercontent.com` (the `wp-cli/builds` repository) and check it against the published SHA-512 before installing. The PHP extensions WordPress recommends (`mysqli`, `gd`, `intl`, `zip`, `mbstring`, and `imagick` where available) are already part of every server's PHP.

If a server can't reach GitHub, WordPress jobs on it fail with "WP-CLI isn't installed on this server". Allow the host, then run the updater.

## Tests

`tests/IntegrationTest.php` has a live test that downloads WordPress and WooCommerce from WordPress.org with WP-CLI. It installs and manages them through the panel's own jobs, then serves them with nginx, ModSecurity (Core Rule Set, blocking) and PHP-FPM. Run it on a test machine with WP-CLI installed and access to wordpress.org:

```
MH_TEST_INTEGRATION=1 MH_TEST_WP_LIVE=1 MH_TEST_FILTER='WooCommerce installs' php tests/run.php
```

It checks:

- **Install:** WordPress with WooCommerce. The home and shop pages are served.
- **Blocked paths and hidden usernames:** xmlrpc, readme, author scans and `wp-includes` are refused. The REST users list is hidden from visitors.
- **Sign-in:** generic sign-in errors, and signing in with the shown password.
- **wp-admin:** shows the ManageHost notice, and has no plugin installer and no file editors.
- **Through the WAF:** a block-editor post with HTML, scripts and SQL-like text is saved, and so is a WooCommerce product with a rich description. Visitor attacks (SQL injection in search, path traversal, a script in a checkout note) are still blocked.
- **Plugins, themes and people from the panel:** installing a plugin makes its code runnable. Also deactivate, delete, theme install and activate, and adding a person, changing their role and removing them.
- **Tampering:** a changed core file and a planted plugin file are found. The planted file doesn't run, an alert is raised, and reinstalling repairs both.
- **Adopting an old site:** a site built elsewhere, with its own `wp-config.php`, `old_` tables, an `http://` address and an SMTP plugin. A wrong prefix is refused. The addresses are replaced, and the old administrator can still sign in.
