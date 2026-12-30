# Customer guides: how to use the control panel. Run by build-pages.py (exec'd there, so page() and COMPANY are in scope).
# Each guide becomes docs-<slug>.html, with docs.html as the index. Describe only what customers can see and do
# in the panel; settings only our team changes are written as "ask us".

DOCS_EMAIL = f'<a href="mailto:{COMPANY["email"]}">{COMPANY["email"]}</a>'
ASK = f'<a href="contact.html">get in touch</a>'

GUIDES: list[dict] = []


def guide(slug: str, title: str, summary: str, group: str, sections: list[tuple[str, str, str]]) -> None:
    GUIDES.append({"slug": slug, "title": title, "summary": summary, "group": group, "sections": sections})


def note(html_: str) -> str:
    return f'<p class="doc-note">{html_}</p>'


# ================================================================ Start here
guide("getting-started", "Getting started", "Create your account, set up payment, secure your sign-in and put your first site live.", "Start here", [
    ("account", "Create your account", """
<p>Choose <strong>Start now</strong> under PHP App, Production or Scale on the <a href="pricing.html">pricing page</a>. You'll be asked for:</p>
<ul>
  <li>your name, and your company if you have one;</li>
  <li>the email address you'll sign in with;</li>
  <li>a password of at least 12 characters (a long phrase is easiest to remember);</li>
  <li>the plan, and agreement to our <a href="terms.html">terms</a>.</li>
</ul>
<p>We email you a link to confirm the address. Open it and choose <strong>Confirm and continue</strong>. The link works once and lasts 24 hours; if it has expired, simply sign up again.</p>
<p>We look at every new account before it opens, usually within one working day, and email you as soon as it's ready.</p>
<p>Want Critical, a migration or something bespoke? <a href="contact.html">Talk to us</a> and we'll set the account up for you.</p>
"""),
    ("payment", "Set up payment", """
<p>Your account opens on the <strong>Billing</strong> page. Choose <strong>Set up payment</strong> to pay by card or Bacs Direct Debit on Stripe's secure page. We never see your card number.</p>
<ul>
  <li><strong>Card:</strong> your account opens as soon as the payment goes through, normally within a minute.</li>
  <li><strong>Bacs Direct Debit:</strong> your account opens when the first collection clears, usually in a few working days. We email you when it does.</li>
</ul>
<p>Until then you can see Billing and your account settings, but not add sites.</p>
"""),
    ("secure", "Secure your sign-in", """
<p>Before adding anything, open <strong>Account</strong> (your name, top right) and add a second factor. Either works, and you can have both:</p>
<ul>
  <li><strong>A passkey:</strong> sign in with Face ID, Touch ID, Windows Hello, your phone or a security key. Passkeys can't be phished.</li>
  <li><strong>An authenticator app</strong> such as 1Password, Authy or Google Authenticator.</li>
</ul>
<p>See <a href="docs-account.html">Your account and sign-in</a> for details.</p>
"""),
    ("first-site", "Add your first site", """
<ol>
  <li>Go to <strong>Sites → New site</strong>.</li>
  <li>Enter the domain, for example <code>example.com</code> or <code>shop.example.com</code>.</li>
  <li>Choose what it is: a <strong>Website</strong>, <strong>WordPress</strong>, or an <strong>API or app backend</strong>. This sets the right protection at the edge.</li>
  <li>Choose a PHP version and whether to serve <code>www.</code> as well.</li>
  <li>Choose <strong>Create site</strong>.</li>
</ol>
<p>The site is ready in a minute or two. If the domain isn't on Cloudflare yet, the site page shows two nameservers: set them at your domain registrar. Keeping your DNS with your own provider instead? Choose <strong>Keep my own DNS</strong>, and the site page lists the records to add there. Full details are in <a href="docs-sites.html">Sites and domains</a>.</p>
"""),
    ("code", "Put your code on it", """
<p>There are two ways:</p>
<ul>
  <li><strong>From git</strong> (recommended for applications): every push to your branch deploys, with one-click rollback. See <a href="docs-deploying.html">Deploying from git</a>.</li>
  <li><strong>By SFTP</strong>: upload files to the site's <code>public</code> folder. See <a href="docs-sftp.html">SFTP access</a>.</li>
</ul>
<p>Then add a <a href="docs-databases.html">database</a> and any <a href="docs-environment.html">environment variables</a> your app needs. WordPress sites can be installed for you in one step: see <a href="docs-wordpress.html">WordPress</a>.</p>
"""),
])

guide("panel-tour", "Finding your way around", "What each part of the control panel is for.", "Start here", [
    ("menu", "The main menu", """
<table class="doc-table"><tbody>
<tr><td>Dashboard</td><td>Your sites, databases and DNS zones at a glance, jobs in progress and recent activity.</td></tr>
<tr><td>Sites</td><td>Every site, and <strong>New site</strong>. Open a site to manage it.</td></tr>
<tr><td>Databases</td><td>Your MySQL databases (Percona Server) and their users.</td></tr>
<tr><td>DNS &amp; Cloudflare</td><td>Your domains' DNS records, cache and edge security.</td></tr>
<tr><td>Activity</td><td>Every job the platform has run for you, such as creating a site or a deploy, with its log.</td></tr>
<tr><td>Usage</td><td>Each site's disk, databases and traffic against its fair share of a shared server.</td></tr>
<tr><td>Email</td><td>Sending from your sites: domains, addresses, keys and the delivery log.</td></tr>
<tr><td>Desk</td><td>Business email for your team, if you have it.</td></tr>
<tr><td>Reports</td><td>Your monthly report.</td></tr>
<tr><td>Billing</td><td>Your plan, add-ons, payment details and invoices.</td></tr>
<tr><td>Account</td><td>Your password, passkeys and authenticator app.</td></tr>
</tbody></table>
"""),
    ("site-tabs", "A site's tabs", """
<table class="doc-table"><tbody>
<tr><td>Overview</td><td>PHP version, certificate, SFTP access, backups, linked databases, recent jobs, and deleting the site.</td></tr>
<tr><td>Deployments</td><td>Releases from git, deploy now, and roll back.</td></tr>
<tr><td>Application</td><td>Queue workers, the scheduler and Redis.</td></tr>
<tr><td>Environment</td><td>Environment variables and secrets, password protection and staging.</td></tr>
<tr><td>Firewall</td><td>What the web application firewall caught, and the site's other protections.</td></tr>
<tr><td>Checkout</td><td>Monitoring of your payment pages, if you take card payments.</td></tr>
<tr><td>Metrics</td><td>Traffic, response times, errors, CPU and memory, slowest pages and slow database queries.</td></tr>
<tr><td>Errors</td><td>PHP and framework errors, grouped into issues.</td></tr>
<tr><td>Traces</td><td>Requests followed step by step through your code.</td></tr>
<tr><td>Packages</td><td>Known vulnerabilities in the packages your site runs.</td></tr>
<tr><td>Logs</td><td>Recent lines from the site's logs.</td></tr>
<tr><td>WordPress</td><td>Plugins, themes, people and updates (WordPress sites only).</td></tr>
</tbody></table>
"""),
    ("jobs", "Jobs and the activity page", """
<p>Changes that touch your servers, such as creating a site, a deploy or a restore, run as <strong>jobs</strong>. While one is running, the site page says so and refreshes by itself. <strong>Activity</strong> lists every job with its status; choose <strong>Log</strong> to see exactly what it did. If a job fails, the log says why. We're alerted too.</p>
"""),
    ("confirm", "Confirming sensitive changes", """
<p>Deleting a site or database, adding an SFTP key, changing passwords and other sensitive actions ask you to confirm it's you, with your passkey, authenticator code or password. This protects you if someone gets hold of a signed-in laptop.</p>
"""),
])

# ================================================================ Sites
guide("sites", "Sites and domains", "Creating sites, pointing your domain, certificates, PHP versions and deleting a site.", "Sites", [
    ("create", "Creating a site", """
<p>Go to <strong>Sites → New site</strong>. You choose:</p>
<ul>
  <li><strong>Domain:</strong> the bare domain or a subdomain (<code>blog.example.com</code>).</li>
  <li><strong>Application:</strong>
    <ul>
      <li><em>Website</em> for anything people visit in a browser;</li>
      <li><em>WordPress</em> to have WordPress installed and secured for you;</li>
      <li><em>API or app backend</em> for servers, mobile apps and webhooks. These get no browser challenges (a program can't solve them) and an API rate limit instead.</li>
    </ul>
  </li>
  <li><strong>Also serve www.</strong> to answer on <code>www.example.com</code> too.</li>
  <li><strong>PHP version.</strong></li>
  <li><strong>DNS:</strong> hosted by us, or <strong>Keep my own DNS</strong> to leave your domain with your current DNS provider (see below).</li>
</ul>
<p>Behind the scenes the site gets its own Linux user and PHP pool, DNS records (when we host your DNS), certificates for the edge and for the connection to our servers, and a web server configuration that's tested before it's switched on.</p>
"""),
    ("domain", "Pointing your domain", """
<p>Every site sits behind an edge that hides its servers: our own, the <a href="firewall.html">WILDYE Firewall</a>, with Cloudflare kept ready as the backup. New sites start on Cloudflare and we move them onto the WILDYE Firewall after checking them. If we host your DNS, it stays with us either way. If the domain isn't on Cloudflare yet, it's added to our account and the site page shows <strong>two nameservers</strong>. At your domain registrar, replace the existing nameservers with these. It usually takes minutes, occasionally up to a day.</p>
<p>Before you switch, copy across any records you still need (email especially) on <a href="docs-dns.html">DNS &amp; Cloudflare</a>.</p>
<p><strong>Keeping your own DNS.</strong> If you'd rather your domain's DNS stayed with your own provider, choose <strong>Keep my own DNS</strong> when you create the site. Nothing else in your DNS changes: your email and other records stay as they are. The site page lists the records to add at your provider, an A and an AAAA record for each of our edges, for the domain and for <code>www</code> if the site serves it. Then:</p>
<ul>
  <li>We check your public DNS every 10 minutes, or straight away with <strong>Check now</strong>, and tell you if a record stops pointing at our edges.</li>
  <li>Certificates are issued and renewed for you, as for any other site.</li>
  <li>If we ever replace an edge, we email you the new records to set, and keep the old edge serving until nothing points at it.</li>
  <li>The site is served through the WILDYE Firewall. Cloudflare can only stand in for domains whose DNS we host, so on your own DNS the backup is our other edges: browsers move to the next one if one doesn't answer.</li>
</ul>
<p>Moving a live site from another host? We'll plan the switch with you so there's no downtime: <a href="moving.html">moving to us</a>.</p>
"""),
    ("extra", "Extra domains", """
<p>Own another domain as well, such as an old name or a different spelling? We can point it at your site. By default it sends visitors to your main domain with a permanent redirect, keeping the page they asked for, which is what search engines prefer. It can also show the same site under its own name instead. Its <code>www</code> name can be added at the same time. Ask us and we set it up on the site's <strong>Domains</strong> tab.</p>
<ul>
  <li>If we host the extra domain's DNS, we add its records ourselves and it works within a couple of minutes.</li>
  <li>If its DNS is elsewhere, the Domains tab lists the records to add at your provider. On the WILDYE Firewall that's an A and an AAAA record for each of our edges (a CNAME to your main domain also works for a name like <code>www.example.org.uk</code>) and a TXT record that proves the domain is yours. On Cloudflare it's a CNAME and two TXT records. We check every couple of minutes and switch it on once they're there.</li>
  <li>Each extra domain gets its own certificate, issued and renewed for you.</li>
</ul>
"""),
    ("ssl", "Certificates", """
<p>Visitors get a certificate for your domain from our edge (Let's Encrypt on the WILDYE Firewall, Cloudflare's own on the backup), with TLS 1.3 and post-quantum key exchange. Between the edge and our servers, connections are encrypted and checked end to end, and only our edges or Cloudflare are let in. You never renew anything.</p>
<p>If the site page shows the origin certificate as not issued, for example because the nameservers were changed after the site was created, choose <strong>Reissue certificate</strong>.</p>
"""),
    ("php", "Changing PHP version", """
<p>On the site's Overview, pick a version under <strong>Hosting</strong> and choose <strong>Switch</strong>. The change takes a few seconds and doesn't drop requests. Test on <a href="docs-environment.html#staging">staging</a> first if you can.</p>
"""),
    ("folders", "Where things live", """
<p>The Hosting card shows the paths. In short:</p>
<ul>
  <li><strong>Sites without git</strong> serve the <code>public</code> folder.</li>
  <li><strong>Git sites</strong> serve <code>current/public</code> (or the web root you chose). <code>current</code> points at the live release; files your app writes, such as uploads, live in <code>shared</code>.</li>
  <li><strong>Logs</strong> are in <code>logs</code>.</li>
</ul>
"""),
    ("delete", "Deleting a site", """
<p>At the bottom of the Overview, under <strong>Danger zone</strong>, choose <strong>Delete site</strong> and confirm. This removes the site's web server configuration, PHP pool, DNS records and Linux user, and revokes its certificate. The files are archived on the server, and linked databases are kept, so ask us promptly if you deleted the wrong one.</p>
"""),
])

guide("deploying", "Deploying from git", "Releases, deploy on push, rolling back, and what happens if a deploy makes things worse.", "Sites", [
    ("setup", "Connecting a repository", """
<p>Tell us the repository, the branch to deploy, and your build and release commands (for example <code>composer install --no-dev</code> and <code>php artisan migrate --force</code>). We set it up and check the first deploy with you.</p>
<p>Then, on the site's <strong>Deployments</strong> tab:</p>
<ol>
  <li>Copy the <strong>deploy key</strong> and add it to your repository as a <em>read-only</em> deploy key. We create a new key for each site, and its private half never leaves the platform unencrypted.</li>
  <li>For <strong>deploy on push</strong>, add a webhook in your repository with the <strong>Payload URL</strong> shown, content type <code>application/json</code>, and the secret we give you. On GitLab, use the secret as the token. Only pushes to your deploy branch start a deploy.</li>
</ol>
"""),
    ("deploy", "How a deploy works", """
<p>A push to your branch, or <strong>Deploy</strong> on the Deployments tab, starts a deploy:</p>
<ol>
  <li>The commit is fixed once, so every server builds exactly the same code.</li>
  <li>The code is checked before any of it runs (see <a href="#checks">Code checks</a>).</li>
  <li>A new release is built alongside the live one, on every server, while your site keeps serving.</li>
  <li>Your release commands (typically database migrations) run once.</li>
  <li>Every server switches to the new release at the same moment, and queue workers restart gracefully.</li>
</ol>
<p>If the build fails anywhere, nothing goes live and the live site isn't touched. Each deploy's page shows every server's build log.</p>
"""),
    ("checks", "Code checks", """
<p>Before your build or release commands run, the commit is checked:</p>
<ul>
  <li><strong>Syntax.</strong> Every PHP file of your own code is checked with your site's PHP version.</li>
  <li><strong>Composer.</strong> <code>composer.json</code> and <code>composer.lock</code> must be valid. We also tell you when the lock file is out of date.</li>
  <li><strong>Secrets in git.</strong> Private keys, API keys and tokens (Stripe, AWS, GitHub and others), and <code>.env</code> files committed by mistake.</li>
</ul>
<p>A syntax error, a broken <code>composer.json</code> or a committed secret <strong>stops the deploy</strong>: nothing runs, migrations included, and your live site isn't touched. The deploy's page says which file and line to fix. Anything found in your <code>tests/</code> folder is reported but never stops a deploy. If you'd rather deploy anyway and fix it afterwards, ask us to set your site to <em>report only</em>.</p>
<p>Each deploy is also scanned for common security mistakes, in line with the <strong>OWASP Top 10</strong>:</p>
<ul>
  <li>SQL built by joining in values instead of using placeholders, and database code that doesn't use PDO;</li>
  <li><code>eval</code> and shell commands;</li>
  <li>output that isn't escaped;</li>
  <li>unsafe <code>unserialize</code>;</li>
  <li>request data used as a file path or URL;</li>
  <li>weak password hashing;</li>
  <li>open redirects.</li>
</ul>
<p>The scan only reports. Findings are graded high, medium or low and listed on the <strong>Deployments</strong> tab, each with its file, line and how to fix it. To silence one you've checked, end that line with a <code>// mh-ignore</code> comment.</p>
<figure class="shot shot-doc"><a href="assets/panel/findings.webp" title="Open full size"><img src="assets/panel/findings.webp" width="1920" height="1444" loading="lazy" decoding="async" alt="A code check for tester.com that stopped the deploy: a syntax error and a committed Stripe key stop it, and the scan lists high-risk mistakes such as cross-site scripting and an md5 password hash, each with its file, line and fix."></a><figcaption>A real scan of a sample app with planted mistakes. The syntax error and the committed key stop the deploy; the rest are reported with the file, the line and the fix.</figcaption></figure>
<p>A secret that reached git stays in its history: remove the file, <strong>replace the key</strong> with whoever issued it, and set the new one on the <a href="docs-environment.html">Environment</a> tab.</p>
<p><strong>Live code.</strong> Every hour, each server checks that your live code is still exactly what was deployed. A PHP file added or changed outside a deploy, the usual sign of a backdoor, alerts our engineers at once. Uploads and storage aren't included, because they're meant to change.</p>
"""),
    ("rollback", "Rolling back", """
<p>The Deployments tab lists recent releases. Choose <strong>Roll back</strong> next to a previous one and every server switches to it at once, with no rebuild. Database migrations are not reversed: if a release changed tables, roll back with a new commit or ask us.</p>
"""),
    ("guard", "Deploy guard", """
<p>For ten minutes after a release goes live, the site is compared with the hour before: server errors, new application errors and response times. If the release clearly made things worse, our team is told straight away, with the reason, and we'll roll back with you if needed.</p>
"""),
    ("shared", "Files that survive deploys", """
<p>Each release is a fresh copy of your repository, without the <code>.git</code> folder. Folders your app writes to, such as <code>storage</code> or <code>public/uploads</code>, are <strong>shared paths</strong>: they're kept between releases and linked into each one. Tell us which paths your app needs. Your <code>.env</code> is linked in for you (see <a href="docs-environment.html">Environment variables</a>).</p>
"""),
])

guide("environment", "Environment variables, workers and staging", "Your .env, secrets, queue workers, the scheduler, Redis, password protection and staging.", "Sites", [
    ("variables", "Environment variables", """
<p>On the site's <strong>Environment</strong> tab, add a <strong>Name</strong> and <strong>Value</strong> and choose <strong>Save variable</strong>. Everything you set is written to the site's <code>.env</code> on every server, and workers restart to pick it up.</p>
<ul>
  <li><strong>Edit in place:</strong> change names and values in the list, tick <em>Remove</em> to delete one, then save. All changes go out together.</li>
  <li><strong>Paste a .env file</strong> to add many at once. Names containing KEY, SECRET, TOKEN, PASSWORD and similar become secrets automatically.</li>
</ul>
""" + note("If your framework caches configuration when it builds (Laravel's <code>config:cache</code>, for example), deploy again after changing variables.")),
    ("secrets", "Secrets", """
<p>Tick <strong>Secret</strong> for API keys and passwords. A secret is encrypted the moment it reaches us and can never be shown again, by you or by us; you can only replace it. Its box starts empty: leave it empty to keep the value, or type a new one.</p>
"""),
    ("workers", "Queue workers, scheduler and Redis", """
<p>The <strong>Application</strong> tab shows:</p>
<ul>
  <li><strong>Queue workers</strong>, kept running for you and restarted after each deploy;</li>
  <li><strong>the scheduler</strong>, which runs your command every minute (for example <code>php artisan schedule:run</code>);</li>
  <li><strong>Redis</strong>, private to your site and password-protected. Its details appear as <code>REDIS_HOST</code>, <code>REDIS_PORT</code> and <code>REDIS_PASSWORD</code> on the Environment tab.</li>
</ul>
<p>Tell us what you need and we'll set it up. Each worker's output is on the <a href="docs-monitoring.html#logs">Logs</a> tab.</p>
"""),
    ("staging", "Staging", """
<p>A staging site is a copy of your site on its own address (<code>staging.example.com</code>), deploying its own branch, with its own databases, files and Redis. It's password-protected and hidden from search engines. Ask us to create one.</p>
<p>We can refresh staging with a copy of your live data, with personal details such as names and email addresses replaced by realistic fakes.</p>
"""),
    ("protect", "Password protection", """
<p>Any site can ask visitors for a username and password before anything loads, which is useful for previews. Ask us to switch it on.</p>
"""),
])

guide("sftp", "SFTP access", "Uploading files securely with SFTP, using keys or a password.", "Sites", [
    ("on", "Switching it on", """
<p>On the site's Overview, under <strong>SFTP / SSH access</strong>, choose <strong>SFTP only</strong> and <strong>Apply</strong>. The card then shows the <strong>Host</strong>, <strong>Port</strong> and <strong>Username</strong>, and a ready-made command:</p>
<pre class="doc-code">sftp -P &lt;port&gt; &lt;username&gt;@&lt;host&gt;</pre>
<p>Any SFTP program works, such as FileZilla, Cyberduck, Transmit or WinSCP. Choose SFTP, not FTP.</p>
<p>Shell access is switched on by our team only, case by case. Turn access <strong>Off</strong> when you don't need it.</p>
"""),
    ("keys", "SSH keys (recommended)", """
<p>Choose <strong>Add key</strong> and paste your public key: the line that starts <code>ssh-ed25519</code> or <code>ssh-rsa</code>, usually in <code>~/.ssh/id_ed25519.pub</code>. Never paste the private key. You can add up to 20 keys, one per person or computer, and remove them one by one.</p>
<p>No key yet? On a Mac, Linux or Windows terminal, run <code>ssh-keygen -t ed25519</code> and press Enter at each question.</p>
"""),
    ("password", "Password instead", """
<p>If your program can't use keys, set a password on the same card. It's shown once: copy it into your password manager straight away. You can remove it at any time.</p>
"""),
    ("where", "Where to put files", """
<ul>
  <li>Sites without git: upload to <code>public</code>.</li>
  <li>Git sites: change code in git, not over SFTP, because the next deploy replaces it. Use SFTP to look at logs and the files your app writes in <code>shared</code>.</li>
</ul>
""" + note("If the code lock or PHP lock is on, new PHP files won't run until the next deploy or until the lock's list is refreshed. See <a href=\"docs-security.html\">Security</a>.")),
])

guide("databases", "Databases", "Creating MySQL databases, linking them to sites, passwords and table changes.", "Sites", [
    ("create", "Creating a database", """
<p>Go to <strong>Databases</strong>. Enter a name (it starts with your account's prefix, such as <code>u7_</code>), optionally link it to a site, and choose <strong>Create database</strong>. The database and its user share the name. Databases use Percona Server (MySQL 8.4), <code>utf8mb4</code> and InnoDB.</p>
<p>The host, database name, username and password are shown once, when it's created: copy the password into your password manager straight away. Databases linked to a site are included in its backups.</p>
"""),
    ("password", "Passwords", """
<p>From the database's <strong>⋯</strong> menu, choose <strong>Reset password</strong>. The new one is shown once. If the linked site's environment names the database, its password variable is updated for you; otherwise put the new password wherever your app keeps it. Apps that cache their configuration need a deploy to read it.</p>
"""),
    ("tables", "Table changes", """
<p>By default your app's database user can read and write rows but not create, change or drop tables. Tables change only while a deploy's release commands run. That means a single SQL injection flaw can't drop your database. The <strong>Table changes</strong> column shows <em>Deploys only</em>.</p>
<p>Some apps change their own tables while running (WordPress plugins do). For those, choose <strong>Allow table changes any time</strong> from the ⋯ menu. WordPress sites and databases not linked to a site have this already.</p>
"""),
    ("connect", "Connecting from your app", """
<p>Add the details to the site's <a href="docs-environment.html">environment</a>, for example <code>DB_HOST</code>, <code>DB_DATABASE</code>, <code>DB_USERNAME</code> and <code>DB_PASSWORD</code> (as a secret). Keep them out of your repository. WordPress sites have this done for them.</p>
"""),
    ("import", "Importing and recovering", """
<p>To import an existing database of any size, or to put a database back to a moment in the last seven days, <a href="contact.html">ask us</a>. Both replace what's there, so we do them with you.</p>
"""),
    ("delete", "Deleting a database", """
<p>Choose <strong>Delete</strong> from the ⋯ menu and confirm. This can't be undone, so take a <a href="docs-backups.html">backup</a> first if in doubt.</p>
"""),
])

guide("backups", "Backups and restores", "What's backed up and when, restoring, downloading, and proving a backup works.", "Sites", [
    ("what", "What's backed up", """
<p>Every night, each site's files, shared folders and linked databases are backed up off-site, encrypted with a key that belongs to your account. Daily backups are kept for 14 days.</p>
<table class="doc-table"><tbody>
<tr><td>Frequent backups (add-on)</td><td>A full backup every 6 hours, plus the databases every hour.</td></tr>
<tr><td>Extended retention (add-on)</td><td>Also one a week for 12 weeks and one a month for 12 months.</td></tr>
</tbody></table>
<p>Our servers can't delete or change a backup once it's made, so an attacker on a server can't either. Your newest good backup is never deleted. Add-ons are switched on from <a href="docs-billing.html#addons">Billing</a>.</p>
"""),
    ("now", "Taking a backup now", """
<p>On the site's Overview, under <strong>Backups</strong>, choose <strong>Back up now</strong> before a risky change. It appears in the list when it's done.</p>
"""),
    ("restore", "Restoring", """
<p>Choose <strong>Restore</strong> next to a backup and confirm. The site's files and linked databases are replaced with the backup's. A <em>databases only</em> backup restores the databases and leaves files alone.</p>
""" + note("Not sure which backup you want? Run a test restore first: it doesn't touch the live site.")),
    ("test", "Test restore", """
<p>Choose <strong>Test restore</strong> next to a full backup. We build a private copy of your site from it, with its own copies of your databases, check it, and give you a link to look round. When you're happy, choose <strong>It works – remove the copy</strong>. Each test is recorded in your monthly report, which is useful evidence for auditors.</p>
"""),
    ("download", "Downloading a backup", """
<p>Choose <strong>Download</strong> next to a backup. The archive appears under <strong>Downloads</strong> in a minute or two and stays available for a limited time. Keep it somewhere safe: it contains your site and data.</p>
"""),
])

guide("dns", "DNS and Cloudflare", "Records, the Cloudflare proxy, clearing the cache and edge security settings.", "Sites", [
    ("zones", "Your zones", """
<p><strong>DNS &amp; Cloudflare</strong> lists your domains. A domain is added automatically when you create its first site. Open one to see its records and settings.</p>
"""),
    ("records", "Adding records", """
<p>Choose a <strong>Type</strong> (A, AAAA, CNAME, MX, TXT and others), a <strong>Name</strong> (<code>@</code> for the domain itself, or <code>www</code>, <code>mail</code> and so on) and the <strong>Content</strong>. MX records also take a priority.</p>
<p>Common examples:</p>
<ul>
  <li>Email: the MX records and the SPF, DKIM and DMARC TXT records from your email provider.</li>
  <li>Verifying the domain for Google, Microsoft or another service: a TXT record.</li>
</ul>
<p>Records that the platform created for your sites are managed for you; leave those alone.</p>
"""),
    ("proxy", "The orange cloud", """
<p>A <strong>proxied</strong> record (orange cloud) goes through Cloudflare, which hides the server's address, caches and filters attacks. Web traffic should always be proxied. Records for email and other non-web services must not be: toggle the proxy off for those.</p>
"""),
    ("purge", "Clearing the cache", """
<p>After changing images, CSS or JavaScript without changing their file names, choose <strong>Purge</strong> to clear Cloudflare's cache for the zone.</p>
"""),
    ("security", "Edge security", """
<p>Each zone has a <strong>security</strong> section that decides what Cloudflare stops before it reaches your site. You can switch protections on or off, for example:</p>
<ul>
  <li><strong>Website</strong> or <strong>API / app backend</strong> profile. APIs never get browser challenges.</li>
  <li>Blocking exploit probes, attack payloads in URLs, scanners and fake search-engine bots.</li>
  <li>Rate limits on logins (websites) or API requests.</li>
  <li>Blocking AI crawlers, and AI Labyrinth for crawlers that ignore the rules.</li>
  <li>Switching to "I'm Under Attack" automatically during an attack.</li>
  <li>Blocking or challenging particular countries or networks.</li>
</ul>
<p>The defaults suit most sites. If a legitimate service is being blocked, untick the matching protection or ask us.</p>
"""),
    ("own-dns", "Keeping your own DNS", """
<p>You can keep a domain's DNS with your own provider instead. When you create the site, choose <strong>Keep my own DNS</strong>. The site's page then lists the records to set at your provider: an A record and an AAAA record for each of our edge servers, for the domain and for <code>www</code> if the site serves it. Remove any other A, AAAA or CNAME record for those names.</p>
<ul>
  <li>Set every record listed. If one edge server fails, browsers use the others.</li>
  <li>The page checks public DNS every 10 minutes and shows whether the records are right. <strong>Check now</strong> checks straight away.</li>
  <li>The site's certificate is issued by itself once the records point at us. Email and other records stay with you.</li>
  <li>If we ever replace an edge server, we email you the new addresses and keep the old server running until your records have changed.</li>
</ul>
<p>With DNS we host, we can also move your site onto Cloudflare's network on our own if our edge servers stop answering. With your own DNS, that move isn't possible, so the backup is our other edge servers.</p>
"""),
])

guide("wordpress", "WordPress", "Installing or bringing over WordPress, and managing plugins, themes, people and updates.", "Sites", [
    ("new", "A new WordPress site", """
<p>Choose <strong>WordPress</strong> when you create the site and fill in the site title, administrator username and email. WordPress is installed and secured, and the administrator password is shown once: save it in your password manager, then sign in at <code>/wp-admin/</code>.</p>
"""),
    ("existing", "Bringing an existing site", """
<ol>
  <li>Create the site, and a database linked to it.</li>
  <li>Upload the files to <code>public</code> by <a href="docs-sftp.html">SFTP</a>, and ask us to import your database.</li>
  <li>On the site's <strong>WordPress</strong> tab, choose <strong>Adopt WordPress</strong>: pick the database, the table prefix (usually <code>wp_</code>) and, optionally, the old address.</li>
</ol>
<p>Adopting gives the database a new password, moves the old <code>wp-config.php</code> out of the web root, replaces the old address throughout the database, switches on the protections below and checks every file against WordPress.org. Everyone has to sign in again afterwards.</p>
<p>Remove SMTP mailer plugins (email is sent for you), security plugins that write to <code>.htaccess</code> or <code>wp-config.php</code>, backup plugins and caching plugins that write PHP into <code>wp-content</code>.</p>
"""),
    ("manage", "Plugins, themes, people and updates", """
<p>To stop a stolen password or a vulnerable plugin being used to plant code, wp-admin can't install, update or edit code. Do it from the <strong>WordPress</strong> tab instead:</p>
<table class="doc-table"><tbody>
<tr><td>Plugins</td><td>Install by WordPress.org name (<code>woocommerce</code>) or from an <code>https://</code> link to a zip for premium plugins; update one or all; activate, deactivate and delete.</td></tr>
<tr><td>Themes</td><td>Install, update, activate and delete.</td></tr>
<tr><td>People</td><td>Add (WordPress emails them a link to set a password), change role, send a password reset, remove.</td></tr>
<tr><td>WordPress</td><td>Update to the latest release, and reinstall the core files.</td></tr>
</tbody></table>
<p>Content, settings, menus, orders and everything else stay in wp-admin as usual.</p>
"""),
    ("integrity", "Integrity checks", """
<p>Every day, and after each change, WordPress's files are compared with the originals WordPress.org publishes. If anything has been changed or added, the site is marked <strong>changed</strong>, the files are listed on the WordPress tab, and we're alerted. Choose <strong>Reinstall core files</strong> to put clean copies back, or reinstall the plugin concerned. Talk to us too: the changed files may show how someone got in.</p>
"""),
    ("email", "Email from WordPress", """
<p>Password resets, order emails and contact forms are sent for you through our email service, so you don't need an SMTP plugin. Sending over SMTP from the server is blocked. See <a href="docs-email.html">Sending email</a> for the domain and its records.</p>
"""),
])

# ================================================================ Email
API = "https://ghostparse.com/v1"
guide("email", "Sending email", "Your domains, sending addresses and API keys, sending from your own code, and bounces.", "Email", [
    ("overview", "Email in your panel", """
<p>The sites and applications we host send their email through our own email service, from your domain. WordPress sites are set up for you and need nothing here. Use this guide when your own application sends email, or to see what happened to it.</p>
<p>Open <strong>Email</strong> in the control panel. Its tabs:</p>
<div class="table-wrap"><table class="table">
<tr><td><strong>Domains</strong></td><td>The domains you send from, their DNS records, and the addresses on each.</td></tr>
<tr><td><strong>API keys</strong></td><td>The keys your applications send with.</td></tr>
<tr><td><strong>Delivery log</strong></td><td>What happened to each email received for your domains (who it was for, when, and the outcome). Never the content.</td></tr>
<tr><td><strong>Suppressed</strong></td><td>Addresses you no longer send to because they bounced or reported your email as spam.</td></tr>
<tr><td><strong>DMARC</strong></td><td>Reports from mailbox providers on who sends as your domain, and whether it passes.</td></tr>
<tr><td><strong>Phone</strong></td><td>Calls in Desk, if you use them. See <a href="phone.html">calls and meetings</a>.</td></tr>
</table></div>
<p>Don't see <strong>Email</strong>? It isn't switched on for your account yet: <a href="contact.html?type=email">ask us</a>.</p>
"""),
    ("domain", "Add your domain", """
<p>Under <strong>Domains</strong>, choose <strong>Add a domain</strong> and enter the domain your email comes from, such as <code>yourapp.com</code>. Open it to see the records it needs:</p>
<ul>
  <li><strong>SPF</strong>, <strong>DKIM</strong> and <strong>DMARC</strong>: needed before it can send.</li>
  <li><strong>MX</strong>: only if email for the domain is received here, for Desk.</li>
</ul>
<p>Add them where the domain's DNS is managed. If its DNS is with us on Cloudflare, the records can go in on <a href="docs-dns.html">DNS and Cloudflare</a>. Then choose <strong>Check DNS now</strong>. The domain sends once SPF, DKIM and DMARC check out, and it's checked again regularly after that.</p>
"""),
    ("addresses", "Sending addresses", """
<p>Only the addresses listed on a domain can send. On the domain's page, under <strong>Addresses</strong>, add each one you'll send from (for example <code>orders</code> or <code>no-reply</code>) with <strong>Sends</strong> ticked. Sub-addresses count as their base address, so <code>orders+eu@yourapp.com</code> sends as <code>orders</code>.</p>
<p><strong>Receives</strong> is for addresses whose mail goes to Desk. Removing an address stops mail from and to it straight away.</p>
"""),
    ("keys", "API keys", """
<p>Under <strong>API keys</strong>, choose <strong>New key</strong> and give it a name you'll recognise, such as <em>Booking system</em>. The key is shown <strong>once</strong>: copy it into your application's environment variables straight away (see <a href="docs-environment.html">environment variables</a>), never into your code.</p>
<p>Give each application its own key, so you can <strong>Revoke</strong> one without touching the rest. A revoked key stops sending immediately. WordPress sites and Desk have keys of their own, made for you.</p>
"""),
    ("send", "Send an email", """
<p>Send one email with one HTTPS request to <code>POST """ + API + """/emails</code>, with your key in the <code>Authorization</code> header:</p>
<pre class="term solo">curl """ + API + """/emails \\
  -H "Authorization: Bearer $EMAIL_API_KEY" \\
  -H "Content-Type: application/json" \\
  -H "Idempotency-Key: order-1042-receipt" \\
  -d '{
    "from": { "address": "orders@yourapp.com", "name": "Your App" },
    "to": "sam@example.com",
    "subject": "Your receipt for order #1042",
    "text": "Thanks for your order.",
    "html": "&lt;p&gt;Thanks for your order.&lt;/p&gt;"
  }'</pre>
<p class="code-label">PHP, with nothing to install</p>
<pre class="term solo">$res = file_get_contents('""" + API + """/emails', false, stream_context_create(['http' => [
    'method' => 'POST',
    'header' => "Authorization: Bearer " . getenv('EMAIL_API_KEY') . "\\r\\nContent-Type: application/json\\r\\n",
    'content' => json_encode([
        'from' => 'orders@yourapp.com',
        'to' => 'sam@example.com',
        'subject' => 'Your receipt for order #1042',
        'text' => 'Thanks for your order.',
    ]),
    'ignore_errors' => true,
]]));
$sent = json_decode($res, true);</pre>
<p class="code-label">Node.js</p>
<pre class="term solo">const res = await fetch(\"""" + API + """/emails\", {
  method: "POST",
  headers: { Authorization: `Bearer ${process.env.EMAIL_API_KEY}`, "Content-Type": "application/json" },
  body: JSON.stringify({ from: "orders@yourapp.com", to: "sam@example.com",
    subject: "Your receipt for order #1042", text: "Thanks for your order." }),
});
const sent = await res.json();
if (!res.ok) throw new Error(sent.message);</pre>
<p>A successful send returns <strong>200</strong> once the email has been handed to our outbound mail server:</p>
<pre class="term solo">{
  "id": "out_2f154a2f-…",
  "message_id": "&lt;…@yourapp.com&gt;",
  "thread_id": "thr_2c9e0d1f…",
  "accepted": ["sam@example.com"],
  "rejected": [],
  "suppressed": [],
  "sent_at": "2026-10-02T09:15:16.835Z"
}</pre>
<p>Store the <code>id</code> if you need it later: we don't keep a copy of the email.</p>
"""),
    ("mail", "PHP's mail() and sendmail", """
<p>Code that calls PHP's <code>mail()</code>, or sends through <code>sendmail</code> (Laravel's and Symfony's sendmail mailers, PHPMailer's <code>isSendmail()</code>), works without changes. On our servers, sendmail hands each message to our email service, sent from your site with the site's own key.</p>
<ul>
  <li>On the site's <strong>Environment</strong> tab, add <code>GHOSTPARSE_API_KEY</code> (an API key from <strong>Email</strong>) and <code>GHOSTPARSE_FROM</code> (a sending address on your domain). Until they're there, nothing is sent.</li>
  <li>Messages go out from <code>GHOSTPARSE_FROM</code>. If your code sets a different From, such as a contact form visitor's address, that becomes the Reply-To, so replies still reach the right person.</li>
  <li>Each site can send 200 messages an hour this way. We can raise it if you need more.</li>
  <li>The site's <code>logs/mail.log</code> records every message sent, and every one that wasn't, with the reason.</li>
</ul>
<p>Sites on shared servers can't connect out to port 25, so nothing can send mail directly from them. Apps that sign in to their own mail provider on port 587 or 465 still can.</p>
"""),
    ("fields", "Request fields", """
<p>An address is a string (<code>"sam@example.com"</code>) or an object (<code>{"address": "sam@example.com", "name": "Sam"}</code>). Recipient fields take one address or a list.</p>
<div class="table-wrap"><table class="table">
<thead><tr><th>Field</th><th>Notes</th></tr></thead>
<tbody>
<tr><td><code>from</code> <small>required</small></td><td>An address listed on a checked domain, with <strong>Sends</strong> ticked.</td></tr>
<tr><td><code>from_name</code></td><td>The name shown with it, up to 200 characters. Overrides a name in <code>from</code>.</td></tr>
<tr><td><code>to</code>, <code>cc</code>, <code>bcc</code></td><td>At least one recipient, at most 5 across all three.</td></tr>
<tr><td><code>reply_to</code></td><td>Where replies go, if not the From address.</td></tr>
<tr><td><code>subject</code> <small>required</small></td><td>1 to 998 characters.</td></tr>
<tr><td><code>text</code>, <code>html</code></td><td>At least one. Sending both is best; with only HTML, a text version is made for you.</td></tr>
<tr><td><code>headers</code></td><td>Your own headers, such as <code>{"X-Order-Id": "1042"}</code>. Headers that set the sender, recipients or message structure, and bulk-mail headers such as <code>List-Unsubscribe</code> and <code>Precedence</code>, aren't allowed.</td></tr>
<tr><td><code>attachments</code></td><td>See <a href="#attachments">attachments</a>.</td></tr>
<tr><td><code>in_reply_to</code>, <code>references</code></td><td>See <a href="#threading">replies</a>.</td></tr>
</tbody></table></div>
"""),
    ("attachments", "Attachments and inline images", """
<p>Each attachment has a <code>filename</code>, its <code>content</code> as base64, and optionally a <code>content_type</code> (guessed from the filename otherwise). Give it a <code>content_id</code> to show it inline: <code>&lt;img src="cid:logo@yourapp"&gt;</code>.</p>
<pre class="term solo">"attachments": [
  { "filename": "receipt-1042.pdf", "content": "JVBERi0xLjQK…", "content_type": "application/pdf" }
]</pre>
<p>An email can be up to 25 MB before base64 encoding. Many mailbox providers refuse anything near that size, so send a download link for large files.</p>
"""),
    ("threading", "Replies and threading", """
<p>To make an email part of a conversation, set <code>in_reply_to</code> to the Message-ID you're replying to, and <code>references</code> to the conversation's earlier Message-IDs. Each send returns its own <code>message_id</code>, so store it if you'll reply later.</p>
"""),
    ("retries", "Retrying without duplicates", """
<p>If a request times out, you can't tell whether the email went. Send an <code>Idempotency-Key</code> header tied to the event, such as <code>order-1042-receipt</code>: repeating the request with the same key within 24 hours returns the first result instead of sending again. If the send failed, the key is released and a retry sends normally.</p>
"""),
    ("bounces", "Bounces and suppressions", """
<p>Every email is DKIM-signed with your domain's key and sent over TLS, and bounces come back to us rather than to your From mailbox. When an address doesn't exist, or its owner reports your email as spam, it's added to your suppression list. Later emails skip it and list it in <code>suppressed</code>; if every recipient is suppressed, the send fails with <code>422 recipients_suppressed</code>.</p>
<p>See and clear the list under <strong>Suppressed</strong>, or with the API:</p>
<div class="table-wrap"><table class="table">
<tr><td><code>GET /v1/suppressions</code></td><td>The addresses you no longer send to, newest first.</td></tr>
<tr><td><code>POST /v1/suppressions</code></td><td>Add one yourself: <code>{"address": "…"}</code>.</td></tr>
<tr><td><code>DELETE /v1/suppressions/{address}</code></td><td>Send to it again. Only if you're sure it works now.</td></tr>
</table></div>
""" + note("Temporary problems, such as a full mailbox, don't suppress an address.")),
    ("errors", "Errors", """
<p>Errors come back as JSON with a code and a plain message, such as <code>{"error": "sender_not_allowed", "message": "…"}</code>. The ones you're most likely to see:</p>
<div class="table-wrap"><table class="table">
<thead><tr><th>Status</th><th>Code</th><th>What to do</th></tr></thead>
<tbody>
<tr><td>401</td><td></td><td>The key is missing, wrong or revoked.</td></tr>
<tr><td>403</td><td><code>domain_not_verified</code></td><td>Add the domain and its records, then <strong>Check DNS now</strong>.</td></tr>
<tr><td>403</td><td><code>sender_not_allowed</code></td><td>List the From address on the domain with <strong>Sends</strong> ticked.</td></tr>
<tr><td>403</td><td><code>policy_violation</code></td><td>Too many recipients, or a header that isn't allowed.</td></tr>
<tr><td>422</td><td><code>recipients_suppressed</code></td><td>Every recipient is suppressed. See <a href="#bounces">bounces</a>.</td></tr>
<tr><td>422</td><td><code>content_refused</code></td><td>The email looked like spam, linked to a blocklisted site or carried malware. Change the email; several in a day pause sending.</td></tr>
<tr><td>403 / 429</td><td><code>sending_paused</code>, <code>ramp_limit</code></td><td>Sending is paused (too many bounces or complaints), or a new account has reached its daily limit for its first month. <a href="contact.html?type=email">Talk to us</a>.</td></tr>
<tr><td>429</td><td></td><td>Too many requests: wait a moment and retry.</td></tr>
</tbody></table></div>
"""),
    ("limits", "Limits", """
<div class="table-wrap"><table class="table">
<tr><td>Emails a month</td><td>Up to """ + EMAIL_PRICES["fair_use"] + """ included with hosting (more by agreement: see <a href="pricing.html#email">pricing</a>)</td></tr>
<tr><td>Recipients per email</td><td>5 (to, cc and bcc together)</td></tr>
<tr><td>Email size</td><td>25 MB</td></tr>
<tr><td>API requests</td><td>120 a minute per key</td></tr>
<tr><td>What it's for</td><td>Transactional and one-to-one email only: no newsletters or marketing (<a href="acceptable-use.html">Acceptable Use Policy</a>)</td></tr>
</table></div>
"""),
])

# ================================================================ Watching your sites
guide("monitoring", "Metrics, logs, errors and traces", "Seeing how your site is doing, finding slow pages and fixing errors.", "Watching your sites", [
    ("metrics", "Metrics", """
<p>The <strong>Metrics</strong> tab shows, minute by minute, across all your servers:</p>
<ul>
  <li>requests, server errors (5xx) and client errors (4xx);</li>
  <li>response times at the server (p50 and p95);</li>
  <li>bandwidth, disk, CPU and memory for every process of the site.</li>
</ul>
<p>Choose the last hour, 24 hours, 7 days or 30 days. Times are in UTC. Each chart has a <strong>Data table</strong> link if you'd rather read the numbers.</p>
"""),
    ("usage", "Usage and fair shares", """
<p><strong>Usage</strong> (in the main menu, under Hosting) lists each of your sites with its disk space, number of files, databases and traffic for the month so far. On a shared server it also shows how much of the site's fair share it's using, so one busy site can't slow its neighbours. Each site on a shared server has:</p>
<ul>
  <li>10 GB of disk;</li>
  <li>4 PHP workers, with 256 MB of memory for each request;</li>
  <li>20 database connections at once;</li>
  <li>200 emails an hour sent through PHP's <code>mail()</code>.</li>
</ul>
<p>You and we are both told when a site nears its disk limit. If a site needs more of anything, ask us: we can raise it, or move it to a plan with servers of its own.</p>
"""),
    ("endpoints", "Slow pages and slow queries", """
<p>Under <strong>Endpoints</strong>, pages are grouped by route, so <code>/product/123</code> and <code>/product/456</code> count as <code>/product/{id}</code>. You see the slowest, the busiest and those with the most server errors. <em>In PHP</em> is how long your code took; a route slow in PHP but light on CPU is usually waiting for the database, an outside API or a free PHP worker.</p>
<p><strong>Slow database queries</strong> lists queries that took more than a second, grouped by shape with every value replaced by <code>?</code>. A query that reads many rows to return a few usually needs an index; the page says so.</p>
"""),
    ("errors", "Errors", """
<p>The <strong>Errors</strong> tab reads your PHP error log (and Laravel's logs) every minute and groups repeats into <strong>issues</strong>, so one bug is one line however many times it happens. Open an issue to see the stack trace and the request that failed.</p>
<ul>
  <li><strong>Resolve</strong> an issue once you've deployed a fix. If it happens again, it reopens.</li>
  <li><strong>Ignore</strong> one you don't care about. It's still counted, but never alerted.</li>
</ul>
<p>New fatal errors are emailed to our team when they first appear, when a resolved one returns, and when one suddenly happens far more often than usual.</p>
"""),
    ("traces", "Traces", """
<p>A trace follows one request or job through your code, the database and the services it calls, so you can see where the time went. Install the OpenTelemetry packages for your framework, commit the lockfile and deploy:</p>
<pre class="doc-code"># Laravel
composer require open-telemetry/sdk open-telemetry/exporter-otlp \\
  open-telemetry/opentelemetry-auto-laravel open-telemetry/opentelemetry-auto-pdo \\
  open-telemetry/opentelemetry-auto-guzzle php-http/guzzle7-adapter

# Symfony
composer require open-telemetry/sdk open-telemetry/exporter-otlp \\
  open-telemetry/opentelemetry-auto-symfony open-telemetry/opentelemetry-auto-pdo \\
  open-telemetry/opentelemetry-auto-psr18 php-http/guzzle7-adapter

# WordPress, or any other PHP app
composer require open-telemetry/sdk open-telemetry/exporter-otlp \\
  open-telemetry/opentelemetry-auto-wordpress open-telemetry/opentelemetry-auto-pdo \\
  php-http/guzzle7-adapter</pre>
<p>Keep <code>php-http/guzzle7-adapter</code> (or another PSR-18 HTTP client): it's what sends the traces. Without it, your error log fills with <em>No PSR-18 clients found</em> on every request, and the Errors tab tells you so.</p>
<p>Then ask us to switch tracing on for the site. Every trace with an error is kept, and every slow one, plus a sample of normal requests, for 7 days. Filter by errors, slow requests, jobs or route.</p>
"""),
    ("packages", "Vulnerable packages", """
<p>The <strong>Packages</strong> tab checks the Composer and npm packages (and WordPress plugins) your site runs against public vulnerability databases, after each deploy and every day. To clear a finding, update the package (<code>composer update vendor/name</code>), commit the lockfile and deploy. Development-only packages are listed separately and never alerted, because they aren't loaded in production.</p>
"""),
    ("logs", "Logs", """
<p>The <strong>Logs</strong> tab shows the latest lines from the site's logs, read live from the server that wrote them: web requests, web server errors, PHP errors, slow PHP requests (over 10 seconds), the scheduler, Redis and each queue worker. Choose how many lines and <strong>Refresh</strong>. The full files are in the site's <code>logs</code> folder over SFTP.</p>
"""),
])

guide("security", "Security", "The firewall and the other protections on every site, and what you'll see.", "Watching your sites", [
    ("firewall", "The application firewall", """
<p>Every site has a web application firewall (ModSecurity with the OWASP Core Rule Set). The <strong>Firewall</strong> tab shows its mode, how many requests it blocked or would have blocked, the rules that matched most, and the latest events.</p>
<p>In <strong>detect only</strong> mode, requests are scored and logged but still reach the site. New sites often start that way; after a week or two, once anything legitimate has been excluded, we switch them to blocking. If a legitimate request is being blocked, tell us the page: we allow that rule only on that page or field.</p>
<p>Only the request line, address, user agent and matched rules are recorded. Headers, cookies and request bodies are never stored.</p>
"""),
    ("more", "Other protections", """
<p>The same tab shows the site's other protections, which our team sets up with you:</p>
<table class="doc-table"><tbody>
<tr><td>AI probe monitor</td><td>Spots automated probing (many endpoints quickly, mutating parameters, rotating user agents) and slows or bans the address.</td></tr>
<tr><td>PHP lock</td><td>Only the PHP files your site shipped with can run. A file planted later gets a 404.</td></tr>
<tr><td>Code lock</td><td>Each release is read-only once built, so an exploit can't change your code or hide a backdoor in it.</td></tr>
<tr><td>Code checks</td><td>Each deploy is checked before it runs: syntax errors and secrets committed to git stop it, and a scan reports common security mistakes (OWASP Top 10). See <a href="docs-deploying.html#checks">Code checks</a>.</td></tr>
<tr><td>Live code check</td><td>Every hour each server checks your live code is exactly what was deployed. A PHP file changed outside a deploy alerts our engineers at once.</td></tr>
<tr><td>Source maps</td><td>Not served unless you choose, so your JavaScript's original source stays private.</td></tr>
<tr><td>Outbound connections</td><td>Your site can reach only the outside services you list, so stolen data can't be sent elsewhere.</td></tr>
</tbody></table>
<p>To change any of these, <a href="contact.html">ask us</a>.</p>
"""),
    ("checkout", "Checkout monitoring", """
<p>If you take card payments on the processor's own page or in its frame, the <strong>Checkout</strong> tab can watch the pages that lead to payment. Each one is fetched every day as a visitor sees it, and every script is recorded. Once you approve a check, any later change, or payment going anywhere but your processor, raises an alert. This is the evidence PCI DSS 6.4.3 and 11.6.1 ask for. Tell us which pages to watch.</p>
"""),
    ("you", "What you can do", """
<ul>
  <li>Turn on a <a href="docs-account.html">passkey or authenticator app</a>, and ask colleagues to do the same.</li>
  <li>Use SSH keys rather than passwords for <a href="docs-sftp.html">SFTP</a>, and turn SFTP off when you're not using it.</li>
  <li>Keep secrets out of your repository: use <a href="docs-environment.html#secrets">secrets</a>.</li>
  <li>Fix findings on the <a href="docs-monitoring.html#packages">Packages</a> tab, critical and high first.</li>
</ul>
<p>Read more about how the platform is protected on our <a href="security.html">security page</a>.</p>
"""),
])

guide("reports", "Monthly reports", "What the monthly report covers and who gets it.", "Watching your sites", [
    ("what", "What's in it", """
<p>On the 1st of each month you get a report of what the platform did for your sites: threats stopped at the edge and by the firewall, attacks held off, requests served and response times, backups taken and restore tests, application errors found and fixed, releases deployed and updates installed.</p>
<p>It contains no addresses, server names or rule names, so you can forward it to your own clients as it is.</p>
"""),
    ("where", "Where to find it", """
<p>Every month's report is under <strong>Reports</strong>, with <strong>Print or save as PDF</strong>. It's also emailed to you and your team. Each person can switch the email off or on from the same page.</p>
"""),
])

# ================================================================ Account
guide("account", "Your account and sign-in", "Passwords, passkeys, authenticator apps, installing the app and your team.", "Account and billing", [
    ("signin", "Signing in", """
<p>Sign in at your panel address with your email and password, or with a passkey. If you've set up an authenticator app, you'll be asked for its 6-digit code too.</p>
<p>Forgotten your password, or lost your phone? <a href="contact.html">Contact us</a> from the email address on the account and we'll check it's you before resetting anything.</p>
"""),
    ("passkeys", "Passkeys", """
<p>On <strong>Account</strong>, choose <strong>Add a passkey</strong> and follow your device's prompt. You can then sign in with Face ID, Touch ID, Windows Hello, your phone or a security key, with no password or code. Passkeys only work on the panel's real address, so a fake sign-in page can't capture them. Add one on each device you use (up to 10).</p>
"""),
    ("totp", "Authenticator app", """
<p>Under <strong>Authenticator app</strong>, scan the QR code with your app (or type the setup key), enter the 6-digit code it shows and choose <strong>Turn on</strong>.</p>
"""),
    ("password", "Changing your password", """
<p>Under <strong>Change password</strong>, enter your current password and the new one twice. Use at least 12 characters; a password manager makes this painless.</p>
"""),
    ("app", "Installing the app", """
<p>Add the panel to your home screen or dock and it opens in its own window:</p>
<ul>
  <li><strong>iPhone and iPad:</strong> in Safari, tap Share, then Add to Home Screen.</li>
  <li><strong>Android:</strong> in Chrome, open the ⋮ menu and tap Install app.</li>
  <li><strong>Mac:</strong> in Safari, File → Add to Dock; in Chrome or Edge, the install icon in the address bar.</li>
  <li><strong>Windows:</strong> in Edge or Chrome, the install icon in the address bar.</li>
</ul>
<p>Nothing about your sites is stored on the device.</p>
"""),
    ("team", "Your team", """
<p>Colleagues can have their own sign-in to your account, either with full access or <strong>view only</strong> (they can see everything but change nothing). Ask us to add or remove someone. Each person has their own password and second factor, and everything they do is recorded.</p>
"""),
])

guide("billing", "Billing and add-ons", "Your plan, per-site add-ons, payment details, invoices and failed payments.", "Account and billing", [
    ("plan", "Your plan", """
<p><strong>Billing</strong> shows your plan, the next payment and your sites. Plans are monthly (Critical has a 12-month term) and prices exclude VAT. To change plan, <a href="contact.html">ask us</a>. See the <a href="pricing.html">pricing page</a> for what each plan includes.</p>
"""),
    ("addons", "Add-ons", """
<p>Under <strong>Add-ons for each site</strong>, choose <strong>Add</strong> or <strong>Switch off</strong> next to a site. Before you confirm, you see the new monthly price and the amount for the rest of this month. You can add these yourself:</p>
<ul>
  <li><strong>Frequent backups</strong> and <strong>extended retention</strong> (see <a href="docs-backups.html">Backups</a>);</li>
  <li><strong>Warm standby</strong> (Scale and Critical): a copy of the site kept ready on a second server.</li>
</ul>
<p>Autoscaling, extra staging, load balancing and network storage need planning, so ask us.</p>
"""),
    ("payment", "Payment details and invoices", """
<p>Choose <strong>Payment details &amp; invoices</strong> to open Stripe's secure billing page. There you can change your card or bank account, update your billing details, and download every invoice.</p>
"""),
    ("failed", "If a payment fails", """
<p>We email you, and Stripe tries again over the following days. Update your payment details as soon as you can. If it still hasn't been paid after 14 days, your sites are suspended: visitors see a holding page, and your files, databases and backups are kept. Warm standbys and frequent backups pause too, and are credited. We email you a reminder at 7 days and before each step after it. Pay at any time and everything comes back by itself.</p>
<p>If it's still unpaid after 30 days, we take a final backup of each site, then delete the sites and their databases. We email a final notice a week before, and keep the final backups for 90 days in case you need them. If something's wrong with an invoice, tell us: we pause all of this while we sort it out.</p>
"""),
    ("cancel", "Cancelling", """
<p>Email {DOCS_EMAIL} from the address on the account. We'll agree a date, help you take your sites and data with you, and stop billing from then.</p>
<p>Your sites stay live until the end of the period you've paid for, then they're suspended. Thirty days after that we take a final backup and delete them, after emailing you a final notice. Download anything you want to keep before then.</p>
""".replace("{DOCS_EMAIL}", DOCS_EMAIL)),
])

# ================================================================ pages
GROUPS = list(dict.fromkeys(g["group"] for g in GUIDES))


def sidebar(current: str | None) -> str:
    out = ['<nav class="docs-nav" aria-label="Guides"><a class="docs-home" href="docs.html"'
           + (' aria-current="page"' if current is None else '') + '>All guides</a>']
    for grp in GROUPS:
        out.append(f'<p class="docs-group">{grp}</p><ul>')
        for g in GUIDES:
            if g["group"] == grp:
                cur = ' aria-current="page"' if g["slug"] == current else ''
                out.append(f'<li><a href="docs-{g["slug"]}.html"{cur}>{g["title"]}</a></li>')
        out.append('</ul>')
    out.append('</nav>')
    return "".join(out)


HELP = f"""
      <div class="doc-help">
        <h2>Still stuck?</h2>
        <p>Email {DOCS_EMAIL} or <a href="contact.html">contact us</a>. Tell us the site and what you were trying to do: we'd rather hear from you early.</p>
      </div>"""

for i, g in enumerate(GUIDES):
    toc = "".join(f'<li><a href="#{a}">{h}</a></li>' for a, h, _ in g["sections"])
    body = "".join(f'\n      <h2 id="{a}">{h}</h2>\n{t.strip()}\n' for a, h, t in g["sections"])
    prev = GUIDES[i - 1] if i else None
    nxt = GUIDES[i + 1] if i + 1 < len(GUIDES) else None
    pager = '<nav class="doc-pager" aria-label="More guides">' + (
        f'<a href="docs-{prev["slug"]}.html"><small>Previous</small>{prev["title"]}</a>' if prev else '<span></span>') + (
        f'<a class="next" href="docs-{nxt["slug"]}.html"><small>Next</small>{nxt["title"]}</a>' if nxt else '<span></span>') + '</nav>'
    page(f'docs-{g["slug"]}.html',
         f'{g["title"]} · WILDYE guides',
         f'{g["summary"]} A guide to the WILDYE hosting control panel.',
         f"""
  <section class="page-head page-head-slim">
    <div class="wrap">
      <p class="label">Guides · {g["group"]}</p>
      <h1>{g["title"]}</h1>
      <p class="lede">{g["summary"]}</p>
    </div>
  </section>

  <div class="wrap docs">
    {sidebar(g["slug"])}
    <article class="prose doc">
      <nav class="doc-toc" aria-label="On this page"><p>On this page</p><ol>{toc}</ol></nav>
{body}{HELP}
      {pager}
    </article>
  </div>
""", current="docs.html", crumb=g["title"], parents=(("Guides", "docs.html"),), priority="0.5")

cards = ""
for grp in GROUPS:
    cards += f'\n      <h2 class="docs-hub-group">{grp}</h2>\n      <div class="grid-3">'
    cards += "".join(f'<a class="card doc-card" href="docs-{g["slug"]}.html" data-spotlight><h3>{g["title"]}</h3><p>{g["summary"]}</p></a>'
                     for g in GUIDES if g["group"] == grp)
    cards += '</div>'

page("docs.html",
     "Guides · How to use WILDYE hosting",
     "Step-by-step guides to the WILDYE control panel: sites and domains, git deploys, databases, backups, SFTP, DNS, WordPress, monitoring, security and billing.",
     f"""
  <section class="page-head">
    <div class="wrap">
      <p class="label">Guides</p>
      <h1>How to use the <em>platform</em>.</h1>
      <p class="lede">Everything you can do in your control panel, step by step: from your first site to deploys, backups and reading your metrics. New here? Start with <a href="docs-getting-started.html">Getting started</a>.</p>
    </div>
  </section>

  <div class="wrap docs-hub">{cards}
    <div class="prose doc">{HELP}
    </div>
  </div>
""", current="docs.html", crumb="Guides", priority="0.6")
