#!/usr/bin/env python3
"""Generate the inner pages from content blocks, reusing index.html's <head>,
header and footer so every page stays identical. Run after editing either:

    python3 website/tools/build-pages.py
"""
import html
import json
import pathlib
import re

SITE = "https://wildye.com"  # the live address: canonical links, sitemap and social cards use it
# Legal entity details, shown in the footer of every page and in the legal documents.
COMPANY = {
    "name": "WILDYE LIMITED",
    "number": "14019828",
    "address": "82a James Carter Road, Mildenhall, Bury St. Edmunds, Suffolk, IP28 7DE, United Kingdom",
    "vat": "GB408856666",
    "ico": "ZB695239",
    "email": "hello@wildye.co.uk",
}
ROOT = pathlib.Path(__file__).resolve().parent.parent
index = (ROOT / "index.html").read_text()

# The Desk illustration lives in one file and is copied into the homepage.
mock = (ROOT / "tools/partials/desk-mock.html").read_text()
index = re.sub(r"<!-- desk-mock -->.*?<!-- /desk-mock -->", lambda m: f"<!-- desk-mock -->\n{mock}<!-- /desk-mock -->", index, flags=re.S)
company_line = (f'<span>© <span data-year>2026</span> {COMPANY["name"]}. Registered in England and Wales, company number {COMPANY["number"]}. '
                f'Registered office: {COMPANY["address"]}. VAT {COMPANY["vat"]}. ICO {COMPANY["ico"]}. All prices exclude VAT.</span>')
index = re.sub(r"<!-- company -->.*?<!-- /company -->", lambda m: f"<!-- company -->{company_line}<!-- /company -->", index, flags=re.S)
(ROOT / "index.html").write_text(index)

head_start = index[: index.index("<title>")]
links = index[index.index('<meta name="theme-color"'): index.index("</head>")]
header = index[index.index('<header class="site-header">'): index.index("</header>") + len("</header>")]
f0 = index.index('<footer class="site-footer">')
footer = index[f0: index.index("</footer>", f0) + len("</footer>")]

SITEMAP: list[tuple[str, str]] = [("", "1.0")]
ORG = {"@id": f"{SITE}/#org"}


def text(fragment: str) -> str:
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", fragment))).strip()


def page(filename: str, title: str, description: str, body: str, current: str | None = None,
         crumb: str | None = None, service: str | None = None, noindex: bool = False, priority: str = "0.8",
         parents: tuple[tuple[str, str], ...] = ()) -> None:
    nav = header
    if current:
        nav = nav.replace(f'<a href="{current}">', f'<a href="{current}" aria-current="page">')
    url = f"{SITE}/{filename}"
    graph: list[dict] = [{
        "@type": "WebPage", "@id": url, "url": url, "name": title, "description": description,
        "isPartOf": {"@id": f"{SITE}/#website"}, "inLanguage": "en-GB", "publisher": ORG,
    }]
    if crumb:
        graph.append({"@type": "BreadcrumbList", "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Home", "item": f"{SITE}/"},
        ] + [{"@type": "ListItem", "position": i + 2, "name": n, "item": f"{SITE}/{h}"} for i, (n, h) in enumerate(parents)]
          + [{"@type": "ListItem", "position": len(parents) + 2, "name": crumb, "item": url}]})
        trail = "".join(f'<li><a href="{h}">{html.escape(n)}</a></li>' for n, h in parents)
        body = re.sub(r'(<section class="page-head[^"]*">\n)', lambda m: m.group(1) + '    <div class="wrap"><nav class="crumbs" aria-label="Breadcrumb"><ol>'
                      f'<li><a href="index.html">Home</a></li>{trail}<li aria-current="page">{html.escape(crumb)}</li></ol></nav></div>\n', body, count=1)
    if service:
        graph.append({"@type": "Service", "name": service, "provider": ORG, "areaServed": "GB", "description": description, "url": url})
    faq = re.findall(r"<summary>(.*?)</summary>\s*<div>(.*?)</div>\s*</details>", body, re.S)
    if faq:
        graph.append({"@type": "FAQPage", "mainEntity": [
            {"@type": "Question", "name": text(q), "acceptedAnswer": {"@type": "Answer", "text": text(a)}} for q, a in faq]})
    esc = html.escape
    meta = (
        f'<meta name="description" content="{esc(description)}">\n'
        + (f'<meta name="robots" content="noindex">\n' if noindex else
           f'<link rel="canonical" href="{url}">\n<meta name="robots" content="index, follow, max-image-preview:large">\n')
        + '<meta property="og:type" content="website">\n<meta property="og:site_name" content="WILDYE">\n<meta property="og:locale" content="en_GB">\n'
        + f'<meta property="og:url" content="{url}">\n<meta property="og:title" content="{esc(title)}">\n'
        + f'<meta property="og:description" content="{esc(description)}">\n'
        + f'<meta property="og:image" content="{SITE}/assets/og-image.png">\n<meta property="og:image:width" content="1200">\n<meta property="og:image:height" content="630">\n'
        + f'<meta name="twitter:card" content="summary_large_image">\n<meta name="twitter:title" content="{esc(title)}">\n'
        + f'<meta name="twitter:description" content="{esc(description)}">\n<meta name="twitter:image" content="{SITE}/assets/og-image.png">\n'
        + ('' if noindex else f'<script type="application/ld+json">{json.dumps({"@context": "https://schema.org", "@graph": graph}, ensure_ascii=False)}</script>\n')
    )
    out = (
        f"{head_start}<title>{esc(title)}</title>\n{meta}"
        f"{links}</head>\n<body>\n"
        '<a class="skip" href="#main">Skip to content</a>\n\n'
        f"{nav}\n\n<main id=\"main\">\n{body.strip()}\n</main>\n\n{footer}\n</body>\n</html>\n"
    )
    (ROOT / filename).write_text(out)
    if not noindex:
        SITEMAP.append((filename, priority))
    print("wrote", filename)


def cta(heading: str = 'Tell us about your <span class="hl">application</span>.',
        text_: str = "A few lines on your stack and where it runs today is plenty. We'll arrange a technical call, then come back with a recommendation and a fixed quote.",
        button: str = "Book a technical call", href: str = "contact.html") -> str:
    return f"""
  <section class="cta" aria-labelledby="cta-title">
    <div class="wrap">
      <div class="cta-box" data-spotlight>
        <h2 id="cta-title" class="reveal">{heading}</h2>
        <p class="reveal">{text_}</p>
        <div class="actions reveal"><a class="btn btn-solid btn-glow" href="{href}">{button} <span class="arrow" aria-hidden="true">→</span></a></div>
      </div>
    </div>
  </section>
"""


CTA = cta()

page("platform.html",
     "The platform · How WILDYE is built",
     "How WILDYE is built: post-quantum TLS, PHP 8.6, a firewall on every site, git releases, replicated databases, autoscaling, and what happens when things fail.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">The platform</p>
      <h1 class="reveal">How it's built, and what happens when parts of it <em>break</em>.</h1>
      <p class="lede reveal reveal-d1">We built WILDYE ourselves and we run it ourselves. This page is the technical tour we'd give you on a call: how a request reaches your code, where your data lives, and what each kind of failure looks like from your side.</p>
    </div>
  </section>

  <div class="wrap">
    <figure class="shot shot-wide reveal"><a href="assets/panel/dashboard.webp" title="Open full size"><img src="assets/panel/dashboard.webp" width="1920" height="1452" loading="lazy" decoding="async" alt="The WILDYE panel dashboard for a sample customer, tester.com: one thing to look at, attacks stopped, requests served without errors, backups, four sites and recent activity."></a><figcaption>The dashboard, for a sample customer, tester.com: what needs you, attacks stopped, errors, backups, your sites and what happened recently.</figcaption></figure>

    <section class="detail" aria-labelledby="path-title">
      <div>
        <p class="label"><span class="no">01</span>Request path</p>
        <h2 id="path-title">From a visitor to your code.</h2>
      </div>
      <div class="body">
        <div class="flow">
          <div><strong>Visitor</strong><span>Any browser, app or server calling your API</span></div>
          <div class="pq-hop"><strong>Cloudflare</strong><span>TLS 1.3 with post-quantum key agreement, firewall rules, rate limits, caching, load balancing</span></div>
          <div class="pq-hop"><strong>nginx</strong><span>Accepts Cloudflare only: mutual TLS 1.3, post-quantum key agreement</span></div>
          <div><strong>ModSecurity</strong><span>The OWASP Core Rule Set, tuned for each site</span></div>
          <div><strong>PHP-FPM</strong><span>Your site's own pool, running as its own user</span></div>
          <div><strong>127.0.0.1</strong><span>Local endpoints for your database and Redis</span></div>
        </div>
        <p>Both encrypted connections, browser to Cloudflare and Cloudflare to us, agree their keys with X25519MLKEM768: classic X25519 combined with ML-KEM-768 (NIST FIPS 203), so traffic recorded today can't be decrypted later by a quantum computer. Our servers run Ubuntu 26.04 LTS, whose OpenSSL 3.5 speaks it natively. Your servers don't answer anyone but Cloudflare on ports 80 and 443. Each site has a Cloudflare Origin CA certificate and requires Cloudflare's client certificate on every connection, so a request that skips Cloudflare goes nowhere. Before anything reaches PHP, the site's own application firewall inspects it, request body included, and refuses the ones that look like attacks. Behind that, your application talks to <code>127.0.0.1</code> for its database and Redis. A small proxy on every server forwards those connections to whichever machine currently holds the primary, which is why a failover doesn't need a config change or a redeploy.</p>
      </div>
    </section>

    <section class="detail" aria-labelledby="servers-title">
      <div>
        <p class="label"><span class="no">02</span>Servers</p>
        <h2 id="servers-title">One control server, many workhorses.</h2>
      </div>
      <div class="body">
        <p>A control server runs our panel and talks to Cloudflare. Your sites run on nodes: a shared set of servers that grows as more sites join. Nodes are deliberately trusted with as little as possible:</p>
        <ul>
          <li>They never hold our Cloudflare credentials.</li>
          <li>They reach the control database over TLS, from their own address, and can only see rows that concern them. No customer accounts, no passwords, nobody else's sites.</li>
          <li>Certificates, deploy keys and environment files are encrypted to each server's own key before they're sent. A server can't read what was meant for another.</li>
          <li>A server we add by hand gets nothing until an engineer has checked and approved its key. A pool server the platform builds for itself has to prove who it is first: it presents a one-time token, from the address it was given, and the token stops working as soon as it's used.</li>
        </ul>
        <p>The shared pool grows and shrinks with demand. When a busy site needs another server and the pool has no room, the control server orders a new one from our cloud provider. It installs itself, joins the pool and takes the site's traffic once the live release is on it. Pool servers that have been idle for an hour are shut down, and removed if they aren't needed again within 30 days, and there's a ceiling on how many can exist at once.</p>
        <p>Every site has its own Linux user with the same numeric ID on every server, its own PHP-FPM pool and its own SFTP chroot. PHP 8.6, 8.5, 8.4 and 8.3 are installed side by side, and each site picks its own. On a shared server, each site also has a fair share of it: PHP workers, memory, CPU, processes, disk space and database connections, so one busy or misbehaving site can't slow its neighbours.</p>
      </div>
    </section>

    <section class="detail" aria-labelledby="deploy-title">
      <div>
        <p class="label"><span class="no">03</span>Deploys</p>
        <h2 id="deploy-title">Every server gets the same release, at the same moment.</h2>
      </div>
      <div class="body">
        <p>A push to your deploy branch (or a click in the panel) starts a deployment. We work out the exact commit once, so every server builds the same code. Each server builds a fresh release next to the live one while the site keeps serving. Your release commands, usually database migrations, run once. Then every server switches its <code>current</code> link together.</p>
        <ul>
          <li>Before anything runs, the commit is checked: a PHP syntax error, a broken <code>composer.json</code> or a key committed to git stops the deploy, and a scan reports common security mistakes.</li>
          <li>If any server's build fails, nothing goes live anywhere.</li>
          <li>If switching fails on one server, they all go back to the previous release.</li>
          <li>Rollback switches back to a release that's still on disk, so it takes a second.</li>
          <li>Queue workers restart gracefully after each switch. The scheduler runs on one server only.</li>
        </ul>
        <figure class="shot"><a href="assets/panel/deploy.webp" title="Open full size"><img src="assets/panel/deploy.webp" width="1920" height="1751" loading="lazy" decoding="async" alt="The Deployments page for tester.com: a release stopped by code checks, the live release with findings, the deploy guard, and the code checks card showing which servers still run exactly what was deployed."></a><figcaption>A deploy stopped by code checks. The live release keeps serving, and each server reports whether its code is still exactly what was deployed.</figcaption></figure>
      </div>
    </section>

    <section class="detail" aria-labelledby="data-title">
      <div>
        <p class="label"><span class="no">04</span>Data</p>
        <h2 id="data-title">Where your data lives.</h2>
      </div>
      <div class="body">
        <h3>Databases</h3>
        <p>Percona Server 8.4. For high availability, a primary and a standby on two servers, with the standby copied continuously over TLS. Switchovers for maintenance lose nothing. Automatic failover kicks in when the primary has been unreachable for longer than your chosen delay. The old primary stops accepting writes before then, so two primaries never run at once.</p>
        <p>You don't need phpMyAdmin. The panel browses, edits, queries and exports each database through accounts that can reach only that database, with no extra login or public admin page. Anything that changes data asks you to confirm it's you, and every change and export is recorded.</p>
        <h3>Redis</h3>
        <p>A private, password-protected instance per site. On several servers, one is primary and the others replicate from it. If the primary's server goes quiet, a replica is promoted, and the local endpoint follows within a couple of seconds.</p>
        <h3>Files</h3>
        <p>Code is built from git onto each server's local disk. Files your application writes, such as uploads, live in shared paths, which can sit on network storage so every server sees the same files. We never write to that storage as root.</p>
        <h3>Backups</h3>
        <p>Nightly. Files, shared uploads and databases are encrypted with XChaCha20-Poly1305 before they leave the server, then stored off-site in S3-compatible storage. Restores are a button in the panel.</p>
      </div>
    </section>

    <section class="detail" aria-labelledby="fail-title">
      <div>
        <p class="label"><span class="no">05</span>When things fail</p>
        <h2 id="fail-title">What happens, honestly.</h2>
      </div>
      <div class="body">
        <div class="table-wrap">
          <table class="table">
            <thead><tr><th>If this fails</th><th>What happens</th><th>What you notice</th></tr></thead>
            <tbody>
              <tr><td>A web server</td><td>With Cloudflare Load Balancing, health checks stop sending it traffic and your other servers carry on.</td><td>Usually nothing. Requests in flight on that server may fail.</td></tr>
              <tr><td>The database primary</td><td>After your failover delay (90 seconds by default), the standby is promoted and every server's endpoint points at it.</td><td>Database errors until the switch, then normal service. The last second or so of writes before a sudden failure can be lost.</td></tr>
              <tr><td>The Redis primary's server</td><td>After about 45 seconds a replica is promoted. The scheduler moves with it.</td><td>A short burst of cache or queue errors.</td></tr>
              <tr><td>Network file storage</td><td>Reads and writes to shared paths wait until it's back. Code keeps running from local disk.</td><td>Pages that touch uploads stall. Everything else carries on.</td></tr>
              <tr><td>A server being patched</td><td>Its traffic, database role and Redis role move away first. It only comes back once it's healthy.</td><td>Nothing, on sites with more than one server.</td></tr>
              <tr><td>Building a new pool server, when a busy site needs one</td><td>The site carries on with the servers it already has. A half-built server is cleaned up, and we look into why.</td><td>The site stays busy for longer than it would have. The panel says why it couldn't grow.</td></tr>
              <tr><td>A single-server site</td><td>There's nowhere to fail over to. We fix the server, or restore it from backup.</td><td>Downtime. This is why we suggest two servers for anything customers rely on.</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="detail" aria-labelledby="sec-title">
      <div>
        <p class="label"><span class="no">06</span>Security</p>
        <h2 id="sec-title">The short list.</h2>
      </div>
      <div class="body">
        <ul>
          <li>Post-quantum key agreement (X25519MLKEM768) on TLS 1.3, from the browser to Cloudflare and from Cloudflare to our servers</li>
          <li>SSL set to Full (strict) everywhere, TLS 1.2 minimum for older clients, HSTS on the panel</li>
          <li>Cloudflare firewall rules on every zone: an IP blocklist fed by fail2ban and our own firewall, exploit probes blocked, login or API rate limits</li>
          <li>A web application firewall on every site (ModSecurity with the OWASP Core Rule Set), with the requests it blocks shown in your panel</li>
          <li>A probe monitor that scores every address for automated and AI-driven scanning, bans the worst at Cloudflare, and catches attack tools with decoy URLs</li>
          <li>A PHP lock that runs only the code you shipped, so a planted web shell never runs</li>
          <li>An outbound allowlist per site: your app reaches the services it uses and nothing else, so stolen data has nowhere to go</li>
          <li>Cloudflare's “I’m Under Attack” mode switched on automatically when a site is flooded or attacked from many addresses, with our engineers alerted straight away</li>
          <li>Passkeys or an authenticator app required for every engineer signing in to our panel</li>
          <li>Secrets you add are encrypted the moment they reach us: we can replace them, but our panel can never show them again</li>
          <li>No mail sent straight from your servers: PHP's <code>mail()</code> goes through our email service with your site's own key, limited per site, and sites on shared servers can't connect out to port 25</li>
<li>Security updates installed weekly, one server at a time</li>
        </ul>
      </div>
    </section>

    <section class="detail" aria-labelledby="insight-title">
      <div>
        <p class="label"><span class="no">07</span>Insight</p>
        <h2 id="insight-title">Knowing what your application is doing.</h2>
      </div>
      <div class="body">
        <h3>Errors and performance</h3>
        <p>PHP errors and uncaught exceptions are grouped by where they happen, counted, and tied to the release that first showed them. Every endpoint's request rate and response times (median, 95th and 99th percentile) are tracked, so a slow page stands out.</p>
        <h3>Tracing</h3>
        <p>Turn tracing on and add the official OpenTelemetry SDK with Composer: we set the rest. Each request and queue job is followed through your code, every database query, cache call and outside API, as a waterfall that shows where the time went. Every failing and slow trace is kept, plus a sample of the rest, with passwords, tokens and cookies taken out before anything is stored.</p>
        <h3>Code checks</h3>
        <p>Every deploy is checked before any of it runs. A PHP syntax error, a broken <code>composer.json</code> or a secret committed to git stops it, so it never reaches your migrations. Our own scanner then reads the code for the OWASP Top 10 mistakes: SQL built from variables instead of placeholders, database code without PDO, <code>eval</code> and shell commands, unescaped output, unsafe <code>unserialize</code>, request data used as a path or URL, and weak password hashing. Each finding comes with its file, its line and how to fix it. Every hour after that, each server checks the live code is still exactly what was deployed.</p>
        <h3>Deploy guard</h3>
        <p>For a while after each deploy we compare its error rate and response times with the release before it. If either gets clearly worse, the site switches back to the previous release, which takes a second, and you're told why.</p>
        <h3>Slow queries</h3>
        <p>Slow database queries are grouped by shape, with the values taken out, and ranked by the total time they cost. Each comes with an example and its typical duration.</p>
        <h3>Background jobs</h3>
        <p>We check that the scheduler ran on time and succeeded, that every queue worker is running and not restarting in a loop, that the queue isn't backing up, and how many jobs failed. Anything wrong raises an alert.</p>
        <h3>Package audit</h3>
        <p>Composer and npm lockfiles are read from each release, and WordPress plugins and themes from each install, then checked every day against public vulnerability databases. Each finding names the package, how serious it is, and the version that fixes it. Development-only packages are shown but don't raise alerts.</p>
        <h3>Staging data</h3>
        <p>Staging can be refreshed from production in one click. It gets its own copy of each database, never production's, and names, emails, phone numbers, addresses, IP addresses and passwords are replaced as it's copied. You can add your own rules for the columns that matter to your app.</p>
        <h3>Capacity</h3>
        <p>Disk, memory and database sizes are recorded daily and projected forward, so we see weeks ahead when a server will run short and act before it does.</p>
        <h3>A monthly report</h3>
        <p>Each month you get a short report of what the platform did for you: attacks blocked, backups taken, updates installed, vulnerabilities found and fixed. It's written to forward to your own clients.</p>
      </div>
    </section>
  </div>
""" + CTA, current="platform.html", crumb="Platform", service="Managed PHP hosting platform", priority="0.9")

page("contact.html",
     "Book a technical call · WILDYE",
     "Tell us about your PHP application or API and we'll arrange a technical call, then come back with a recommendation and a quote.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">Contact</p>
      <h1 class="reveal">Tell us about your <em>application</em>.</h1>
      <p class="lede reveal reveal-d1">A few lines are plenty. We'll arrange a call with an engineer, then come back with a recommendation and a quote. No hard sell, and no automated emails afterwards.</p>
    </div>
  </section>

  <div class="wrap contact-grid">
    <aside class="contact-aside">
      <p class="label">Prefer email?</p>
      <p style="font-size: 20px; margin-top: 12px;"><a href="mailto:hello@wildye.co.uk">hello@wildye.co.uk</a></p>
      <dl>
        <dt>First</dt>
        <dd>An engineer reads your message. Not a bot, and not a sales script.</dd>
        <dt>Then</dt>
        <dd>A technical call to understand how your application works and what it needs.</dd>
        <dt>Finally</dt>
        <dd>A written recommendation and a fixed quote, including how we'd move you across.</dd>
      </dl>
    </aside>

    <div id="form">
      <div class="notice" data-notice="sent" hidden role="status"><strong>Thanks, that's with us.</strong> We'll be in touch to arrange a call.</div>
      <div class="notice error" data-notice="invalid" hidden role="alert">Please fill in your name, a valid email address and a short message.</div>
      <div class="notice error" data-notice="busy" hidden role="alert">We've had several messages from your connection in a short time. Please try again a little later, or email us.</div>
      <div class="notice error" data-notice="failed" hidden role="alert">Sorry, your message didn't send. Please email us at <a href="mailto:hello@wildye.co.uk">hello@wildye.co.uk</a> instead.</div>

      <form class="enquiry" method="post" action="contact.php">
        <div class="row">
          <div class="field"><label for="name">Your name</label><input type="text" id="name" name="name" autocomplete="name" required maxlength="120"></div>
          <div class="field"><label for="email">Work email</label><input type="email" id="email" name="email" autocomplete="email" required maxlength="190"></div>
        </div>
        <div class="row">
          <div class="field"><label for="company">Company <span class="hint">(optional)</span></label><input type="text" id="company" name="company" autocomplete="organization" maxlength="190"></div>
          <div class="field"><label for="website">Application URL <span class="hint">(optional)</span></label><input type="url" id="website" name="website" placeholder="https://" maxlength="250"></div>
        </div>
        <fieldset class="field">
          <legend>What are you running?</legend>
          <div class="choices">
            <label><input type="radio" name="type" value="product"> A product or SaaS</label>
            <label><input type="radio" name="type" value="api"> An API or app backend</label>
            <label><input type="radio" name="type" value="wordpress"> WordPress or WooCommerce</label>
            <label><input type="radio" name="type" value="agency"> Client builds (agency)</label>
            <label><input type="radio" name="type" value="email"> Business email (Desk)</label>
            <label><input type="radio" name="type" value="firewall"> WILDYE Firewall (coming soon)</label>
            <label><input type="radio" name="type" value="other"> Something else</label>
          </div>
        </fieldset>
        <div class="field">
          <label for="mail">Your email <span class="hint">(optional)</span></label>
          <select id="mail" name="mail">
            <option value="">Not sure yet</option>
            <option value="keep">Keep our current email provider</option>
            <option value="desk">Set up Desk and move our email</option>
            <option value="info">Tell me more about Desk</option>
          </select>
        </div>
        <div class="field">
          <label for="tier">Level of service you're considering <span class="hint">(optional)</span></label>
          <select id="tier" name="tier">
            <option value="">Not sure yet</option>
            <option value="essential">Essential</option>
            <option value="production">Production</option>
            <option value="critical">Critical</option>
            <option value="wpsite">WordPress Site</option>
            <option value="wpshop">WordPress Shop</option>
            <option value="wpagency">WordPress for agencies</option>
          </select>
        </div>
        <div class="field">
          <label for="message">About your application</label>
          <textarea id="message" name="message" required maxlength="5000" placeholder="Framework and PHP version, where it runs today, roughly how busy it is, and anything that's been causing you grief."></textarea>
        </div>
        <div class="hp" aria-hidden="true">
          <label for="fax">Leave this empty</label><input type="text" id="fax" name="fax" tabindex="-1" autocomplete="off">
        </div>
        <input type="hidden" name="started" value="">
        <div><button class="btn btn-solid" type="submit">Send <span class="arrow" aria-hidden="true">→</span></button></div>
        <p class="small">We'll only use these details to reply to you. See our <a href="privacy.html">privacy notice</a>.</p>
      </form>
    </div>
  </div>
""",
     crumb="Contact", priority="0.6")

page("404.html",
     "Page not found · WILDYE",
     "The page you were looking for isn't here.",
     """
  <section class="page-head" style="border-bottom: 0; min-height: 56vh;">
    <div class="wrap">
      <p class="label">404</p>
      <h1>That route <em>doesn't exist</em>.</h1>
      <p class="lede">The page may have moved, or the link might be wrong. Try the <a href="index.html">home page</a>, or <a href="contact.html">get in touch</a> if you were looking for something in particular.</p>
    </div>
  </section>
""", noindex=True)


# ---------------------------------------------------------------- security
page("security.html",
     "Security & post-quantum hosting · WILDYE",
     "Post-quantum TLS, a firewall on every site, code an intruder can't change, break-in alarms that contain a site in seconds, and backups they can't delete. Hosting security you can explain.",
     """
  <section class="page-head">
    <div class="wrap split">
      <div>
        <p class="label">Security</p>
        <h1 class="reveal">Security you can <em>explain to your auditor</em>.</h1>
        <p class="lede reveal reveal-d1">Every layer between the internet and your code, written down plainly: who can reach your servers, how traffic is encrypted, what's inspected, what's isolated, what happens if someone gets in anyway, and what we can and can't see.</p>
        <div class="chips reveal reveal-d2"><span class="on">X25519MLKEM768</span><span class="on">TLS 1.3</span><span>OWASP CRS</span><span>mTLS origin</span><span>XChaCha20-Poly1305</span><span>Passkeys</span><span>Network IDS</span><span>Point-in-time recovery</span></div>
      </div>
      <div class="visual reveal reveal-d2">
        <div class="pq" aria-label="How a post-quantum key is agreed">
          <div class="pq-keys">
            <div class="key k1"><span>X25519</span><small>classic elliptic curve</small></div>
            <div class="plus" aria-hidden="true">+</div>
            <div class="key k2"><span>ML-KEM-768</span><small>lattice-based · FIPS 203</small></div>
          </div>
          <div class="pq-merge" aria-hidden="true"><i></i></div>
          <div class="key k3"><span>Shared secret</span><small>safe unless both are broken</small></div>
          <dl class="pq-legs">
            <div><dt>Browser ↔ edge</dt><dd><span class="badge">TLS 1.3</span><span class="badge on">X25519MLKEM768</span></dd></div>
            <div><dt>Edge ↔ origin</dt><dd><span class="badge">TLS 1.3</span><span class="badge on">X25519MLKEM768</span><span class="badge">mTLS</span></dd></div>
          </dl>
        </div>
      </div>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <p class="big-quote reveal">Encrypted traffic recorded today could be read tomorrow, once quantum computers are big enough. <span class="hl">Ours can't.</span></p>
      <div class="kpis reveal" style="margin-top: 48px;">
        <div><strong>2 of 2</strong><span>Encrypted connections using post-quantum key agreement</span></div>
        <div><strong>0</strong><span>Ways to reach a site's server except through Cloudflare</span></div>
        <div><strong>1</strong><span>Linux user and PHP pool per site, never shared</span></div>
        <div><strong>256-bit</strong><span>XChaCha20-Poly1305 keys for every backup</span></div>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="pq-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">01</span>Post-quantum TLS</p>
        <h2 id="pq-title" class="reveal">Hybrid post-quantum encryption, <span class="hl">end to end</span>.</h2>
        <p class="reveal">The weak point quantum computers threaten is the key exchange at the start of every HTTPS connection. We replaced it on both connections that carry your visitors' data with X25519MLKEM768: the elliptic-curve exchange the web uses today, combined with ML-KEM-768, the lattice-based standard NIST published as FIPS 203. The session key depends on both, so it's never weaker than before.</p>
      </div>
      <div class="grid-3">
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">🌐</div><h3>Browser to Cloudflare</h3><p>TLS 1.3 is switched on for every zone we manage. Current Chrome, Edge, Firefox and Safari agree a post-quantum key automatically. Older browsers fall back to X25519, as they do everywhere else.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🔐</div><h3>Cloudflare to our servers</h3><p>Our servers run Ubuntu 26.04 LTS with OpenSSL 3.5, so nginx offers X25519MLKEM768 first, and Cloudflare's origin connection is set to prefer it. Every connection also has to present Cloudflare's client certificate.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><div class="icon" aria-hidden="true">🧩</div><h3>Nothing for you to do</h3><p>No code changes, no new certificates, no settings. 0-RTT early data stays off, because it can be replayed. Your API clients get post-quantum keys as soon as their own TLS library supports them.</p></article>
      </div>
    </div>
  </section>

  <section class="band tint" aria-labelledby="layers-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">02</span>Layers</p>
        <h2 id="layers-title" class="reveal">Eleven layers between an attacker <span class="hl">and your data</span>.</h2>
      </div>
      <div class="bento">
        <article class="card reveal" data-spotlight><p class="label">01 · Edge rules</p><h3>Cloudflare firewall on every zone</h3><p>An IP blocklist fed by our own firewalls, exploit probes blocked, login or API rate limits, country rules, and AI crawlers blocked or led into a maze of decoy pages. <span class="badge on">Coming soon</span> or our own edge instead: the <a href="firewall.html">WILDYE Firewall</a>.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">02 · Origin lock</p><h3>Only Cloudflare gets in</h3><p>Ports 80 and 443 drop anything that isn't from Cloudflare's published ranges, refreshed weekly. Each site has its own Cloudflare Origin CA certificate and requires Authenticated Origin Pulls.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">03 · WAF</p><h3>ModSecurity + OWASP CRS</h3><p>Every site has its own web application firewall that reads whole requests, JSON included. Exclusions are made per page or field, never site-wide, and every block is in your panel.</p></article>
        <article class="card reveal" data-spotlight><p class="label">04 · Probe monitor</p><h3>Bots that act like people</h3><p>Each address is scored for endpoint guessing, parameter fuzzing, error sweeps, rotating user agents and machine-steady timing. Observe first; when it's on, the worst are throttled and banned at the edge. Decoy URLs that only attack tools ask for ban on sight, everywhere, for a week.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">05 · Brute force</p><h3>fail2ban, at Cloudflare's edge</h3><p>Repeated failed logins and scanners are banned at Cloudflare on every site we host, not just on the server that saw them. SSH attackers are blocked locally.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">06 · Isolation</p><h3>One user, one pool, one chroot</h3><p>Every site is its own Linux user with its own PHP-FPM pool, <code>open_basedir</code>, temp folder and SFTP chroot. A compromised site can't read its neighbours, and on a shared server each has its own share of workers, memory, CPU and disk, so a busy one can't slow them down.</p></article>
        <article class="card span-3 reveal" data-spotlight><p class="label">07 · Under attack</p><h3>Cloudflare's “I’m Under Attack” mode, switched on for you</h3><p>We watch every site's traffic minute by minute. A sudden flood, a site straining under it, or dozens of addresses attacking at once switches the domain to Cloudflare's browser check straight away and alerts our engineers. Once it has been calm for 20 minutes it switches back on its own. API domains are never challenged: we're alerted instead.</p></article>
        <article class="card reveal" data-spotlight><p class="label">08 · PHP lock</p><h3>Only the code you shipped runs</h3><p>Turn it on and the server runs only the PHP files in your release. A web shell dropped through an upload or a plugin flaw gets a 404, never PHP. PHP in upload folders never runs, on any site.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">09 · Code lock</p><h3>Code nobody can change</h3><p>Each release is sealed once it's built: your app can read and run it, but not change, add or delete a single file in it. Only uploads and storage stay writable. A flaw in your code can't be used to rewrite it or hide a backdoor in it.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">10 · No shell</p><h3>PHP can't start programs</h3><p>Every site's PHP has <code>exec</code>, <code>shell_exec</code>, <code>proc_open</code> and the tricks that get round them switched off. An attacker who finds a way to run PHP still can't open a shell, and if anything ever does start one, we're alerted at once.</p></article>
        <article class="card span-3 reveal" data-spotlight><p class="label">11 · Outbound allowlist</p><h3>Your data can't be sent anywhere else</h3><p>Tick the services your app really talks to (Stripe, TrueLayer, Turnstile, web push, your own APIs) and it can reach those and nothing else. Anything else is refused at once and shown in your panel, so even code an attacker manages to plant can't post your data to their own server. Observe first, then enforce. Deploys can still fetch packages.</p></article>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="breach-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">03</span>If someone gets in</p>
        <h2 id="breach-title" class="reveal">We plan for the day a layer fails, <span class="hl">and contain it in seconds</span>.</h2>
        <p class="reveal">No host can promise nothing will ever get through: a zero-day in a framework, a stolen password, a plugin flaw. What matters is how quickly it's seen, how little it can touch, and how fast you're back. So every server is also built for that day.</p>
      </div>
      <div class="grid-2">
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">🚨</div><h3>Alarms that ring in seconds</h3><p>A sentinel on every server watches for a site's PHP starting a program, anyone wiping disks, flushing firewalls or deleting a site's files, and tables being dropped outside a deploy. Network intrusion detection watches each server's traffic for attack tools, cryptocurrency miners and reverse shells. Daily file-integrity checks and malware scans catch what changes quietly, and they know our own changes from anyone else's: a config file we rewrote is expected, the same file edited by hand is not.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🪤</div><h3>Decoys an intruder can't resist</h3><p>Every site carries what looks like an old copy of its settings, with database, storage and panel credentials. They're fake, and nothing legitimate ever reads them. The moment anyone uses one, we know someone has read your files, the site is marked compromised, and their address is banned on every site we host.</p></article>
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">🧊</div><h3>Contained automatically</h3><p>A web shell or a decoy database sign-in <strong>freezes</strong> the site: visitors see a maintenance page, its processes stop, its databases turn read-only and nobody can deploy or sign in as it. Repeated destructive commands <strong>isolate</strong> the server from everything but our control plane. Addresses seen attacking several sites are banned everywhere, for longer each time they come back.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🛟</div><h3>Nothing worth destroying</h3><p>Your app's database users can change rows but not drop tables. Servers can't delete or read backups: only our control plane can, and each server may upload just the one backup it's making. Every database can be put back to <strong>any second of the last seven days</strong>, and logs leave each server as they're written, kept off-site for a year. Backups can also be copied hourly to a second provider under <strong>Object Lock</strong>, where nobody, us included, can delete them before they expire.</p></article>
      </div>
      <div class="table-wrap reveal" style="margin-top: 32px;">
        <table class="table">
          <thead><tr><th>What happens</th><th>What we see</th><th>What happens next, automatically</th></tr></thead>
          <tbody>
            <tr><td>A web shell runs a command</td><td>Alert within a second</td><td>Site frozen; engineers emailed</td></tr>
            <tr><td>Someone reads your files and tries the credentials they find</td><td>Decoy credentials used</td><td>Site marked compromised; address banned on every site for 30 days</td></tr>
            <tr><td>Your database or files are copied out in bulk</td><td>Rows read a minute, or bytes sent to one address, far above the site's usual peak</td><td>Alert straight away, with the paths involved; the site can be frozen automatically</td></tr>
            <tr><td>Someone exports your database from the panel</td><td>Every export and download, and who made it</td><td>You're emailed each time; one person taking more than usual alerts our engineers</td></tr>
            <tr><td>A stolen customer list is used</td><td>Mail to, or a sign-in as, a decoy customer you agreed we could add</td><td>Alert straight away: your table has been copied</td></tr>
            <tr><td>A ransomware-style wipe or a dropped table</td><td>Destructive command or <code>DROP TABLE</code> alert</td><td>Server isolated after repeats; the database can be put back to the second before</td></tr>
            <tr><td>Code tries to rewrite your app</td><td>Nothing to see: the release is read-only</td><td>The write fails</td></tr>
            <tr><td>A miner or an attack tool phones home</td><td>Network intrusion alert</td><td>Engineers alerted; an enforcing outbound allowlist refuses the connection</td></tr>
          </tbody>
        </table>
      </div>
      <p class="reveal" style="margin-top: 24px; color: var(--muted);">Then a written runbook takes over: contain, look at the evidence before anything is cleaned, rebuild from a known-good release, rotate every secret, reopen, and tell you in writing what happened and what we changed. We rehearse it twice a year.</p>
    </div>
  </section>

  <section class="band tint" aria-labelledby="further-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">04</span>Going further</p>
        <h2 id="further-title" class="reveal">How we take <span class="hl">your site</span> further.</h2>
        <p class="reveal">The layers above are on for everyone. On top, we tighten each site as far as its code allows, at a pace that never breaks it. Here's the path every site follows.</p>
      </div>
      <ol class="steps">
        <li class="reveal"><span class="when">Weeks 1–2</span><h3>Watch before we block</h3><p>The firewall, the probe monitor and the outbound allowlist start by recording, not refusing. We learn what normal looks like for your application and tune the rules to it, page by page.</p></li>
        <li class="reveal"><span class="when">Then</span><h3>Lock the code</h3><p>The PHP lock goes on, and for sites deployed from git the code lock too: only the PHP files you shipped can run, and nothing can change them between deploys. Anything your app wrote into its own code folder is moved to storage first.</p></li>
        <li class="reveal"><span class="when">Then</span><h3>Close the doors out</h3><p>The firewall moves to blocking and the outbound allowlist to enforcing, so your site talks only to the services you use and nothing else.</p></li>
        <li class="reveal"><span class="when">Ongoing</span><h3>Leave less to find</h3><p>We check every deploy for syntax errors, committed secrets and common security mistakes before it runs, check live sites for debug output and published source maps, scan your Composer dependencies and every server for known vulnerabilities, and tell you what needs updating. Your team uses SSH keys, not passwords, and secrets are sealed so they can't be read back.</p></li>
        <li class="reveal"><span class="when">Regularly</span><h3>Prove the way back</h3><p>We restore a backup into a private, password-protected copy of your site and check it works, without touching the live one. On Critical plans, we rehearse a full disaster recovery with you every quarter.</p></li>
      </ol>
      <figure class="shot reveal"><a href="assets/panel/findings.webp" title="Open full size"><img src="assets/panel/findings.webp" width="1920" height="1444" loading="lazy" decoding="async" alt="A code check for tester.com that stopped the deploy: a syntax error and a committed Stripe key stop it, and the scan lists high-risk mistakes such as cross-site scripting and an md5 password hash, each with its file, line and fix."></a><figcaption>A real scan of a sample app with planted mistakes. The syntax error and the committed key stop the deploy; the rest are reported with the file, the line and the fix.</figcaption></figure>
    </div>
  </section>

  <section class="band" aria-labelledby="data-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">05</span>Data &amp; access</p>
        <h2 id="data-title" class="reveal">What we can see, and <span class="hl">what we can't</span>.</h2>
      </div>
      <div class="grid-2">
        <article class="card reveal" data-spotlight><h3>Secrets you can't read back</h3><p>Environment variables marked secret are sealed the moment they reach us. The panel can replace them but never show them again, and each server only receives what's encrypted to its own key.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>Backups encrypted before they leave</h3><p>Files, uploads and databases are encrypted with XChaCha20-Poly1305 on the server, then stored off-site in S3-compatible storage. The key never travels with them.</p></article>
        <article class="card reveal" data-spotlight><h3>Engineers sign in with passkeys</h3><p>Every engineer on our panel needs a second factor: a passkey (Face ID, Touch ID, Windows Hello, a security key) or an authenticator app. Anything that could widen access (deleting, restoring, downloading a backup, changing who can sign in) asks for it again. Sessions end after 12 hours and only work in the browser that started them. Every action is in an audit log.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>Servers trusted with the minimum</h3><p>Servers that run your sites never hold our Cloudflare credentials, and see only the rows of our database that concern them. A new server gets nothing until its key is approved.</p></article>
        <article class="card reveal" data-spotlight><h3>Card details never reach us</h3><p>You pay by Direct Debit or card on Stripe's own pages, so card numbers never touch our servers. Our billing key can take payments and refunds but can't pay money out.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>A stolen card stops everywhere</h3><p>When a bank reports a payment to us as fraud, it's refunded before it becomes a chargeback and the card is blocked, on our hosting and on our business email alike, so it can't simply be tried again elsewhere.</p></article>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="threat-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">06</span>Threats</p>
        <h2 id="threat-title" class="reveal">The threat, and <span class="hl">what stops it</span>.</h2>
      </div>
      <div class="table-wrap reveal">
        <table class="table">
          <thead><tr><th>Threat</th><th>What stops it</th><th>Where</th></tr></thead>
          <tbody>
            <tr><td>Harvest now, decrypt later</td><td>X25519MLKEM768 hybrid key agreement on TLS 1.3</td><td>Browser ↔ Cloudflare ↔ origin</td></tr>
            <tr><td>Bypassing Cloudflare to hit the origin</td><td>Firewall allows Cloudflare ranges only; client certificate required</td><td>Every server</td></tr>
            <tr><td>SQL injection, XSS, file inclusion</td><td>ModSecurity with the OWASP Core Rule Set, tuned per site</td><td>Every site</td></tr>
            <tr><td>Automated and AI-driven probing</td><td>Probe monitor scores, throttles and bans at the edge; decoy URLs ban attack tools on sight</td><td>Every server, every zone</td></tr>
            <tr><td>Traffic floods and distributed attacks</td><td>Cloudflare's “I’m Under Attack” mode switched on automatically; engineers alerted</td><td>Every website zone</td></tr>
            <tr><td>Credential stuffing</td><td>Login and API rate limits; fail2ban bans at Cloudflare; passwords found in known breaches refused</td><td>Edge and server</td></tr>
            <tr><td>A stolen panel login</td><td>You're emailed about every sign-in from a new browser or country and every change to your password or two-factor; a new administrator alerts our engineers at once</td><td>Every account</td></tr>
            <tr><td>A web shell planted through an upload or plugin flaw</td><td>PHP lock: only the files in your release run; PHP never runs in upload folders. If one runs a command anyway, the site is frozen</td><td>Every site</td></tr>
            <tr><td>A bug or a leaked key shipped by mistake</td><td>Code checks: syntax errors and secrets committed to git stop the deploy; a scan reports OWASP Top 10 mistakes such as SQL built from variables</td><td>Every git deploy</td></tr>
            <tr><td>A file changed on the server outside a deploy</td><td>Live code check: each server compares the live code with what was deployed every hour; a changed PHP file alerts our engineers at once</td><td>Every git-deployed site</td></tr>
            <tr><td>A backdoor hidden in your code</td><td>Code lock: releases are read-only to your app</td><td>Every git-deployed site</td></tr>
            <tr><td>An intruder who read your files</td><td>Decoy credentials raise the alarm and ban them everywhere</td><td>Every site</td></tr>
            <tr><td>Your domain stolen or left to expire</td><td>Registration, registrar and nameservers checked daily; certificates anyone else gets issued for your names spotted in the public logs; you're emailed before it expires</td><td>Every domain</td></tr>
            <tr><td>Someone gets into our Cloudflare account</td><td>Changes and sign-ins our panel didn't make are flagged within five minutes; every zone's encryption settings and DNS are checked hourly against what we set</td><td>Every site</td></tr>
            <tr><td>Ransomware, or deleted and damaged data</td><td>Database users that can't drop tables; backups servers can't delete, with an optional locked copy at a second provider; point-in-time recovery to any second of the last 7 days</td><td>Every database</td></tr>
            <tr><td>Miners, reverse shells and attack tools</td><td>No shell functions in PHP; network intrusion detection; outbound allowlist</td><td>Every server</td></tr>
            <tr><td>Covering tracks</td><td>Logs leave each server as they're written and are kept off-site for a year</td><td>Every server</td></tr>
            <tr><td>Stolen data sent to an attacker's server</td><td>Outbound allowlist: a site connects only to the services it uses</td><td>Every site</td></tr>
            <tr><td>A neighbour being compromised</td><td>Per-site Linux user, PHP pool, <code>open_basedir</code> and chroot</td><td>Every server</td></tr>
            <tr><td>A neighbour hogging the server</td><td>Each site's own share of PHP workers, memory, CPU, processes, disk and database connections</td><td>Every shared server</td></tr>
            <tr><td>A hacked site sending spam</td><td>Mail goes only through our email service, with the site's own key and an hourly limit; port 25 is closed to sites on shared servers</td><td>Every site</td></tr>
            <tr><td>Leaked backups</td><td>Encrypted with XChaCha20-Poly1305 before upload</td><td>Off-site storage</td></tr>
            <tr><td>Unpatched software</td><td>Security updates weekly, one server at a time, traffic moved first</td><td>Every server</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="sfaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="sfaq-title" class="reveal">Security <span class="hl">questions</span>.</h2></div>
      <div class="faq">
        <details><summary>Is post-quantum TLS on by default?</summary><div><p>Yes, for every site we host. There's nothing to enable and nothing to pay for. Visitors whose browsers don't support it yet connect as they always have.</p></div></details>
        <details><summary>Does post-quantum encryption slow sites down?</summary><div><p>Not noticeably. ML-KEM-768 adds around a kilobyte to the first handshake of a connection, and the maths is fast. After that, traffic is encrypted exactly as before.</p></div></details>
        <details><summary>Will the firewall block our own traffic?</summary><div><p>New sites start with the firewall watching rather than blocking, so we can see what your application looks like and tune it first. A rule that trips over legitimate traffic is switched off for that page or field only.</p></div></details>
        <details><summary>What happens if our site is hacked?</summary><div><p>Usually, we know before you do. A web shell running a command or someone using the decoy credentials freezes the site automatically, so nothing more can be taken or changed. We then follow a written runbook: keep the evidence, find the way in, rebuild from a clean release, rotate every secret, restore any damaged data to the second before, and tell you in writing what happened.</p></div></details>
        <details><summary>Could an attacker delete our backups?</summary><div><p>Not from your server. Servers that run sites don't hold the storage credentials: each one may upload only the backup it's making, once, and can't delete or overwrite anything. Backups are encrypted with a key per customer before they leave, and databases can be put back to any second of the last seven days. With the locked copy at a second provider, every backup is also held where no one can delete it until it expires, not even someone with our own keys.</p></div></details>
        <details><summary>Do you check our code?</summary><div><p>Every deploy is checked before any of it runs. A PHP syntax error, a broken <code>composer.json</code> or a key committed to git stops the deploy, so it never reaches your database migrations. Our own scanner also reads the code for the OWASP Top 10 mistakes, such as SQL built from variables, missing PDO, <code>eval</code>, shell commands and unescaped output. It reports them with the file, the line and the fix, without stopping the deploy. Every hour, each server then checks the live code is exactly what was deployed.</p></div></details>
        <details><summary>Can your engineers read our secrets?</summary><div><p>Not through the panel. Secrets are sealed when they're saved: we can replace them but not read them back. Like any host, someone with root on a server could in principle read what your application reads at runtime, which is why access to servers is limited and logged.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Want the <span class="hl">security pack</span>?', "We'll walk your security team through the platform on a call and answer their questionnaire in writing.", "Talk to an engineer"),
     current="security.html", crumb="Security", service="Post-quantum secure managed hosting", priority="0.9")

# ---------------------------------------------------------------- email
page("firewall.html",
     "WILDYE Firewall · Our own edge, coming soon · WILDYE",
     "WILDYE Firewall: our own edge servers in front of your site, in place of Cloudflare's proxy. Post-quantum TLS, our rule set, your own rules, shared bans and Under Attack mode, run in the UK. Coming soon.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label"><span class="badge on">Coming soon</span> WILDYE Firewall</p>
      <h1 class="reveal">Our own edge. <em>No single point of failure.</em></h1>
      <p class="lede reveal reveal-d1">Today every site we host sits behind Cloudflare. Soon each site can choose: Cloudflare, the WILDYE Firewall (our own edge servers, run by us in the UK), or no proxy at all. Same protection, more rules, and no one company your site can't run without.</p>
      <div class="actions reveal reveal-d2"><a class="btn btn-solid btn-glow" href="contact.html?type=firewall">Register your interest <span class="arrow" aria-hidden="true">→</span></a><a class="btn btn-ghost" href="#how">How moving works</a></div>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <div class="kpis reveal">
        <div><strong>3</strong><span>Choices per site: Cloudflare, WILDYE Firewall, or direct</span></div>
        <div><strong>2+</strong><span>Edge servers, in different data centres, so one can fail</span></div>
        <div><strong>UK</strong><span>Edge servers on UK infrastructure, run by our engineers</span></div>
        <div><strong>Monitor first</strong><span>Every site is watched before anything is blocked</span></div>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="why-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">01</span>Why</p>
        <h2 id="why-title" class="reveal">Protection shouldn't depend on <span class="hl">one company</span>.</h2>
        <p class="reveal">Cloudflare does a good job, and it stays available. But when every site depends on one outside network, an outage there, a policy change or a new fee lands on all of them at once. The WILDYE Firewall puts the proxy, the certificates and the firewall rules in our hands, on servers we run, with Cloudflare kept as an option rather than a requirement.</p>
      </div>
      <div class="grid-3">
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">🧭</div><h3>Your choice, per site</h3><p>Keep a site on Cloudflare, move it to the WILDYE Firewall, or serve it directly with our own firewall on its servers. Switching is a setting in your panel, and switching back is just as quick.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🌍</div><h3>Your DNS, or ours</h3><p>Keep your domain's DNS with your own provider and point it at the WILDYE Firewall, or let us host it. If we host it, it can move between DNS services without a gap: records are copied and checked before anything changes.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><div class="icon" aria-hidden="true">🛠️</div><h3>Rules we can add</h3><p>Our rule set is ours to change. When a new attack appears, we can write a rule and have it on every edge within a minute, without waiting for anyone else's release, and without a plan upgrade.</p></article>
      </div>
    </div>
  </section>

  <section class="band tint" aria-labelledby="what-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">02</span>What it does</p>
        <h2 id="what-title" class="reveal">Everything you'd expect at the edge, <span class="hl">and yours to tune</span>.</h2>
      </div>
      <div class="bento">
        <article class="card reveal" data-spotlight><p class="label">TLS</p><h3>Post-quantum from the first byte</h3><p>TLS 1.2 and 1.3 only, HTTP/2, and X25519MLKEM768 key agreement offered first, with Let's Encrypt certificates renewed automatically. The connection on to your servers is encrypted and post-quantum too, and checked with a secret only our edges know.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">Rule set</p><h3>Attacks stopped before your app sees them</h3><p>SQL injection, cross-site scripting, path traversal, code and command injection, exposed secret files and known attack tools. Each request is scored, so one harmless oddity doesn't block a real visitor. Strictness is set per site.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">Your rules</p><h3>Allow, block, challenge, slow down</h3><p>Rules of your own by address, path, method or browser: keep <code>/admin</code> to your office, slow down login attempts, let your payment provider's webhooks straight through. Checked in the order you set.</p></article>
        <article class="card reveal" data-spotlight><p class="label">Bans</p><h3>One strike counts everywhere</h3><p>Addresses that keep getting blocked are banned for longer each time, up to a week, and every ban applies across every edge, every site we host and the servers behind them.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">Floods</p><h3>Under Attack mode, on its own</h3><p>When a site is flooded, visitors pass a quick browser check (about a second, no puzzles to solve) and the flood doesn't reach your servers. It switches off again once it's calm. API routes are never challenged.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">Visibility</p><h3>Every block, in your panel</h3><p>What was stopped, why, and from where shows in your panel's security pages and on the live threat map, alongside what our other layers stop.</p></article>
      </div>
    </div>
  </section>

  <section class="band" id="how" aria-labelledby="how-title">
    <div class="wrap narrow">
      <div class="section-head">
        <p class="label"><span class="no">03</span>Moving a site</p>
        <h2 id="how-title" class="reveal">One site at a time, <span class="hl">with Cloudflare kept as the way back</span>.</h2>
      </div>
      <ol class="steps">
        <li class="reveal"><h3>Checked first</h3><p>We make sure your site is answering normally through Cloudflare before anything changes. A site that's already having trouble isn't moved.</p></li>
        <li class="reveal"><h3>Monitor mode</h3><p>Your site moves to the WILDYE Firewall in monitor mode: it records what it would have stopped, and lets everything through. Your DNS stays where it is, so going back takes minutes.</p></li>
        <li class="reveal"><h3>Watched through every edge</h3><p>For two days your site is loaded through every edge server every few minutes. If it fails, it goes straight back to Cloudflare on its own and our engineers are told.</p></li>
        <li class="reveal"><h3>Reviewed, then switched on</h3><p>We look at what it would have stopped with you. Anything real, such as a payment provider's webhooks or an uptime monitor, gets an allow rule first. Then blocking is switched on.</p></li>
      </ol>
    </div>
  </section>

  <section class="band tint" aria-labelledby="compare-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">04</span>The three choices</p>
        <h2 id="compare-title" class="reveal">What stands in front of <span class="hl">your site</span>.</h2>
      </div>
      <div class="table-wrap reveal">
        <table class="table">
          <thead><tr><th></th><th>Cloudflare</th><th>WILDYE Firewall</th><th>Direct</th></tr></thead>
          <tbody>
            <tr><td>Proxy in front of your servers</td><td>Cloudflare's network</td><td>Our edge servers, in the UK</td><td>None</td></tr>
            <tr><td>Post-quantum TLS for visitors</td><td>Yes</td><td>Yes</td><td>Yes</td></tr>
            <tr><td>Firewall rules at the edge</td><td>Cloudflare's, set by us</td><td>Our rule set and your own rules</td><td>On your servers (ModSecurity)</td></tr>
            <tr><td>Bans shared across every site</td><td>Yes</td><td>Yes</td><td>Yes</td></tr>
            <tr><td>Under Attack mode</td><td>Yes</td><td>Yes</td><td>No</td></tr>
            <tr><td>Your servers' addresses hidden</td><td>Yes</td><td>Yes</td><td>No</td></tr>
            <tr><td>DNS can move off Cloudflare</td><td>No</td><td>Yes</td><td>Yes</td></tr>
            <tr><td>Absorbs the very largest floods</td><td>Yes</td><td>Within our network's capacity</td><td>No</td></tr>
          </tbody>
        </table>
      </div>
      <p class="pricing-note">Whichever you choose, every site keeps the layers on its own servers: the web application firewall, the probe monitor, the PHP and code locks, isolation and break-in alarms. See <a href="security.html">Security</a>.</p>
    </div>
  </section>

  <section class="band" aria-labelledby="fwfaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="fwfaq-title" class="reveal">WILDYE Firewall <span class="hl">questions</span>.</h2></div>
      <div class="faq">
        <details><summary>When will it be available?</summary><div><p>It's built and being tested now. We'll start with our own sites, then move customers who want it, one site at a time. Register your interest and we'll tell you when your sites can move.</p></div></details>
        <details><summary>Do we have to leave Cloudflare?</summary><div><p>No. Cloudflare stays available for every site, and it's the default until you choose otherwise. You can also move a site back to Cloudflare at any time.</p></div></details>
        <details><summary>Will it stop a very large DDoS attack?</summary><div><p>It stops floods of requests and the attacks that come with them, and our network provider filters attacks on the network itself. A flood large enough to fill a data centre's connection needs a network the size of Cloudflare's, so if your site is a likely target for that, we'll recommend keeping it on Cloudflare.</p></div></details>
        <details><summary>What happens if an edge server fails?</summary><div><p>There are always at least two, in different data centres, and your site's address points at all of them. Browsers move on to the next one, and an edge that stops checking in alerts our engineers straight away.</p></div></details>
        <details><summary>What will it cost?</summary><div><p>We'll confirm pricing before launch. There will be no charge for moving a site, or for moving it back.</p></div></details>
        <details><summary>Do we need to change anything?</summary><div><p>No code changes. If you have services calling your site from fixed addresses, such as payment webhooks, tell us and we'll make sure they're let straight through before blocking is switched on.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Be first to <span class="hl">move</span>.', "Tell us which sites you'd like on the WILDYE Firewall, and we'll let you know as soon as they can move.", "Register your interest", "contact.html?type=firewall"),
     crumb="WILDYE Firewall", service="WILDYE Firewall: managed edge firewall and proxy", priority="0.8")

page("email.html",
     "Business email with Desk · WILDYE",
     "Encrypted business email on your domain: Desk brings mail, calendar, meetings, files and e-signatures into one app, with passkeys. UK hosted.",
     """
  <section class="page-head">
    <div class="wrap split">
      <div>
        <p class="label">Email by WILDYE</p>
        <h1 class="reveal">Email, calendar, meetings and files. <em>Encrypted.</em> In one app.</h1>
        <p class="lede reveal reveal-d1">Desk is business email for your own domain, built by the same team as our hosting. Every message, contact and file is encrypted in the database. It installs on phones and computers like an app, signs you in with your face or fingerprint, and runs on our post-quantum platform.</p>
        <div class="actions reveal reveal-d2"><a class="btn btn-solid btn-glow" href="contact.html?type=email">Get Desk for your team <span class="arrow" aria-hidden="true">→</span></a><a class="btn btn-ghost" href="#moving">Moving from Gmail or 365</a></div>
      </div>
      <div class="visual reveal reveal-d2">
""" + mock + """
      </div>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <div class="kpis reveal">
        <div><strong>6 apps</strong><span>Mail, calendar, meetings, calls, files and e-signatures</span></div>
        <div><strong>XChaCha20</strong><span>Encryption at rest for mail, contacts and files</span></div>
        <div><strong>2-step</strong><span>Sign-in for everyone: passkey or authenticator</span></div>
        <div><strong>10 s</strong><span>Undo send, on by default</span></div>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="feat-title">
    <div class="wrap">
      <div class="section-head center">
        <p class="label"><span class="no">01</span>Everything in Desk</p>
        <h2 id="feat-title" class="reveal">Replaces a <span class="hl">drawer full of subscriptions</span>.</h2>
      </div>
      <div class="bento">
        <article class="card span-2 reveal" data-spotlight><p class="label">Mail</p><h3>An inbox that does the filing for you.</h3><p>Conversations in threads, rules that label and file email as it arrives, shared mailboxes like support@ for whole teams, snooze, send later, undo send, templates with placeholders, and a warning when you mention an attachment but forgot it.</p><div class="chips"><span>Threads</span><span>Rules &amp; labels</span><span>Snooze</span><span>Send later</span><span>Templates</span><span>Shared mailboxes</span><span>Catch-all</span><span>Keyboard shortcuts</span></div></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">Calendar</p><h3>Shared, repeating, on every device.</h3><p>Day, week, month and schedule views, drag to create, repeating events, shared calendars for rotas and rooms, invitations from Outlook, Google and Apple, and a private feed for your phone's own calendar.</p></article>
        <article class="card reveal" data-spotlight><p class="label">Meetings</p><h3>Video calls with nothing to install.</h3><p>Meet now from any email. Small meetings go directly between browsers, encrypted. Guests wait in a lobby until you let them in. Screen sharing, raised hands, chat and recording to your Files.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">Calls</p><h3>A "call us" button for your website.</h3><p>Visitors call from their browser, voice only. It rings everyone on the line, with opening hours, and the call goes straight between the two browsers.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">Files</p><h3>Your own encrypted drive.</h3><p>Folders, sharing, versions, a 30-day bin, and Word, Excel and PowerPoint files edited in the page with others. Plus a private vault encrypted in your browser with a key the server never has.</p></article>
        <article class="card span-2 reveal" data-spotlight><p class="label">E-signatures</p><h3>Send a PDF to be signed. Get a sealed, verifiable document back.</h3><p>Signers need no account. Each signature is added as a sealed PKCS#7 digital signature that Adobe Acrobat shows and checks, and a Certificate of Completion records every step: who, when, from where, and the document's fingerprint before and after.</p><div class="chips"><span>Sent</span><span>Viewed</span><span>Code entered</span><span class="on">Signed ✓</span></div></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">Customers</p><h3>Who you're talking to, at a glance.</h3><p>Every conversation with a contact, their details, and fields found in their email, such as an order number. With Stripe connected, see their payments and refund from the inbox.</p></article>
      </div>
    </div>
  </section>

  <section class="band tint" id="security" aria-labelledby="esec-title">
    <div class="wrap split">
      <div class="section-head">
        <p class="label"><span class="no">02</span>Security</p>
        <h2 id="esec-title" class="reveal">Encrypted where it's <span class="hl">stored</span>, not just where it travels.</h2>
        <p class="reveal">Most email is encrypted on the wire and readable on the server. Desk encrypts senders, recipients, subjects, bodies, attachments, contacts and files in the database itself. Someone with a copy of the database sees only ciphertext.</p>
        <ul class="ticks reveal">
          <li><b>Encrypted search</b> keyed blind indexes, so the words you search for are never stored</li>
          <li><b>Two-step sign-in for everyone</b> passkeys or an authenticator app, with recovery codes</li>
          <li><b>Safe reading</b> each email in a sandboxed frame with no scripts; remote images blocked until you choose</li>
          <li><b>Spoofing flagged</b> email that fails SPF, DKIM and DMARC is marked as an unverified sender</li>
          <li><b>Only our mail servers can deliver</b> every incoming email is a signed, time-limited, one-time event</li>
        </ul>
      </div>
      <div class="reveal reveal-d1">
<pre class="term"><span class="t"># what's in the database</span>
subject   <span class="ok">xchacha20poly1305:</span>9f3a…c41e
from      <span class="ok">xchacha20poly1305:</span>02bd…77a0
body      <span class="ok">xchacha20poly1305:</span>e81c…5d92
search    <span class="ok">hmac-sha256:</span>4c1f… 8a20… 13de…
<span class="t"># what's on screen</span>
subject   Q1 contract, ready to sign
from      Amira Rahman</pre>
        <p class="caption">Illustration of encryption at rest. Example data.</p>
      </div>
    </div>
  </section>

  <section class="band" id="moving" aria-labelledby="move-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">03</span>Moving your email</p>
        <h2 id="move-title" class="reveal">From Gmail or Microsoft 365 <span class="hl">in an afternoon</span>.</h2>
        <p class="reveal">Desk copies your old email across with folders, dates, read marks and stars intact. Nothing on the old account is changed or deleted. Moving your hosting to us? We'll do all of this for you as part of the setup.</p>
      </div>
      <ol class="steps">
        <li class="reveal"><span class="when">Step 1</span><h3>Sign in to your old account</h3><p>Google and Microsoft accounts sign in directly, with no app passwords. Other providers work over IMAP, and .mbox exports from Google Takeout, Thunderbird or Apple Mail upload in pieces.</p></li>
        <li class="reveal"><span class="when">Step 2</span><h3>Choose where each folder goes</h3><p>Trash, Spam and Gmail's All Mail are left out unless you ask. Gmail labels decide each message's folder. Every message is re-read so it searches and threads like new mail.</p></li>
        <li class="reveal"><span class="when">Step 3</span><h3>Point your domain at us</h3><p>We publish the records. A day later, one click copies anything that reached the old mailbox in the meantime, then Desk forgets the old sign-in.</p></li>
      </ol>
    </div>
  </section>

  <section class="band" aria-labelledby="hosted-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">04</span>Hosted by WILDYE</p>
        <h2 id="hosted-title" class="reveal">The same platform <span class="hl">as our hosting</span>.</h2>
      </div>
      <div class="grid-3">
        <article class="card reveal" data-spotlight><h3>Post-quantum to the inbox</h3><p>Desk sits behind Cloudflare on our servers, so reading email uses the same X25519MLKEM768 key agreement as every site we host.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>Backed up, encrypted</h3><p>The database, files and the settings that hold Desk's key are backed up off-site, encrypted before they leave the server.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><h3>Updated by engineers</h3><p>New Desk releases are deployed from git by us, tested first, on every server at once. No update buttons for you to worry about.</p></article>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="eknow-title">
    <div class="wrap narrow">
      <div class="notice reveal">
        <h2 id="eknow-title" style="font-size: 1.25rem; margin: 0 0 8px;">Before you switch: Desk isn't traditional email hosting</h2>
        <ul style="margin: 0; padding-left: 1.2em;">
          <li>Email is stored, encrypted, in Desk's database, not in mailboxes on a mail server.</li>
          <li>There's no IMAP, POP or SMTP access, so Outlook, Apple Mail, Thunderbird and phone mail apps can't connect. You use Desk in a browser or as an installed app.</li>
          <li>Taking it elsewhere: administrators can download every folder as a standard .mbox file (and any email as .eml), which other providers' import tools and email programs read. Contacts and calendars download in standard formats too.</li>
          <li>For business use only.</li>
        </ul>
        <p class="small" style="margin: 10px 0 0;">The details are in clauses 4.2, 4.3 and 8.3 of our <a href="terms.html#email">Terms of Service</a>.</p>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="efaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="efaq-title" class="reveal">Email <span class="hl">questions</span>.</h2></div>
      <div class="faq">
        <details><summary>Does it work on phones?</summary><div><p>Yes. Desk installs from the browser as an app on iPhone, iPad, Android, Windows, Mac and Chrome OS, with new-mail notifications. On Chrome and Edge you can reply straight from the notification.</p></div></details>
        <details><summary>Can we keep using Outlook or Apple Mail?</summary><div><p>No. Desk isn't traditional email hosting. Your email is stored, encrypted, in Desk's database rather than in mailboxes on a mail server, and there's no IMAP, POP or SMTP access. So Outlook, Apple Mail, Thunderbird, Gmail and the mail apps on phones can't connect to it. Your team uses Desk itself, in a browser or installed as an app on phones and computers. Calendars can still be subscribed to from Apple Calendar, Google Calendar or Outlook.</p></div></details>
        <details><summary>Can we move our email to another provider later?</summary><div><p>Yes. Other providers can't copy it out of Desk directly, because Desk isn't a mailbox server. Instead, administrators download each mailbox's folders as .mbox files under Settings → Export email, or we write them all out for you. That's the standard format other providers' import tools and email programs read. Each email is rebuilt from what Desk stores, so it reads the same, though technical headers from its original delivery aren't kept. Contacts and calendars download as standard .vcf and .ics files. Moving in works the same way round: Desk imports from Google, Microsoft 365, any IMAP mailbox or an .mbox file.</p></div></details>
        <details><summary>Is Desk for personal email?</summary><div><p>No. Desk and our hosting are for business use only, including sole traders. They can't be used for personal or family email or websites.</p></div></details>
        <details><summary>Can several people share a mailbox?</summary><div><p>Yes. A shared mailbox such as support@ can belong to several people, with shared labels, rules and templates, and the customer panel shows who's handling each conversation.</p></div></details>
        <details><summary>Who handles the email itself?</summary><div><p>Our own mail service sends and receives the email for your domain. It checks incoming mail for spam and authenticity and delivers each message to Desk as a signed event. The sites and applications we host send through it too: <a href="email-api.html">sending</a> is included with your hosting.</p></div></details>
        <details><summary>Can we take phone calls in Desk?</summary><div><p>Yes, on Desk Business. Connect your phone provider's SIP trunk and calls to your numbers ring in Desk; your people can call out showing your number. We charge 1p a minute for the calls we carry. See <a href="phone.html">calls and meetings</a>.</p></div></details>
        <details><summary>Do we need Desk to host with you?</summary><div><p>No. Desk is optional. If you host with us and keep your email elsewhere, we carry your email records across untouched. If you'd like Desk, we'll set it up and move your mail as part of your onboarding.</p></div></details>
        <details><summary>How is it priced?</summary><div><p>Desk Essentials is £4 a person a month: email, calendar, contacts, tickets, files and data requests, with 10 GB a person. Desk Business is £8 a person a month and adds meetings, calls, e-signatures and Stripe payments, with 50 GB a person. Extra storage is £2 a month per 100 GB. On Business, calls over your own SIP trunk and numbers are 1p a minute, and meetings of more than 6 people are 12p a person-hour (up to 6 are free). Prices are plus VAT, billed with your hosting or on their own.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Ready for email that’s <span class="hl">actually private</span>?', "From £4 a person a month. Tell us how many people need it and where your email lives today, and we'll set it up and move it for you.", "Get Desk for your team", "contact.html?type=email"),
     current="email.html", crumb="Email", service="Encrypted business email (Desk)", priority="0.9")


# Email, Desk, calls and meetings: on the pricing page and the email pages (tools/email-pages.py). These match the
# panel's billing catalogue (panel/src/Billing/Catalogue.php) and GhostParse's limits (src/billing/plans.ts there).
EMAIL_PRICES = {
    "fair_use": "250,000", "log_days": "90",
    "desk_essentials": "£4", "desk_business": "£8", "desk_storage": "£2", "desk_gb_essentials": "10 GB", "desk_gb_business": "50 GB",
    "call_minute": "1p", "meeting_hour": "12p", "call_cap": "2,000", "call_cap_pounds": "£20", "call_cap_max": "50,000",
    "meeting_cap": "£50", "calls_per_hour": "60",
}

# WordPress plans: on the WordPress page and the pricing page.
WP_PRICES = {"site": "£49", "shop": "£99", "agency": "£29", "move_site": "£150", "move_shop": "£295"}
WP_PLANS = f"""
      <div class="plans">
        <article class="plan reveal" data-spotlight>
          <div class="tier"><h3>WordPress Site</h3><span>One site</span></div>
          <p class="for">For a business website, brochure site or blog that has to stay up and stay clean.</p>
          <p class="price">from<strong>{WP_PRICES["site"]}</strong>/ month + VAT</p>
          <ul><li>One WordPress site on our hardened shared platform</li><li>Plugins, themes, people and updates from your panel</li><li>Code that can't be changed from wp-admin</li><li>A daily check of every file against WordPress.org</li><li>A firewall tuned for WordPress</li><li>Nightly encrypted off-site backups</li><li>Business-hours support from an engineer</li></ul>
          <a class="btn btn-ghost" href="contact.html?type=wordpress&amp;tier=wpsite">Get started</a>
        </article>
        <article class="plan featured reveal reveal-d1" data-spotlight>
          <div class="tier"><h3>WordPress Shop</h3><span>WooCommerce</span></div>
          <p class="for">For WooCommerce shops, where every order and payment matters.</p>
          <p class="price">from<strong>{WP_PRICES["shop"]}</strong>/ month + VAT</p>
          <ul><li>Everything in WordPress Site, with WooCommerce</li><li>Your database backed up every hour, the whole site every six</li><li>Checkout, orders and products cleared through the firewall</li><li>Stripe and PayPal allowed out, everything else blocked</li><li>Plugin and WordPress updates applied for you each month, after a backup</li><li>4-hour response in business hours</li></ul>
          <a class="btn btn-solid btn-glow" href="contact.html?type=wordpress&amp;tier=wpshop">Get a quote</a>
        </article>
        <article class="plan reveal reveal-d2" data-spotlight>
          <div class="tier"><h3>For agencies</h3><span>Five sites or more</span></div>
          <p class="for">For agencies looking after their clients' WordPress sites.</p>
          <p class="price">from<strong>{WP_PRICES["agency"]}</strong>/ site / month + VAT</p>
          <ul><li>Every client site isolated, with its own user and PHP</li><li>Your team manages plugins and updates in one panel</li><li>Only your team signs in: your clients never get a login</li><li>Shops priced as WordPress Shop</li><li>Business-hours support from an engineer</li></ul>
          <a class="btn btn-ghost" href="contact.html?type=wordpress&amp;tier=wpagency">Talk to us</a>
        </article>
      </div>
      <p class="pricing-note">Moving a WordPress site in: {WP_PRICES["move_site"]} + VAT one-off, {WP_PRICES["move_shop"]} for a shop. Monthly, with 30 days' notice; a discount if you pay annually.</p>"""

# ---------------------------------------------------------------- pricing
page("pricing.html",
     "Pricing · Managed PHP hosting from £195 · WILDYE",
     "Managed PHP hosting from £195 a month. PHP 8.6, post-quantum TLS, a web application firewall and encrypted backups on every plan. Fixed quotes, no per-GB fees.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">Pricing</p>
      <h1 class="reveal">Priced by the level of <em>care</em>, not by the gigabyte.</h1>
      <p class="lede reveal reveal-d1">You pay for an environment and a service level, which sets how fast we respond and how much of our time is included. Every plan gets the whole platform. Sign up for PHP App, Production or Scale online (we look at every new account, usually within a working day), or <a href="contact.html?type=product">talk to us</a> for a fixed quote after a technical call.</p>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <div class="plans">
        <article class="plan reveal" data-spotlight>
          <div class="tier"><h3>Essential</h3><span>Shared platform</span></div>
          <p class="for">For a single production application that needs looking after properly.</p>
          <p class="price">from<strong>£195</strong>/ month + VAT</p>
          <ul><li>One production environment on our hardened shared platform</li><li>Git deploys, workers, scheduler and Redis</li><li>A web application firewall, tuned to your application</li><li>Nightly encrypted off-site backups, and database recovery to any second of the last 7 days</li><li>Break-in alarms and automatic containment</li><li>Weekly security patching</li><li>Business-hours support from an engineer</li></ul>
          <a class="btn btn-ghost" href="start.php?plan=essential">Start now</a>
        </article>
        <article class="plan featured reveal reveal-d1" data-spotlight>
          <div class="tier"><h3>Production</h3><span>Most teams start here</span></div>
          <p class="for">For products with paying customers and a team that deploys often.</p>
          <p class="price">from<strong>£595</strong>/ month + VAT</p>
          <ul><li>Autoscaling onto extra servers when you're busy (an add-on), with 100 server-hours a month included</li><li>A staging environment on its own hostname</li><li>Deploys with no downtime and one-click rollback</li><li>Logs and metrics in the panel for your whole team</li><li>4-hour response in business hours</li></ul>
          <a class="btn btn-solid btn-glow" href="start.php?plan=production">Start now</a>
        </article>
        <article class="plan reveal reveal-d2" data-spotlight>
          <div class="tier"><h3>Critical</h3><span>Several servers</span></div>
          <p class="for">For applications where an outage costs real money.</p>
          <p class="price">from<strong>£1,650</strong>/ month + VAT</p>
          <ul><li>Several servers with autoscaling</li><li>Database and Redis replication with automatic failover</li><li>24/7 on-call with a 1-hour response</li><li>Disaster-recovery tests every quarter</li><li>A named engineer who knows your application</li></ul>
          <a class="btn btn-ghost" href="contact.html?type=product">Talk to us</a>
        </article>
      </div>
      <p class="pricing-note">Prices exclude VAT. PHP App, Production and Scale start online: we look at every new account, usually within a working day, then pay by card and you're in straight away, or by Direct Debit within a few working days. Bigger or unusual setups get a fixed quote.</p>
    </div>
  </section>

  <section class="band tint" id="wordpress" aria-labelledby="wpp-title">
    <div class="wrap">
      <div class="section-head center"><p class="label">WordPress</p><h2 id="wpp-title" class="reveal">WordPress and WooCommerce, <span class="hl">locked down</span>.</h2><p class="reveal">The same platform, for WordPress: plugins and updates from your panel, code wp-admin can't change, and a daily check against WordPress.org. <a href="wordpress-hosting.html">How it works</a>.</p></div>
""" + WP_PLANS + """
    </div>
  </section>

  <section class="band" id="email" aria-labelledby="emailp-title">
    <div class="wrap">
      <div class="section-head center"><p class="label">Email, calls and meetings</p><h2 id="emailp-title" class="reveal">Email that comes <span class="hl">with your hosting</span>.</h2><p class="reveal"><a href="email-api.html">Sending from your sites and apps</a> is included with every plan. Business email in <a href="email.html">Desk</a> is per person, and <a href="phone.html">calls and large meetings</a> by the minute.</p></div>
      <div class="table-wrap reveal">
        <table class="table">
          <thead><tr><th></th><th>Price</th><th>What's included</th></tr></thead>
          <tbody>
            <tr><td><strong>Sending for your sites and apps</strong><br><span class="small">Transactional email, WordPress included</span></td><td>Included with every hosting plan</td><td>Up to """ + EMAIL_PRICES["fair_use"] + """ emails a month, unlimited domains, a """ + EMAIL_PRICES["log_days"] + """-day delivery log, DMARC reports and suppressions</td></tr>
            <tr><td><strong>Desk Essentials</strong></td><td>""" + EMAIL_PRICES["desk_essentials"] + """ a person / month + VAT</td><td>Email, calendar, contacts, tickets, files and data requests, with """ + EMAIL_PRICES["desk_gb_essentials"] + """ a person</td></tr>
            <tr><td><strong>Desk Business</strong></td><td>""" + EMAIL_PRICES["desk_business"] + """ a person / month + VAT</td><td>Everything in Essentials, plus meetings, calls, e-signatures and Stripe payments, with """ + EMAIL_PRICES["desk_gb_business"] + """ a person</td></tr>
            <tr><td>Extra Desk storage</td><td>""" + EMAIL_PRICES["desk_storage"] + """ / month + VAT</td><td>Per 100 GB</td></tr>
            <tr><td>Calls on your own SIP trunk</td><td>""" + EMAIL_PRICES["call_minute"] + """ a minute + VAT</td><td>In or out, each call rounded up to the minute. Trunks, numbers, website calls and emergency calls are free</td></tr>
            <tr><td>Meetings</td><td>""" + EMAIL_PRICES["meeting_hour"] + """ a person-hour + VAT</td><td>Only for meetings of more than 6 people, billed per person-minute. Up to 6 are free</td></tr>
          </tbody>
        </table>
      </div>
      <p class="pricing-note">Calls and meetings come with Desk Business. Desk is billed with your hosting or on its own. Calls stop at """ + EMAIL_PRICES["call_cap"] + """ minutes a month and large meetings at """ + EMAIL_PRICES["meeting_cap"] + """ until you change the limits in your control panel. Need more email than the API includes? We'll agree a price with you first.</p>
    </div>
  </section>

  <section class="band tint" aria-labelledby="all-title">
    <div class="wrap">
      <div class="section-head center"><p class="label">On every plan</p><h2 id="all-title" class="reveal">The whole platform, <span class="hl">whatever you pay</span>.</h2></div>
      <div class="grid-3">
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">⚛</div><h3>Post-quantum TLS</h3><p>X25519MLKEM768 from the browser to Cloudflare and from Cloudflare to us.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🐘</div><h3>PHP 8.6 to 8.3</h3><p>Every version side by side; each site picks its own.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><div class="icon" aria-hidden="true">🛡</div><h3>Firewall and probe monitor</h3><p>ModSecurity with the OWASP rules, and bot and AI probe scoring.</p></article>
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">🚀</div><h3>Git deploys</h3><p>Push to deploy, migrations once, and a bad release rolled back on its own.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🔒</div><h3>Encrypted backups</h3><p>Nightly and off-site, encrypted before they leave the server.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><div class="icon" aria-hidden="true">👩‍💻</div><h3>Real engineers</h3><p>The people who built the platform answer your tickets.</p></article>
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">📈</div><h3>Errors and performance</h3><p>Every error grouped by release, every endpoint's response times tracked, and traces of the slow ones.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">📦</div><h3>Package audit</h3><p>Lockfiles, plugins and themes checked daily against known vulnerabilities.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><div class="icon" aria-hidden="true">📊</div><h3>Capacity forecasts</h3><p>Disk and database growth projected, so nothing fills up unannounced.</p></article>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="cmp-title">
    <div class="wrap">
      <div class="section-head"><p class="label">Compare</p><h2 id="cmp-title" class="reveal">Side by <span class="hl">side</span>.</h2></div>
      <div class="table-wrap reveal">
        <table class="table">
          <thead><tr><th></th><th class="c">Essential</th><th class="c">Production</th><th class="c">Critical</th></tr></thead>
          <tbody>
            <tr><td>Servers</td><td class="c">Shared platform</td><td class="c">Shared, can autoscale</td><td class="c">Several</td></tr>
            <tr><td>Post-quantum TLS, WAF, probe monitor</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Automatic “I’m Under Attack” mode with engineer alerts</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>PHP lock, code lock and outbound allowlist</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Git deploys, workers, scheduler, Redis</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Break-in alarms, decoy credentials, network intrusion detection and automatic containment</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Error tracking, endpoint performance, OpenTelemetry tracing and automatic rollback of bad deploys</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Slow queries, background job health and daily package audit</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Nightly encrypted backups</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Database recovery to any second of the last 7 days</td><td class="c yes">✓</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Staging on its own hostname</td><td class="c">–</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Staging refreshed from production, personal data replaced</td><td class="c">–</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Logs and metrics for your team</td><td class="c">–</td><td class="c yes">✓</td><td class="c yes">✓</td></tr>
            <tr><td>Autoscaling</td><td class="c">–</td><td class="c">Add-on</td><td class="c yes">✓</td></tr>
            <tr><td>Database and Redis failover</td><td class="c">–</td><td class="c">–</td><td class="c yes">✓</td></tr>
            <tr><td>Disaster-recovery tests</td><td class="c">–</td><td class="c">–</td><td class="c">Quarterly</td></tr>
            <tr><td>Response</td><td class="c">Business hours</td><td class="c">4 hours, business hours</td><td class="c">1 hour, 24/7</td></tr>
          </tbody>
        </table>
      </div>
      <div class="section-head" style="margin-top: 72px;"><p class="label">Add-ons</p><h2 class="reveal" style="font-size: clamp(28px, 3vw, 40px);">Add what you need, <span class="hl">when you need it</span>.</h2></div>
      <div class="grid-2">
        <article class="card reveal" data-spotlight><h3>Autoscaling</h3><p>Busy sites spread onto shared pool servers and come back when quiet. Burst server-hours are measured and shown to you.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>Warm standby</h3><p>Your site kept deployed on one more server, out of rotation, so scaling out takes seconds.</p></article>
        <article class="card reveal" data-spotlight><h3>Frequent backups</h3><p>Files every six hours and databases every hour, instead of nightly.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>Extended retention</h3><p>Keep 12 weekly and 12 monthly backups, as well as the last 14 days.</p></article>
      </div>
      <div class="extras">
        <div><strong>Moving in</strong>£500 to £2,500 + VAT one-off, depending on what we need to untangle first.</div>
        <div><strong>Extra engineering</strong>£95 an hour + VAT, in blocks or as needed.</div>
        <div><strong>Email</strong>Sending from your sites is included. Desk from £4 a person a month; calls 1p a minute. <a href="#email">Email prices</a>.</div>
        <div><strong>Terms</strong>Essential and Production are monthly, with 30 days&#39; notice. Critical has a 12-month minimum term. A discount if you pay annually. Bacs Direct Debit or card. See our <a href="terms.html">Terms of Service</a>.</div>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="pfaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="pfaq-title" class="reveal">Pricing <span class="hl">questions</span>.</h2></div>
      <div class="faq">
        <details><summary>Why don't you charge per site or per gigabyte?</summary><div><p>Because the cost of looking after an application is mostly engineering time, not disk. You pay for the environment and how quickly we respond, and the number of sites inside it is up to you.</p></div></details>
        <details><summary>Is there a limit on disk space or traffic?</summary><div><p>We don't charge by the gigabyte, and traffic isn't capped. On shared hosting each site has a fair share of its server so one busy site can't slow the others: 10 GB of disk, 4 PHP workers, 20 database connections and 200 emails an hour, raised for you when you need more. Your control panel shows each site's disk, database size and traffic against its share. A site that keeps outgrowing it moves to a larger plan or a server of its own, and we'll help.</p></div></details>
        <details><summary>Do hosting plans include mailboxes?</summary><div><p>Hosting includes sending email from your sites and apps (password resets, receipts, contact forms) through our email service. Mailboxes for your team are Desk: email, calendar and contacts, from £4 a person a month on the same bill. We don't run mailboxes on your web servers, so a busy site never slows your email, and the other way round.</p></div></details>
        <details><summary>Is there a file manager?</summary><div><p>No, on purpose: it's one less way in. Deploy with git (push to deploy, with instant rollback), or upload over SFTP or SSH with your key. We'll help you set either up.</p></div></details>
        <details><summary>How is autoscaling billed?</summary><div><p>The add-on covers having it switched on. Hours your site spends on extra servers are measured each day and shown to you, so you can see exactly what a busy week cost.</p></div></details>
        <details><summary>Do we have to move our DNS to you?</summary><div><p>No. Keep your domain's DNS with your own provider if you prefer, and point the site at our edges: the site page lists the records to add, and we check them every 10 minutes. Or we host your DNS and copy your records across for you. Email and other records stay exactly where they are either way.</p></div></details>
        <details><summary>How do we pay?</summary><div><p>Monthly or annually through Stripe, by Bacs Direct Debit or card, with UK VAT added. You can see your invoices and manage payment details yourself.</p></div></details>
        <details><summary>What if we outgrow our plan?</summary><div><p>Moving up is a conversation, not a migration: we add servers behind your sites on the same platform, with no change to how you deploy.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Get a <span class="hl">fixed quote</span>.', "Tell us about your application and we'll recommend a plan after a short technical call. No surprises on the invoice.", "Get a quote"),
     current="pricing.html", crumb="Pricing", priority="0.9")


DEFAULT_KPIS = [("8.6", "Newest PHP, with 8.5, 8.4 and 8.3 alongside"), ("ML-KEM", "Post-quantum TLS on every connection"),
                ("~1s", "Rollback to the previous release"), ("2→8", "Servers your app can grow to by itself")]


def solution(filename: str, crumb: str, title: str, desc: str, label: str, h1: str, lede: str, chips: list[str],
             code_title: str, code: str, cards: list[tuple[str, str]], faq: list[tuple[str, str]], service: str,
             kpis: list[tuple[str, str]] = DEFAULT_KPIS, quote: str = "contact.html", extra: str = "",
             cards_heading: str = 'Built around how you <span class="hl">actually ship</span>.') -> None:
    kpis_html = "\n".join(f"        <div><strong>{k}</strong><span>{v}</span></div>" for k, v in kpis)
    chips_html = "".join(f"<span{' class=\"on\"' if i < 2 else ''}>{c}</span>" for i, c in enumerate(chips))
    cards_html = "\n".join(
        f'        <article class="card reveal{" reveal-d" + str(i % 3) if i % 3 else ""}" data-spotlight><h3>{t}</h3><p>{b}</p></article>'
        for i, (t, b) in enumerate(cards))
    faq_html = "\n".join(f"        <details><summary>{q}</summary><div><p>{a}</p></div></details>" for q, a in faq)
    body = f"""
  <section class="page-head">
    <div class="wrap split">
      <div>
        <p class="label">{label}</p>
        <h1 class="reveal">{h1}</h1>
        <p class="lede reveal reveal-d1">{lede}</p>
        <div class="chips reveal reveal-d2">{chips_html}</div>
        <div class="actions reveal reveal-d2"><a class="btn btn-solid btn-glow" href="{quote}">Get a quote <span class="arrow" aria-hidden="true">→</span></a><a class="btn btn-ghost" href="platform.html">How the platform works</a></div>
      </div>
      <div class="visual reveal reveal-d2">
        <figure class="inspector" style="margin: 0;">
          <div class="inspector-head"><span class="dots" aria-hidden="true"><i></i><i></i><i></i></span><span class="mono">{code_title}</span><span class="live"><i aria-hidden="true"></i>Ready</span></div>
<pre class="term" style="margin: 16px 20px 20px;">{code}</pre>
        </figure>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="sol-title">
    <div class="wrap">
      <div class="section-head center"><p class="label">What you get</p><h2 id="sol-title" class="reveal">{cards_heading}</h2></div>
      <div class="grid-3">
{cards_html}
      </div>
    </div>
  </section>

  <section class="band tint">
    <div class="wrap">
      <div class="kpis reveal">
{kpis_html}
      </div>
    </div>
  </section>
{extra}
  <section class="band" aria-labelledby="solfaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="solfaq-title" class="reveal">{crumb} <span class="hl">questions</span>.</h2></div>
      <div class="faq">
{faq_html}
      </div>
    </div>
  </section>
""" + CTA
    page(filename, title, desc, body, crumb=crumb, service=service, priority="0.8")


solution(
    "laravel-hosting.html", "Laravel hosting",
    "Managed Laravel hosting · PHP 8.6 · WILDYE",
    "Managed Laravel hosting: git deploys with migrations, supervised queue workers, a scheduler that never runs twice, Redis, PHP 8.6 and post-quantum TLS.",
    "Laravel hosting",
    'Laravel hosting where <em>queues, Redis and the scheduler</em> just work.',
    "Push to deploy. Composer and npm build on every server, migrations run once, and every server switches together. Your queue workers restart gracefully, the scheduler runs on exactly one server, and Redis follows its primary through a failover without touching your .env.",
    ["Laravel 12", "PHP 8.6", "Horizon or queue:work", "Redis", "Vite builds"],
    "orders-api · build settings",
    '<span class="t"># build, on every server</span>\ncomposer install --no-dev -o\nnpm ci &amp;&amp; npm run build\nphp artisan config:cache\n<span class="t"># release, once</span>\nphp artisan migrate --force\n<span class="t"># workers</span>\nphp artisan queue:work --tries=3\n<span class="t"># scheduler, one server</span>\nphp artisan schedule:run\n<span class="ok">✓ deployed to 3 servers · PHP 8.6</span>',
    [("Migrations once, switch together", "Release commands run once, before anything goes live. If any server's build fails, nothing switches anywhere."),
     ("Queue workers kept running", "Supervisor runs your queue:work or Horizon processes and restarts them gracefully after every deploy."),
     ("A scheduler that never doubles up", "schedule:run fires on one server only, and moves with Redis if that server fails."),
     ("Redis per site, replicated", "A private, password-protected Redis with replicas across your servers. REDIS_HOST stays 127.0.0.1 through any failover."),
     ("storage/ that every server sees", "Shared paths like storage/app can live on network storage, so uploads look the same whichever server answers."),
     ("Artisan from the panel", "Run artisan and composer commands as your site's user, with its PHP version, and watch the output live."),
     ("Traces without the setup", "Add the OpenTelemetry SDK and its Laravel package with Composer and switch tracing on: requests and queued jobs show every query, cache call and outside API as a waterfall."),
     ("Bad deploys roll back", "Exceptions are grouped and tied to the release that brought them. If errors jump or responses slow after a deploy, the previous release goes back live by itself."),
     ("Queues you can see into", "Failed jobs, queue backlogs and a scheduler that stopped running are spotted and alerted, and slow Eloquent queries are ranked by the time they cost.")],
    [("Which Laravel versions do you support?", "Any version that runs on PHP 8.3 to 8.6. Each site picks its own PHP version, so an older app and a new one can live side by side."),
     ("Can we use Horizon?", "Yes. Horizon is a long-running artisan command, so Supervisor keeps it running and restarts it after each deploy, like any other worker."),
     ("Where does our .env live?", "We manage it from the panel: variables you set, plus database and Redis settings the platform keeps up to date. Secrets are sealed so they can't be read back.")],
    "Managed Laravel hosting")

solution(
    "symfony-hosting.html", "Symfony hosting",
    "Managed Symfony hosting · PHP 8.6 · WILDYE",
    "Managed Symfony hosting: atomic git deploys, Doctrine migrations, supervised Messenger workers, Redis, PHP 8.6, post-quantum TLS and autoscaling.",
    "Symfony hosting",
    'Symfony hosting that respects <em>how Symfony is built</em>.',
    "Your build warms the cache on every server, Doctrine migrations run once, and the new release goes live everywhere at the same moment. Messenger consumers are kept running by Supervisor and stopped gracefully when the code changes.",
    ["Symfony 7", "PHP 8.6", "Messenger", "Doctrine", "API Platform", "Redis"],
    "billing-svc · build settings",
    '<span class="t"># build, on every server</span>\ncomposer install --no-dev -o\nphp bin/console cache:warmup\n<span class="t"># release, once</span>\nphp bin/console doctrine:migrations:migrate -n\n<span class="t"># workers</span>\nphp bin/console messenger:consume async\n<span class="ok">✓ deployed to 2 servers · PHP 8.6</span>',
    [("Atomic releases", "Each server builds a fresh release beside the live one. The current link switches on every server together."),
     ("Messenger, supervised", "messenger:consume runs under Supervisor and restarts after each deploy, so workers never run stale code."),
     ("Doctrine migrations once", "Release commands run on one server before the switch. A failed migration stops the deploy."),
     ("Environment managed for you", "APP_ENV, DATABASE_URL and your own variables from the panel, with secrets sealed."),
     ("API Platform ready", "An API security profile at Cloudflare with no browser challenges, and API rate limits per path."),
     ("Logs and metrics", "Access, PHP error and worker logs, plus requests, errors and response times by the minute."),
     ("Traces without the setup", "Add the OpenTelemetry SDK and its Symfony package with Composer and switch tracing on: requests and Messenger handlers show every Doctrine query and HTTP client call as a waterfall."),
     ("Bad deploys roll back", "Exceptions are grouped and tied to the release that brought them. If errors jump or responses slow after a deploy, the previous release goes back live by itself."),
     ("Slow queries, ranked", "Doctrine's slowest queries are grouped by shape and ranked by the total time they cost, with an example of each, so you know where an index will pay off.")],
    [("Do you support Symfony Flex and the Runtime component?", "Yes. It's a standard PHP-FPM setup, so anything that runs from public/index.php works as normal."),
     ("Where does var/ live?", "Code and cache are built on each server's own disk for speed. Anything your app must share between servers, like uploads, goes in a shared path."),
     ("Can we run several apps?", "Yes. Each app is its own site with its own user, PHP version and pool, on the same plan.")],
    "Managed Symfony hosting")

solution(
    "api-hosting.html", "API hosting",
    "Managed PHP API hosting · WILDYE",
    "Hosting for PHP APIs: no browser challenges, per-path rate limits, a JSON-aware firewall, response-time autoscaling and post-quantum TLS.",
    "API hosting",
    'Hosting for APIs that <em>phones, servers and partners</em> depend on.',
    "APIs aren't websites: there's no browser to solve a challenge, and every millisecond counts. Our API profile turns off browser challenges, rate-limits per path instead, inspects JSON bodies in the firewall and scales on response time.",
    ["REST", "JSON", "Webhooks", "PHP 8.6", "TLS 1.3", "ML-KEM-768"],
    "Cloudflare · API profile",
    '<span class="t"># security profile: api</span>\nbrowser challenges    <span class="ok">off</span>\nbot fight mode        <span class="ok">off</span>\nbrowser checks        <span class="ok">off</span>\nrate limit /          <span class="ok">200 req / 10 s per IP, yours to set</span>\nexploit probes        <span class="ok">blocked</span>\nWAF JSON bodies       <span class="ok">inspected</span>\nTLS                   <span class="ok">1.3 · X25519MLKEM768</span>',
    [("No challenges for machines", "The API profile never shows a browser challenge to your clients, and leaves Bot Fight Mode off so integrations aren't blocked."),
     ("Rate limits per path", "Requests per IP limited on your API's path at Cloudflare's edge, before traffic reaches us. The limit and the path are yours to set."),
     ("A firewall that reads JSON", "ModSecurity inspects JSON request bodies, with exclusions per endpoint or field for payloads that look like code."),
     ("Scale on response time", "Autoscaling can watch response time, not just requests, so a slow endpoint gets help before users notice."),
     ("Signed webhooks in", "Deploy hooks from GitHub and GitLab are signed; your own inbound webhooks get WAF exclusions where they verify signatures."),
     ("Post-quantum for clients", "Clients whose TLS library supports ML-KEM get post-quantum keys automatically; others use X25519."),
     ("Every endpoint timed", "Response times and error rates per route, not just per site, so you can see which endpoint got slower and since which release."),
     ("Traces to the slow call", "Switch on OpenTelemetry tracing and a slow request opens as a waterfall: each query, cache call and upstream API, with tokens and passwords taken out before it's stored."),
     ("Bad deploys roll back", "If errors jump or an endpoint slows down after a deploy, the previous release goes back live by itself, and you're told what changed.")],
    [("Will mobile apps and partners get challenged?", "No. The API profile turns off browser challenges and Bot Fight Mode for the zone, and relies on rate limits and the firewall instead."),
     ("Can we see latency?", "Yes. Requests, errors and response times by the minute, per server, in your panel."),
     ("Do you support gRPC or WebSockets?", "We host PHP over HTTP. Talk to us about real-time needs and we'll tell you honestly what fits.")],
    "Managed API hosting")

solution(
    "agencies.html", "For agencies",
    "Managed PHP hosting for agencies · WILDYE",
    "Managed hosting for agencies building bespoke PHP: every client site isolated, staging links for sign-off, git deploys, and engineers on call.",
    "For agencies",
    'Your clients’ sites, <em>looked after like your own</em>.',
    "You build it, we run it. Every client site gets its own isolated user and PHP version, a password-protected staging copy for sign-off, deploys from your repositories, and backups you never have to think about. When something breaks out of hours on Critical, our phone rings, not yours.",
    ["Laravel", "Symfony", "Custom PHP", "Staging links", "Per-client isolation"],
    "clients · sites",
    'acme-portal.co.uk      <span class="ok">live</span>    PHP 8.6\nacme-portal staging    <span class="ok">ready</span>   password-protected\nbright-shop-api        <span class="ok">live</span>    PHP 8.5\nnorthwind.org.uk       <span class="ok">live</span>    PHP 8.4\n<span class="t"># each its own Linux user, pool and backups</span>',
    [("Isolated per client", "Every site is its own Linux user with its own PHP pool and SFTP chroot. One client's plugin can't read another's files."),
     ("Staging for sign-off", "A copy of any site on its own password-protected hostname, for clients to approve before you go live."),
     ("Your repos, your workflow", "Deploy keys per site and deploy on push from GitHub or GitLab. Your developers keep their CI."),
     ("Different PHP per client", "An old client on 8.3 and a new build on 8.6, on the same platform, no compromises."),
     ("Clear ownership", "Sites, databases and DNS zones are held against each of your clients, so it's always clear what belongs to whom."),
     ("Moves handled", "We move each client's existing site across, test it with you, and switch at a quiet time."),
     ("A monthly report to forward", "What the platform did for each client's sites that month, written plainly enough to send straight on."),
     ("Plugins checked daily", "Every client's plugins, themes and packages are checked against known vulnerabilities, with the version that fixes each one."),
     ("Safe staging data", "Refresh staging from the live site with customers' names, emails and passwords replaced, so testing never exposes real people.")],
    [("Can we host WordPress for clients?", "Yes. Client WordPress and WooCommerce sites get the same isolation, plus plugins, themes, users and updates managed from the panel, and code that can't be changed from wp-admin. See <a href=\"wordpress-hosting.html\">WordPress hosting</a> for agency pricing."),
     ("Do our clients get a login?", "No. Only your team signs in to the panel, so nobody changes a setting behind your back. If a client needs logs or figures, you can share them, or ask us to."),
     ("Do you work under our brand?", "We work behind you. Talk to us about how you'd like support and introductions to work.")],
    "Managed hosting for agencies")


solution(
    "wordpress-hosting.html", "WordPress hosting",
    "Managed WordPress & WooCommerce hosting, UK · WILDYE",
    "Managed WordPress and WooCommerce hosting from £49 a month: plugins and updates from your panel, code wp-admin can't change, daily integrity checks, a tuned firewall and post-quantum TLS.",
    "WordPress hosting",
    'WordPress hosting where <em>a bad plugin can’t plant a backdoor</em>.',
    "Most hacked WordPress sites are hacked the same way: a vulnerable plugin or a stolen password is used to write PHP onto the server. We shut that door: code changes only from your panel, any PHP file that appears afterwards never runs, and every file is checked against WordPress.org each day.",
    ["WordPress", "WooCommerce", "PHP 8.6", "WP-CLI", "ML-KEM-768"],
    "bob-shop.co.uk · WordPress",
    '<span class="t"># from your panel, not wp-admin</span>\nwordpress           <span class="ok">7.1 · up to date</span>\nwoocommerce         <span class="ok">active · 11.3</span>\nfiles               <span class="ok">match wordpress.org</span>\nphp added later     <span class="ok">never runs</span>\nwp-config.php       <span class="ok">outside the web root</span>\nxmlrpc, author scans <span class="ok">blocked</span>\nemail               <span class="ok">Email API · no SMTP</span>',
    [("Plugins and updates from your panel", "Install, update, activate and remove plugins and themes, add people and change their roles, and update WordPress, all from the panel. Every change is recorded."),
     ("wp-admin can't change code", "The plugin and theme installers and file editors are switched off in wp-admin, so a stolen administrator password can't be used to upload a backdoor."),
     ("Planted files never run", "Only the PHP files your site had at the last panel change can run. A web shell dropped by a vulnerable plugin gets a 404, and PHP never runs from uploads."),
     ("Checked against WordPress.org daily", "Every core file and every plugin from WordPress.org is compared with its published checksum each day. Anything changed raises an alert, and one click puts back a clean copy."),
     ("A firewall tuned for WordPress", "ModSecurity with the OWASP rules and WordPress's own exclusions, tested against the block editor, WooCommerce products, orders and checkout, so editing works and attacks don't."),
     ("Email without SMTP", "Password resets, order receipts and contact forms go out through our email service, from your own domain, with replies going back to the person who filled in the form.")],
    [("Can we move our existing WordPress site to you?", "Yes. We copy the files and database across, take its settings out of the web root, give it fresh keys and a new database password, update its address throughout the database, and check every file against WordPress.org before it goes live. Shops are moved at a quiet time."),
     ("Do you support WooCommerce?", "Yes. The firewall is tuned for product editing, orders and both checkouts, Stripe and PayPal are allowed out, and on WordPress Shop the database is backed up every hour as well as nightly."),
     ("Why can't we install plugins from wp-admin?", "Because that's how most WordPress sites get broken into. You still choose your plugins: install them from the panel, by name or from a premium plugin's zip file, and they're live within a minute."),
     ("Who applies updates?", "You can, from the panel, whenever you like. On WordPress Shop we apply plugin and WordPress updates for you each month, after taking a backup and checking the shop afterwards."),
     ("Do page builders work?", "Yes. Most work as they are. A few, such as Elementor, save whole page layouts in a way the firewall needs to be told about; we set that up when we move your site."),
     ("Can we use Bedrock and Composer?", "Yes. WordPress kept in git with Bedrock deploys like any of our PHP applications, with the same hardening.")],
    "Managed WordPress hosting",
    kpis=[("404", "For any PHP file planted after the last panel change"), ("Daily", "Integrity check against WordPress.org"),
          ("ML-KEM", "Post-quantum TLS on every connection"), ("8.6", "Newest PHP, with 8.5, 8.4 and 8.3 alongside")],
    quote="contact.html?type=wordpress",
    cards_heading='Locked down, <span class="hl">without getting in your way</span>.',
    extra="""
  <section class="band" id="plans" aria-labelledby="wpplans-title">
    <div class="wrap">
      <div class="section-head center"><p class="label">Pricing</p><h2 id="wpplans-title" class="reveal">Simple, <span class="hl">per site</span>.</h2></div>
""" + WP_PLANS + """
    </div>
  </section>
""")

# ---------------------------------------------------------------- moving
page("moving.html",
     "Moving to WILDYE · migrations done for you",
     "We move your PHP application for you: a technical call, a full copy, testing with you, then a cut-over that usually takes minutes. Your email keeps working, or we move it too.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">Moving to WILDYE</p>
      <h1 class="reveal">We do the move. <em>You barely notice it.</em></h1>
      <p class="lede reveal reveal-d1">Moving hosts is where things usually go wrong, so we do it for you and test everything before a single visitor is switched over. Most cut-overs take minutes, at a time you choose.</p>
    </div>
  </section>

  <section class="band" aria-labelledby="how-title">
    <div class="wrap split">
      <div class="section-head">
        <p class="label"><span class="no">01</span>How it works</p>
        <h2 id="how-title" class="reveal">Six steps, <span class="hl">no surprises</span>.</h2>
        <p class="reveal">You'll know exactly what's happening at each step, and nothing changes for your visitors until you've seen your application working on our platform.</p>
        <div class="actions reveal"><a class="btn btn-solid btn-glow" href="contact.html">Start with a call <span class="arrow" aria-hidden="true">→</span></a></div>
      </div>
      <ol class="steps">
        <li class="reveal"><span class="when">Week 1</span><h3>A technical call</h3><p>How your application runs today: PHP version, framework, workers, cron, databases, files, traffic and anything that's been causing grief. We'll also ask where your email lives and whether you'd like to keep it there.</p></li>
        <li class="reveal"><span class="when">Week 1</span><h3>A written plan and fixed quote</h3><p>What we'll move, how, what changes for you (usually nothing), what happens to your email, and the one-off onboarding fee.</p></li>
        <li class="reveal"><span class="when">Week 2</span><h3>A full copy on our platform</h3><p>Your code from git, your database, your files, workers and scheduled jobs, on the PHP version you choose.</p></li>
        <li class="reveal"><span class="when">Week 2</span><h3>Testing, with you</h3><p>You use the copy on a private address and tell us when you're happy. We fix anything that behaves differently.</p></li>
        <li class="reveal"><span class="when">Cut-over day</span><h3>The switch</h3><p>A final copy of your data, then your domain points at us through Cloudflare. Your email records go across untouched. Usually minutes, at a quiet time you pick.</p></li>
        <li class="reveal"><span class="when">After</span><h3>Aftercare</h3><p>We watch errors, response times and logs closely for the first days, and keep your old host's copy until you're sure.</p></li>
      </ol>
    </div>
  </section>

  <section class="band tint" aria-labelledby="mail-title">
    <div class="wrap">
      <div class="section-head center">
        <p class="label"><span class="no">02</span>Your email</p>
        <h2 id="mail-title" class="reveal">Keep your email, <span class="hl">or let us move it</span>.</h2>
        <p class="reveal">Email is part of every move we plan, because your domain carries it. You don't have to use our email to host with us: it's entirely your choice, and either way we make sure no message goes missing on the day.</p>
      </div>
      <div class="grid-2">
        <article class="card reveal" data-spotlight>
          <p class="label">Option A</p>
          <h3>Keep it where it is</h3>
          <p>Staying with Microsoft 365, Google Workspace or your current provider? That's fine. When we take over your domain's DNS we copy every email record exactly (MX, SPF, DKIM, DMARC, autodiscover and verification records) and check them before the switch, so mail carries on arriving as it does today.</p>
          <div class="chips"><span>No change for your team</span><span>Records checked before cut-over</span><span>Included in every move</span></div>
        </article>
        <article class="card reveal reveal-d1" data-spotlight>
          <p class="label">Option B</p>
          <h3>Move to Desk</h3>
          <p>If you'd like encrypted email, calendar, meetings and files on your own domain, we'll set Desk up as part of your onboarding. We create the mailboxes, copy your old email across with folders and read marks, publish the DNS records, then catch up on anything that arrived during the switch.</p>
          <div class="chips"><span>Optional</span><span>Set up by us</span><span>Gmail, 365 &amp; IMAP</span><span>Quoted separately</span></div>
          <p style="margin-top: 16px;"><a href="email.html">What's in Desk →</a></p>
        </article>
      </div>
      <p class="small reveal" style="text-align: center; margin-top: 24px;">Not sure yet? Move the application first and decide about email later. Desk can be added at any time.</p>
    </div>
  </section>

  <section class="band" aria-labelledby="what-title">
    <div class="wrap">
      <div class="section-head center"><p class="label"><span class="no">03</span>What we move</p><h2 id="what-title" class="reveal">Everything your app <span class="hl">depends on</span>.</h2></div>
      <div class="grid-3">
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">📦</div><h3>Code</h3><p>Into git deploys with build and release commands, if it isn't already.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🗄</div><h3>Databases</h3><p>MySQL and MariaDB dumps of any size, imported and checked.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><div class="icon" aria-hidden="true">🗂</div><h3>Files and uploads</h3><p>Into shared paths that every server sees, with owners set right.</p></article>
        <article class="card reveal" data-spotlight><div class="icon" aria-hidden="true">⏱</div><h3>Cron and workers</h3><p>Cron jobs become the scheduler; daemons become supervised workers.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><div class="icon" aria-hidden="true">🌍</div><h3>DNS</h3><p>Your zone onto Cloudflare with every record kept, then the switch.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><div class="icon" aria-hidden="true">✉️</div><h3>Email</h3><p>Records kept exactly where your email stays put, or mailboxes moved into Desk if you choose it.</p></article>
      </div>
    </div>
  </section>

  <section class="band tint" aria-labelledby="mfaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="mfaq-title" class="reveal">Moving <span class="hl">questions</span>.</h2></div>
      <div class="faq">
        <details><summary>How much downtime should we expect?</summary><div><p>Usually minutes, while the final copy of your data is taken. For applications that can't stop at all, we plan a read-only window or replication instead.</p></div></details>
        <details><summary>What does it cost?</summary><div><p>A one-off £500 to £2,500 plus VAT, depending on what needs untangling first. It's fixed in your quote before we start.</p></div></details>
        <details><summary>Do we need to change our code?</summary><div><p>Rarely. The things that usually need a tweak, such as a hard-coded file path or a cron entry, are found during testing and we'll tell you exactly what and why.</p></div></details>
        <details><summary>Do we have to use your email?</summary><div><p>No. Plenty of customers keep Microsoft 365 or Google Workspace. We carry your email records across exactly, so nothing changes for your team.</p></div></details>
        <details><summary>Do we have to move our DNS to you?</summary><div><p>No. You can keep your DNS with your current provider and change just the website's records to point at us, so your email and other records are never touched. Or we can host your DNS and copy every record across for you, checked before anything switches.</p></div></details>
        <details><summary>Can we move our email at the same time?</summary><div><p>Yes, if you'd like to. We set up Desk as part of your onboarding and copy email from Gmail, Microsoft 365 and other providers with folders and read marks, then check again for new mail after the switch. Tick the email option on the contact form, or mention it on the call.</p></div></details>
        <details><summary>Will email stop working during the move?</summary><div><p>No. If your email stays where it is, its records are copied and checked before your domain moves, so mail never stops. If you move to Desk, the old mailbox keeps receiving until the records change, and Desk copies anything that arrived in between.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Ready to <span class="hl">move</span>?', "Tell us where your application lives today, and whether you'd like us to look after your email too. We'll come back with a plan and a fixed price for the move.", "Plan my move"),
     current="moving.html", crumb="Moving to WILDYE", service="Hosting migration", priority="0.8")

# ---------------------------------------------------------------- legal and policies
exec((ROOT / "tools/legal.py").read_text())
exec((ROOT / "tools/docs.py").read_text())
exec((ROOT / "tools/email-pages.py").read_text())

# ---------------------------------------------------------------- sitemap, robots, manifest
# GhostParse's pages (ghostparse/, written by tools/ghostparse.py from what the GhostParse server renders).
gp_manifest = ROOT / "tools/ghostparse-manifest.json"
GHOSTPARSE = [("ghostparse/" if p["path"] == "index.html" else f"ghostparse/{p['path']}", "0.8" if p["path"] == "index.html" else "0.6")
              for p in (json.loads(gp_manifest.read_text())["pages"] if gp_manifest.exists() else [])
              if p["path"] not in json.loads((ROOT / "tools/ghostparse-moved.json").read_text())["moved"]]
(ROOT / "sitemap.xml").write_text(
    '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    + "".join(f"  <url><loc>{SITE}/{path}</loc><priority>{prio}</priority></url>\n" for path, prio in SITEMAP + GHOSTPARSE)
    + "</urlset>\n")
(ROOT / "robots.txt").write_text(f"User-agent: *\nAllow: /\nDisallow: /contact.php\nDisallow: /tools/\n\nSitemap: {SITE}/sitemap.xml\n")
(ROOT / "site.webmanifest").write_text(json.dumps({
    "name": "WILDYE", "short_name": "WILDYE", "start_url": "/", "display": "browser",
    "background_color": "#07100d", "theme_color": "#07100d",
    "icons": [{"src": "assets/android-chrome-512x512.png", "sizes": "512x512", "type": "image/png"},
              {"src": "assets/apple-touch-icon.png", "sizes": "180x180", "type": "image/png"}],
}, indent=2) + "\n")
print("wrote sitemap.xml, robots.txt, site.webmanifest")

for name in [p for p, _ in SITEMAP if p] + ["404.html"]:
    text = (ROOT / name).read_text()
    assert "<header" in text and 'class="site-footer"' in text, name
