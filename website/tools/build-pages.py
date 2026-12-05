#!/usr/bin/env python3
"""Generate the inner pages from content blocks, reusing index.html's <head>,
header and footer so every page stays identical. Run after editing either:

    python3 website/tools/build-pages.py
"""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
index = (ROOT / "index.html").read_text()
head_start = index[: index.index("<title>")]
links = index[index.index('<meta name="theme-color"'): index.index("</head>")]
header = index[index.index('<header class="site-header">'): index.index("</header>") + len("</header>")]
f0 = index.index('<footer class="site-footer">')
footer = index[f0: index.index("</footer>", f0) + len("</footer>")]


def page(filename: str, title: str, description: str, body: str, current: str | None = None) -> None:
    nav = header
    if current:
        nav = nav.replace(f'<a href="{current}">', f'<a href="{current}" aria-current="page">')
    html = (
        f"{head_start}<title>{title}</title>\n"
        f'<meta name="description" content="{description}">\n'
        f"{links}</head>\n<body>\n"
        '<a class="skip" href="#main">Skip to content</a>\n\n'
        f"{nav}\n\n<main id=\"main\">\n{body.strip()}\n</main>\n\n{footer}\n</body>\n</html>\n"
    )
    (ROOT / filename).write_text(html)
    print("wrote", filename)


CTA = """
  <section class="cta" aria-labelledby="cta-title">
    <div class="wrap">
      <div><h2 id="cta-title" class="reveal">Tell us about your <em>application</em>.</h2></div>
      <div class="reveal reveal-d1">
        <p>A few lines on your stack and where it runs today is plenty. We'll arrange a technical call, then come back with a recommendation and a quote.</p>
        <div class="actions"><a class="btn btn-solid btn-glow" href="contact.html">Book a technical call <span class="arrow" aria-hidden="true">→</span></a></div>
      </div>
    </div>
  </section>
"""

page("platform.html",
     "The platform · WILDYE",
     "How WILDYE is built: post-quantum TLS end to end, PHP 8.6, Cloudflare at the edge, a firewall in front of every site, isolated PHP sites, git releases on every server, replicated Percona and Redis, autoscaling, and what happens when parts of it fail.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">The platform</p>
      <h1 class="reveal">How it's built, and what happens when parts of it <em>break</em>.</h1>
      <p class="lede reveal reveal-d1">We built WILDYE ourselves and we run it ourselves. This page is the technical tour we'd give you on a call: how a request reaches your code, where your data lives, and what each kind of failure looks like from your side.</p>
    </div>
  </section>

  <div class="wrap">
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
        <p>A control server runs our panel and talks to Cloudflare. Your sites run on nodes: a shared pool, or servers dedicated to you. Nodes are deliberately trusted with as little as possible:</p>
        <ul>
          <li>They never hold our Cloudflare credentials.</li>
          <li>They reach the control database over TLS, from their own address, and can only see rows that concern them. No customer accounts, no passwords, nobody else's sites.</li>
          <li>Certificates, deploy keys and environment files are encrypted to each server's own key before they're sent. A server can't read what was meant for another.</li>
          <li>A server we add by hand gets nothing until an engineer has checked and approved its key. A pool server the platform builds for itself has to prove who it is first: it presents a one-time token, from the address it was given, and the token stops working as soon as it's used.</li>
        </ul>
        <p>The shared pool grows and shrinks with demand. When a busy site needs another server and the pool has no room, the control server orders a new one from our cloud provider. It installs itself, joins the pool and takes the site's traffic once the live release is on it. Pool servers that have been empty for an hour are removed again, and there's a ceiling on how many can exist at once.</p>
        <p>Every site has its own Linux user with the same numeric ID on every server, its own PHP-FPM pool and its own SFTP chroot. PHP 8.6, 8.5, 8.4 and 8.3 are installed side by side, and each site picks its own.</p>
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
          <li>If any server's build fails, nothing goes live anywhere.</li>
          <li>If switching fails on one server, they all go back to the previous release.</li>
          <li>Rollback switches back to a release that's still on disk, so it takes a second.</li>
          <li>Queue workers restart gracefully after each switch. The scheduler runs on one server only.</li>
        </ul>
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
          <li>A probe monitor that scores every address for automated and AI-driven scanning, and bans the worst at Cloudflare</li>
          <li>Passkeys or an authenticator app required for every engineer signing in to our panel</li>
          <li>Secrets you add are encrypted the moment they reach us: we can replace them, but our panel can never show them again</li>
          <li>Security updates installed weekly, one server at a time</li>
        </ul>
      </div>
    </section>
  </div>
""" + CTA, current="platform.html")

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
            <label><input type="radio" name="type" value="agency"> Client builds (agency)</label>
            <label><input type="radio" name="type" value="other"> Something else</label>
          </div>
        </fieldset>
        <div class="field">
          <label for="tier">Level of service you're considering <span class="hint">(optional)</span></label>
          <select id="tier" name="tier">
            <option value="">Not sure yet</option>
            <option value="essential">Essential</option>
            <option value="production">Production</option>
            <option value="critical">Critical</option>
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
     current=None)

page("privacy.html",
     "Privacy · WILDYE",
     "How WILDYE handles personal information on this website.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">Privacy</p>
      <h1>Privacy notice</h1>
      <p class="lede">The short version: this site doesn't track you, doesn't use cookies, and only collects what you choose to send us.</p>
    </div>
  </section>

  <div class="wrap">
    <div class="prose" style="padding: clamp(40px, 6vw, 72px) 0;">
      <h2>Who we are</h2>
      <p>This website is run by <strong>[Registered company name]</strong>, trading as WILDYE, registered in England and Wales under company number <strong>[number]</strong>, with its registered office at <strong>[address]</strong>. For anything to do with your personal information, email <a href="mailto:hello@wildye.co.uk">hello@wildye.co.uk</a>.</p>

      <h2>What we collect</h2>
      <h3>When you contact us</h3>
      <p>If you fill in our contact form or email us, we receive the details you give us: your name, email address and message, plus your company, application URL and the options you choose if you add them. We use these only to reply to you and, if you go ahead, to set up your service.</p>
      <h3>When you visit the site</h3>
      <p>Like any web server, ours records basic request logs: your IP address, the page requested, the time, and your browser's user-agent. We use these to keep the site running and secure, including blocking abusive traffic, and they're deleted automatically after eight weeks.</p>
      <p>The site doesn't use cookies, analytics, advertising tags or any other tracking. Fonts and images are served from our own server.</p>

      <h2>Our lawful basis</h2>
      <p>We handle enquiries on the basis of our legitimate interest in answering them, or because you've asked us to take steps before entering into a contract. Server logs are kept on the basis of our legitimate interest in keeping the site secure.</p>

      <h2>Who else is involved</h2>
      <ul>
        <li><strong>Cloudflare</strong>, which sits in front of this website to protect it and deliver it quickly, processes the requests your browser makes.</li>
        <li><strong>Our email provider</strong> stores the messages you send us.</li>
      </ul>
      <p>We don't sell or share your information with anyone else, and we don't use it for marketing unless you've asked us to.</p>

      <h2>How long we keep it</h2>
      <p>If you don't become a customer, we delete your enquiry within 12 months. If you do, we keep the details we need to look after your account for as long as you're with us, and afterwards for as long as the law requires.</p>

      <h2>Your rights</h2>
      <p>Under UK data protection law you can ask for a copy of the information we hold about you, and ask us to correct or delete it, or to stop using it. Email us and we'll respond within one month.</p>
      <p>If you're unhappy with how we've handled your information, you can complain to the Information Commissioner's Office at <a href="https://ico.org.uk/make-a-complaint/">ico.org.uk</a>, though we'd appreciate the chance to put things right first.</p>

      <p class="small">Last updated: November 2026.</p>
    </div>
  </div>
""")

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
""")

for name in ["platform.html", "contact.html", "privacy.html", "404.html"]:
    text = (ROOT / name).read_text()
    assert "<header" in text and 'class="site-footer"' in text, name
