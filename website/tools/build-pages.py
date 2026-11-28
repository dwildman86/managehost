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
links = links.replace('content="#0d0f16"', 'content="#f4f0e8"', 1)  # inner pages start light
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
        <div class="actions"><a class="btn btn-madder" href="contact.html">Book a technical call <span class="arrow" aria-hidden="true">→</span></a></div>
      </div>
    </div>
  </section>
"""

page("platform.html",
     "The platform · WILDYE",
     "How WILDYE runs PHP applications and APIs: Cloudflare at the edge, API-aware protection, isolated applications, Nginx, PHP 8.5, Percona Server and encrypted off-site backups.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">The platform</p>
      <h1 class="reveal">Built in-house, run by the people who <em>built it</em>.</h1>
      <p class="lede reveal reveal-d1">WILDYE isn't a reseller account or an off-the-shelf control panel. It's a platform we've built for one job: running PHP applications and APIs securely and quickly, with as little drama as possible. Here's what's under the bonnet.</p>
    </div>
  </section>

  <div class="wrap">
    <section class="detail" id="secure" aria-labelledby="secure-title">
      <div>
        <p class="label"><span class="no">01</span> Secure</p>
        <h2 id="secure-title">Secure by design, not by add-on.</h2>
      </div>
      <div class="body">
        <p>Security on our platform isn't a plugin or an upsell. It's how the whole thing is put together, in layers, so that if one is ever bypassed the next is still standing.</p>
        <p>Your application's hostname points to Cloudflare, not to our servers. Cloudflare filters the traffic, and our servers only accept requests from Cloudflare over connections that prove they're genuine. Anyone who finds a server's address directly gets nowhere.</p>
        <div class="facts">
          <div><strong>Edge firewall</strong><span>Rules that refuse scans for exposed files, known exploit paths and password-guessing.</span></div>
          <div><strong>Shared blocklist</strong><span>An address caught misbehaving anywhere on the platform is blocked on every zone we run.</span></div>
          <div><strong>Locked-down origin</strong><span>Traffic from anywhere but Cloudflare is refused, and Cloudflare must present a certificate to connect.</span></div>
          <div><strong>Application isolation</strong><span>Each application runs as its own system user with its own PHP workers. Nothing else on the server can read its files.</span></div>
          <div><strong>Encrypted throughout</strong><span>TLS to your users, encrypted connections between Cloudflare and us, and backups encrypted before they leave the server.</span></div>
          <div><strong>Careful with our own access</strong><span>Our team signs in with passkeys or two-factor codes, and every change we make is written to an audit log.</span></div>
        </div>
        <pre class="proof"><span class="c"># nginx · unknown hostnames don't even get a TLS handshake</span>
<span class="k">server</span> { <span class="k">listen</span> 443 ssl default_server; <span class="k">ssl_reject_handshake</span> on; }</pre>
      </div>
    </section>

    <section class="detail" id="api" aria-labelledby="api-title">
      <div>
        <p class="label"><span class="no">02</span> APIs</p>
        <h2 id="api-title">Protection that understands APIs.</h2>
      </div>
      <div class="body">
        <p>Edge protection is usually tuned for browsers. Challenge pages, bot checks and browser integrity tests are sensible for a website and fatal for an API, whose clients are servers, mobile apps and webhooks.</p>
        <p>Each zone on our platform runs either a website or an API profile. The API profile never serves a challenge page. Abuse is stopped by rules that block instead: a shared blocklist, exploit-probe filtering, country blocks if you want them, and rate limits per client IP on the paths you choose.</p>
        <div class="facts">
          <div><strong>No challenge pages</strong><span>Including the reputation-based challenges most hosts leave switched on by default.</span></div>
          <div><strong>Per-IP rate limits</strong><span>Enforced at Cloudflare's edge, before excess traffic ever reaches your application.</span></div>
          <div><strong>Path-aware</strong><span>Limit just <code>/v1/</code>, or the whole hostname, depending on how your API is laid out.</span></div>
          <div><strong>Same strong origin</strong><span>Every API zone keeps the locked-down origin and isolation described above.</span></div>
        </div>
      </div>
    </section>

    <section class="detail" id="fast" aria-labelledby="fast-title">
      <div>
        <p class="label"><span class="no">03</span> Fast</p>
        <h2 id="fast-title">Fast where it counts.</h2>
      </div>
      <div class="body">
        <p>Speed comes from doing less work, closer to the user. Cacheable responses are served from Cloudflare's network near whoever's asking. Everything else is handled by a lean stack tuned for PHP.</p>
        <div class="facts">
          <div><strong>Global edge</strong><span>Cloudflare's network spans hundreds of cities, so the first hop is always nearby.</span></div>
          <div><strong>HTTP/3 and TLS 1.3</strong><span>Modern protocols to your users, switched on for every zone.</span></div>
          <div><strong>Nginx and PHP-FPM</strong><span>A lean web server handing PHP to a pool of workers that belongs to your application alone.</span></div>
          <div><strong>OPcache</strong><span>PHP is compiled once and kept in memory, not re-read on every request.</span></div>
          <div><strong>Percona Server</strong><span>A drop-in, performance-focused build of MySQL, with slow-query logging and Percona Toolkit to hand.</span></div>
          <div><strong>No queueing behind others</strong><span>Your application's PHP workers are its own, so a busy neighbour can't hold yours up.</span></div>
        </div>
      </div>
    </section>

    <section class="detail" id="modern" aria-labelledby="modern-title">
      <div>
        <p class="label"><span class="no">04</span> Modern</p>
        <h2 id="modern-title">Current, and kept that way.</h2>
      </div>
      <div class="body">
        <p>Plenty of hosting still runs on software and habits from years ago. We'd rather not. The platform stays on current versions and current standards, and we update it carefully so you don't have to think about it.</p>
        <div class="facts">
          <div><strong>PHP 8.5, 8.4 and 8.3</strong><span>Chosen per application, so you move up when your code is ready rather than when we say so.</span></div>
          <div><strong>TLS 1.2 and 1.3 only</strong><span>Old, weak protocols are switched off across the platform.</span></div>
          <div><strong>No renewals to forget</strong><span>Long-lived origin certificates between Cloudflare and our servers; Cloudflare handles the certificate your users see.</span></div>
          <div><strong>Keys, not passwords</strong><span>SSH keys for your developers and passkeys for our team. Passwords are only ever stored as one-way hashes.</span></div>
          <div><strong>Safe platform updates</strong><span>Every update takes a snapshot first, checks itself afterwards and rolls back on its own if anything is wrong.</span></div>
          <div><strong>Built by us</strong><span>We know every part of the platform because we wrote it, which makes problems quicker to find and fix.</span></div>
        </div>
      </div>
    </section>

    <section class="detail" id="backups" aria-labelledby="backups-title">
      <div>
        <p class="label"><span class="no">05</span> Backups</p>
        <h2 id="backups-title">Backups you'll hopefully never need.</h2>
      </div>
      <div class="body">
        <p>Every night, each application's files and databases are packaged, encrypted on our server and copied to separate storage with a different provider.</p>
        <p>The encryption keys stay with us, so the storage provider only ever holds scrambled data. Two weeks of backups are kept as standard. If you need something back, a single table or the whole application, we restore it for you.</p>
        <pre class="proof"><span class="c"># every backup, before it leaves the server</span>
<span class="k">cipher</span>  XChaCha20-Poly1305 · authenticated, streamed in 1 MiB chunks
<span class="k">verify</span>  tampering or truncation is detected on restore</pre>
      </div>
    </section>

    <section class="detail" id="access" aria-labelledby="access-title">
      <div>
        <p class="label"><span class="no">06</span> Access</p>
        <h2 id="access-title">Access for your developers.</h2>
      </div>
      <div class="body">
        <p>Fully managed doesn't mean locked out. Your developers can have SFTP access to the application's files, with SSH where it makes sense, signed in with keys we issue for them.</p>
        <p>Access is fenced off to your application alone and can be switched off again whenever you like. Anyone repeatedly getting a password wrong is banned automatically.</p>
      </div>
    </section>
  </div>
""" + CTA,
     current="platform.html")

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
