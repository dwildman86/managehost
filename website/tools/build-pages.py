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
      <div><h2 id="cta-title">Let's talk about <em>your</em> site.</h2></div>
      <div>
        <p>Tell us what you're running and where it lives now. We'll come back with a straightforward quote and a plan for moving it.</p>
        <a class="btn" href="contact.html">Get in touch <span class="arrow" aria-hidden="true">→</span></a>
      </div>
    </div>
  </section>
"""

page("platform.html",
     "The platform · WILDYE",
     "How WILDYE hosting is built: Cloudflare at the edge, isolated sites, Nginx, PHP 8.5, Percona Server and encrypted off-site backups.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">The platform</p>
      <h1>Built in-house, run by the people who <em>built it</em>.</h1>
      <p class="lede">WILDYE isn't a reseller account or an off-the-shelf control panel. It's a platform we've built for one job: running websites securely and quickly, with as little drama as possible. Here's what's under the bonnet.</p>
    </div>
  </section>

  <div class="wrap">
    <section class="detail" id="secure" aria-labelledby="secure-title">
      <div>
        <p class="label"><span class="no">01</span> Secure</p>
        <h2 id="secure-title">Secure by default, not by add-on.</h2>
      </div>
      <div class="body">
        <p>Security on our platform isn't a plugin or an upsell. It's how the whole thing is put together, in layers, so that if one is ever bypassed the next is still there.</p>
        <p>Your site's address points to Cloudflare, not to our server. Cloudflare filters the traffic, and our servers will only accept web requests from Cloudflare over connections that prove they're genuine. Someone who finds the server's address directly gets nowhere.</p>
        <div class="facts">
          <div><strong>Edge firewall</strong><span>Rules that block scans for exposed files, known exploits and password-guessing on login pages.</span></div>
          <div><strong>Shared blocklist</strong><span>An address caught misbehaving on one site is blocked on every site we host, at Cloudflare's network.</span></div>
          <div><strong>Locked-down origin</strong><span>Web traffic from anywhere but Cloudflare is refused, and Cloudflare must present a certificate to connect.</span></div>
          <div><strong>Site isolation</strong><span>Each site runs as its own system user with its own PHP workers. One site can't read another's files.</span></div>
          <div><strong>Encrypted everywhere</strong><span>HTTPS for visitors, encrypted connections between Cloudflare and us, and backups encrypted before they leave the server.</span></div>
          <div><strong>Careful with our own access</strong><span>Our team signs in with passkeys or two-factor codes, and every change we make is logged.</span></div>
        </div>
      </div>
    </section>

    <section class="detail" id="fast" aria-labelledby="fast-title">
      <div>
        <p class="label"><span class="no">02</span> Fast</p>
        <h2 id="fast-title">Fast where it counts.</h2>
      </div>
      <div class="body">
        <p>Speed comes from doing less work, closer to the visitor. Pages that can be cached are served from Cloudflare's network, near whoever's asking for them. Pages that can't be cached are built on servers set up to do it quickly.</p>
        <div class="facts">
          <div><strong>Global edge</strong><span>Cloudflare's network spans hundreds of cities, so cached pages and images arrive from somewhere nearby.</span></div>
          <div><strong>HTTP/2 and HTTP/3</strong><span>Modern protocols and compression at the edge, without you configuring a thing.</span></div>
          <div><strong>Nginx and PHP-FPM</strong><span>A lean web server handing PHP to a pool of workers dedicated to your site.</span></div>
          <div><strong>OPcache</strong><span>PHP code is compiled once and kept in memory instead of being re-read on every visit.</span></div>
          <div><strong>Percona Server</strong><span>A drop-in, performance-focused build of MySQL, tuned for the sites on the server.</span></div>
          <div><strong>No queueing</strong><span>Your site's PHP workers are its own, so a busy site next door doesn't hold yours up.</span></div>
        </div>
      </div>
    </section>

    <section class="detail" id="modern" aria-labelledby="modern-title">
      <div>
        <p class="label"><span class="no">03</span> Modern</p>
        <h2 id="modern-title">Current, and kept that way.</h2>
      </div>
      <div class="body">
        <p>Plenty of hosting still runs on software and habits from years ago. We'd rather not. We keep the platform on current versions and current standards, and we update it carefully so you don't have to think about it.</p>
        <div class="facts">
          <div><strong>PHP 8.5, 8.4 and 8.3</strong><span>Chosen per site, so you can move up when your code's ready rather than when we say so.</span></div>
          <div><strong>TLS 1.2 and 1.3 only</strong><span>Old, weak encryption protocols are switched off across the platform.</span></div>
          <div><strong>No certificate renewals to fail</strong><span>Long-lived origin certificates between Cloudflare and our servers, with Cloudflare handling the certificate visitors see.</span></div>
          <div><strong>Keys, not passwords</strong><span>SSH keys for file access and passkeys for our team. Passwords are only stored as one-way hashes.</span></div>
          <div><strong>Safe updates</strong><span>Platform updates take a snapshot first, check themselves afterwards and roll back on their own if anything's wrong.</span></div>
          <div><strong>Built by us</strong><span>We know every part of the platform because we wrote it, which makes problems quicker to solve.</span></div>
        </div>
      </div>
    </section>

    <section class="detail" id="backups" aria-labelledby="backups-title">
      <div>
        <p class="label"><span class="no">04</span> Backups</p>
        <h2 id="backups-title">Backups you'll hopefully never need.</h2>
      </div>
      <div class="body">
        <p>Every night, each site's files and databases are packaged up, encrypted on our server and copied to separate cloud storage with a different provider.</p>
        <p>The encryption keys stay with us, so the storage provider only ever holds scrambled data. We keep two weeks of backups as standard, and if you need something back, whether it's a single file or the whole site, we'll restore it for you.</p>
      </div>
    </section>

    <section class="detail" id="access" aria-labelledby="access-title">
      <div>
        <p class="label"><span class="no">05</span> Access</p>
        <h2 id="access-title">Access when you want it.</h2>
      </div>
      <div class="body">
        <p>Fully managed doesn't mean locked out. If you or your developer want to work on the site directly, we can switch on SFTP access to your site's files, with SSH where it's useful.</p>
        <p>File access is fenced off to your own site, signed in with keys or a strong password, and switched off again whenever you like. Anyone who keeps getting the password wrong is banned automatically.</p>
      </div>
    </section>
  </div>
""" + CTA,
     current="platform.html")

page("contact.html",
     "Get a quote · WILDYE",
     "Tell us about your website and we'll come back with a quote for fully managed hosting and a plan for moving it.",
     """
  <section class="page-head">
    <div class="wrap">
      <p class="label">Contact</p>
      <h1>Tell us about your <em>site</em>.</h1>
      <p class="lede">Fill this in and we'll come back to you with a quote and a plan. No hard sell, and no automated emails afterwards.</p>
    </div>
  </section>

  <div class="wrap contact-grid">
    <aside class="contact-aside">
      <p class="label">Prefer email?</p>
      <p style="font-size: 20px; margin-top: 10px;"><a href="mailto:hello@wildye.co.uk">hello@wildye.co.uk</a></p>
      <dl>
        <dt>What happens next</dt>
        <dd>A person reads your message. Not a bot, and not a sales script.</dd>
        <dt>Then</dt>
        <dd>We might ask a question or two about how your site's set up.</dd>
        <dt>Finally</dt>
        <dd>You get a written quote, and a plan for moving the site if it's hosted elsewhere.</dd>
      </dl>
    </aside>

    <div id="form">
      <div class="notice" data-notice="sent" hidden role="status"><strong>Thanks, that's with us.</strong> We'll be in touch soon.</div>
      <div class="notice error" data-notice="invalid" hidden role="alert">Please fill in your name, a valid email address and a short message.</div>
      <div class="notice error" data-notice="busy" hidden role="alert">We've had a few messages from your connection in a short time. Please try again a little later, or email us.</div>
      <div class="notice error" data-notice="failed" hidden role="alert">Sorry, your message didn't send. Please email us at <a href="mailto:hello@wildye.co.uk">hello@wildye.co.uk</a> instead.</div>

      <form class="enquiry" method="post" action="contact.php">
        <div class="row">
          <div class="field"><label for="name">Your name</label><input type="text" id="name" name="name" autocomplete="name" required maxlength="120"></div>
          <div class="field"><label for="email">Email address</label><input type="email" id="email" name="email" autocomplete="email" required maxlength="190"></div>
        </div>
        <div class="row">
          <div class="field"><label for="company">Company <span class="hint">(optional)</span></label><input type="text" id="company" name="company" autocomplete="organization" maxlength="190"></div>
          <div class="field"><label for="website">Current website <span class="hint">(optional)</span></label><input type="url" id="website" name="website" placeholder="https://" maxlength="250"></div>
        </div>
        <fieldset class="field">
          <legend>What best describes you?</legend>
          <div class="choices">
            <label><input type="radio" name="type" value="business"> Small business</label>
            <label><input type="radio" name="type" value="shop"> Online shop</label>
            <label><input type="radio" name="type" value="agency"> Agency or developer</label>
            <label><input type="radio" name="type" value="other"> Something else</label>
          </div>
        </fieldset>
        <div class="field">
          <label for="message">About your site</label>
          <textarea id="message" name="message" required maxlength="5000" placeholder="What it runs on (WordPress, Laravel…), where it's hosted now, roughly how busy it is, and anything that's been causing you grief."></textarea>
        </div>
        <div class="hp" aria-hidden="true">
          <label for="fax">Leave this empty</label><input type="text" id="fax" name="fax" tabindex="-1" autocomplete="off">
        </div>
        <input type="hidden" name="started" value="">
        <div>
          <button class="btn btn-solid" type="submit">Send <span class="arrow" aria-hidden="true">→</span></button>
        </div>
        <p class="small">We'll only use these details to reply to you. See our <a href="privacy.html">privacy notice</a>.</p>
      </form>
    </div>
  </div>
""",
     current="contact.html")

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
      <p>If you fill in our contact form or email us, we receive the details you give us: your name, email address and message, plus your company and website if you add them. We use these only to reply to you and, if you go ahead, to set up your hosting.</p>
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
  <section class="page-head" style="border-bottom: 0; min-height: 52vh;">
    <div class="wrap">
      <p class="label">404</p>
      <h1>That page has gone <em>walkabout</em>.</h1>
      <p class="lede">It may have moved, or the link might be wrong. Try the <a href="index.html">home page</a>, or <a href="contact.html">get in touch</a> if you were looking for something in particular.</p>
    </div>
  </section>
""")

# Keep the generated pages' links consistent with index.html.
for name in ["platform.html", "contact.html", "privacy.html", "404.html"]:
    text = (ROOT / name).read_text()
    assert "<header" in text and 'class="site-footer"' in text, name
