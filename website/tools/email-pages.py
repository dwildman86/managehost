# Email pages that used to live on ghostparse.com: sending for hosted sites and apps, and phone and meetings. Run by
# build-pages.py (exec'd there, so page(), cta(), EMAIL_PRICES and COMPANY are in scope).
#
# GhostParse's old addresses (ghostparse.com/x → wildye.com/ghostparse/x.html once
# WEBSITE_REDIRECT is on) land on small pages under ghostparse/ that send people on to these: tools/ghostparse-moved.json.

EP = EMAIL_PRICES

# ---------------------------------------------------------------- email for your sites and apps
page("email-api.html",
     "Email for your sites and apps · WILDYE",
     "Transactional email from your own domain for the sites and applications we host, WordPress included with nothing to set up. Bounces, suppressions and DMARC reports handled. Included with WILDYE hosting.",
     f"""
  <section class="page-head">
    <div class="wrap split">
      <div>
        <p class="label">Email for your sites and apps</p>
        <h1 class="reveal">Receipts, resets and replies that <em>arrive</em>.</h1>
        <p class="lede reveal reveal-d1">The sites and applications we host send their email through our own email service, from your domain, signed with your domain's key. WordPress sites use it with nothing to set up, and it's included with your hosting.</p>
        <div class="actions reveal reveal-d2"><a class="btn btn-solid btn-glow" href="contact.html?type=email">Switch it on <span class="arrow" aria-hidden="true">→</span></a><a class="btn btn-ghost" href="docs-email.html">Developer guide</a></div>
      </div>
      <div class="visual reveal reveal-d2">
<pre class="term solo">curl https://ghostparse.com/v1/emails \\
  -H "Authorization: Bearer $EMAIL_API_KEY" \\
  -d '{{"from": "orders@yourapp.com",
       "to": "jane@example.com",
       "subject": "Your order #1042 has shipped",
       "text": "Tracking: TRK-88213"}}'
<span class="ok">200</span> {{"id": "…", "accepted": ["jane@example.com"],
      "suppressed": []}}</pre>
        <p class="caption">One API call from your application. Example data.</p>
      </div>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <div class="kpis reveal">
        <div><strong>Included</strong><span>With every hosting plan, up to {EP["fair_use"]} emails a month</span></div>
        <div><strong>DKIM · SPF · DMARC</strong><span>On every email you send, from your own domain</span></div>
        <div><strong>0 bytes</strong><span>Of what you send kept once it's passed on for delivery</span></div>
        <div><strong>{EP["log_days"]} days</strong><span>Delivery log of metadata, never subjects or bodies</span></div>
      </div>
    </div>
  </section>

  <section class="band" id="sending" aria-labelledby="send-title">
    <div class="wrap">
      <div class="section-head center">
        <p class="label">What's included</p>
        <h2 id="send-title" class="reveal">The boring parts of email, <span class="hl">done properly</span>.</h2>
      </div>
      <div class="grid-3">
        <article class="card reveal" data-spotlight><p class="label">Your own domain</p><h3>Sent as you, signed as you.</h3><p>Every email is DKIM-signed with your domain's key. We publish the records for domains on our Cloudflare, and check them live for the rest.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">WordPress</p><h3>Nothing to set up.</h3><p>WordPress sites on our platform send through it from the start: contact forms, WooCommerce receipts and password resets, with no SMTP plugin or password to keep.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">Applications</p><h3>One API call.</h3><p>Your own applications send with a single HTTPS request, using an API key from your control panel under <strong>Email</strong>. <a href="docs-email.html">See the guide →</a></p></article>
        <article class="card reveal" data-spotlight><p class="label">Bounces</p><h3>Bad addresses dealt with.</h3><p>Addresses that bounce or complain go on your suppression list, so you stop sending to them. See and clear it in the control panel.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">DMARC</p><h3>See who sends as you.</h3><p>DMARC reports are read for you, so you can see which services send as your domain and whether they pass.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">Transactional</p><h3>Kept clean on purpose.</h3><p>Receipts, resets, notifications and replies only. No newsletters or campaigns, which is how your mail keeps landing in inboxes.</p></article>
      </div>
    </div>
  </section>

  <section class="band tint" aria-labelledby="apifaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="apifaq-title" class="reveal">Questions about <span class="hl">sending</span>.</h2></div>
      <div class="faq">
        <details><summary>What does it cost?</summary><div><p>It's included with every WILDYE hosting plan, up to {EP["fair_use"]} emails a month. If you need more than that, tell us and we'll agree a price before anything changes. Business email (Desk), calls and large meetings are priced separately: see <a href="pricing.html#email">pricing</a>.</p></div></details>
        <details><summary>Can we use it without hosting with you?</summary><div><p>It comes with our hosting rather than being sold on its own. If you'd like to talk about an application hosted elsewhere, <a href="contact.html?type=email">get in touch</a>.</p></div></details>
        <details><summary>Can we send newsletters or marketing email?</summary><div><p>No. It's for transactional and one-to-one email: receipts, resets, notifications and replies. See the <a href="acceptable-use.html">Acceptable Use Policy</a>.</p></div></details>
        <details><summary>Do you keep the email we send?</summary><div><p>No. It's passed on for delivery and not kept. The delivery log keeps metadata (who it went to, when, and what happened) for {EP["log_days"]} days. If you use Desk, Desk stores your mailboxes, encrypted, on our servers.</p></div></details>
        <details><summary>Can we receive email into our application?</summary><div><p>Email you receive goes to <a href="email.html">Desk</a>, our business email. If an application of yours needs to receive email, <a href="contact.html?type=email">talk to us</a> about it.</p></div></details>
        <details><summary>Where is it run?</summary><div><p>On our own servers in the UK, by the same team as our hosting. See the <a href="dpa.html">DPA</a>.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Email that <span class="hl">just works</span>, with your hosting.', "Tell us the domains and what your sites send. We'll switch it on, publish the records and check them with you.", "Switch on email", "contact.html?type=email"),
     current="email.html", crumb="Sending", parents=(("Email", "email.html"),), service="Transactional email for hosted sites and applications", priority="0.6")

# ---------------------------------------------------------------- phone and meetings
page("phone.html",
     "Calls and meetings in Desk · Bring your own SIP trunk · WILDYE",
     f"Calls in and out of Desk on your own SIP trunk and numbers at {EP['call_minute']} a minute, a website call button, and video meetings: up to 6 people free, larger ones {EP['meeting_hour']} a person-hour.",
     f"""
  <section class="page-head">
    <div class="wrap">
      <p class="label">Desk Business · Calls and meetings</p>
      <h1 class="reveal">Your phone numbers, <em>in your inbox</em>.</h1>
      <p class="lede reveal reveal-d1">Keep your numbers and your phone provider. Connect their SIP trunk to Desk, and calls ring your team on screen and on their phones, with opening hours and voice messages. Ring out from Desk showing your own number. Add a "Call us" button to your website. Meet on video with nothing to install.</p>
      <div class="actions reveal reveal-d2"><a class="btn btn-solid btn-glow" href="contact.html?type=email">Get Desk Business <span class="arrow" aria-hidden="true">→</span></a><a class="btn btn-ghost" href="#prices">Prices</a></div>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <div class="kpis reveal">
        <div><strong>{EP["call_minute"]}</strong><span>A minute for calls through Desk, in or out, + VAT</span></div>
        <div><strong>£0</strong><span>For website calls, and for meetings of up to 6</span></div>
        <div><strong>{EP["meeting_hour"]}</strong><span>A person-hour for meetings of more than 6, + VAT</span></div>
        <div><strong>Your limit</strong><span>Calls and meetings stop at a monthly limit you set</span></div>
      </div>
    </div>
  </section>

  <section class="band" aria-labelledby="calls-title">
    <div class="wrap">
      <div class="section-head center"><p class="label"><span class="no">01</span>What you can do</p><h2 id="calls-title" class="reveal">A phone system <span class="hl">you already pay for</span>.</h2></div>
      <div class="grid-3">
        <article class="card reveal" data-spotlight><h3>Calls in</h3><p>Calls to your numbers, from any country, ring your Desk call lines. Everyone on the line hears it, on screen and on their phones; the first to answer takes it. Outside your hours, or if nobody answers, callers leave a voice message that lands in your inbox.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>Calls out</h3><p>Once an admin turns it on, your people ring numbers from Desk, showing your own number. You choose who may call out, and which countries. Premium-rate numbers are always blocked.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><h3>Website calls</h3><p>A "Call us" button for your website. Visitors call from their browser, voice only, and it rings your team in Desk. There's no number or phone bill, and website calls are free.</p></article>
        <article class="card reveal" data-spotlight><h3>Bring your own trunk</h3><p>As many SIP trunks as you like, over UDP, TCP or encrypted TLS, with as many calls at once as your provider allows. Add them in your control panel under <strong>Email → Phone</strong>.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><h3>Meetings</h3><p>Meet now from any email. Meetings of up to 6 people go directly between browsers, encrypted, and are free. Larger meetings run through our media servers, and are billed by the person-minute.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><h3>Limits you set</h3><p>Calls stop for the month at {EP["call_cap"]} minutes ({EP["call_cap_pounds"]}) until you change it, up to {EP["call_cap_max"]}. Large meetings stop at a monthly spend of {EP["meeting_cap"]} until you change it. Both are in your control panel.</p></article>
      </div>
    </div>
  </section>

  <section class="band tint" id="prices" aria-labelledby="phprice-title">
    <div class="wrap">
      <div class="section-head"><p class="label"><span class="no">02</span>Prices</p><h2 id="phprice-title" class="reveal">Pay for the minutes <span class="hl">we carry</span>.</h2><p class="reveal">Calls and meetings are part of Desk Business ({EP["desk_business"]} a person a month). Your SIP provider keeps billing you for your numbers and calls, as now; we charge only for passing calls to and from Desk.</p></div>
      <div class="table-wrap reveal">
        <table class="table">
          <thead><tr><th>What</th><th>Price</th><th>How it's measured</th></tr></thead>
          <tbody>
            <tr><td>Calls in and out on your own SIP trunk</td><td>{EP["call_minute"]} a minute + VAT</td><td>Each call rounded up to the whole minute</td></tr>
            <tr><td>Calls to emergency numbers</td><td>Free</td><td>Always passed to your provider</td></tr>
            <tr><td>Website calls ("Call us" button)</td><td>Free</td><td>Browser to browser</td></tr>
            <tr><td>Meetings of up to 6 people</td><td>Free</td><td>Browser to browser, encrypted</td></tr>
            <tr><td>Meetings of more than 6 people</td><td>{EP["meeting_hour"]} a person-hour + VAT</td><td>Billed per person-minute</td></tr>
            <tr><td>SIP trunks and numbers</td><td>Included</td><td>As many as you like; your provider bills for them</td></tr>
          </tbody>
        </table>
      </div>
      <p class="pricing-note">Usage is billed monthly in arrears with your hosting or Desk, and shown in your control panel as it builds up.</p>
    </div>
  </section>

  <section class="band" aria-labelledby="ph-faq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="ph-faq-title" class="reveal">Calls and meetings <span class="hl">questions</span>.</h2></div>
      <div class="faq">
        <details><summary>Do we have to move our numbers?</summary><div><p>No. Your numbers stay with your phone provider. You give Desk the SIP server address and the username and password your trunk registers with, and calls start arriving.</p></div></details>
        <details><summary>Which SIP providers work?</summary><div><p>Any provider that offers a standard SIP trunk with registration. Most UK business VoIP providers do. If yours needs something unusual, ask us before you sign up with them.</p></div></details>
        <details><summary>Can we call 999?</summary><div><p>Calls to emergency numbers are always passed to your provider and never charged. But whether they connect, and the location they give, depends on your provider and your internet connection, and they won't work if our service or your connection is down. Desk isn't a replacement for a phone line: keep another way to call the emergency services.</p></div></details>
        <details><summary>What stops someone running up a bill?</summary><div><p>A monthly minutes limit you set, a limit of {EP["calls_per_hour"]} calls out an hour, calls of no more than 4 hours, premium-rate and satellite numbers blocked, other countries only if you allow them, and only the people you choose may call out. Your provider's own spending limits still apply too.</p></div></details>
        <details><summary>Are calls recorded?</summary><div><p>Not by us. Voice messages left for you are delivered to your inbox. If you record meetings, they're saved to your Desk files.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Ring your team <span class="hl">in Desk</span>.', "Tell us your SIP provider and how many people take calls, and we'll set the trunk up with you.", "Get Desk Business", "contact.html?type=email"),
     current="email.html", crumb="Calls and meetings", parents=(("Email", "email.html"),), service="Business calls and video meetings in Desk", priority="0.7")

# ---------------------------------------------------------------- pages that have ended
# The developer tutorials and the comparison pages (parsing inbound email, which we no longer offer): their addresses
# send people on to the sending page, and they're out of the sitemap.
RETIRED = ["tutorials.html", "sendgrid-inbound-parse-alternative.html", "postmark-inbound-alternative.html", "mailgun-routes-alternative.html"] + [
    f"tutorial-{s}.html" for s in ["save-email-data-to-database", "test-webhooks-locally", "email-to-slack", "pydantic-email-parsing",
                                   "migrate-from-postmark-inbound", "migrate-from-sendgrid-inbound-parse", "parse-inbound-email-without-aws-lambda"]]
for old in RETIRED:
    (ROOT / old).write_text(f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<title>Moved · WILDYE</title>
<meta name="robots" content="noindex">
<link rel="canonical" href="{SITE}/email-api.html">
<meta http-equiv="refresh" content="0; url=email-api.html">
</head>
<body>
<p>This page has moved to <a href="email-api.html">{SITE}/email-api.html</a>.</p>
</body>
</html>
""")

# ---------------------------------------------------------------- GhostParse's old addresses
# ghostparse.com/<page> redirects to wildye.com/ghostparse/<page>.html (WEBSITE_REDIRECT on the GhostParse server); these
# pages send people, and search engines, on to the page that replaced it. tools/ghostparse.py writes the rest
# (the API reference) and leaves these alone.
MOVED = json.loads((ROOT / "tools/ghostparse-moved.json").read_text())["moved"]
for old, new in MOVED.items():
    target = ROOT / "ghostparse" / old
    target.parent.mkdir(parents=True, exist_ok=True)
    depth = old.count("/") + 1
    href = "../" * depth + new
    esc = html.escape
    target.write_text(f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<title>Moved · WILDYE</title>
<meta name="robots" content="noindex">
<link rel="canonical" href="{SITE}/{esc(new)}">
<meta http-equiv="refresh" content="0; url={esc(href)}">
</head>
<body>
<p>This page has moved to <a href="{esc(href)}">{SITE}/{esc(new)}</a>.</p>
</body>
</html>
""")
print(f"wrote {len(MOVED)} pages under ghostparse/ for GhostParse's old addresses")
