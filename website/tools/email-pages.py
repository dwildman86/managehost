# Email pages that used to live on ghostparse.com: the email API, phone and meetings, the developer tutorials and
# the comparison pages. Run by build-pages.py (exec'd there, so page(), cta(), EMAIL_PRICES and COMPANY are in scope).
#
# The tutorials' bodies and the comparisons' facts are in tools/email-content/ (brought across once from GhostParse's
# website and edited here since). GhostParse's old addresses (ghostparse.com/x → wildye.com/ghostparse/x.html once
# WEBSITE_REDIRECT is on) land on small pages under ghostparse/ that send people on to these: tools/ghostparse-moved.json.

CONTENT = ROOT / "tools/email-content"
API_REF = "https://ghostparse.com/docs"
EP = EMAIL_PRICES

# ---------------------------------------------------------------- the email API
page("email-api.html",
     "Email API for developers: send and receive · WILDYE",
     "GhostParse, included with WILDYE hosting: transactional sending from your own domain, inbound email parsed into signed JSON webhooks, sender checks, routing and field extraction. Nothing stored.",
     f"""
  <section class="page-head">
    <div class="wrap split">
      <div>
        <p class="label">Email API by GhostParse</p>
        <h1 class="reveal">Email in. <em>Clean JSON</em> out. And mail that arrives.</h1>
        <p class="lede reveal reveal-d1">GhostParse is the email service behind our platform, and it's included with your hosting. Send receipts, resets and replies from your own domain with one API call. Receive email on your domain, checked and parsed, as a signed webhook to your application. We read it, pass it on, and keep none of it.</p>
        <div class="actions reveal reveal-d2"><a class="btn btn-solid btn-glow" href="contact.html?type=email">Switch it on <span class="arrow" aria-hidden="true">→</span></a><a class="btn btn-ghost" href="{API_REF}">API reference</a></div>
      </div>
      <div class="visual reveal reveal-d2">
<pre class="term solo"><span class="t"># support@yourapp.com → mx.ghostparse.com → your app</span>
POST https://yourapp.com/hooks/email
webhook-signature: v1,<span class="ok">K3x9…</span>
{{
  "type": "email.received",
  "data": {{
    "from": {{ "address": "jane@example.com" }},
    "subject": "Re: Your order #1042 has shipped",
    "reply_text": "Hi, the tracking link says…",
    "thread_id": "thr_9f2c41d07ab3e5c8",
    "authentication": {{ "verdict": "<span class="ok">pass</span>" }},
    "extracted": {{ "order_number": "1042", "total": 42.50 }}
  }}
}}
<span class="t">200 · 38 ms · stored: nothing</span></pre>
        <p class="caption">An inbound email as your application receives it. Example data.</p>
      </div>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <div class="kpis reveal">
        <div><strong>Included</strong><span>With every hosting plan, up to {EP["fair_use"]} emails a month</span></div>
        <div><strong>0 bytes</strong><span>Of your email content stored after delivery</span></div>
        <div><strong>SPF · DKIM · DMARC</strong><span>Checked on every email you receive, signed on every one you send</span></div>
        <div><strong>{EP["log_days"]} days</strong><span>Delivery log of metadata, never subjects or bodies</span></div>
      </div>
    </div>
  </section>

  <section class="band" id="receiving" aria-labelledby="recv-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">01</span>Receiving</p>
        <h2 id="recv-title" class="reveal">Four checks on every email <span class="hl">before it reaches you</span>.</h2>
        <p class="reveal">Point your domain's MX at <code>mx.ghostparse.com</code> (or just a subdomain, such as <code>inbound.yourapp.com</code>), list the addresses you want, and say where each one's mail goes.</p>
      </div>
      <ol class="steps">
        <li class="reveal"><span class="when">Allow-listed</span><h3>Only for addresses you listed</h3><p>Anything else is refused before the message is even sent to us. Patterns such as <code>ticket-*</code> work too.</p></li>
        <li class="reveal"><span class="when">In memory</span><h3>Checked and parsed, never written to disk</h3><p>SPF, DKIM and DMARC, spam and virus checks and field extraction all happen in memory, with one authentication verdict you can trust.</p></li>
        <li class="reveal"><span class="when">Signed</span><h3>Delivered over HTTPS, with a signature</h3><p>Standard Webhooks signing, so your application can prove each webhook came from us, unchanged. Endpoint down? We try your backup URL, then ask the sender to retry, so nothing bounces.</p></li>
        <li class="reveal"><span class="when">Forgotten</span><h3>The content is gone</h3><p>Only delivery metadata stays, for your log: the message ID, sender's domain, outcome and size. Never a subject, body, attachment or the sender's address.</p></li>
      </ol>
    </div>
  </section>

  <section class="band tint" id="features" aria-labelledby="feat-title">
    <div class="wrap">
      <div class="section-head center">
        <p class="label"><span class="no">02</span>Everything after “From:”</p>
        <h2 id="feat-title" class="reveal">The boring parts of email, <span class="hl">done properly</span>.</h2>
      </div>
      <div class="bento">
        <article class="card span-2 reveal" data-spotlight><p class="label">Parsers · rules or AI</p><h3>Tell it which fields you want.</h3><p>Order numbers, totals, tracking codes: every email arrives with them already pulled out in <code>data.extracted</code>. Write rules, let AI read the message, start from ready-made parsers for Royal Mail, DPD, Evri, Etsy, eBay, Amazon, PayPal and more, or bring your own Pydantic model or JSON Schema and get every email back in that shape. AI extraction covers {EP["ai"]} emails a month.</p><div class="chips"><span class="on">order_number → "1042"</span><span class="on">total → 42.50</span><span>tracking → "TRK-88213"</span></div></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">Replies</p><h3>Just the reply.</h3><p><code>reply_text</code> is what the person wrote, with the quoted chain and signature cut away.</p></article>
        <article class="card reveal" data-spotlight id="routing"><p class="label">Routing rules</p><h3>Each email goes where it's needed.</h3><p>Rules by sender, subject, address or spam score send email to your webhook, Slack, Microsoft Teams, Google Sheets or an automation tool, or drop it.</p></article>
        <article class="card reveal reveal-d1" data-spotlight><p class="label">Conversations</p><h3>One <code>thread_id</code> per conversation.</h3><p>From References, In-Reply-To and even Outlook's Thread-Index, so replies match tickets without guessing.</p></article>
        <article class="card reveal reveal-d2" data-spotlight><p class="label">Attachments</p><h3>Straight to your storage.</h3><p>Large files go to your own Amazon S3, Cloudflare R2, Backblaze B2 or Google Cloud bucket, with a download link in the webhook instead of megabytes of base64.</p></article>
        <article class="card reveal" data-spotlight><p class="label">Webhook inspector</p><h3>See every webhook land.</h3><p>A temporary URL that shows each request live, with headers, body and whether the signature matches. Make it answer 500 to watch the retries.</p></article>
        <article class="card span-2 reveal reveal-d1" data-spotlight><p class="label">On localhost</p><h3>Test with real email on your own machine.</h3><p>The CLI streams every email to your laptop, signature and all, so your handler runs unchanged. <code>simulate</code> fires signed test webhooks offline, and checks your endpoint refuses forgeries. <a href="tutorial-test-webhooks-locally.html">How →</a></p></article>
      </div>
    </div>
  </section>

  <section class="band" id="sending" aria-labelledby="send-title">
    <div class="wrap split">
      <div class="section-head">
        <p class="label"><span class="no">03</span>Sending</p>
        <h2 id="send-title" class="reveal">Send from <span class="hl">your own domain</span>.</h2>
        <p class="reveal">Receipts, password resets, sign-in links and support replies with one API call, DKIM-signed with your domain's key. We publish the records for domains on our Cloudflare, and check them live for the rest.</p>
        <ul class="ticks reveal">
          <li><b>Bounces and complaints</b> as webhooks, with addresses that bounce added to your suppression list, which you can see and clear in the control panel</li>
          <li><b>DMARC reports</b> read for you, so you can see who is sending as your domain</li>
          <li><b>WordPress</b> sites on our platform send through it with nothing to set up</li>
          <li><b>Transactional only</b> by design: no newsletters or marketing campaigns</li>
        </ul>
      </div>
      <div class="reveal reveal-d1">
<pre class="term solo">curl https://ghostparse.com/v1/emails \\
  -H "Authorization: Bearer $EMAIL_PARSER_API_KEY" \\
  -d '{{"from": "orders@yourapp.com",
       "to": "jane@example.com",
       "subject": "Your order #1042 has shipped",
       "text": "Tracking: TRK-88213"}}'
<span class="ok">200</span> {{"id": "…", "accepted": ["jane@example.com"],
      "suppressed": [], "thread_id": "thr_…"}}</pre>
      </div>
    </div>
  </section>

  <section class="band tint" id="developers" aria-labelledby="dev-title">
    <div class="wrap">
      <div class="section-head">
        <p class="label"><span class="no">04</span>For developers</p>
        <h2 id="dev-title" class="reveal">Ten lines to <span class="hl">production</span>.</h2>
        <p class="reveal">Verify the signature, read the JSON, done. SDKs for Node.js, Python, PHP, Ruby and Go, and Standard Webhooks signing means the library you already trust works too. API keys and the webhook's signing secret are in your control panel, under <strong>Email</strong>.</p>
      </div>
      <div class="grid-2">
        <div class="reveal"><p class="code-label">PHP</p>
<pre class="term solo">use Wildye\\EmailParser\\Webhook;

$event = Webhook::fromGlobals(getenv('WEBHOOK_SECRET'));
if ($event->isEmailReceived()) {{
    $email = $event->email();
    Tickets::reply($email->field('order_number'), $email->replyText);
}}
http_response_code(200);</pre></div>
        <div class="reveal reveal-d1"><p class="code-label">Node.js</p>
<pre class="term solo">import {{ verifyWebhook }} from "@wildye/email-parser";

app.post("/hooks/email", express.raw({{ type: "*/*" }}), (req, res) => {{
  const event = verifyWebhook(req.body, req.headers, process.env.WEBHOOK_SECRET);
  if (event.type === "email.received") {{
    tickets.reply(event.data.thread_id, event.data.reply_text);
  }}
  res.sendStatus(200);
}});</pre></div>
      </div>
      <div class="more reveal"><a class="btn btn-ghost" href="tutorials.html">Tutorials</a><a class="btn btn-ghost" href="{API_REF}">API reference</a><a class="btn btn-ghost" href="https://ghostparse.com/developers">SDKs and CLI</a></div>
    </div>
  </section>

  <section class="band" id="compare" aria-labelledby="cmpa-title">
    <div class="wrap">
      <div class="section-head center"><p class="label"><span class="no">05</span>Moving from another service</p><h2 id="cmpa-title" class="reveal">Coming from <span class="hl">somewhere else</span>?</h2></div>
      <div class="grid-3">
        <a class="card reveal" data-spotlight href="sendgrid-inbound-parse-alternative.html"><h3>SendGrid Inbound Parse</h3><p>JSON instead of multipart form posts, with the reply separated and the sender checked.</p></a>
        <a class="card reveal reveal-d1" data-spotlight href="postmark-inbound-alternative.html"><h3>Postmark Inbound</h3><p>Signed webhooks, nothing stored, and field extraction built in.</p></a>
        <a class="card reveal reveal-d2" data-spotlight href="mailgun-routes-alternative.html"><h3>Mailgun Routes</h3><p>Routing, parsing and checks around every email, not only forwarding.</p></a>
      </div>
    </div>
  </section>

  <section class="band tint" aria-labelledby="apifaq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="apifaq-title" class="reveal">Email API <span class="hl">questions</span>.</h2></div>
      <div class="faq">
        <details><summary>What does it cost?</summary><div><p>It's included with every WILDYE hosting plan, up to {EP["fair_use"]} emails a month across sending and receiving, with AI extraction for {EP["ai"]} of them. If you need more than that, tell us and we'll agree a price before anything changes. Business email (Desk), calls and large meetings are priced separately: see <a href="pricing.html#email">pricing</a>.</p></div></details>
        <details><summary>Can we use it without hosting with you?</summary><div><p>The email API comes with our hosting rather than being sold on its own. If you'd like to talk about it for an application hosted elsewhere, <a href="contact.html?type=email">get in touch</a>.</p></div></details>
        <details><summary>Can we send newsletters or marketing email?</summary><div><p>No. It's for transactional and one-to-one email: receipts, resets, notifications and replies. Keeping marketing off it is how we keep its reputation, and your deliverability, clean. See the <a href="acceptable-use.html">Acceptable Use Policy</a>.</p></div></details>
        <details><summary>Do you store our email?</summary><div><p>No. Incoming email is parsed in memory and delivered to you; email you send is passed on for delivery and not kept. The delivery log keeps metadata for {EP["log_days"]} days. If you use Desk, Desk stores your mailboxes, encrypted, on our servers.</p></div></details>
        <details><summary>Where is it run?</summary><div><p>On servers in the UK, by the same team as our hosting: GhostParse is part of the same group as {COMPANY["name"]}. AI extraction, if you turn it on, uses Anthropic's Claude; see the <a href="dpa.html">DPA</a>.</p></div></details>
        <details><summary>Can we keep our existing email provider?</summary><div><p>Yes. Receiving and sending are separate: receive on a subdomain such as <code>inbound.yourapp.com</code> and keep your mailboxes where they are, or send through us and receive elsewhere.</p></div></details>
      </div>
    </div>
  </section>
""" + cta('Email that <span class="hl">just works</span>, with your hosting.', "Tell us the domains and what your application sends and receives. We'll switch it on, publish the records and check them with you.", "Switch on email", "contact.html?type=email"),
     current="email.html", crumb="Email API", parents=(("Email", "email.html"),), service="Transactional and inbound email API (GhostParse)", priority="0.8")

# ---------------------------------------------------------------- phone and meetings
page("phone.html",
     "Calls and meetings in Desk · Bring your own SIP trunk · WILDYE",
     f"Calls in and out of GhostParse Desk on your own SIP trunk and numbers at {EP['call_minute']} a minute, a website call button, and video meetings: up to 6 people free, larger ones {EP['meeting_hour']} a person-hour.",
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
     current="email.html", crumb="Calls and meetings", parents=(("Email", "email.html"),), service="Business calls and video meetings in GhostParse Desk", priority="0.7")

# ---------------------------------------------------------------- tutorials
TUTORIALS = json.loads((CONTENT / "tutorials.json").read_text())
TUT_ORDER = ["save-email-data-to-database", "test-webhooks-locally", "email-to-slack", "pydantic-email-parsing",
             "parse-inbound-email-without-aws-lambda", "migrate-from-sendgrid-inbound-parse", "migrate-from-postmark-inbound"]
assert sorted(TUT_ORDER) == sorted(TUTORIALS), "tutorials.json and TUT_ORDER differ"


def tut_nav(current: str | None) -> str:
    items = "".join(f'<li><a href="tutorial-{s}.html"{" aria-current=\"page\"" if s == current else ""}>{html.escape(TUTORIALS[s]["crumb"])}</a></li>' for s in TUT_ORDER)
    return (f'<nav class="docs-nav" aria-label="Tutorials"><a class="docs-home" href="tutorials.html">All tutorials</a>'
            f'<p class="docs-group">Tutorials</p><ul>{items}</ul>'
            f'<p class="docs-group">Reference</p><ul><li><a href="email-api.html">The email API</a></li><li><a href="{API_REF}">API reference</a></li></ul></nav>')


for i, slug in enumerate(TUT_ORDER):
    t = TUTORIALS[slug]
    body = (CONTENT / f"tutorial-{slug}.html").read_text()
    prev = TUT_ORDER[i - 1] if i else None
    nxt = TUT_ORDER[i + 1] if i + 1 < len(TUT_ORDER) else None
    pager = '<nav class="doc-pager" aria-label="More tutorials">' + (
        f'<a href="tutorial-{prev}.html"><small>Previous</small>{html.escape(TUTORIALS[prev]["crumb"])}</a>' if prev else '<span></span>') + (
        f'<a class="next" href="tutorial-{nxt}.html"><small>Next</small>{html.escape(TUTORIALS[nxt]["crumb"])}</a>' if nxt else '<span></span>') + '</nav>'
    page(f"tutorial-{slug}.html", f'{t["title"]} · WILDYE tutorials', t["description"], f"""
  <section class="page-head page-head-slim">
    <div class="wrap">
      <p class="label">{t["eyebrow"]}</p>
      <h1>{t["h1"]}</h1>
      <p class="lede">{t["lede"]}</p>
    </div>
  </section>

  <div class="wrap docs">
    {tut_nav(slug)}
    <article class="prose doc tutorial">
{body}
      {pager}
    </article>
  </div>
""", current="email.html", crumb=t["crumb"], parents=(("Email", "email.html"), ("Tutorials", "tutorials.html")), priority="0.5")

tut_cards = "".join(f'<a class="card doc-card" href="tutorial-{s}.html" data-spotlight><p class="label">{TUTORIALS[s]["eyebrow"]}</p>'
                    f'<h3>{TUTORIALS[s]["title"]}</h3><p>{TUTORIALS[s]["description"]}</p></a>' for s in TUT_ORDER)
page("tutorials.html",
     "Email API tutorials: inbound email, webhooks and parsing · WILDYE",
     "Step-by-step tutorials for the GhostParse email API: save parsed email to a database, test webhooks on localhost, email to Slack, Pydantic parsing and moving from SendGrid or Postmark.",
     f"""
  <section class="page-head">
    <div class="wrap">
      <p class="label">Tutorials</p>
      <h1>Step by step, <em>with the code</em>.</h1>
      <p class="lede">Working examples for the <a href="email-api.html">email API</a> that comes with your hosting, tested end to end. You'll need an API key from <strong>Email → API keys</strong> in your control panel.</p>
    </div>
  </section>

  <div class="wrap docs-hub">
    <div class="grid-3">{tut_cards}</div>
  </div>
""", current="email.html", crumb="Tutorials", parents=(("Email", "email.html"),), priority="0.6")

# ---------------------------------------------------------------- comparisons
COMPARISONS = json.loads((CONTENT / "comparisons.json").read_text())
ALT = {
    "sendgrid-inbound-parse-alternative": ("SendGrid Inbound Parse", "SendGrid",
        "Inbound Parse posts each email to your URL as a multipart form. GhostParse sends clean, typed JSON, signed by default, with the reply already separated from the quoted history and the sender's authentication checked for you.",
        "A SendGrid Inbound Parse alternative, included with WILDYE hosting: JSON instead of multipart form posts, signed webhooks, reply text without the quoted history, sender checks and nothing stored.",
        "mx.sendgrid.net"),
    "postmark-inbound-alternative": ("Postmark Inbound", "Postmark",
        "Postmark is a great sending service, and its inbound processing is solid. GhostParse is built around the email that comes in: it signs every webhook, pulls out the fields you need, and doesn't store a single message. And it comes with your hosting.",
        "A Postmark Inbound alternative, included with WILDYE hosting: signed JSON webhooks, reply text without the quoted history, sender verification, field extraction and nothing stored.",
        "inbound.postmarkapp.com"),
    "mailgun-routes-alternative": ("Mailgun Routes", "Mailgun",
        "Mailgun Routes match incoming email and forward it to your URL. GhostParse does that too, along with everything around it: parsing, sender checks, field extraction, routing rules and destinations.",
        "A Mailgun Routes alternative, included with WILDYE hosting: routing rules, signed JSON webhooks, sender checks, field extraction and reply text, with nothing stored.",
        "mxa.mailgun.org"),
}
ALT_CARDS = [
    ("Included with hosting", f"No separate bill: up to {EP['fair_use']} emails a month come with every WILDYE plan."),
    ("Signed, typed JSON", "Every webhook is signed (Standard Webhooks), and every field is always there: null when the email doesn't have it."),
    ("Just the reply", "<code>reply_text</code> is what the person wrote, with the quoted history and signatures removed."),
    ("Is the sender real?", "SPF, DKIM and DMARC checked for every email, with one verdict to trust, plus spam and virus checks."),
    ("Never stored", "Email is parsed in memory and delivered. We keep a short log of metadata, never the message."),
    ("Fields as well as text", "Order numbers, totals and tracking codes pulled out with rules or AI, from ready-made parsers or your own."),
    ("Route it anywhere", "Routing rules send email to your webhook, Slack, Microsoft Teams, Google Sheets or an automation tool."),
    ("Test on localhost", "The CLI streams real email to your laptop, and <code>simulate</code> fires signed test webhooks offline."),
    ("Attachments to your bucket", "Files straight to your own S3, R2, B2 or Google Cloud bucket, with download links instead of base64."),
]
for slug, (name, brand, lede, desc, old_mx) in ALT.items():
    c = COMPARISONS[slug]
    cards = "\n".join(f'        <article class="card reveal{" reveal-d" + str(i % 3) if i % 3 else ""}" data-spotlight><h3>{h}</h3><p>{b}</p></article>'
                      for i, (h, b) in enumerate(ALT_CARDS))
    specs = "".join(f"<tr><td>{dt}</td><td>{dd}</td></tr>" for dt, dd in c["specs"])
    source = c["source"] or f"From {brand}'s public pages and documentation, October 2026. Plans and prices change, so check {brand}'s site for the latest."
    faq = "\n".join(f"        <details><summary>{q}</summary><div>{a if a.startswith('<p') else '<p>' + a + '</p>'}</div></details>" for q, a in c["faq"])
    migration = (f'<p class="reveal"><a href="{c["migration"]}">The step-by-step migration, with a tested adapter for your {brand} handler →</a></p>'
                 if c["migration"] else "")
    others = " · ".join(f'<a href="{s}.html">{v[0]}</a>' for s, v in ALT.items() if s != slug)
    page(f"{slug}.html", f"{name} alternative · WILDYE", desc, f"""
  <section class="page-head">
    <div class="wrap">
      <p class="label">{name} alternative</p>
      <h1 class="reveal">The {name} alternative <em>that comes with your hosting</em>.</h1>
      <p class="lede reveal reveal-d1">{lede}</p>
      <div class="actions reveal reveal-d2"><a class="btn btn-solid btn-glow" href="contact.html?type=email">Talk to us <span class="arrow" aria-hidden="true">→</span></a><a class="btn btn-ghost" href="#switch">How to switch</a></div>
    </div>
  </section>

  <section class="band" aria-labelledby="alt-get-title">
    <div class="wrap">
      <div class="section-head center"><p class="label"><span class="no">01</span>What you get</p><h2 id="alt-get-title" class="reveal">Inbound email, <span class="hl">done properly</span>.</h2></div>
      <div class="grid-3">
{cards}
      </div>
    </div>
  </section>

  <section class="band tint" aria-labelledby="alt-about-title">
    <div class="wrap">
      <div class="section-head"><p class="label"><span class="no">02</span>About {brand}</p><h2 id="alt-about-title" class="reveal">What to know about <span class="hl">{name}</span>.</h2><p class="reveal small">{source}</p></div>
      <div class="table-wrap reveal"><table class="table"><tbody>{specs}</tbody></table></div>
    </div>
  </section>

  <section class="band" id="switch" aria-labelledby="alt-switch-title">
    <div class="wrap">
      <div class="section-head"><p class="label"><span class="no">03</span>Switching</p><h2 id="alt-switch-title" class="reveal">Move over <span class="hl">in an afternoon</span>.</h2>{migration}</div>
      <ol class="steps">
        <li class="reveal"><span class="when">Step 1</span><h3>Add your domain</h3><p>We switch email on for your account and add the domain (or a subdomain), with its DNS records published for you if the domain is on our Cloudflare.</p></li>
        <li class="reveal"><span class="when">Step 2</span><h3>Test locally first</h3><p>Run <code>npx @wildye/email-parser-cli simulate http://localhost:3000/your-endpoint</code> to see the exact payload your code will get, signed, before any mail moves.</p></li>
        <li class="reveal"><span class="when">Step 3</span><h3>Switch the MX</h3><p>Point the domain's MX record at <code>mx.ghostparse.com</code> instead of <code>{old_mx}</code>, or start with a subdomain such as <code>inbound.yourapp.com</code>.</p></li>
      </ol>
      <div class="section-head" style="margin-top: 56px;"><h3 class="reveal">Field by field</h3><p class="reveal">Where each {brand} field is in our webhook payload.</p></div>
      {c["table"]}
    </div>
  </section>

  <section class="band tint" aria-labelledby="alt-faq-title">
    <div class="wrap narrow">
      <div class="section-head center"><p class="label">Questions</p><h2 id="alt-faq-title" class="reveal">Frequently asked <span class="hl">questions</span>.</h2></div>
      <div class="faq">
{faq}
      </div>
      <p class="small reveal" style="text-align: center; margin-top: 24px;">Also compared: {others}. All the details: <a href="email-api.html">the email API</a>.</p>
    </div>
  </section>
""" + cta(f'Leave {brand} <span class="hl">behind</span>.', "Tell us which addresses you receive on today, and we'll switch email on for your account and help you move.", "Talk to us", "contact.html?type=email"),
         current="email.html", crumb=f"{name} alternative", parents=(("Email", "email.html"), ("Email API", "email-api.html")), priority="0.6")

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
