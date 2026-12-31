# Legal and policy pages. Run by build-pages.py (exec'd there, so page(), cta() and COMPANY are in scope).
# Have a solicitor review these before relying on them, and fill in the [bracketed] company details in
# COMPANY at the top of build-pages.py.

EFFECTIVE = "31 December 2026"
CO = COMPANY["name"]
EMAIL = COMPANY["email"]
MAILTO = f'<a href="mailto:{EMAIL}">{EMAIL}</a>'
ABUSE = '<a href="mailto:abuse@wildye.co.uk">abuse@wildye.co.uk</a>'


def legal_page(filename: str, crumb: str, title: str, description: str, h1: str, lede: str, sections: list[tuple[str, str, str]],
               priority: str = "0.3") -> None:
    """sections: (anchor, heading, html). A contents list is built from them."""
    toc = "".join(f'<li><a href="#{a}">{h}</a></li>' for a, h, _ in sections)
    body = "".join(f'\n      <h2 id="{a}">{h}</h2>\n{t.strip()}\n' for a, h, t in sections)
    page(filename, title, description, f"""
  <section class="page-head">
    <div class="wrap">
      <p class="label">Legal</p>
      <h1>{h1}</h1>
      <p class="lede">{lede}</p>
    </div>
  </section>

  <div class="wrap">
    <div class="prose" style="padding: clamp(40px, 6vw, 72px) 0;">
      <p class="small">Effective {EFFECTIVE}. {CO}, registered in England and Wales, company number {COMPANY["number"]}.</p>
      <h2 id="contents">Contents</h2>
      <ol>{toc}</ol>
{body}
      <p class="small">Questions about this document: {MAILTO}. See all our <a href="legal.html">legal documents</a>.</p>
    </div>
  </div>
""", crumb=crumb, priority=priority)


# ================================================================ hub
docs = [
    ("terms.html", "Terms of Service", "The agreement between your business and us for hosting, email and engineering services."),
    ("acceptable-use.html", "Acceptable Use Policy", "What you, and anyone using your services, may not do with them."),
    ("dpa.html", "Data Processing Agreement", "How we process personal data on your behalf under UK GDPR Article 28, and our sub-processors."),
    ("sla.html", "Support and service levels", "Support hours, response targets for each plan, priorities and maintenance."),
    ("privacy.html", "Privacy notice", "What personal information we collect about visitors, enquirers and customer users, and why."),
    ("cookies.html", "Cookie policy", "The few cookies and browser storage used by this website and the control panel."),
]
cards = "".join(
    f'<article class="card reveal" data-spotlight><h3><a href="{f}">{t}</a></h3><p>{d}</p></article>' for f, t, d in docs)
page("legal.html",
     "Legal and policies · WILDYE",
     f"Terms of Service, Acceptable Use, Data Processing Agreement, service levels, privacy and cookies for WILDYE hosting and email. {CO}.",
     f"""
  <section class="page-head">
    <div class="wrap">
      <p class="label">Legal</p>
      <h1>Legal and <em>policies</em>.</h1>
      <p class="lede">The documents that govern our hosting, email and engineering services, written to be read. If anything is unclear, ask us before you sign.</p>
    </div>
  </section>

  <section class="band">
    <div class="wrap">
      <div class="grid-3">{cards}</div>
    </div>
  </section>

  <section class="band tint">
    <div class="wrap narrow prose">
      <h2>Company details</h2>
      <p><strong>{CO}</strong>, trading as WILDYE.<br>
      Registered in England and Wales, company number {COMPANY["number"]}.<br>
      Registered office: {COMPANY["address"]}.<br>
      VAT number: {COMPANY["vat"]}.<br>
      Registered with the Information Commissioner's Office: {COMPANY["ico"]}.<br>
      Email: {MAILTO}</p>
      <p>All prices on this website exclude VAT, which is added at the prevailing rate.</p>
    </div>
  </section>
""", crumb="Legal", priority="0.4")


# ================================================================ terms
legal_page("terms.html", "Terms of Service",
    "Terms of Service · WILDYE",
    f"The terms on which {CO} provides managed hosting, business email and engineering services to business customers.",
    "Terms of <em>Service</em>.",
    "The agreement between your business and us. Your Order sets out what you've bought and what it costs; these terms say how it works.",
    [
    ("about", "1. About these terms", f"""
<p>1.1 These terms apply to every service provided by <strong>{CO}</strong> (company number {COMPANY["number"]}, registered office {COMPANY["address"]}), trading as WILDYE (<strong>we</strong>, <strong>us</strong>), to the business named in an Order (<strong>you</strong>).</p>
<p>1.2 The <strong>Agreement</strong> is made up of: your Order (the quote, proposal or order form you accept, including anything you choose in the control panel's Billing page); these terms; the <a href="acceptable-use.html">Acceptable Use Policy</a>; the <a href="sla.html">Support and service levels</a>; and the <a href="dpa.html">Data Processing Agreement</a>. If they conflict, they take priority in that order, except that the Data Processing Agreement wins on anything about personal data.</p>
<p>1.3 <strong>Business use only.</strong> Our hosting, email and other Services are for business use only. By accepting an Order you confirm that you're acting for a business (such as a company, partnership, sole trader, charity or public body) and not as a consumer, and that you have authority to bind it. You mustn't use the Services for personal, family or household purposes, such as a personal website or personal email, and you must make sure your Users don't either. If they're used that way, we may end the affected Services by giving you 30 days' notice.</p>
<p>1.4 The Agreement starts when you accept an Order in writing (including by email, by signing, or by setting up payment in the control panel), or when we first provide a service, whichever is first.</p>
"""),
    ("definitions", "2. Words we use", """
<ul>
<li><strong>Services</strong>: what your Order describes, which may include managed hosting, sending email from your sites and applications, Desk business email, calls and meetings in Desk, migrations (moving in), engineering time and add-ons.</li>
<li><strong>Platform</strong>: our servers, network, control panel and the software we run on them.</li>
<li><strong>Customer Data</strong>: the code, databases, files, email, messages and other content you or your users put on the Platform.</li>
<li><strong>Users</strong>: anyone you give access to the Services or the control panel, and anyone who uses your applications or mailboxes.</li>
<li><strong>Business Day</strong>: Monday to Friday, except bank holidays in England.</li>
</ul>
"""),
    ("services", "3. What we provide", """
<p>3.1 We'll provide the Services with reasonable skill and care, using engineers who know what they're doing, and in line with the <a href="sla.html">Support and service levels</a> for your plan.</p>
<p>3.2 For managed hosting this includes: running and patching the operating system, web server, PHP and databases we provide; the firewall, TLS certificates and Cloudflare configuration we manage; backups on the schedule for your plan; monitoring; and support from our engineers.</p>
<p>3.3 Your application code is yours. We'll help with it where your plan or engineering time allows, but we aren't responsible for faults in your code, your third-party packages or services you connect to.</p>
<p>3.4 We may change how the Platform is built (for example, the servers, software versions or providers we use) as long as the change doesn't materially reduce the Services. Where a change needs anything from you, such as moving off a PHP version that has reached end of life, we'll give you reasonable notice, normally at least 60 days.</p>
<p>3.5 <strong>Migrations.</strong> If your Order includes moving in, we'll follow the plan agreed with you. You're responsible for giving us access to your existing services and for checking your application on our Platform before the switch.</p>
"""),
    ("email", "4. Email, calls and meetings", """
<p>4.1 Business email (Desk) is optional and only provided where your Order includes it. Hosting with us doesn't require you to use our email; where you keep another provider, we'll carry your email DNS records across as part of a migration.</p>
<p>4.2 <strong>Desk is not traditional email hosting.</strong> Email your domains receive is processed by our mail service and stored, encrypted, in Desk's database. It isn't kept in mailboxes on a mail server. Desk doesn't provide IMAP, POP3, Exchange or SMTP access to mailboxes, so it can't be used with Outlook, Apple Mail, Thunderbird, Gmail, the mail apps on phones, or any other software that connects to a mailbox. Your Users read and send email in Desk itself, in a web browser or as an app installed from it on phones and computers. Calendars can be subscribed to from other calendar apps.</p>
<p>4.3 <strong>Moving email out of Desk.</strong> Because Desk isn't a mailbox server, other providers can't copy email out of it directly, for example with IMAP migration tools. Instead, your administrators can download each mailbox's folders as .mbox files, and any single email as an .eml file, under Settings → Export email. These are standard formats that most email providers' import tools and email programs read. Each email is rebuilt from what Desk stores (senders, recipients, subject, text, formatting and attachments), so it reads the same, but technical headers from its original delivery aren't kept. If you'd rather, we'll write every mailbox to files for you.</p>
<p>4.4 You're responsible for how your Users use mailboxes, for keeping sign-in methods (passkeys, authenticators) safe, and for complying with the law on sending email, including the Privacy and Electronic Communications Regulations. Bulk or unsolicited email is not allowed (see the Acceptable Use Policy).</p>
<p>4.5 We may hold or refuse to deliver outgoing email that we reasonably believe is spam, malicious or likely to harm the reputation of our sending infrastructure, and will tell you when we do.</p>
<p>4.6 Desk encrypts mail, contacts and files in its database with a key held in its settings. If you hold that key yourself and lose it, stored messages can't be recovered by anyone, including us.</p>
<p>4.7 <strong>Sending email.</strong> Sending email from the sites and applications we host, through our email API, is included with hosting plans, for transactional and one-to-one email only (such as receipts, password resets, notifications and replies), up to 250,000 emails a month for each account unless your Order says otherwise. If you regularly need more, we'll agree a charge with you before applying it. Email you send is passed on for delivery and isn't kept by us. Email your domains receive is delivered to Desk; we don't offer receiving email into your own applications unless your Order says so. New accounts may send a limited number of emails a day for their first month, and we may pause an account's sending automatically if too many of its emails bounce, draw complaints or are refused by our checks. Receiving carries on while sending is paused, and we'll tell you why.</p>
<p>4.8 <strong>Calls on your own SIP trunk.</strong> If you connect a SIP trunk to Desk, your SIP provider supplies your phone numbers and carries your calls under your own agreement with them; we are not your telephone provider. You're responsible for everything your provider charges you, including for every call made from Desk through your trunk (whoever in your organisation makes it, and whether or not you authorised it); for keeping your provider account and SIP password secure; for who in your organisation may make calls; for showing only caller ID numbers that are yours; and for complying with the law on calls, including the Privacy and Electronic Communications Regulations, Ofcom's rules on nuisance and silent calls and caller ID, and the law on recording calls. We charge per minute for calls we pass to and from Desk, at the price in your Order or on our <a href="pricing.html#email">pricing page</a>, whether or not a call reached who you meant it to. Calls stop when your monthly minutes limit is reached, and you can change that limit. We may block numbers or destinations commonly used for fraud (such as premium-rate and satellite numbers), limit how many calls are made, and turn off a trunk or calls out without notice if we suspect fraud, misuse or a risk to our service or others.</p>
<p>4.9 <strong>Emergency calls.</strong> We pass calls to emergency numbers (such as 999 and 112) to your provider and never charge for them, but whether they connect, and the location they give, depends on your provider and your internet connection, and they won't work if our service or your connection is down. Desk is not a replacement for a phone line: keep another way to call the emergency services.</p>
<p>4.10 <strong>Meetings.</strong> Meetings of up to 6 people in Desk are included. Larger meetings are charged per person-minute at the price in your Order or on our pricing page, up to a monthly spending limit you can change.</p>
"""),
    ("your-obligations", "5. What we need from you", """
<p>5.1 You'll:</p>
<ul>
<li>use the Services lawfully and in line with the <a href="acceptable-use.html">Acceptable Use Policy</a>, and make sure your Users do;</li>
<li>keep control panel accounts, SSH keys, API tokens, deploy keys and passwords secure, and tell us straight away if you think any have been compromised;</li>
<li>give us accurate information, and the co-operation, access and decisions we reasonably need to provide the Services;</li>
<li>make sure you have the rights and permissions needed for us to host and process Customer Data;</li>
<li>keep your own copy of anything you can't afford to lose (see clause 8).</li>
</ul>
<p>5.2 You're responsible for everything done through accounts and credentials you or your Users hold.</p>
"""),
    ("charges", "6. Charges and payment", """
<p>6.1 Charges are set out in your Order and, for add-ons switched on in the control panel, in the price shown before you confirm. <strong>All prices exclude VAT</strong>, which is added at the prevailing rate.</p>
<p>6.2 Plans and add-ons are invoiced monthly or annually in advance. Usage-based charges (such as burst server-hours, call minutes and large meetings) and engineering time are invoiced in arrears. Add-ons switched on or off part-way through a period are charged or credited pro rata.</p>
<p>6.3 Invoices are payable when issued, by Bacs Direct Debit or card through our payment provider, Stripe, unless your Order says otherwise.</p>
<p>6.4 If a payment fails we'll tell you by email, and keep your sites running while you put it right. If an invoice is still unpaid: (a) 7 days after it fell due, we'll send you a reminder; (b) 14 days after, we'll suspend your sites (visitors see a holding page, and nothing is deleted), pause paid add-ons such as warm standbys and frequent backups, and make Desk read-only; (c) 23 days after, we'll send you a final notice; (d) 30 days after, and at least 3 days after the final notice, we'll take a final backup of each site, then delete your sites and their databases from the Platform. We keep the final backups for 90 days, then delete them. Paying at any point before (d) brings everything back within minutes. We don't switch off security features because of late payment. If you're in a dispute with us about an invoice in good faith, tell us and we'll pause these steps while we sort it out.</p>
<p>6.5 We may charge interest and compensation on late payments under the Late Payment of Commercial Debts (Interest) Act 1998.</p>
<p>6.6 We may change our prices by giving you at least 60 days' written notice. A change takes effect from the start of your next billing period after the notice ends, or, if you're within a Minimum Term, from the end of that term. If you don't accept a change, you may end the affected Services by notice before it takes effect.</p>
"""),
    ("term", "7. Term, renewal and ending the Agreement", """
<p>7.1 Each Service runs for the <strong>Minimum Term</strong> in your Order, then continues month to month (or year to year if you pay annually) until either of us ends it. Unless your Order says otherwise, the Minimum Term is one month for Essential and Production plans, add-ons, and business email, and 12 months for Critical plans. Paying annually in advance makes the Minimum Term 12 months.</p>
<p>7.2 Either of us may end a Service by giving at least 30 days' written notice, taking effect at the end of the billing period in which the notice period ends, but not before the end of any Minimum Term. Email <a href="mailto:hello@wildye.co.uk">hello@wildye.co.uk</a> to give notice.</p>
<p>7.3 If you end a Service before the end of its Minimum Term (other than under clause 7.4), the charges for the rest of the Minimum Term remain payable.</p>
<p>7.4 Either of us may end the Agreement straight away by written notice if the other: commits a material breach that can't be put right, or isn't put right within 30 days of being asked; or becomes insolvent, enters administration or liquidation (other than for a solvent reorganisation), or stops trading.</p>
<p>7.5 We may also end or suspend Services under the Acceptable Use Policy, or under clause 6.4.</p>
<p>7.6 One-off charges already incurred, including migration fees for work started, are not refundable. Charges paid in advance for a period after the Agreement ends because of our breach will be refunded pro rata.</p>
<p>7.7 When a Service ends (because either of us ended it, or under clause 6.4), the sites it covers are suspended at the end of the last period paid for, and deleted, with their databases, 30 days later, after a final backup that we keep for 90 days. We'll email you when they're suspended, and send a final notice at least 7 days before they're deleted.</p>
"""),
    ("data", "8. Your data, backups and leaving", """
<p>8.1 Customer Data belongs to you. You give us the right to host, copy, transmit and process it only as needed to provide the Services, and as set out in the <a href="dpa.html">Data Processing Agreement</a>.</p>
<p>8.2 We back up Customer Data on the schedule for your plan and keep backups for the retention period your plan or add-ons provide. Backups are encrypted before they leave the server. Backups are a safeguard, not a guarantee: we can't promise a backup will contain every change up to a given moment, so keep your own copy of anything critical.</p>
<p>8.3 When the Agreement ends, you can download your code, databases and files for 30 days, as backups from the control panel, or by asking us. For Desk, during those 30 days your administrators can download stored email as .mbox and .eml files (see clause 4.3), contacts as .vcf files and calendars as .ics files, or ask us for the files. We'll help with the move out at our standard engineering rates if you'd like. After that we'll delete Customer Data from the Platform, and remaining copies in backups expire on their normal retention schedule. If you ask us to delete data sooner, we will.</p>
"""),
    ("suspension", "9. Suspension", """
<p>9.1 We may suspend all or part of the Services without notice if we reasonably believe it's needed to: protect the Platform, other customers or the public from a security threat or an attack; stop a serious breach of the Acceptable Use Policy; or comply with the law or a court or regulator.</p>
<p>9.2 We'll suspend only as much as necessary, tell you as soon as we can and why, and restore the Services as soon as the reason has gone.</p>
"""),
    ("ip", "10. Intellectual property", """
<p>10.1 You keep all rights in Customer Data and your applications. We keep all rights in the Platform, our software, documentation and anything we develop that isn't specific to you.</p>
<p>10.2 Work we do specifically for you under engineering time (such as changes to your code or configuration) belongs to you once it has been paid for.</p>
"""),
    ("confidentiality", "11. Confidentiality", """
<p>11.1 Each of us will keep the other's confidential information confidential, use it only for the Agreement, and share it only with people who need it for the Agreement and are bound by confidentiality, or where the law requires. This continues for five years after the Agreement ends.</p>
<p>11.2 Our engineers access Customer Data only to provide the Services, to deal with a support request, to keep the Platform secure, or where the law requires.</p>
"""),
    ("liability", "12. Liability", """
<p>12.1 Nothing in the Agreement limits liability for death or personal injury caused by negligence, for fraud or fraudulent misrepresentation, or for anything else that can't be limited by law.</p>
<p>12.2 Subject to clause 12.1, neither of us is liable to the other for: loss of profits, revenue, business, goodwill or anticipated savings; or any indirect or consequential loss; in each case however it arises.</p>
<p>12.3 Subject to clause 12.1, each party's total liability arising from or in connection with the Agreement in any 12-month period is limited to the total charges paid and payable by you in that 12-month period. This limit doesn't apply to your obligation to pay our charges.</p>
<p>12.4 We aren't liable for loss or corruption of Customer Data except to the extent it's caused by our breach of the Agreement. In that case our responsibility is to restore the most recent available backup, and clause 12.3 applies to anything further.</p>
<p>12.5 We aren't liable for any failure to connect a call, including an emergency call, caused by your SIP provider, your internet connection or equipment, or anything outside our reasonable control, nor for charges your SIP provider makes for calls made through your trunk.</p>
<p>12.6 Except as set out in the Agreement, all warranties and conditions implied by law are excluded to the fullest extent permitted.</p>
<p>12.7 You'll indemnify us against claims by third parties arising from Customer Data, or from your or your Users' breach of the Acceptable Use Policy.</p>
"""),
    ("force-majeure", "13. Events outside our control", """
<p>Neither of us is responsible for delay or failure caused by events beyond reasonable control, including failures of the wider internet, power or third-party networks we don't control, large-scale attacks that our providers can't absorb, fire, flood, war, government action or pandemic. The affected party will tell the other and do what it reasonably can to limit the effect. This doesn't excuse paying charges for Services actually provided.</p>
"""),
    ("subcontractors", "14. Suppliers and subcontractors", """
<p>We use carefully chosen suppliers to provide parts of the Services, such as data centres, Cloudflare and Stripe, listed in the <a href="dpa.html#sub-processors">Data Processing Agreement</a>. We remain responsible for the Services they help us provide.</p>
"""),
    ("general", "15. General", """
<p>15.1 <strong>Changes to these terms.</strong> We may update these terms, the Acceptable Use Policy or the Support and service levels, and will give you at least 30 days' notice by email of any change that materially affects you. If a change materially disadvantages you, you may end the affected Services without charge before it takes effect. Changes needed for legal or security reasons may take effect sooner.</p>
<p>15.2 <strong>Notices</strong> must be in writing. Email is fine: to <a href="mailto:hello@wildye.co.uk">hello@wildye.co.uk</a> for us, and to the contact email in your Order (or control panel account) for you.</p>
<p>15.3 <strong>Transfer.</strong> Neither of us may transfer the Agreement without the other's consent, which won't be unreasonably withheld, except that we may transfer it to a company that takes over our business.</p>
<p>15.4 <strong>Whole agreement.</strong> The Agreement is the whole agreement between us about its subject. Neither of us has relied on anything not written in it. Terms in your purchase orders or other documents don't apply.</p>
<p>15.5 If any part of the Agreement is found unenforceable, the rest still applies. Not enforcing a right straight away doesn't waive it. No one other than you and us has rights under the Agreement.</p>
<p>15.6 <strong>Law.</strong> The Agreement and any dispute about it are governed by the law of England and Wales, and the courts of England and Wales have exclusive jurisdiction. We'd always rather sort things out by talking first.</p>
"""),
    ])


# ================================================================ acceptable use
legal_page("acceptable-use.html", "Acceptable Use Policy",
    "Acceptable Use Policy · WILDYE",
    "What you and your users may not do with WILDYE hosting and email, how we handle abuse reports, and what happens if the policy is broken.",
    "Acceptable Use <em>Policy</em>.",
    "Our platform is shared infrastructure with a reputation to keep. This policy applies to you, your users and anyone using your applications or mailboxes.",
    [
    ("business", "1. Business use only", """
<p>Our hosting and email are for business use only. Personal, family and household use isn't allowed: no personal websites, blogs or personal email accounts, and no mailboxes for family members or friends. Sole traders and small businesses are welcome, as long as the services are used for the business.</p>
"""),
    ("illegal", "2. Nothing unlawful", """
<p>You may not use the Services to store, send, publish or link to anything that is unlawful in the UK or where it's accessed, including:</p>
<ul>
<li>child sexual abuse material (which we report to the police and the Internet Watch Foundation without notice);</li>
<li>material that infringes copyright, trade marks or other intellectual property rights;</li>
<li>material that is defamatory, harassing, threatening, or that incites violence or hatred;</li>
<li>terrorist content, or the sale of illegal goods or services;</li>
<li>personal data processed in breach of data protection law.</li>
</ul>
"""),
    ("security", "3. Security and abuse", """
<p>You may not use the Services to:</p>
<ul>
<li>gain or attempt to gain unauthorised access to any system, account or data, including ours and other customers';</li>
<li>scan, probe or test the security of systems you don't own, or our Platform, without our written agreement (we're happy to agree reasonable penetration tests of your own application);</li>
<li>host or distribute malware, phishing pages, or command-and-control services;</li>
<li>take part in denial-of-service attacks, or run open proxies, open relays or anonymising services;</li>
<li>work around our firewall, rate limits, resource limits or billing measurement.</li>
</ul>
"""),
    ("email", "4. Email", """
<ul>
<li>No unsolicited bulk or commercial email (spam), and no email to purchased or harvested lists.</li>
<li>Marketing email only to people who have agreed to receive it, with a working unsubscribe, as the Privacy and Electronic Communications Regulations require.</li>
<li>No forged headers or sender addresses, and no sending from domains you don't control.</li>
<li>Mailboxes are for people and the business systems that need them. Mass mailing belongs on a dedicated email marketing service, which you can connect to your domain.</li>
<li>The email API is for transactional and one-to-one email only. No newsletters, marketing campaigns, cold outreach or other bulk email through it, even to people who agreed to receive it.</li>
<li>No working around our sending limits or checks, for example by spreading a bulk send across many requests, accounts or domains, or by adding bulk-mail headers.</li>
</ul>
<p>Email you send is checked automatically before it leaves, by software on our own servers (no person reads it): we refuse email that looks like spam, links to sites on phishing or spam blocklists, or contains malware, and we compare a fingerprint of each email's content (not the content itself) to notice the same email going to many people. We look at metadata such as volumes, bounces and complaints to enforce this policy, and read the content of email only to investigate abuse reported to us or where the law requires.</p>
"""),
    ("calls", "5. Calls", """
<ul>
<li>No nuisance, silent or abandoned calls, robocalls or automated dialling, and no calls that break Ofcom's rules or the Privacy and Electronic Communications Regulations.</li>
<li>Only show caller ID numbers that belong to you.</li>
<li>No calls intended to generate revenue for you or anyone else (such as calls to premium-rate or "traffic pumping" numbers), and no reselling of calls.</li>
<li>Record calls only where the law allows, and tell people when you do.</li>
</ul>
"""),
    ("resources", "6. Fair use of resources", """
<ul>
<li>No cryptocurrency mining, and no use of the Platform as general file storage, a backup target for other systems, or a content distribution network for large media files unless your Order includes it.</li>
<li>Applications should not degrade the Platform for others. If yours does, for example through runaway processes or abnormal disk use, we'll contact you to agree a fix, and may restrict the part causing the problem in the meantime.</li>
<li>On shared hosting, each site has a fair share of the server: PHP workers, memory, CPU, processes, disk space, database connections and email sent an hour. The panel shows each site's use. A site that keeps needing more should move to a larger plan or a server of its own, and we'll help.</li>
<li>Sites send email through our email service, not directly: outgoing connections to port 25 are blocked on shared hosting.</li>
</ul>
"""),
    ("reporting", "7. Reporting abuse", f"""
<p>Report abuse to {ABUSE} with as much detail as you can: URLs, full email headers, times and IP addresses. We acknowledge every report within one working day, and look at it. Phishing, malware, spam sent from our network and attacks coming from it are dealt with within 4 hours, at any time of day: we take down or suspend what's causing it first, and talk to the customer afterwards. Other reports are dealt with within 2 working days. We tell whoever reported it what we did, unless the law stops us.</p>
<p>For copyright complaints, include the work concerned, where it appears, and a statement that you own it or are authorised to act for the owner. We pass the complaint to our customer and, where the content is clearly infringing, remove it.</p>
"""),
    ("enforcement", "8. What happens if the policy is broken", """
<p>If we become aware of a breach, we'll normally contact you and give you a reasonable time to fix it. Where the breach is serious, illegal, or puts the Platform, other customers or the public at risk, we may remove the content or suspend the affected service immediately and tell you afterwards. Repeated or serious breaches may lead us to end the Agreement. We co-operate with law enforcement where the law requires.</p>
"""),
    ])


# ================================================================ DPA
legal_page("dpa.html", "Data Processing Agreement",
    "Data Processing Agreement · WILDYE",
    "WILDYE's Data Processing Agreement under UK GDPR Article 28: how we process personal data for customers, security, sub-processors and transfers.",
    "Data Processing <em>Agreement</em>.",
    "When your applications and mailboxes hold personal data, you're the controller and we're your processor. This agreement covers what UK GDPR Article 28 requires. It forms part of our Terms of Service.",
    [
    ("scope", "1. Scope and roles", f"""
<p>1.1 This agreement applies where {CO} processes personal data on your behalf in providing the Services. You are the controller and we are the processor. Words such as <em>controller</em>, <em>processor</em>, <em>personal data</em>, <em>personal data breach</em> and <em>data subject</em> have the meanings in the UK GDPR.</p>
<p>1.2 <strong>Data protection law</strong> means the UK GDPR, the Data Protection Act 2018, the Privacy and Electronic Communications Regulations, and, where it applies to you, the EU GDPR.</p>
<p>1.3 For personal data we handle for our own purposes, such as your account contacts and billing, we're a controller and our <a href="privacy.html">privacy notice</a> applies instead.</p>
"""),
    ("details", "2. Details of the processing", """
<ul>
<li><strong>Subject matter and duration:</strong> providing the Services, for the length of the Agreement and until Customer Data is deleted under the Terms of Service.</li>
<li><strong>Nature and purpose:</strong> hosting, storing, backing up, transmitting, securing, monitoring and supporting your applications, databases, files and email; receiving, checking and delivering email for your domains to Desk, and sending email for you through our email API; and passing calls and meetings to and from Desk.</li>
<li><strong>Types of personal data:</strong> whatever you or your Users put on the Platform, typically names, contact details, account and transaction data, the content of email and documents, and IP addresses and other identifiers in logs; for email we send or receive for you, the senders, recipients, headers, content and attachments of each email while it's processed; for calls, the numbers called and calling, times and durations, and the audio while a call is connected.</li>
<li><strong>Data subjects:</strong> your Users, customers, employees, contacts, correspondents and website visitors.</li>
<li><strong>Special category data:</strong> only if you choose to store it, in which case you're responsible for having a lawful basis and telling us if extra measures are needed.</li>
</ul>
"""),
    ("obligations", "3. Our obligations", """
<p>We will:</p>
<ul>
<li>process the personal data only on your documented instructions, which are the Agreement and your use of the Services, unless the law requires otherwise (in which case we'll tell you first if the law allows);</li>
<li>tell you if we think an instruction breaks data protection law;</li>
<li>make sure everyone authorised to process the personal data is bound by confidentiality;</li>
<li>take the security measures in section 4;</li>
<li>help you, taking into account the nature of the processing, to respond to data subjects exercising their rights, and with security, breach notification, data protection impact assessments and consultation with the ICO;</li>
<li>at the end of the Services, delete the personal data (or return it, if you ask during the 30-day exit period) in line with the Terms of Service, unless the law requires us to keep it;</li>
<li>make available the information needed to show we comply with this agreement, and allow audits as set out in section 7.</li>
</ul>
"""),
    ("security", "4. Security measures", """
<p>The technical and organisational measures we take include:</p>
<ul>
<li><strong>Encryption in transit:</strong> TLS 1.3 with post-quantum key agreement (X25519MLKEM768) from browsers to our edge (the WILDYE Firewall, or Cloudflare as the backup) and from the edge to our servers, which accept only our edge servers and Cloudflare and require their key or client certificate; encrypted connections between our servers.</li>
<li><strong>Encryption at rest:</strong> backups are encrypted before they leave the server; Desk encrypts messages, contacts and files in its database.</li>
<li><strong>Minimal email retention:</strong> email we receive for you is checked in memory and not kept by our mail service once delivered to Desk, and email you send isn't kept once passed on; the delivery log keeps metadata only (message ID, the sender's domain, outcome and size) for up to 90 days, never subjects, bodies, attachments or senders' addresses. Webhooks are signed so you can verify them.</li>
<li><strong>Isolation:</strong> each site runs as its own system user with its own PHP pool; databases and Redis are private to each site and password protected.</li>
<li><strong>Access control:</strong> control panel access requires two-factor authentication or passkeys for administrators; SSH by key only; least-privilege access for engineers; an audit log of administrative actions.</li>
<li><strong>Protection:</strong> the WILDYE Firewall, our own edge servers in front of every site, with rules, rate limits, a browser check under attack and automatic banning of abusive addresses (Cloudflare applies the same rules when it stands in); a web application firewall (ModSecurity with the OWASP Core Rule Set) on every site; and behavioural probe detection.</li>
<li><strong>Edge records:</strong> the edge passes requests to your site without keeping them. For requests it blocks, challenges or would have stopped, it records the time, IP address, method, host, path and user agent, used only to protect the Platform and shown in your control panel; a sample of these is kept for up to 90 days. A visitor who passes its browser check gets a cookie (<code>wfw_pass</code>) that lasts an hour and holds no personal data beyond a check of their network. Country and network lookups use databases held on our own servers.</li>
<li><strong>Resilience:</strong> nightly off-site backups (more frequent on request), with database replication and automatic failover on plans that include it, and disaster-recovery tests on Critical.</li>
<li><strong>Maintenance:</strong> regular security patching of operating systems and software we manage.</li>
</ul>
"""),
    ("sub-processors", "5. Sub-processors", f"""
<p>5.1 You give general authorisation for us to use sub-processors. We'll impose data protection terms on each that are no less protective than this agreement, and remain responsible to you for them.</p>
<p>5.2 Our current sub-processors are:</p>
<div class="table-wrap"><table class="table">
<thead><tr><th>Sub-processor</th><th>What it does</th><th>Location</th></tr></thead>
<tbody>
<tr><td>Krystal Hosting Ltd (Katapult)</td><td>Cloud servers, including the edge servers that run the WILDYE Firewall; network-level DDoS filtering; DNS hosting for domains we move there; object storage for backups</td><td>UK (London)</td></tr>
<tr><td>Cloudflare, Inc.</td><td>The backup edge: DNS, TLS, firewall, rate limiting and caching for a site when our edge servers aren't answering, for sites still being moved to the WILDYE Firewall, and DNS for domains it still hosts</td><td>Global network; UK and US</td></tr>
<tr><td>GhostParse (WILDYE LIMITED is its parent company)</td><td>Sending and receiving email for Desk mailboxes, sending for hosted sites and applications, and platform alerts; passing calls and large meetings to and from Desk. On Krystal (Katapult) servers</td><td>UK (London)</td></tr>
<tr><td>Stripe Payments Europe, Ltd.</td><td>Payments and invoicing (account and billing contacts only)</td><td>Ireland, UK and US</td></tr>
</tbody></table></div>
<p>Your own SIP provider is not our sub-processor: we pass calls to it on your instructions, under your own terms with it.</p>
<p>5.3 We'll tell you at least 30 days before adding or replacing a sub-processor, by email or by updating this page with notice to you. If you object on reasonable data protection grounds, we'll discuss it with you in good faith; if we can't resolve it, you may end the affected Services without penalty.</p>
"""),
    ("transfers", "6. International transfers", """
<p>Your hosted data is stored on servers in the UK. The WILDYE Firewall runs on our own edge servers in the UK. Some sub-processors process data outside the UK: Cloudflare, in transit, while a site is served through it, and Stripe for billing contacts. Where personal data is transferred outside the UK, we make sure it's protected by adequacy regulations, the UK International Data Transfer Agreement or Addendum, or another lawful transfer mechanism.</p>
"""),
    ("audits", "7. Information and audits", """
<p>We'll answer reasonable written questions about our security and processing. If that isn't enough to show compliance, you may audit us, or appoint an independent auditor bound by confidentiality, once a year on at least 30 days' notice, during Business Days, in a way that doesn't compromise other customers' data or our security. You pay the costs of an audit, including our reasonable time, unless it reveals a material breach by us.</p>
"""),
    ("breaches", "8. Personal data breaches", f"""
<p>We'll tell you without undue delay, and in any case within 48 hours, after becoming aware of a personal data breach affecting your personal data. We'll give you the information we have (what happened, the data and people likely affected, likely consequences and what we're doing about it) and update you as we learn more, so you can meet your own obligation to notify the ICO within 72 hours where needed.</p>
"""),
    ("liability", "9. Liability and precedence", """
<p>The limits of liability in the Terms of Service apply to this agreement. If this agreement and the rest of the Agreement conflict on personal data, this agreement wins.</p>
"""),
    ])


# ================================================================ SLA
legal_page("sla.html", "Support and service levels",
    "Support and service levels · WILDYE",
    "How to get support from WILDYE, support hours, response targets for Essential, Production and Critical, priorities and planned maintenance.",
    "Support and <em>service levels</em>.",
    "Who answers, how quickly, and what counts as urgent. Your plan sets your response targets; the engineers who built the platform do the answering.",
    [
    ("contact", "1. How to reach us", f"""
<p>Email {MAILTO} with your company name, the site or mailbox affected, and what you're seeing. Critical plan customers also get an emergency phone number for out-of-hours P1 incidents, given in their onboarding pack.</p>
"""),
    ("hours", "2. Support hours", """
<p><strong>Business hours</strong> are 09:00 to 17:00 UK time on Business Days (Monday to Friday, excluding bank holidays in England). Critical plans are covered 24 hours a day, 7 days a week for P1 and P2 incidents.</p>
"""),
    ("priorities", "3. Priorities", """
<div class="table-wrap"><table class="table">
<thead><tr><th>Priority</th><th>Meaning</th></tr></thead>
<tbody>
<tr><td>P1 Critical</td><td>A production site or mailbox service is down, or there's an active security incident, with no workaround.</td></tr>
<tr><td>P2 High</td><td>A production service is seriously degraded (for example, very slow, or a key feature failing) or at imminent risk.</td></tr>
<tr><td>P3 Normal</td><td>A problem with a limited impact, a staging issue, or a configuration change.</td></tr>
<tr><td>P4 Low</td><td>Questions, advice and planned work.</td></tr>
</tbody></table></div>
<p>We'll agree the priority with you. If we disagree, we'll treat it at the higher priority until it's clear.</p>
"""),
    ("response", "4. Response targets", """
<p>A response means an engineer has looked at your request and replied, not an automated acknowledgement. Times run within the support hours for your plan.</p>
<div class="table-wrap"><table class="table">
<thead><tr><th></th><th class="c">Essential</th><th class="c">Production</th><th class="c">Critical</th></tr></thead>
<tbody>
<tr><td>P1 Critical</td><td class="c">Next business-hours response, prioritised</td><td class="c">4 business hours</td><td class="c">1 hour, 24/7</td></tr>
<tr><td>P2 High</td><td class="c">1 Business Day</td><td class="c">4 business hours</td><td class="c">1 hour, 24/7</td></tr>
<tr><td>P3 Normal</td><td class="c">2 Business Days</td><td class="c">1 Business Day</td><td class="c">4 business hours</td></tr>
<tr><td>P4 Low</td><td class="c">3 Business Days</td><td class="c">2 Business Days</td><td class="c">1 Business Day</td></tr>
</tbody></table></div>
<p>Response targets are targets for reasonable effort, not guarantees of a fix within that time. If your Order includes service credits, they're set out there.</p>
"""),
    ("monitoring", "5. Monitoring and incidents", """
<p>We monitor every server and site around the clock and are alerted automatically to failures, including outside business hours. On plans with several servers, load balancing and database failover act automatically within minutes, without waiting for an engineer. After any P1 incident we'll send a written summary of what happened and what we've changed.</p>
"""),
    ("maintenance", "6. Planned maintenance", """
<p>Security patches are applied regularly, normally without any interruption. Where maintenance could affect your service, we'll give you at least 5 Business Days' notice and do it at a quiet time. Urgent security fixes may be applied with shorter notice.</p>
"""),
    ("included", "7. What's included", """
<p>Included in every plan: the platform itself, its security and patching, backups and restores, DNS and TLS, and help with deployments, configuration and platform questions. Work on your application code, performance tuning of your code, and projects beyond your plan are charged as engineering time (£95 an hour plus VAT) after we've agreed it with you.</p>
"""),
    ])


# ================================================================ privacy
legal_page("privacy.html", "Privacy",
    "Privacy notice · WILDYE",
    f"How {CO} handles personal information: website visitors, enquiries, customer accounts, billing and support. No tracking or advertising cookies.",
    "Privacy <em>notice</em>.",
    "The short version: this site doesn't track you or use advertising cookies, and we only use your information to answer you and look after your account.",
    [
    ("who", "1. Who we are", f"""
<p>{CO} (company number {COMPANY["number"]}, registered office {COMPANY["address"]}), trading as WILDYE, is the controller for the information described in this notice, and is registered with the Information Commissioner's Office under number {COMPANY["ico"]}. Contact us about your personal information at {MAILTO}.</p>
<p>When our customers host applications or email with us, they decide what personal data those hold. For that data we act as their processor under our <a href="dpa.html">Data Processing Agreement</a>, and the customer's own privacy notice applies.</p>
"""),
    ("collect", "2. What we collect and why", """
<h3>Visiting this website</h3>
<p>This website and our platform sit behind the WILDYE Firewall, our own edge servers in the UK, with Cloudflare standing in if they're unavailable. Like any web server, ours record basic request logs: your IP address, the page requested, the time and your browser's user-agent. We use them to keep the site running and secure, including blocking abusive traffic. They're deleted automatically within eight weeks. The firewall doesn't keep ordinary visits; if it blocks or challenges a request, it records the same details so we can stop attacks. When Cloudflare is standing in, it records them too. The site has no analytics, advertising or tracking tags, and fonts and images come from our own server. See the <a href="cookies.html">cookie policy</a>.</p>
<h3>Contacting us</h3>
<p>If you fill in our contact form or email us, we receive what you send: your name, email address and message, and your company, application URL and choices if you add them. We use them to reply and, if you go ahead, to set up your service.</p>
<h3>Customers and their users</h3>
<ul>
<li><strong>Account details:</strong> names, work email addresses and roles of people with control panel access, and contact details for billing and support.</li>
<li><strong>Security data:</strong> sign-in records, two-factor and passkey registrations (we store only what's needed to check a sign-in, never your biometrics), and an audit log of actions in the control panel with IP addresses.</li>
<li><strong>Billing:</strong> company name, address, VAT number, invoices and payment status. Card and bank details go directly to Stripe; we never see them.</li>
<li><strong>Support:</strong> the messages you send us and our notes on them.</li>
<li><strong>Usage:</strong> counts of emails sent and received, and the minutes of calls and large meetings, to bill for them and enforce limits. The content of your email and calls is your data, handled under the <a href="dpa.html">Data Processing Agreement</a>.</li>
</ul>
"""),
    ("basis", "3. Our lawful bases", """
<ul>
<li><strong>Contract:</strong> to provide and bill for services to your organisation, or take steps you've asked for before a contract.</li>
<li><strong>Legitimate interests:</strong> to answer enquiries, keep our website and platform secure, prevent fraud and abuse, and improve our services. We've balanced these against your rights; ask us for details.</li>
<li><strong>Legal obligation:</strong> to keep accounting and tax records, and respond to lawful requests.</li>
</ul>
<p>We don't send marketing email unless you've asked for it, and we don't use automated decision-making that has legal or similar effects on you.</p>
"""),
    ("sharing", "4. Who we share it with", """
<p>Only the suppliers who help us run the business, under contracts that protect your data:</p>
<ul>
<li><strong>Krystal (Katapult)</strong>, our UK data centre, which runs our servers, including the WILDYE Firewall's edge servers, and stores backups;</li>
<li><strong>Cloudflare</strong>, which stands in front of this website and our platform when our own edge servers are unavailable;</li>
<li><strong>Stripe</strong>, for payments and invoices;</li>
<li><strong>GhostParse</strong>, whose parent company is WILDYE LIMITED, which sends and receives our email and runs the email API, calls and meetings, from UK servers;</li>
<li>our accountants and professional advisers, where needed.</li>
</ul>
<p>We don't sell your information. We'll disclose it if the law requires, or to protect our rights or others' safety.</p>
"""),
    ("transfers", "5. International transfers", """
<p>We store information in the UK, and the WILDYE Firewall runs in the UK. Stripe, and Cloudflare when it's standing in, may process some of it outside the UK, including the US. Where they do, it's protected by UK adequacy regulations or the UK International Data Transfer Addendum.</p>
"""),
    ("retention", "6. How long we keep it", """
<ul>
<li>Enquiries from people who don't become customers: deleted within 12 months.</li>
<li>Website and security logs: up to eight weeks; requests the WILDYE Firewall blocks or challenges: a sample kept for up to 90 days; other firewall events on the platform: 30 days.</li>
<li>Customer account and support records: while you're a customer and for up to two years after.</li>
<li>Invoices and accounting records: six years after the end of the financial year, as UK tax law requires.</li>
</ul>
"""),
    ("rights", "7. Your rights", f"""
<p>Under UK data protection law you can ask for a copy of your information, ask us to correct or delete it, object to or restrict how we use it, and ask for it in a portable format. Email {MAILTO} and we'll respond within one month.</p>
<p>If you're unhappy with how we've handled your information, you can complain to the Information Commissioner's Office at <a href="https://ico.org.uk/make-a-complaint/">ico.org.uk</a>, though we'd appreciate the chance to put things right first.</p>
"""),
    ("security", "8. Security", """
<p>We protect information with the same measures as our hosting platform: encryption in transit with post-quantum key agreement, encrypted backups, two-factor authentication for our staff, least-privilege access and audit logging. See the <a href="dpa.html#security">Data Processing Agreement</a> for details.</p>
"""),
    ("changes", "9. Changes", """
<p>We'll update this notice when how we handle information changes, and tell customers by email about significant changes.</p>
"""),
    ], priority="0.3")


# ================================================================ cookies
legal_page("cookies.html", "Cookies",
    "Cookie policy · WILDYE",
    "The cookies and browser storage used by the WILDYE website and control panel, including the WILDYE Firewall's security check: only what's strictly necessary for security and signing in. No tracking.",
    "Cookie <em>policy</em>.",
    "No analytics, no advertising and no tracking. The only cookies are the ones that keep the site secure and keep you signed in to the control panel.",
    [
    ("website", "1. This website", """
<p>The website itself sets no cookies. The WILDYE Firewall, which protects it, sets one only if it asks your browser to prove it isn't a bot. If our edge servers are unavailable, Cloudflare stands in and may set its own. All are strictly necessary security cookies: they don't track you across sites, and the law doesn't require your consent for them.</p>
<div class="table-wrap"><table class="table">
<thead><tr><th>Name</th><th>Set by</th><th>Purpose</th><th>Lasts</th></tr></thead>
<tbody>
<tr><td><code>wfw_pass</code></td><td>WILDYE Firewall</td><td>Remembers that your browser passed a security check, if you were shown one. It holds a signed pass tied to your network, nothing else</td><td>An hour</td></tr>
<tr><td><code>__cf_bm</code></td><td>Cloudflare</td><td>Tells people from automated bots</td><td>30 minutes</td></tr>
<tr><td><code>cf_clearance</code></td><td>Cloudflare</td><td>Remembers that you passed a security challenge, if you were shown one</td><td>Up to a day</td></tr>
</tbody></table></div>
<p>Until we launch, the website also keeps one item in your browser's storage, <code>wildye-intro</code>, so the launch announcement is shown to you only once. It's never sent to us, and you can clear it at any time.</p>
"""),
    ("panel", "2. The control panel", """
<div class="table-wrap"><table class="table">
<thead><tr><th>Name</th><th>Type</th><th>Purpose</th><th>Lasts</th></tr></thead>
<tbody>
<tr><td><code>mh_session</code></td><td>Cookie, strictly necessary</td><td>Keeps you signed in and protects forms against forgery</td><td>Until you sign out or close the browser</td></tr>
<tr><td><code>mh-theme</code></td><td>Browser storage</td><td>Remembers whether you chose the light or dark theme. Never sent to us</td><td>Until you clear it</td></tr>
</tbody></table></div>
<p>The security cookies above may also be set on the control panel.</p>
"""),
    ("payments", "3. Payments", """
<p>When you set up or manage payment, you're taken to pages hosted by Stripe, which sets its own cookies for fraud prevention. See <a href="https://stripe.com/cookie-settings">Stripe's cookie policy</a>.</p>
"""),
    ("control", "4. Controlling cookies", """
<p>You can block or delete cookies in your browser settings. Blocking the strictly necessary cookies may stop the control panel from signing you in, or cause security challenges to be shown more often.</p>
"""),
    ("customers", "5. Sites we host", """
<p>Sites hosted on our platform are run by our customers, who decide what cookies they use and are responsible for their own cookie notices.</p>
<p>If you run one of those sites: the WILDYE Firewall in front of it sets <code>wfw_pass</code> (an hour) on visitors it asks to prove they aren't a bot, and Cloudflare may set <code>__cf_bm</code> and <code>cf_clearance</code> while it's standing in. All are strictly necessary security cookies, which you may want to list in your own notice.</p>
"""),
    ], priority="0.2")
