# WILDYE marketing website

Positioning: fully managed infrastructure for **bespoke PHP applications and APIs** (Laravel, Symfony, Slim, Laminas, API Platform, custom PHP). WordPress and Magento are deliberately out of scope.

A static site (HTML, CSS, a little JavaScript) plus one PHP file for the contact form.
No build step, no frameworks, no third-party requests: fonts are self-hosted, and there
are no cookies, analytics or tracking. It is deliberately **not** connected to the
ManageHost control panel.

```
index.html          Home
platform.html       How the platform is built (secure, fast, modern)
contact.html        Quote form → contact.php
privacy.html        UK GDPR privacy notice
404.html            Not-found page
contact.php         Form handler: validation, honeypot, time trap, hourly limit per IP, mail()
assets/             site.css, site.js, favicon.svg, fonts/ (SIL Open Font Licence)
tools/build-pages.py  Regenerates the inner pages so they share index.html's header and footer
```

## Before going live

Fill in or check these placeholders:

| Where | What |
| --- | --- |
| `contact.html`, `privacy.html`, `contact-config.php` | `hello@wildye.co.uk`: the real enquiries address |
| `privacy.html` | `[Registered company name]`, `[number]` and `[address]` |
| Footer (all pages) | A limited company must show its registered name, number and office; see the comment in the footer |
| `privacy.html` | The 12-month enquiry retention period is a suggested policy; confirm it's what you do |
| `index.html` → Pricing | "From" prices (£195 / £595 / £1,650 a month, £95 an hour, £500–£2,500 onboarding) are starting points: check them against three or four competitors before launch |
| `index.html` → hero | "UK" in the label: confirm your servers and team are UK-based |
| `index.html` → Service | The three tiers describe commitments: **24/7 incident response**, quarterly restore tests, a named engineer, staging, and queue workers/Redis set up and monitored (done by hand until the platform supports them). Only publish what you can staff and deliver |
| `index.html` → FAQ | "We'll tell you exactly where your data is stored before you sign": make sure you can answer that (data centre location) |

## Hosting it

It runs on any PHP host, including our own platform:

1. Create a site for the domain, upload this folder's contents to `/public` over SFTP, and leave out `tools/` and `README.md`.
2. Copy `contact-config.example.php` to `contact-config.php` and set the addresses.
3. `contact.php` sends with PHP's `mail()`, which needs a mail transfer agent on the server. The platform doesn't ship one, so install a relay such as `msmtp-mta` pointed at your transactional email provider (Postmark, Amazon SES, Mailgun…), and add the provider's SPF/DKIM records for the sending domain in Cloudflare.

To preview locally: `php -S 127.0.0.1:8090 -t website`

## Editing

- Edit the homepage (`index.html`) directly. Inner pages are generated: change their content in `tools/build-pages.py` and run `python3 website/tools/build-pages.py`. A header or footer change in `index.html` is copied to every page when you run it.
- House style: British spelling, plain English, no claims the platform can't back up (no invented uptime figures, testimonials or customer counts). The code snippets on the site are real platform configuration and Cloudflare rules; keep them in step with the panel if those change.
- Motion: scroll reveals and the hero's request-trace animation respect `prefers-reduced-motion`, and the page works fully without JavaScript.
