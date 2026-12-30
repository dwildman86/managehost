# Abuse reports

How we handle reports to **abuse@wildye.co.uk**, as promised in the [Acceptable Use Policy](../website/acceptable-use.html#reporting): every report acknowledged within one working day; phishing, malware, spam and attacks from our network dealt with within 4 hours at any time; everything else within 2 working days.

## Before launch

- Create `abuse@wildye.co.uk` (a Desk shared address works) and make sure the out-of-hours rota gets its messages (see [OUT-OF-HOURS-PLAN.md](OUT-OF-HOURS-PLAN.md)).
- Set an automatic reply: "Thanks, we've received your report and will look at it. Reference: …".
- Publish the address where networks look for it: the abuse contact for our IP ranges (ask Katapult to set it on the RIPE records), and a `/.well-known/security.txt` on the website (it doesn't have one yet).

## Triage (within a working day)

1. **Which customer?** Look up the domain, URL or IP address:
   - a domain or URL: *Sites* search, then the site's page shows the customer;
   - an IP address: *Servers* lists each server's addresses; a shared host serves many customers, so match the URL or the time to a site's access log (the site's *Logs* page);
   - an email: the `Received` headers and `DKIM-Signature: d=` name the sending domain; *Email ops → accounts* finds the GhostParse account.
2. **Urgent or not?** Urgent (4 hours, any time): phishing pages, malware, spam or attacks coming from us, child sexual abuse material, credentials or personal data being leaked. Everything else (copyright, defamation, a complaint about content): 2 working days.
3. Record it: keep the thread in the abuse@ mailbox, with the customer, what was done and when, so repeat problems are easy to see.

## Urgent: stop it first

| What | Do this |
| --- | --- |
| Phishing page or malware on a site | **Freeze** the site (the *Freeze* button on its page): no code runs and nobody signs in as the site, and its files are kept for investigation. Or suspend it. |
| Spam from a site's mail | Check the site's `logs/mail.log`. In *Email ops*, **pause sending** for the GhostParse account whose key the site uses. If it carries on, freeze the site. |
| Spam from a GhostParse account | *Email ops → the account → Pause sending* (or *Suspend*). |
| Attacks from a server (scans, brute force) | One site: freeze it. A whole server: *Isolate* it from the site's incident page ([INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md)). |
| Child sexual abuse material | Don't open or copy it. Suspend the site, keep the evidence where it is, report to the IWF (iwf.org.uk) and the police, and tell no one else. |

Then email the customer: what was reported, what we did, and what they need to do (clean up, change passwords, update the plugin). For a break-in, follow [INCIDENT-RESPONSE.md](INCIDENT-RESPONSE.md).

## Not urgent

- **Copyright (notice and takedown):** forward the complaint to the customer (without the complainant's personal details if they asked), and give them 2 working days to remove the content or reply. Where it's clearly infringing and they don't act, remove it or suspend the site.
- **Content complaints** (defamation, offensive material): pass them to the customer. We act ourselves only on a court order or where the content is clearly illegal.
- **Fair use** (a site using far more than its share): the *Usage* page and the disk alerts show it. Talk to the customer about a bigger plan or their own server before restricting anything.

## Closing a report

Reply to the reporter (what we did, unless the law stops us), and keep the thread. Repeated or serious breaches can end the agreement (Terms 7.4; AUP section 8): that's a decision for a director, not on-call.
