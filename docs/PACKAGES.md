# Package audit

ManageHost checks the packages each site runs against public vulnerability databases, and shows what it finds on the site's **Packages** tab, in alerts and in the monthly report.

## What is checked

| Packages | Where from | Checked against |
| --- | --- | --- |
| Composer | `composer.lock` in the live release (or the site's folder and `public/` without git) | [OSV](https://osv.dev), which gathers GitHub's and PHP's security advisories |
| npm | `package-lock.json` (lockfile versions 1 to 3) | OSV |
| WordPress core, plugins and themes | the WordPress manager's inventory | Wordfence Intelligence, when `audit.wordfence_key` is set |

Each server reads its sites' lockfiles as the site's user, within a minute of a release going live and again daily, so a site can't point it at anything it couldn't read itself. Only package names and versions are sent to OSV, never code or settings. New versions are looked up within five minutes; everything is looked up again every day, so newly published advisories show up without a deploy.

Packages only needed for development (`packages-dev`, npm `dev`) are listed separately and never alerted, since they don't run in production.

## On the Packages tab

Each finding shows the package and version, the severity (from GitHub's rating or the CVSS score), the advisory with its CVE, and the **lowest version that fixes it**. Update the package (`composer update vendor/name`), commit the lockfile and deploy: the finding moves to **Fixed recently** on the next check.

## Alerts and the report

New critical and high findings in packages the site runs are emailed once per site and check, listing each package, the problem and the version that fixes it. Nothing is emailed in the first day after installing this version, so existing findings don't all arrive at once. The monthly report says how many packages were checked, how many vulnerabilities were fixed that month, and how many serious ones are still open.

## WordPress

Wordfence Intelligence's vulnerability data is free with an API key: create one at wordfence.com (Intelligence → API keys) and set it:

```php
'audit' => [
    'enabled' => true,
    'alerts' => true,
    'wordfence_key' => '…',
],
```

The feed is downloaded once a day to `/var/lib/managehost/audit` on the control server and matched hourly against the plugins and themes the WordPress manager last listed.
