# Source code validation

Every git deploy is checked before any of its code runs, and the code that's live is compared with
what was deployed every hour. There are three parts:

| Part | When | What happens when it finds something |
| --- | --- | --- |
| [Pre-deploy checks](#pre-deploy-checks) | each deploy, before build and release commands | syntax errors, a broken `composer.json` and committed secrets **stop the deploy** (per-site setting) |
| [Security scan](#security-scan-owasp-top-10) | each deploy, with the checks | reported on the deployment, never stops it |
| [Live code](#live-code) | hourly on each server, and on demand | alert: **critical** if PHP changed, warning otherwise |

Results are on the site's **Deployments** page: the *Checks* column of each release, and the
*Code checks* card, which links to every finding.

## Pre-deploy checks

The commit is exported to a new release. Then, on the first server only (once per deploy), and
before `linkShared`, the build commands and the release commands (migrations):

* **Syntax.** Every PHP file of the site's own code is linted with the site's PHP version
  (`/usr/bin/php{version} -n -l`), as the site user, four at a time, five minutes at most.
  `vendor/`, `node_modules/` and `*.blade.php` are skipped.
* **Composer.** `composer.json` must be valid JSON, and so must `composer.lock` when it exists
  (a merge conflict left in it stops the deploy). A lock that's out of date with `composer.json`
  (Composer's `content-hash`), or a missing lock, is reported without stopping the deploy.
* **Committed secrets.** Private keys (the key itself, not code that writes a header line), AWS,
  GitHub, Stripe live, Slack, Google, SendGrid, Anthropic, OpenAI, Twilio and Mailgun keys, database
  addresses with a real password in them, `.env` files (not `.env.example`, `.sample`, `.dist`…)
  and key files (`id_rsa`, `*.p12`, `*.pfx`…). Only the first six characters of a secret are shown,
  and the value is never stored.

Anything found under `tests/`, `test/`, `spec/`, `fixtures/` or `__tests__/` is reported, never blocking.

### The setting

*Deployments → Code checks*, per site (administrators):

| Setting | Effect |
| --- | --- |
| **Stop the deploy on errors and secrets** (default) | the deploy fails with the first few problems in its error; nothing runs, nothing switches |
| **Report only** | the deploy goes ahead; the check is recorded and shown |
| **Off** | nothing is checked |

A stopped deploy reads, for example:

```
Code checks stopped the deploy: public/typo.php:2 syntax error, unexpected token "{"; .env .env is
committed: … Fix and push again, or set the site's code checks to "warn".
```

A secret that reached git is in its history: remove the file, **replace the key** at its provider,
and set the new one on the site's *Environment* page.

## Security scan (OWASP Top 10)

Our own scanner reads the code with PHP's tokenizer. It never runs the code, and it ignores strings and
comments: `eval` in a comment isn't a finding. Request data means `$_GET`, `$_POST`, `$_REQUEST`,
`$_COOKIE`, `$_FILES` (except `tmp_name`, `size` and `error`, which PHP makes), the visitor-controlled
parts of `$_SERVER` (`HTTP_*`, `REQUEST_URI`, `QUERY_STRING`, `PHP_SELF`…) and `php://input`.

| Rule | OWASP | Severity |
| --- | --- | --- |
| SQL built by joining values into a query (`->query()`, `->prepare()`, `mysqli_query`, `$wpdb->get_results`, Laravel `*Raw`…) | A03 | high with request data, medium with a variable |
| Shell calls: `exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open`, backticks | A03 | high with request data, medium with an unescaped variable, low otherwise |
| `eval`, `create_function`, `assert('string')`, `preg_replace` with `/e` | A03 | high |
| `include`/`require` of request data | A03 | high |
| Request data printed without escaping (`echo`, `print`, `<?=`) | A03 | high |
| `extract($_POST…)`, `parse_str()` without a result array | A03 | high / medium |
| Database access without PDO: `mysqli` (once per file), the removed `mysql_*` functions | A03 / A06 | low / high |
| `unserialize()` without `allowed_classes` | A08 | high with request data, medium otherwise |
| Request data reaching files or URLs: `file_get_contents`, `fopen`, `readfile`, `include`… (path traversal); `curl_init`, `CURLOPT_URL`, `fsockopen` (SSRF) | A01 / A10 | high |
| Upload saved under the visitor's file name | A01 | high |
| Redirect whose address starts with request data | A01 | medium |
| `md5`/`sha1` on a password (high when stored or compared) | A02 | high / low |
| `rand`, `mt_rand`, `uniqid`, `str_shuffle` for tokens, salts, OTPs, keys | A02 | medium |
| `mcrypt_*`, ECB mode, TLS verification switched off | A02 | medium |
| Secrets compared with `==` (use `hash_equals`) | A07 | low |
| Session ID taken from the request | A07 | medium |
| `phpinfo()`, `display_errors` on, `Access-Control-Allow-Origin: *`, external XML entities on | A05 | medium / low |

How the SQL rule decides:

* Casts (`(int) $id`), escaping (`$pdo->quote()`, `esc_sql()`, `intval()`) and structural names
  (`$table`, `$where`, `$placeholders`, `$order`, `$limit`…) are safe.
* A statement that already uses `?` or `:name` placeholders is treated as prepared: only request data
  joined straight in is reported.
* The SQL has to start the string, so a message that happens to say "select … from" isn't SQL.

It doesn't follow values between variables or functions. Treat each finding as a place to look.

Skipped: `vendor/`, `node_modules/`, `.git/`, `wp-admin/`, `wp-includes/`, `storage/`, `cache/`,
test folders, files over 2 MB, and links. At most 25 findings per file and 500 per check.

To silence a finding you've checked, end the line with a comment containing `mh-ignore`:

```php
exec($cmd); // mh-ignore: $cmd is one of three fixed commands
```

On any machine with the panel's code, `mh code-scan <folder>` runs the same checks and the same scan
(add `--json` for machine-readable output). It exits 1 when a deploy would be stopped.

## Live code

At the end of each build, the platform writes a manifest of the release: the sha256 of every file
and the target of every link. It's kept at `{site home}/releases/.manifests/{release}.json`, owned
by root with mode 0600, so the site's user can't change it. Releases deployed before this version
get their manifest the first time they're checked.

Every hour (each server at its own minute), each server compares its live release with the
manifest. The result is on the *Code checks* card, one row per server.

* **Added or changed PHP files** (or new links) raise a **critical** alert: *PHP code changed outside
  a deploy*. A PHP file nobody deployed is how a web shell looks: [freeze the site](INCIDENT-RESPONSE.md)
  and look at it first.
* Other changes raise a **warning**.
* The alert closes by itself once the files match again (or the change is accepted).

What isn't compared:

* **Links are not followed.** Shared paths (storage, uploads, `.env`) live outside the release and
  are meant to change.
* **Run-time caches.** `bootstrap/cache`, `storage/framework`, `var/cache`, `wp-content/cache`,
  `wp-content/uploads`, `.user.ini` and `*.log`.
* **Large releases.** Above 60,000 files only PHP files are fingerprinted.

Buttons on the card:

* **Check now** runs the comparison on every server at once.
* **Accept changes** (with a confirmation) records the live files as the new reference. Use it
  after a change made on purpose, such as a hotfix. The next deploy replaces the release, and
  its manifest, anyway.

With the [code lock](WAF.md#code-lock-read-only-site-code) on, the site can't change its own
release, so a difference means someone with root, or the platform itself, changed it.

## Where it runs

* **Checks and scan:** `Security\CodeCheck` and `Security\CodeScanner`, called from
  `Provisioning\Releases::build` on the first server.
  * Results go to `code_checks` (node views: SELECT, INSERT for the server's sites).
* **Live code:** `Security\CodeDrift`, which runs in the worker:
  * hourly in node maintenance;
  * on demand through the `site.drift_check` job (`{site_id, accept}`).
  * Results go to `code_drift`, one row per site and server (node views: SELECT, INSERT, UPDATE
    for its own rows).
* **Alert:** `code.drift:{site}:{server}`.
