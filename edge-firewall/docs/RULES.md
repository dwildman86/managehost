# Rules

Each request goes through these steps, in this order. The first one that decides stops the rest.

1. **Allowlist** (`allow`): these addresses are never blocked, limited or challenged.
2. **Bans**: from the config, and bans this edge has handed out itself.
3. **Edge rate limit** (`rate`): per address, across every site.
4. **The site's rules** (`sites[].rules`), top to bottom.
5. **Under Attack mode**: a set `mode`, or switched on by a flood.
6. **The managed set**, if `managed.enabled`.
7. **The site's rate limit** (`sites[].rate`).

Every block counts as a strike. `autoban.strikes` strikes within `autoban.window_seconds` bans the address for `first_ban_minutes`. Each later ban within a week is twice as long, up to `max_ban_hours`.

## Site rules

```json
{ "id": "no-xmlrpc", "description": "XML-RPC is never used", "action": "block", "path_regex": "^/xmlrpc\\.php$" }
```

| Field | Matches when |
|---|---|
| `ip` | the address is in any of these addresses or ranges |
| `host` | the host is one of these |
| `method` | the method is one of these |
| `path_prefix` | the path starts with any of these |
| `path_regex` | the path matches |
| `query_regex` | the raw query string matches |
| `user_agent_regex` | the User-Agent matches |
| `header` | each named header matches its regex (`{"X-Api-Key": "^$"}`) |
| `path` | the path is exactly one of these (case ignored) |
| `path_contains` / `path_suffix` | the lower-cased path contains / ends with any of these |
| `query_contains` | the lower-cased raw query contains any of these |
| `uri_contains` | the lower-cased, URL-decoded path and query contain any of these |
| `ua_contains` | the lower-cased User-Agent contains any of these |
| `header_missing` | any of these headers is absent |
| `country` / `not_country` | the address's country is / isn't one of these (`T1` is Tor). `not_country` never matches an address whose country isn't known |
| `asn` | the address's network is one of these AS numbers |
| `list` | the address is in one of these lists from the config's `lists` |
| `not_verified_bot` | the request isn't from a search engine whose address checks out (Googlebot, Bingbot, Applebot, YandexBot, Baiduspider, Slurp: reverse and forward DNS, cached six hours). Checked last, and only for user agents that claim to be one |
| `negate` | turns the whole rule round |

Every field that is set must match. Rules use Go's regular expressions (RE2). These run in linear time, so a rule can't be used to slow the edge down.

| Action | Effect |
|---|---|
| `allow` | let it through and skip every later step except forwarding |
| `block` | 403, a strike |
| `challenge` | the Under Attack puzzle, unless the visitor holds a pass |
| `rate` | 429 once the address passes `rate.requests_per_second` (with `rate.burst`) on this rule |
| `log` | record it and carry on |
| `maze` | a page of generated decoy links (200, `noindex`) instead of the site; every request into the maze (`/.wfw/maze/…`) is a strike. For AI crawlers that ignore robots.txt |

Countries, networks and Tor exits come from the control server (`/edge/v1/data/{country,asn,tor}`, signed, checked against the SHA-256 in the config's `data`) and are kept in `state_dir/geo`. Until they are loaded, every country and network is unknown.

A site with `robots_ai` gets the AI crawler rules and Content Signals put in front of its robots.txt (or served on their own when it has none).

## Modes

| `mode` | |
|---|---|
| `normal` | everything above |
| `under_attack` | every visitor solves the puzzle first, except on `challenge_skip` paths |
| `monitor` | rules run and are logged ("monitor: would have block"), nothing is blocked or banned. The edge-wide rate limit still applies, because it protects the edge itself |
| `off` | forwarded with no firewall at all |

`attack_auto` switches Under Attack mode on when a site averages more than `rps` requests a second over `seconds` seconds. It holds it for `hold_minutes` after the flood stops.

## The managed set

Each signature that matches adds its score. A request scoring `managed.threshold` (5) or more is blocked. Signatures above the site's `managed.paranoia` level are off. List IDs in `managed.exclude` to turn signatures off for one site, for example `WFW-XSS-SCRIPT` for a CMS that saves HTML.

What's read: the path, the query (whole and by parameter), form fields, the first 128 KiB of a form, JSON, XML or text body, cookies, the User-Agent and other headers. Before matching, everything is URL-decoded twice and lower-cased, SQL comments are removed and whitespace is collapsed.

| ID | What | Paranoia | Score |
|---|---|---|---|
| `WFW-SQLI-UNION` | SQL injection: UNION SELECT | 1 | 5 |
| `WFW-SQLI-TAUT` | SQL injection: always-true comparison | 1 | 5 |
| `WFW-SQLI-TIME` | SQL injection: time delay | 1 | 5 |
| `WFW-SQLI-SCHEMA` | SQL injection: schema probing | 1 | 5 |
| `WFW-SQLI-STACK` | SQL injection: stacked statement | 1 | 5 |
| `WFW-SQLI-FUNC` | SQL injection: file and string functions | 1 | 4 |
| `WFW-SQLI-COMMENT` | SQL injection: quote then comment | 2 | 3 |
| `WFW-XSS-SCRIPT` | XSS: script tag | 1 | 5 |
| `WFW-XSS-HANDLER` | XSS: event handler | 1 | 5 |
| `WFW-XSS-JSURL` | XSS: javascript: address | 1 | 4 |
| `WFW-XSS-TAGS` | XSS: embedding tags | 2 | 3 |
| `WFW-LFI-TRAVERSAL` | Path traversal | 1 | 5 |
| `WFW-LFI-FILES` | System file access | 1 | 5 |
| `WFW-PHP-WRAPPER` | PHP stream wrapper | 1 | 5 |
| `WFW-PHP-FUNC` | PHP code injection | 1 | 5 |
| `WFW-PHP-OBJECT` | PHP object injection | 2 | 5 |
| `WFW-RCE-SHELL` | Shell command injection | 1 | 5 |
| `WFW-RCE-JNDI` | Log4Shell lookup | 1 | 5 |
| `WFW-RCE-SHELLSHOCK` | Shellshock | 1 | 5 |
| `WFW-SSTI` | Template injection | 2 | 4 |
| `WFW-XXE` | XML external entity | 1 | 5 |
| `WFW-SSRF-META` | Cloud metadata address | 2 | 4 |
| `WFW-SENSITIVE` | Secret or backup file | 1 | 5 |
| `WFW-SCANNER` | Attack tool | 1 | 5 |
| `WFW-NO-UA` | No User-Agent | 3 | 2 |

`WFW-SQLI-TAUT` only counts when both sides of the comparison are the same (`1=1`, `'a'='a'`). That way "rock and roll or jazz" goes through.
