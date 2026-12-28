-- Extra domains on any site (docs/DOMAINS.md): another domain that sends visitors to the site
-- (redirect, the default) or shows the same site (serve). Desk cloud's organisation domains are
-- the same table, as serve.
-- route: how visitors reach it. cloudflare is Cloudflare for SaaS (the site is on Cloudflare),
-- edge is the WILDYE edge, which gets the name's certificate from Let's Encrypt itself.
-- verify_token: the TXT value that proves a customer owns a name on DNS we don't host (edge route).
-- zone_id: the zone we host the name in, if any, where the panel writes its records itself.
ALTER TABLE site_hostnames
    ADD COLUMN mode         ENUM('serve','redirect') NOT NULL DEFAULT 'serve' AFTER hostname,
    ADD COLUMN route        ENUM('cloudflare','edge') NOT NULL DEFAULT 'cloudflare' AFTER mode,
    ADD COLUMN verify_token VARCHAR(64) NULL AFTER route,
    ADD COLUMN zone_id      INT UNSIGNED NULL AFTER verify_token,
    ADD COLUMN record_ids   JSON NULL AFTER records;
