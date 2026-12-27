-- Automatic fallback to Cloudflare, and sites whose DNS the customer keeps.
--
-- Each edge server is fetched through its public address every minute. After
-- several failures in a row it is down: its addresses leave DNS, and when every
-- edge is down the sites whose DNS we host move to Cloudflare's proxy. They
-- move back once the edges have been healthy for a while.
ALTER TABLE edge_nodes
    ADD COLUMN probe_failures   SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN probe_checked_at DATETIME NULL,
    ADD COLUMN probe_error      VARCHAR(255) NULL,
    ADD COLUMN down_since       DATETIME NULL,
    ADD COLUMN up_since         DATETIME NULL,
    ADD COLUMN held_reason      VARCHAR(500) NULL;

-- A site the fallback put on Cloudflare: moved back to the WILDYE edge later.
ALTER TABLE sites
    ADD COLUMN edge_fallback_at DATETIME NULL,
    ADD COLUMN dns_check_at      DATETIME NULL,
    ADD COLUMN dns_check_ok      TINYINT(1) NULL,
    ADD COLUMN dns_check_message VARCHAR(500) NULL;

-- external: the customer's own DNS provider answers the zone. The panel writes
-- no records there, shows the customer what to set and checks public DNS.
-- Such a zone has no Cloudflare zone. The site's servers get a certificate from
-- the platform's own CA (platform), which only the edges trust.
ALTER TABLE zones
    MODIFY COLUMN dns_provider ENUM('cloudflare','katapult','external') NOT NULL DEFAULT 'cloudflare',
    MODIFY COLUMN cf_zone_id VARCHAR(64) NULL;

ALTER TABLE sites
    MODIFY COLUMN cert_issuer ENUM('cloudflare','letsencrypt','platform') NOT NULL DEFAULT 'cloudflare';
