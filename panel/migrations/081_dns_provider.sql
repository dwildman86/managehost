-- Who answers each zone's DNS: Cloudflare (as before) or Katapult. Only zones
-- whose sites are all on the WILDYE firewall or direct can be at Katapult,
-- since Cloudflare's proxy needs Cloudflare's DNS.
ALTER TABLE zones
    ADD COLUMN dns_provider ENUM('cloudflare','katapult') NOT NULL DEFAULT 'cloudflare' AFTER cf_zone_id,
    -- a move under way: records are written to both until the nameservers change
    ADD COLUMN dns_target   ENUM('cloudflare','katapult') NULL AFTER dns_provider,
    -- JSON list of the nameservers the registrar must give for the move
    ADD COLUMN dns_target_ns JSON NULL AFTER dns_target,
    ADD COLUMN dns_message  VARCHAR(500) NULL AFTER dns_target_ns,
    ADD COLUMN dns_checked_at DATETIME NULL AFTER dns_message,
    ADD COLUMN dns_moved_at DATETIME NULL AFTER dns_checked_at,
    -- JSON list of Katapult's nameservers for the zone, once it has been there
    ADD COLUMN katapult_ns JSON NULL AFTER dns_moved_at
