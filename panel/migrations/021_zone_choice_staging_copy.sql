-- Linking an existing Cloudflare zone that proxies other names: an admin chooses whether
-- ManageHost's zone-wide settings and security rules are applied ('apply') or the zone is
-- left as it is ('keep'). Zones left alone are skipped by `mh security sync --all`.
ALTER TABLE sites
    ADD COLUMN zone_settings ENUM('ask','apply','keep') NOT NULL DEFAULT 'ask' AFTER dns_replace,
    ADD COLUMN copy_from_parent TINYINT(1) NOT NULL DEFAULT 0 AFTER network_requested;

ALTER TABLE zones
    ADD COLUMN managed_settings TINYINT(1) NOT NULL DEFAULT 1;
