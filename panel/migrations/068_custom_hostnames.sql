-- Customers' own domains on a GhostParse Desk cloud site (Cloudflare for SaaS custom hostnames):
-- desk.acme.com answers like acme.{site domain}. Cloudflare checks the customer owns the name and
-- issues its certificate; once both are active, the site's nginx answers for it too.
CREATE TABLE site_hostnames (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED NOT NULL,
    hostname        VARCHAR(253) NOT NULL,
    cf_id           VARCHAR(64)  NULL,           -- Cloudflare's custom hostname id
    status          VARCHAR(32)  NOT NULL DEFAULT 'pending',   -- the hostname's status at Cloudflare
    ssl_status      VARCHAR(48)  NOT NULL DEFAULT 'initializing',
    records         JSON         NULL,           -- what the customer adds at their DNS host
    error           VARCHAR(500) NULL,
    note            VARCHAR(255) NULL,           -- whose it is (an organisation's slug, say)
    created_by      INT UNSIGNED NULL,
    created_at      DATETIME     NOT NULL,
    checked_at      DATETIME     NULL,
    active_at       DATETIME     NULL,           -- first seen live: nginx answers for it from then on
    UNIQUE KEY uq_site_hostnames_name (hostname),
    KEY idx_site_hostnames_site (site_id),
    CONSTRAINT fk_site_hostnames_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- The zone's Cloudflare for SaaS fallback origin, once set (customers' CNAME target).
ALTER TABLE zones
    ADD COLUMN saas_fallback VARCHAR(253) NULL;
