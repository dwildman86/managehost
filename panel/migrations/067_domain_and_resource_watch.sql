-- Domains (registration expiry, nameservers, registrar, certificates issued
-- for them) and what runs out on servers before CPU, memory or disk do.

-- Each registered domain the platform serves: from the registry's RDAP, daily,
-- and Certificate Transparency logs, every few hours.
CREATE TABLE domain_watch (
    domain          VARCHAR(253) NOT NULL PRIMARY KEY,
    zone_id         INT UNSIGNED NULL,
    user_id         INT UNSIGNED NULL,
    expires_at      DATETIME     NULL,
    registrar       VARCHAR(255) NULL,
    nameservers     JSON         NULL,
    statuses        JSON         NULL,
    ns_matched      TINYINT(1)   NOT NULL DEFAULT 0,  -- has pointed at its Cloudflare nameservers
    checked_at      DATETIME     NULL,
    error           VARCHAR(500) NULL,
    notified_days   INT          NULL,      -- the expiry warning last emailed to the customer (30, 7, 0)
    ct_after        VARCHAR(40)  NULL,      -- Cert Spotter cursor: issuances after this one are new
    ct_checked_at   DATETIME     NULL,
    ct_error        VARCHAR(500) NULL,
    KEY idx_domain_watch_checked (checked_at),
    KEY idx_domain_watch_ct (ct_checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Each server's last reading of failed services, OOM kills, inodes, open files
-- and MySQL connections (Resources::collect, once a minute from the heartbeat).
ALTER TABLE servers
    ADD COLUMN resources JSON NULL;
