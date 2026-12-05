-- Outbound allowlist: which outside services each site's code may connect to.
ALTER TABLE sites
    ADD COLUMN egress_mode     ENUM('off','observe','enforce') NOT NULL DEFAULT 'off' AFTER php_lock,
    ADD COLUMN egress_services VARCHAR(255) NOT NULL DEFAULT '' AFTER egress_mode,
    ADD COLUMN egress_hosts    TEXT NULL AFTER egress_services;

-- Destinations a site's code tried to reach outside its list (refused, or recorded while observing).
CREATE TABLE egress_events (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id     INT UNSIGNED  NOT NULL,
    server_id   INT UNSIGNED  NOT NULL,
    host        VARCHAR(253)  NOT NULL DEFAULT '',   -- the name it looked up, when known
    ip          VARCHAR(45)   NOT NULL,
    port        SMALLINT UNSIGNED NOT NULL,
    mode        ENUM('observe','enforce') NOT NULL,
    action      ENUM('observed','blocked') NOT NULL,
    hits        INT UNSIGNED  NOT NULL DEFAULT 1,     -- minutes it was seen in
    first_seen  DATETIME      NOT NULL,
    last_seen   DATETIME      NOT NULL,
    UNIQUE KEY uq_egress (server_id, site_id, ip, port, action),
    KEY idx_egress_site (site_id, last_seen),
    KEY idx_egress_time (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
