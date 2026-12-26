-- Edge rules the control server learns from what the edges and Cloudflare stop.
-- Platform-wide (zone_id 0): user agents and paths seen attacking several
-- sites, tried as log-only rules first, then blocking for 30 days after their
-- last match. Per zone: countries and networks that most of a zone's attacks
-- come from, suggested for an administrator to apply.
CREATE TABLE edge_learned (
    id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    zone_id     INT UNSIGNED NOT NULL DEFAULT 0,
    kind        ENUM('ua','path','country','asn') NOT NULL,
    value       VARCHAR(255) NOT NULL,
    action      ENUM('block','challenge') NOT NULL DEFAULT 'block',
    status      ENUM('trial','active','suggested','dismissed','expired','removed') NOT NULL,
    reason      VARCHAR(255) NOT NULL DEFAULT '',
    evidence    TEXT NULL,
    hits        INT UNSIGNED NOT NULL DEFAULT 0,
    last_hit_at DATETIME NULL,
    created_at  DATETIME NOT NULL,
    trial_until DATETIME NULL,
    expires_at  DATETIME NULL,
    decided_by  VARCHAR(255) NULL,
    decided_at  DATETIME NULL,
    UNIQUE KEY uq_edge_learned (zone_id, kind, value),
    KEY idx_edge_learned_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Which of the country, network and Tor data each edge has loaded (its reports say).
ALTER TABLE edge_nodes ADD COLUMN geo VARCHAR(100) NULL;
