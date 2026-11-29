-- Web application firewall: ModSecurity v3 with the OWASP Core Rule Set,
-- configured per site, with events collected from every server.

ALTER TABLE sites
    ADD COLUMN waf_mode      ENUM('off','detect','block') NOT NULL DEFAULT 'detect' AFTER shared_storage,
    ADD COLUMN waf_paranoia  TINYINT UNSIGNED  NOT NULL DEFAULT 1 AFTER waf_mode,   -- CRS paranoia level 1-4
    ADD COLUMN waf_threshold SMALLINT UNSIGNED NOT NULL DEFAULT 5 AFTER waf_paranoia, -- inbound anomaly score that blocks
    ADD COLUMN waf_autoban   TINYINT(1)        NOT NULL DEFAULT 1 AFTER waf_threshold; -- repeat offenders banned at Cloudflare

-- Reported by each server's heartbeat: ModSecurity loads in its nginx.
ALTER TABLE servers
    ADD COLUMN waf_available TINYINT(1) NULL AFTER shared_storage_ok;

-- Rules switched off for a site: everywhere, under a path, or for one field only.
CREATE TABLE waf_exclusions (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    rule_ids        VARCHAR(64)   NOT NULL,          -- "942100" or a range "941000-941999"
    path_prefix     VARCHAR(255)  NULL,              -- only requests under this path
    target          VARCHAR(128)  NULL,              -- only this field, e.g. ARGS:body
    note            VARCHAR(255)  NOT NULL DEFAULT '',
    created_by      INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    KEY idx_waf_exclusions_site (site_id),
    CONSTRAINT fk_waf_exclusions_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Requests the WAF blocked (or would have blocked, in detect mode).
CREATE TABLE waf_events (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    occurred_at     DATETIME      NOT NULL,
    unique_id       VARCHAR(64)   NOT NULL,
    action          ENUM('blocked','detected') NOT NULL,
    client_ip       VARCHAR(45)   NOT NULL,
    method          VARCHAR(16)   NOT NULL,
    uri             VARCHAR(1024) NOT NULL,
    status          SMALLINT UNSIGNED NOT NULL,
    score           SMALLINT UNSIGNED NULL,
    rule_ids        VARCHAR(255)  NOT NULL DEFAULT '',
    messages        JSON          NULL,
    user_agent      VARCHAR(255)  NOT NULL DEFAULT '',
    UNIQUE KEY uq_waf_event (server_id, unique_id),
    KEY idx_waf_events_site (site_id, occurred_at),
    KEY idx_waf_events_ip (client_ip, occurred_at),
    KEY idx_waf_events_time (occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Per-minute counts (exact, even when an attack floods the detail table).
ALTER TABLE site_metrics
    ADD COLUMN waf_blocked  INT UNSIGNED NOT NULL DEFAULT 0 AFTER disk_mb,
    ADD COLUMN waf_detected INT UNSIGNED NOT NULL DEFAULT 0 AFTER waf_blocked;

ALTER TABLE blocked_ips
    MODIFY COLUMN source ENUM('fail2ban','manual','waf') NOT NULL DEFAULT 'manual';
