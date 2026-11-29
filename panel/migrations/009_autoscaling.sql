-- Autoscaling: sites grow onto shared pool servers when busy and shrink back when quiet.

ALTER TABLE servers
    ADD COLUMN autoscale_pool TINYINT(1) NOT NULL DEFAULT 0 AFTER user_id;

ALTER TABLE sites
    ADD COLUMN autoscale_enabled       TINYINT(1)        NOT NULL DEFAULT 0,
    ADD COLUMN autoscale_min           TINYINT UNSIGNED  NOT NULL DEFAULT 1,
    ADD COLUMN autoscale_max           TINYINT UNSIGNED  NOT NULL DEFAULT 3,
    ADD COLUMN autoscale_rpm           INT UNSIGNED      NOT NULL DEFAULT 600,    -- requests per minute per server
    ADD COLUMN autoscale_cpu           SMALLINT UNSIGNED NOT NULL DEFAULT 150,    -- % of one core per server
    ADD COLUMN autoscale_p95_ms        INT UNSIGNED      NOT NULL DEFAULT 0,      -- 0 = not used
    ADD COLUMN autoscale_cooldown      SMALLINT UNSIGNED NOT NULL DEFAULT 300,    -- seconds between changes
    ADD COLUMN autoscaled_at           DATETIME          NULL,
    ADD COLUMN autoscale_status        VARCHAR(255)      NULL;

ALTER TABLE site_placements
    ADD COLUMN autoscaled TINYINT(1) NOT NULL DEFAULT 0 AFTER rotation_hold;

CREATE TABLE autoscale_events (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id     INT UNSIGNED  NOT NULL,
    action      ENUM('scale_out','scale_in','blocked') NOT NULL,
    server_id   INT UNSIGNED  NULL,
    servers     TINYINT UNSIGNED NOT NULL,
    reason      VARCHAR(500)  NOT NULL,
    created_at  DATETIME      NOT NULL,
    KEY idx_autoscale_site (site_id, id),
    CONSTRAINT fk_autoscale_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
