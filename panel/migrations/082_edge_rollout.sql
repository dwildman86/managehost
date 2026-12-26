-- Moving sites onto the WILDYE firewall one at a time: each in monitor mode
-- first, checked through every edge server, then promoted to normal or put
-- back on Cloudflare.
CREATE TABLE edge_rollouts (
    id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id        INT UNSIGNED NOT NULL,
    -- queued, switching, monitoring, ready, done, rolled_back, failed, cancelled
    status         VARCHAR(20)  NOT NULL DEFAULT 'queued',
    position       INT UNSIGNED NOT NULL DEFAULT 0,
    started_at     DATETIME     NULL,
    monitor_until  DATETIME     NULL,
    finished_at    DATETIME     NULL,
    checked_at     DATETIME     NULL,
    checks_ok      INT UNSIGNED NOT NULL DEFAULT 0,
    checks_failed  INT UNSIGNED NOT NULL DEFAULT 0,
    -- failures in a row, which roll the site back
    fail_streak    TINYINT UNSIGNED NOT NULL DEFAULT 0,
    last_check     VARCHAR(500) NULL,
    message        VARCHAR(500) NULL,
    created_by     INT UNSIGNED NULL,
    created_at     DATETIME     NOT NULL,
    KEY idx_edge_rollouts_status (status, position),
    KEY idx_edge_rollouts_site (site_id),
    CONSTRAINT fk_edge_rollouts_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- What the edge would have stopped on a site in monitor mode (it let them
-- through), kept 30 days so false positives can be found before blocking.
CREATE TABLE edge_monitor (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id     INT UNSIGNED  NOT NULL,
    node_id     INT UNSIGNED  NOT NULL,
    occurred_at DATETIME      NOT NULL,
    rule        VARCHAR(100)  NOT NULL DEFAULT '',
    reason      VARCHAR(255)  NOT NULL DEFAULT '',
    client_ip   VARCHAR(45)   NOT NULL,
    method      VARCHAR(16)   NOT NULL DEFAULT '',
    uri         VARCHAR(512)  NOT NULL DEFAULT '',
    user_agent  VARCHAR(512)  NOT NULL DEFAULT '',
    KEY idx_edge_monitor_site (site_id, occurred_at),
    KEY idx_edge_monitor_at (occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

ALTER TABLE edge_settings ADD COLUMN rollout_paused TINYINT(1) NOT NULL DEFAULT 0 AFTER trust_version
