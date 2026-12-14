-- Automatic recovery when a server fails (Recovery): one row per site moved off it.
CREATE TABLE site_recoveries (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    from_server_id  INT UNSIGNED  NOT NULL,
    to_server_id    INT UNSIGNED  NULL,
    state           ENUM('planned','held','waiting_server','installing','databases','files','deploying','done','failed','cancelled') NOT NULL DEFAULT 'planned',
    message         VARCHAR(500)  NULL,
    data            TEXT          NULL,     -- step progress (sealed passwords until they reach the site's settings)
    deployment_id   INT UNSIGNED  NULL,
    started_at      DATETIME      NOT NULL,
    updated_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    KEY idx_recovery_site (site_id, state),
    KEY idx_recovery_state (state),
    CONSTRAINT fk_recovery_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- A failed server's placement: out of rotation, uninstalled there if it comes back.
ALTER TABLE site_placements
    MODIFY rotation_hold ENUM('joining','patching','manual','unhealthy','warming','warm','isolated','server_down') NULL;
