-- Planned moves of a site to another server (Provisioning\SiteMove, docs/CLUSTER.md "Moving a site to another server").
CREATE TABLE site_moves (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    from_server_id  INT UNSIGNED  NOT NULL,
    to_server_id    INT UNSIGNED  NOT NULL,
    state           ENUM('installing','copying','files','databases','switching','deploying','done','failed','cancelled') NOT NULL DEFAULT 'installing',
    message         VARCHAR(500)  NULL,
    -- step progress: the backup taken for the move, sealed passwords until they reach the site's settings
    data            TEXT          NULL,
    deployment_id   INT UNSIGNED  NULL,
    created_by      INT UNSIGNED  NULL,
    started_at      DATETIME      NOT NULL,
    updated_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    KEY idx_move_site (site_id, state),
    CONSTRAINT fk_move_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- The site's first server (databases, Redis, the scheduler) is the placement marked here, otherwise the oldest.
ALTER TABLE site_placements
    ADD COLUMN is_first TINYINT(1) NOT NULL DEFAULT 0;
