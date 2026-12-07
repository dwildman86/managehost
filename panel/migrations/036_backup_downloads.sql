-- Downloading a site backup: the control server fetches it from storage,
-- decrypts it into a private folder, and it can be downloaded until it expires.
CREATE TABLE backup_downloads (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    backup_id     BIGINT UNSIGNED NULL,
    site_id       INT UNSIGNED  NULL,
    requested_by  INT UNSIGNED  NULL,
    filename      VARCHAR(255)  NOT NULL,
    status        ENUM('preparing','ready','failed','expired') NOT NULL DEFAULT 'preparing',
    size_bytes    BIGINT UNSIGNED NULL,
    error         VARCHAR(1000) NULL,
    created_at    DATETIME      NOT NULL,
    ready_at      DATETIME      NULL,
    expires_at    DATETIME      NULL,
    downloads     INT UNSIGNED  NOT NULL DEFAULT 0,
    KEY idx_bd_site (site_id, id),
    KEY idx_bd_status (status, expires_at),
    CONSTRAINT fk_bd_backup FOREIGN KEY (backup_id) REFERENCES backups (id) ON DELETE SET NULL,
    CONSTRAINT fk_bd_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE SET NULL,
    CONSTRAINT fk_bd_user FOREIGN KEY (requested_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
