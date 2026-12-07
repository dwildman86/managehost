-- Restore tests: a backup restored into a temporary, password-protected copy
-- of the site (its own hostname, files and database copies), checked
-- automatically and then by the customer. The live site is never touched.

ALTER TABLE sites
    MODIFY COLUMN environment ENUM('production','staging','restore_test') NOT NULL DEFAULT 'production',
    ADD COLUMN restore_test_id INT UNSIGNED NULL AFTER copy_from_parent;

CREATE TABLE restore_tests (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED    NULL,
    test_site_id    INT UNSIGNED    NULL,
    backup_id       BIGINT UNSIGNED NULL,
    backup_taken_at DATETIME        NULL,
    domain          VARCHAR(253)    NOT NULL,
    status          ENUM('preparing','ready','failed','removed') NOT NULL DEFAULT 'preparing',
    auth_user       VARCHAR(32)     NOT NULL DEFAULT 'restore',
    auth_password   VARCHAR(64)     NULL,
    copies          TEXT            NULL,
    checks          TEXT            NULL,
    error           VARCHAR(1000)   NULL,
    verdict         ENUM('works','problem') NULL,
    verdict_note    VARCHAR(1000)   NULL,
    verdict_by      INT UNSIGNED    NULL,
    verdict_at      DATETIME        NULL,
    created_by      INT UNSIGNED    NULL,
    created_at      DATETIME        NOT NULL,
    ready_at        DATETIME        NULL,
    expires_at      DATETIME        NOT NULL,
    removed_at      DATETIME        NULL,
    KEY idx_rt_site (site_id, id),
    KEY idx_rt_status (status, expires_at),
    CONSTRAINT fk_rt_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE,
    CONSTRAINT fk_rt_test_site FOREIGN KEY (test_site_id) REFERENCES sites (id) ON DELETE SET NULL,
    CONSTRAINT fk_rt_backup FOREIGN KEY (backup_id) REFERENCES backups (id) ON DELETE SET NULL,
    CONSTRAINT fk_rt_verdict_by FOREIGN KEY (verdict_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_rt_created_by FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
