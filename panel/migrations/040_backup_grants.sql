-- Backups no server can delete (defence plan, phase 1).
--
-- Only the control server holds the S3 credentials. A server that backs up or
-- restores a site asks for one presigned link at a time through
-- backup_grants: the control server checks the request, names the object
-- itself and answers with links that can upload that one new object, or read
-- one backup the server is entitled to, for a few hours. Nothing a server
-- holds can delete or overwrite a stored backup.
--
-- backups.verified_at is set only by the control server, once it has seen the
-- object in storage. Retention trusts it, never the status a server reports,
-- so a server can't get good backups pruned by marking them failed.

CREATE TABLE backup_grants (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    server_id       INT UNSIGNED  NOT NULL,
    op              ENUM('put','get','test') NOT NULL,
    backup_id       BIGINT UNSIGNED NULL,
    size_bytes      BIGINT UNSIGNED NOT NULL DEFAULT 0,
    -- pending → ready | refused (control); ready → done | failed (the server)
    status          ENUM('pending','ready','refused','done','failed') NOT NULL DEFAULT 'pending',
    object_key      VARCHAR(500)  NULL,
    upload_id       VARCHAR(500)  NULL,
    urls            MEDIUMTEXT    NULL,
    error           VARCHAR(1000) NULL,
    created_at      DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    answered_at     DATETIME      NULL,
    checked_at      DATETIME      NULL,
    KEY idx_backup_grants_open (answered_at, id),
    KEY idx_backup_grants_check (status, checked_at),
    KEY idx_backup_grants_backup (backup_id, op),
    KEY idx_backup_grants_server (server_id, id),
    CONSTRAINT fk_backup_grants_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

ALTER TABLE backups
    ADD COLUMN verified_at DATETIME NULL AFTER finished_at;

-- Backups taken before this change: trusted as they were.
UPDATE backups SET verified_at = COALESCE(finished_at, started_at) WHERE status = 'done' AND storage_key IS NOT NULL;
