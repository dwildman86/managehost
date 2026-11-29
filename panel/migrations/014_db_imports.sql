-- SQL files uploaded through the browser and imported into a database.

CREATE TABLE db_imports (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    database_id     INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,              -- where the database lives (runs the import)
    user_id         INT UNSIGNED  NULL,                  -- who uploaded it
    filename        VARCHAR(255)  NOT NULL,
    size_bytes      BIGINT UNSIGNED NOT NULL,
    received_bytes  BIGINT UNSIGNED NOT NULL DEFAULT 0,
    drop_existing   TINYINT(1)    NOT NULL DEFAULT 0,    -- empty the database first
    status          ENUM('uploading','queued','downloading','importing','done','failed','cancelled') NOT NULL DEFAULT 'uploading',
    processed_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,  -- of the uploaded file, as the import reads it
    statements      INT UNSIGNED  NOT NULL DEFAULT 0,
    error           VARCHAR(2000) NULL,
    token_hash      CHAR(64)      NULL,                  -- the database server's download token (a node fetching the file)
    job_id          INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    updated_at      DATETIME      NOT NULL,
    started_at      DATETIME      NULL,
    finished_at     DATETIME      NULL,
    KEY idx_db_imports_db (database_id, id),
    KEY idx_db_imports_status (status, updated_at),
    CONSTRAINT fk_db_imports_db FOREIGN KEY (database_id) REFERENCES `databases` (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
