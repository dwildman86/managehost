-- The panel's database browser (Data tab). Each request is answered by the
-- managehost-dbagent service on the database's server, then its result is
-- cleared; the row stays as the log of what was looked at or changed.
CREATE TABLE db_requests (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    database_id     INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    user_id         INT UNSIGNED  NULL,
    kind            VARCHAR(16)   NOT NULL,
    request         JSON          NOT NULL,
    writes          TINYINT(1)    NOT NULL DEFAULT 0,
    summary         VARCHAR(2000) NULL,
    status          ENUM('queued','running','done','failed','expired') NOT NULL DEFAULT 'queued',
    result          LONGTEXT      NULL,
    rows_returned   INT UNSIGNED  NULL,
    affected        BIGINT        NULL,
    duration_ms     INT UNSIGNED  NULL,
    error           VARCHAR(2000) NULL,
    created_at      DATETIME(3)   NOT NULL,
    started_at      DATETIME(3)   NULL,
    finished_at     DATETIME(3)   NULL,
    KEY idx_db_requests_queue (server_id, status, id),
    KEY idx_db_requests_db (database_id, id),
    KEY idx_db_requests_created (created_at),
    CONSTRAINT fk_db_requests_db FOREIGN KEY (database_id) REFERENCES `databases` (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Exports: a whole database or one table as .sql.gz, or a query's result as CSV.
-- Made on the database's server, sent to the control server, downloadable
-- for backups.download_hours.
CREATE TABLE db_exports (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    database_id     INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    user_id         INT UNSIGNED  NULL,
    scope           ENUM('database','table','query') NOT NULL,
    table_name      VARCHAR(64)   NULL,
    query           TEXT          NULL,
    format          ENUM('sql','csv') NOT NULL,
    filename        VARCHAR(255)  NOT NULL,
    status          ENUM('queued','running','ready','failed','expired') NOT NULL DEFAULT 'queued',
    size_bytes      BIGINT UNSIGNED NULL,
    received_bytes  BIGINT UNSIGNED NOT NULL DEFAULT 0,
    rows_written    BIGINT UNSIGNED NULL,
    token_hash      CHAR(64)      NULL,
    job_id          BIGINT UNSIGNED NULL,
    error           VARCHAR(2000) NULL,
    downloads       INT UNSIGNED  NOT NULL DEFAULT 0,
    created_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    expires_at      DATETIME      NULL,
    KEY idx_db_exports_db (database_id, id),
    KEY idx_db_exports_status (status, expires_at),
    CONSTRAINT fk_db_exports_db FOREIGN KEY (database_id) REFERENCES `databases` (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Queries kept for later, shared by everyone who can open the database.
CREATE TABLE db_saved_queries (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    database_id     INT UNSIGNED  NOT NULL,
    user_id         INT UNSIGNED  NULL,
    name            VARCHAR(120)  NOT NULL,
    query           TEXT          NOT NULL,
    created_at      DATETIME      NOT NULL,
    KEY idx_db_saved_db (database_id, name),
    CONSTRAINT fk_db_saved_db FOREIGN KEY (database_id) REFERENCES `databases` (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
