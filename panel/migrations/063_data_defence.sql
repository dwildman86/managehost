-- Locked copies of the backup bucket at a second provider (Offsite).
CREATE TABLE offsite_copies (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    object_key      VARCHAR(500)  NOT NULL,
    size            BIGINT UNSIGNED NOT NULL DEFAULT 0,
    version_id      VARCHAR(1024) NULL,
    status          ENUM('copied','failed') NOT NULL,
    attempts        INT UNSIGNED  NOT NULL DEFAULT 0,
    error           VARCHAR(1000) NULL,
    retain_until    DATETIME      NULL,
    copied_at       DATETIME      NULL,
    updated_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_offsite_key (object_key),
    KEY idx_offsite_status (status, updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Rows read and bytes downloaded per site, an hour at a time (DataWatch).
CREATE TABLE data_reads (
    site_id             INT UNSIGNED    NOT NULL,
    server_id           INT UNSIGNED    NOT NULL,
    hour                DATETIME        NOT NULL,
    db_rows             BIGINT UNSIGNED NOT NULL DEFAULT 0,
    db_rows_max_minute  BIGINT UNSIGNED NOT NULL DEFAULT 0,
    http_ip_bytes_max   BIGINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, server_id, hour),
    KEY idx_data_reads_hour (hour),
    CONSTRAINT fk_data_reads_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Decoy customers planted in sites' own users/customers tables (Decoys).
CREATE TABLE decoys (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    database_id     INT UNSIGNED  NULL,
    first_name      VARCHAR(64)   NOT NULL,
    last_name       VARCHAR(64)   NOT NULL,
    email           VARCHAR(255)  NOT NULL,
    token           VARCHAR(128)  NOT NULL,
    status          ENUM('planting','planted','failed','removing','removed') NOT NULL,
    table_name      VARCHAR(64)   NULL,
    key_column      VARCHAR(64)   NULL,
    key_value       VARCHAR(64)   NULL,
    email_column    VARCHAR(64)   NULL,
    error           VARCHAR(1000) NULL,
    created_by      INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    planted_at      DATETIME      NULL,
    removed_at      DATETIME      NULL,
    last_mail_at    DATETIME      NULL,
    UNIQUE KEY uq_decoys_email (email),
    KEY idx_decoys_site (site_id, status),
    KEY idx_decoys_db (database_id),
    CONSTRAINT fk_decoys_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE,
    CONSTRAINT fk_decoys_db FOREIGN KEY (database_id) REFERENCES `databases` (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE decoy_mail (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    decoy_id        INT UNSIGNED  NOT NULL,
    sender          VARCHAR(255)  NOT NULL,
    subject         VARCHAR(255)  NOT NULL DEFAULT '',
    from_site       TINYINT(1)    NOT NULL DEFAULT 0,
    received_at     DATETIME      NOT NULL,
    KEY idx_decoy_mail (decoy_id, id),
    CONSTRAINT fk_decoy_mail FOREIGN KEY (decoy_id) REFERENCES decoys (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
