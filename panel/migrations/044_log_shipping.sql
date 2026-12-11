-- Logs off the server (PCI DSS 10.3.3): every server appends compressed
-- chunks of its security logs here within seconds of them being written. A
-- server can add chunks but never change or remove them, so someone who
-- takes it over can't erase their tracks. Every hour the control server
-- packs each server's chunks into one encrypted archive in the backup bucket
-- and clears them from here.
CREATE TABLE log_chunks (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    server_id   INT UNSIGNED    NOT NULL,
    source      VARCHAR(120)    NOT NULL,
    line_count  INT UNSIGNED    NOT NULL,
    bytes       INT UNSIGNED    NOT NULL,
    gz          MEDIUMBLOB      NOT NULL,
    sha256      CHAR(64)        NOT NULL,
    first_at    DATETIME        NOT NULL,
    created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    archive_id  BIGINT UNSIGNED NULL,
    PRIMARY KEY (id),
    KEY idx_log_chunks_server (server_id, id),
    KEY idx_log_chunks_archive (archive_id, created_at)
);

CREATE TABLE log_archives (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    server_id   INT UNSIGNED    NOT NULL,
    from_id     BIGINT UNSIGNED NOT NULL,
    to_id       BIGINT UNSIGNED NOT NULL,
    chunks      INT UNSIGNED    NOT NULL,
    line_count  BIGINT UNSIGNED NOT NULL,
    bytes       BIGINT UNSIGNED NOT NULL,
    size_bytes  BIGINT UNSIGNED NULL,
    first_at    DATETIME        NOT NULL,
    last_at     DATETIME        NOT NULL,
    storage_key VARCHAR(500)    NULL,
    encrypted   TINYINT(1)      NOT NULL DEFAULT 0,
    sha256      CHAR(64)        NULL,
    status      ENUM('running','done','failed') NOT NULL DEFAULT 'running',
    error       VARCHAR(1000)   NULL,
    created_at  DATETIME        NOT NULL,
    PRIMARY KEY (id),
    KEY idx_log_archives_server (server_id, last_at)
);
