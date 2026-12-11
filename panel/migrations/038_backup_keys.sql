-- Per-customer backup keys (PCI plan, section 3): each account's site
-- backups are encrypted with a key of its own. The key is kept sealed to the
-- control vault, and a copy sealed to each server that holds one of the
-- account's sites, so a server can only read the backups of the accounts it
-- hosts. Older backups (key_id NULL) still open with the platform key.

CREATE TABLE backup_keys (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    key_id          VARCHAR(64)   NOT NULL,
    user_id         INT UNSIGNED  NULL,
    sealed          TEXT          NOT NULL,
    created_at      DATETIME      NOT NULL,
    retired_at      DATETIME      NULL,
    UNIQUE KEY uq_backup_keys_key (key_id),
    KEY idx_backup_keys_user (user_id, retired_at),
    CONSTRAINT fk_backup_keys_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE node_backup_keys (
    server_id       INT UNSIGNED  NOT NULL,
    key_id          VARCHAR(64)   NOT NULL,
    user_id         INT UNSIGNED  NULL,
    active          TINYINT(1)    NOT NULL DEFAULT 1,
    sealed          TEXT          NOT NULL,
    server_key      CHAR(16)      NOT NULL,
    updated_at      DATETIME      NOT NULL,
    PRIMARY KEY (server_id, key_id),
    KEY idx_nbk_user (server_id, user_id, active),
    CONSTRAINT fk_nbk_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE,
    CONSTRAINT fk_nbk_key FOREIGN KEY (key_id) REFERENCES backup_keys (key_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

ALTER TABLE backups
    ADD COLUMN key_id VARCHAR(64) NULL AFTER encrypted;
