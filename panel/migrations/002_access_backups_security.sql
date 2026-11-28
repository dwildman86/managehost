-- SFTP/SSH access, S3 backups, Cloudflare security rules and IP bans.

ALTER TABLE sites
    ADD COLUMN ssh_mode ENUM('disabled','sftp','ssh') NOT NULL DEFAULT 'disabled' AFTER php_version,
    ADD COLUMN ssh_password_set TINYINT(1) NOT NULL DEFAULT 0 AFTER ssh_mode;

ALTER TABLE zones
    ADD COLUMN security JSON NULL AFTER aop_enabled,
    ADD COLUMN security_synced_at DATETIME NULL AFTER security,
    ADD COLUMN security_message VARCHAR(1000) NULL AFTER security_synced_at;

CREATE TABLE ssh_keys (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    name            VARCHAR(100)  NOT NULL,
    public_key      TEXT          NOT NULL,
    fingerprint     VARCHAR(100)  NOT NULL,
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_ssh_keys_site_fp (site_id, fingerprint),
    CONSTRAINT fk_ssh_keys_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE backups (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NULL,
    kind            ENUM('site','server') NOT NULL,
    label           VARCHAR(253)  NOT NULL,
    status          ENUM('running','done','failed') NOT NULL DEFAULT 'running',
    trigger_type    ENUM('schedule','manual') NOT NULL DEFAULT 'schedule',
    storage_key     VARCHAR(500)  NULL,
    size_bytes      BIGINT UNSIGNED NULL,
    encrypted       TINYINT(1)    NOT NULL DEFAULT 0,
    error           VARCHAR(1000) NULL,
    started_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    KEY idx_backups_site (site_id, id),
    KEY idx_backups_kind (kind, status, id),
    CONSTRAINT fk_backups_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE blocked_ips (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    ip              VARCHAR(64)   NOT NULL,
    reason          VARCHAR(255)  NOT NULL DEFAULT '',
    source          ENUM('fail2ban','manual') NOT NULL DEFAULT 'manual',
    cf_item_id      VARCHAR(64)   NULL,
    expires_at      DATETIME      NULL,
    created_by      INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_blocked_ip (ip),
    KEY idx_blocked_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
