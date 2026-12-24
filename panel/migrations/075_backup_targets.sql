-- Customers' own S3-compatible storage for their backups (Backup\BackupTargets).
-- The control server picks the target when it names each backup (backups.target_id);
-- servers can't set it.

CREATE TABLE backup_targets (
    id            INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    user_id       INT UNSIGNED  NOT NULL,
    endpoint      VARCHAR(255)  NOT NULL,
    region        VARCHAR(40)   NOT NULL DEFAULT 'us-east-1',
    bucket        VARCHAR(63)   NOT NULL,
    prefix        VARCHAR(200)  NOT NULL DEFAULT '',
    path_style    TINYINT(1)    NOT NULL DEFAULT 0,
    access_key    VARCHAR(200)  NOT NULL,
    secret_sealed TEXT          NOT NULL,
    enabled       TINYINT(1)    NOT NULL DEFAULT 1,
    status        ENUM('unchecked','ok','failed') NOT NULL DEFAULT 'unchecked',
    last_error    VARCHAR(500)  NULL,
    checked_at    DATETIME      NULL,
    created_at    DATETIME      NOT NULL,
    updated_at    DATETIME      NOT NULL,
    updated_by    INT UNSIGNED  NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_backup_targets_user (user_id)
);

ALTER TABLE backups ADD COLUMN target_id INT UNSIGNED NULL AFTER storage_key;
