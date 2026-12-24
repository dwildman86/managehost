-- Who may reach SSH/SFTP (Security\SshAllowlist): each account's addresses,
-- kept on the Katapult address list the servers' SSH firewall rule allows.

CREATE TABLE ssh_allowed_addresses (
    id          INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    user_id     INT UNSIGNED  NOT NULL,
    address     VARCHAR(64)   NOT NULL,
    label       VARCHAR(100)  NOT NULL,
    status      ENUM('adding','active','removing','failed') NOT NULL DEFAULT 'adding',
    entry_id    VARCHAR(64)   NULL,
    error       VARCHAR(255)  NULL,
    expires_at  DATETIME      NULL,
    created_by  INT UNSIGNED  NULL,
    created_at  DATETIME      NOT NULL,
    synced_at   DATETIME      NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_ssh_allowed (user_id, address),
    KEY idx_ssh_allowed_status (status)
);
