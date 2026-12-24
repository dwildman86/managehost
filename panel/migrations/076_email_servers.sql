-- API email servers (GhostParse) in Servers: monitored, patched and updated by a small agent
-- (Email\EmailAgent) that leaves the server's own web, mail and database stack alone.

ALTER TABLE servers
    ADD COLUMN kind ENUM('web','email') NOT NULL DEFAULT 'web' AFTER role,
    ADD COLUMN email_status MEDIUMTEXT NULL,
    ADD COLUMN email_status_at DATETIME NULL;

-- GhostParse release packages (deploy/package.sh), uploaded in the panel, kept in pieces
-- so a server can read them through its database view.
CREATE TABLE email_releases (
    id           INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    name         VARCHAR(200)  NOT NULL,
    sha256       CHAR(64)      NULL,
    size_bytes   INT UNSIGNED  NOT NULL,
    received_bytes INT UNSIGNED NOT NULL DEFAULT 0,
    status       ENUM('uploading','ready') NOT NULL DEFAULT 'uploading',
    uploaded_by  INT UNSIGNED  NULL,
    created_at   DATETIME      NOT NULL,
    PRIMARY KEY (id)
);

CREATE TABLE email_release_chunks (
    release_id   INT UNSIGNED  NOT NULL,
    n            INT UNSIGNED  NOT NULL,
    data         MEDIUMBLOB    NOT NULL,
    PRIMARY KEY (release_id, n)
);

-- Each install of a release on an email server.
CREATE TABLE email_update_runs (
    id            INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    server_id     INT UNSIGNED  NOT NULL,
    release_id    INT UNSIGNED  NOT NULL,
    status        ENUM('queued','running','done','failed','rolled_back') NOT NULL DEFAULT 'queued',
    from_version  VARCHAR(200)  NULL,
    to_version    VARCHAR(200)  NULL,
    output        MEDIUMTEXT    NULL,
    requested_by  INT UNSIGNED  NULL,
    created_at    DATETIME      NOT NULL,
    started_at    DATETIME      NULL,
    finished_at   DATETIME      NULL,
    PRIMARY KEY (id),
    KEY idx_email_update_runs_server (server_id, id)
);
