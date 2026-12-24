-- Source code validation (Security\CodeCheck, CodeScanner, CodeDrift).

-- What a failed pre-deploy check does: stop the deploy (block), only report it (warn), or skip the checks (off).
ALTER TABLE sites
    ADD COLUMN code_checks ENUM('block','warn','off') NOT NULL DEFAULT 'block' AFTER code_lock;

-- The checks of each deploy: syntax, Composer, committed secrets (these can stop it) and the
-- OWASP scan (report only). One row per deployment, written by the first server that builds it.
CREATE TABLE code_checks (
    id             INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    site_id        INT UNSIGNED  NOT NULL,
    deployment_id  INT UNSIGNED  NULL,
    commit_sha     CHAR(40)      NULL,
    status         ENUM('passed','warnings','failed') NOT NULL,
    blocked        TINYINT(1)    NOT NULL DEFAULT 0,
    files          INT UNSIGNED  NOT NULL DEFAULT 0,
    summary        VARCHAR(500)  NOT NULL DEFAULT '',
    findings       MEDIUMTEXT    NULL,
    created_at     DATETIME      NOT NULL,
    PRIMARY KEY (id),
    KEY idx_code_checks_site (site_id, id),
    KEY idx_code_checks_deployment (deployment_id)
);

-- Whether the live code on each server is still what was deployed.
CREATE TABLE code_drift (
    id             INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    site_id        INT UNSIGNED  NOT NULL,
    server_id      INT UNSIGNED  NOT NULL,
    release_id     VARCHAR(40)   NOT NULL,
    status         ENUM('clean','changed','unknown') NOT NULL,
    added          INT UNSIGNED  NOT NULL DEFAULT 0,
    changed        INT UNSIGNED  NOT NULL DEFAULT 0,
    removed        INT UNSIGNED  NOT NULL DEFAULT 0,
    php_changes    INT UNSIGNED  NOT NULL DEFAULT 0,
    findings       MEDIUMTEXT    NULL,
    checked_at     DATETIME      NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_code_drift (site_id, server_id)
);
