-- ManageHost panel schema (Percona Server 8.x / MySQL 8 compatible)

CREATE TABLE users (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(120)  NOT NULL,
    email           VARCHAR(190)  NOT NULL,
    password_hash   VARCHAR(255)  NOT NULL,
    role            ENUM('admin','customer') NOT NULL DEFAULT 'customer',
    totp_secret     VARCHAR(64)   NULL,
    max_sites       INT UNSIGNED  NOT NULL DEFAULT 5,
    max_databases   INT UNSIGNED  NOT NULL DEFAULT 10,
    is_active       TINYINT(1)    NOT NULL DEFAULT 1,
    last_login_at   DATETIME      NULL,
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE zones (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id         INT UNSIGNED  NOT NULL,
    name            VARCHAR(253)  NOT NULL,
    cf_zone_id      VARCHAR(64)   NOT NULL,
    status          VARCHAR(32)   NOT NULL DEFAULT 'pending',
    name_servers    JSON          NULL,
    aop_enabled     TINYINT(1)    NOT NULL DEFAULT 0,
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_zones_name (name),
    UNIQUE KEY uq_zones_cf (cf_zone_id),
    CONSTRAINT fk_zones_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE sites (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id         INT UNSIGNED  NOT NULL,
    zone_id         INT UNSIGNED  NULL,
    domain          VARCHAR(253)  NOT NULL,
    include_www     TINYINT(1)    NOT NULL DEFAULT 1,
    system_user     VARCHAR(32)   NULL,
    php_version     VARCHAR(8)    NOT NULL,
    status          ENUM('pending','active','error','suspended','deleting') NOT NULL DEFAULT 'pending',
    cf_cert_id      VARCHAR(128)  NULL,
    cert_expires_at DATETIME      NULL,
    dns_record_ids  JSON          NULL,
    status_message  VARCHAR(500)  NULL,
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_sites_domain (domain),
    KEY idx_sites_user (user_id),
    CONSTRAINT fk_sites_user FOREIGN KEY (user_id) REFERENCES users (id),
    CONSTRAINT fk_sites_zone FOREIGN KEY (zone_id) REFERENCES zones (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `databases` (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id         INT UNSIGNED  NOT NULL,
    site_id         INT UNSIGNED  NULL,
    name            VARCHAR(64)   NOT NULL,
    db_user         VARCHAR(32)   NOT NULL,
    status          ENUM('pending','active','error','deleting') NOT NULL DEFAULT 'pending',
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_databases_name (name),
    KEY idx_databases_user (user_id),
    CONSTRAINT fk_databases_user FOREIGN KEY (user_id) REFERENCES users (id),
    CONSTRAINT fk_databases_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE jobs (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    type            VARCHAR(64)   NOT NULL,
    payload         JSON          NOT NULL,
    status          ENUM('queued','running','done','failed') NOT NULL DEFAULT 'queued',
    attempts        TINYINT UNSIGNED NOT NULL DEFAULT 0,
    log             MEDIUMTEXT    NULL,
    created_by      INT UNSIGNED  NULL,
    site_id         INT UNSIGNED  NULL,
    database_id     INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    started_at      DATETIME      NULL,
    finished_at     DATETIME      NULL,
    KEY idx_jobs_status (status, id),
    KEY idx_jobs_site (site_id),
    KEY idx_jobs_creator (created_by)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE login_attempts (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email           VARCHAR(190)  NOT NULL,
    ip              VARCHAR(45)   NOT NULL,
    attempted_at    DATETIME      NOT NULL,
    KEY idx_login_email (email, attempted_at),
    KEY idx_login_ip (ip, attempted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE audit_log (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id         INT UNSIGNED  NULL,
    action          VARCHAR(64)   NOT NULL,
    details         VARCHAR(1000) NOT NULL DEFAULT '',
    ip              VARCHAR(45)   NOT NULL,
    created_at      DATETIME      NOT NULL,
    KEY idx_audit_user (user_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
