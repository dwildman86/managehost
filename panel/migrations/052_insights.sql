-- Deploy guard, slow queries, queue and scheduler health, package audits,
-- anonymised staging refreshes and capacity forecasts.

-- Deploy guard: each deploy is watched for a while after it goes live.
ALTER TABLE sites
    ADD COLUMN deploy_guard ENUM('off','alert','rollback') NOT NULL DEFAULT 'rollback';
ALTER TABLE deployments
    ADD COLUMN guard_status ENUM('watching','passed','rolled_back','regressed') NULL,
    ADD COLUMN guard_until  DATETIME      NULL,
    ADD COLUMN guard_at     DATETIME      NULL,
    ADD COLUMN guard_note   VARCHAR(1000) NULL,
    ADD KEY idx_deploy_guard (guard_status, guard_until);

-- Slow database queries by shape, an hour at a time (each database server's agent).
CREATE TABLE slow_queries (
    site_id        INT UNSIGNED    NOT NULL,
    server_id      INT UNSIGNED    NOT NULL,
    hour           DATETIME        NOT NULL,
    fingerprint    CHAR(40)        NOT NULL,
    query          TEXT            NOT NULL,   -- with every literal replaced by ?
    calls          INT UNSIGNED    NOT NULL DEFAULT 0,
    total_ms       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    max_ms         INT UNSIGNED    NOT NULL DEFAULT 0,
    lock_ms        BIGINT UNSIGNED NOT NULL DEFAULT 0,
    rows_examined  BIGINT UNSIGNED NOT NULL DEFAULT 0,
    rows_sent      BIGINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, server_id, hour, fingerprint),
    KEY idx_slow_queries_hour (hour)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Background work of each site, per server (AppHealth): scheduler, workers, Laravel's queue.
CREATE TABLE app_health (
    site_id               INT UNSIGNED  NOT NULL,
    server_id             INT UNSIGNED  NOT NULL,
    checked_at            DATETIME      NOT NULL,
    scheduler_here        TINYINT(1)    NOT NULL DEFAULT 0,
    scheduler_last_run    DATETIME      NULL,
    scheduler_exit        SMALLINT      NULL,
    workers_expected      SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    workers_running       SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    workers_failing       VARCHAR(500)  NULL,
    workers_short_since   DATETIME      NULL,
    queue_db              TINYINT(1)    NOT NULL DEFAULT 0,
    failed_1h             INT UNSIGNED  NULL,
    failed_24h            INT UNSIGNED  NULL,
    failed_last           VARCHAR(500)  NULL,
    failed_last_at        DATETIME      NULL,
    queue_waiting         INT UNSIGNED  NULL,
    queue_oldest_seconds  INT UNSIGNED  NULL,
    PRIMARY KEY (site_id, server_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Packages each site runs (composer.lock, package-lock.json, WordPress) and known vulnerabilities in them.
CREATE TABLE site_packages (
    site_id    INT UNSIGNED  NOT NULL,
    ecosystem  VARCHAR(20)   NOT NULL,       -- Packagist, npm, wordpress-plugin, wordpress-theme, wordpress-core
    name       VARCHAR(214)  NOT NULL,
    version    VARCHAR(100)  NOT NULL,
    dev        TINYINT(1)    NOT NULL DEFAULT 0,
    seen_at    DATETIME      NOT NULL,
    PRIMARY KEY (site_id, ecosystem, name, version),
    KEY idx_site_packages_pkg (ecosystem, name, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- When each package version was last looked up, and what affects it.
CREATE TABLE package_checks (
    ecosystem  VARCHAR(20)   NOT NULL,
    name       VARCHAR(214)  NOT NULL,
    version    VARCHAR(100)  NOT NULL,
    checked_at DATETIME      NOT NULL,
    PRIMARY KEY (ecosystem, name, version),
    KEY idx_package_checks_at (checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE package_vulns (
    ecosystem  VARCHAR(20)   NOT NULL,
    name       VARCHAR(214)  NOT NULL,
    version    VARCHAR(100)  NOT NULL,
    vuln_id    VARCHAR(100)  NOT NULL,
    aliases    VARCHAR(255)  NULL,
    summary    VARCHAR(500)  NOT NULL,
    severity   ENUM('critical','high','medium','low','unknown') NOT NULL DEFAULT 'unknown',
    fixed      VARCHAR(100)  NULL,
    url        VARCHAR(500)  NULL,
    PRIMARY KEY (ecosystem, name, version, vuln_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Each site's current findings, with when they were first seen (for alerts and the report).
CREATE TABLE site_vulns (
    site_id    INT UNSIGNED  NOT NULL,
    ecosystem  VARCHAR(20)   NOT NULL,
    name       VARCHAR(214)  NOT NULL,
    vuln_id    VARCHAR(100)  NOT NULL,
    version    VARCHAR(100)  NOT NULL,
    severity   ENUM('critical','high','medium','low','unknown') NOT NULL DEFAULT 'unknown',
    dev        TINYINT(1)    NOT NULL DEFAULT 0,
    first_seen DATETIME      NOT NULL,
    PRIMARY KEY (site_id, ecosystem, name, vuln_id),
    KEY idx_site_vulns_seen (first_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Fixed vulnerabilities over time, for the monthly report.
CREATE TABLE site_vulns_fixed (
    site_id    INT UNSIGNED  NOT NULL,
    vuln_id    VARCHAR(100)  NOT NULL,
    name       VARCHAR(214)  NOT NULL,
    severity   ENUM('critical','high','medium','low','unknown') NOT NULL DEFAULT 'unknown',
    fixed_at   DATETIME      NOT NULL,
    KEY idx_site_vulns_fixed (site_id, fixed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Staging refreshes: production's databases copied into staging's own, with personal data replaced.
ALTER TABLE sites ADD COLUMN staging_rules TEXT NULL;
CREATE TABLE staging_db_copies (
    staging_site_id  INT UNSIGNED  NOT NULL,
    source_name      VARCHAR(64)   NOT NULL,
    copy_name        VARCHAR(64)   NOT NULL,
    PRIMARY KEY (staging_site_id, source_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE staging_refreshes (
    id              INT UNSIGNED  NOT NULL AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,     -- the staging site
    server_id       INT UNSIGNED  NOT NULL,     -- the database server that copies
    anonymise       TINYINT(1)    NOT NULL DEFAULT 1,
    status          ENUM('queued','copying','done','failed') NOT NULL DEFAULT 'queued',
    summary         MEDIUMTEXT    NULL,         -- what was copied and replaced, one per line
    error           VARCHAR(1000) NULL,
    created_by      INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    KEY idx_staging_refreshes_site (site_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Capacity: database sizes (from their servers) and a daily history for forecasts.
ALTER TABLE `databases` ADD COLUMN size_mb INT UNSIGNED NULL, ADD COLUMN size_at DATETIME NULL;
CREATE TABLE capacity_daily (
    kind      VARCHAR(20)    NOT NULL,      -- server_disk (GB), server_mem (MB), server_cpu (%), site_disk (MB), db_size (MB)
    ref_id    INT UNSIGNED   NOT NULL,      -- server, site or database
    day       DATE           NOT NULL,
    value     DECIMAL(12,2)  NOT NULL,
    capacity  DECIMAL(12,2)  NULL,          -- what it can grow to, where there is a limit
    PRIMARY KEY (kind, ref_id, day),
    KEY idx_capacity_day (day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
