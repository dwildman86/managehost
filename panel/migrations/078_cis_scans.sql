-- CIS Ubuntu Linux Benchmark, Level 1 – Server: measuring only (docs/CIS-PLAN.md §2).
-- Each server runs `oscap xccdf eval` on the bundled ComplianceAsCode content
-- and records its score and the rules it fails. Nothing is changed on the
-- server. Nodes write only their own rows, through their views.

CREATE TABLE cis_scans (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    status          ENUM('running','done') NOT NULL DEFAULT 'running',
    trigger_type    ENUM('schedule','manual') NOT NULL DEFAULT 'manual',
    created_by      INT UNSIGNED  NULL,
    started_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    error           VARCHAR(1000) NULL,
    KEY idx_cis_scans_started (started_at),
    CONSTRAINT fk_cis_scans_user FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE cis_scan_hosts (
    scan_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    status          ENUM('queued','done','failed') NOT NULL DEFAULT 'queued',
    os              VARCHAR(40)   NULL,
    passed          SMALLINT UNSIGNED NULL,
    failed          SMALLINT UNSIGNED NULL,
    other           SMALLINT UNSIGNED NULL,   -- unknown / error / not checked
    score           DECIMAL(5,2)  NULL,       -- passed / (passed + failed), in percent
    new_failures    SMALLINT UNSIGNED NULL,   -- failing now, passing in this server's previous scan
    fixed           SMALLINT UNSIGNED NULL,   -- passing now, failing in this server's previous scan
    detail          VARCHAR(1000) NULL,
    finished_at     DATETIME      NULL,
    PRIMARY KEY (scan_id, server_id),
    KEY idx_csh_server (server_id, finished_at),
    CONSTRAINT fk_csh_scan FOREIGN KEY (scan_id) REFERENCES cis_scans (id) ON DELETE CASCADE,
    CONSTRAINT fk_csh_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE cis_failures (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    scan_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    rule            VARCHAR(150)  NOT NULL,   -- without the xccdf_org.ssgproject.content_rule_ prefix
    result          ENUM('fail','error','unknown') NOT NULL DEFAULT 'fail',
    severity        ENUM('high','medium','low','unknown') NOT NULL DEFAULT 'unknown',
    cis_ref         VARCHAR(20)   NULL,       -- the benchmark section, e.g. 5.1.20
    title           VARCHAR(255)  NOT NULL,
    KEY idx_cf_scan (scan_id, rule),
    KEY idx_cf_server (server_id),
    CONSTRAINT fk_cf_scan FOREIGN KEY (scan_id) REFERENCES cis_scans (id) ON DELETE CASCADE,
    CONSTRAINT fk_cf_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
