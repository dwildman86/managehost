-- Internal vulnerability scans (PCI DSS 11.3.1). Each scan checks every
-- server's packages against Ubuntu's security notices (OVAL), each site's
-- Composer dependencies against the advisory database, and, from the
-- control server, what every server exposes on the network. Findings are
-- ranked (critical/high/medium/low) so the high-risk ones can be fixed and
-- rescanned. Nodes write only their own rows, through their views.

CREATE TABLE vuln_scans (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    status          ENUM('running','done','failed') NOT NULL DEFAULT 'running',
    trigger_type    ENUM('schedule','manual') NOT NULL DEFAULT 'manual',
    created_by      INT UNSIGNED  NULL,
    started_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    critical        INT UNSIGNED  NOT NULL DEFAULT 0,
    high            INT UNSIGNED  NOT NULL DEFAULT 0,
    medium          INT UNSIGNED  NOT NULL DEFAULT 0,
    low             INT UNSIGNED  NOT NULL DEFAULT 0,
    error           VARCHAR(1000) NULL,
    KEY idx_vuln_scans_started (started_at),
    CONSTRAINT fk_vuln_scans_user FOREIGN KEY (created_by) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE vuln_scan_hosts (
    scan_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    status          ENUM('queued','done','failed') NOT NULL DEFAULT 'queued',
    advisories      INT UNSIGNED  NULL,
    detail          VARCHAR(1000) NULL,
    finished_at     DATETIME      NULL,
    PRIMARY KEY (scan_id, server_id),
    KEY idx_vsh_server (server_id),
    CONSTRAINT fk_vsh_scan FOREIGN KEY (scan_id) REFERENCES vuln_scans (id) ON DELETE CASCADE,
    CONSTRAINT fk_vsh_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE vuln_findings (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    scan_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    site_id         INT UNSIGNED  NULL,
    kind            ENUM('package','dependency','network') NOT NULL,
    severity        ENUM('critical','high','medium','low') NOT NULL,
    ref             VARCHAR(100)  NOT NULL,
    title           VARCHAR(255)  NOT NULL,
    detail          TEXT          NULL,
    fix             VARCHAR(500)  NULL,
    cvss            DECIMAL(3,1)  NULL,
    KEY idx_vf_scan (scan_id, severity),
    KEY idx_vf_server (server_id),
    CONSTRAINT fk_vf_scan FOREIGN KEY (scan_id) REFERENCES vuln_scans (id) ON DELETE CASCADE,
    CONSTRAINT fk_vf_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE,
    CONSTRAINT fk_vf_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
