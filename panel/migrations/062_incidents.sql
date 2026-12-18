-- Incident response from the panel (Incidents, Evidence): one row per incident on a site,
-- its log (the timeline for the report), and the evidence each server collected.
CREATE TABLE incidents (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    name            VARCHAR(120)  NOT NULL,     -- INC-<yyyy-mm-dd>-<site>
    first_alert_at  DATETIME      NOT NULL,     -- UTC
    status          ENUM('open','closed') NOT NULL DEFAULT 'open',
    evidence_status ENUM('none','collecting','ready','failed') NOT NULL DEFAULT 'none',
    evidence_path   VARCHAR(500)  NULL,         -- the bundle on the control server
    evidence_size   BIGINT UNSIGNED NULL,
    evidence_sha256 CHAR(64)      NULL,
    evidence_error  VARCHAR(1000) NULL,
    created_by      INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    closed_at       DATETIME      NULL,
    UNIQUE KEY uq_incident_name (name),
    KEY idx_incident_site (site_id, status),
    CONSTRAINT fk_incident_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE incident_log (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    incident_id     INT UNSIGNED  NOT NULL,
    at              DATETIME      NOT NULL,
    user_id         INT UNSIGNED  NULL,
    kind            VARCHAR(32)   NOT NULL,     -- note, contain, evidence, rebuild, rotate, restore, reopen
    text            TEXT          NOT NULL,
    KEY idx_incident_log (incident_id, id),
    CONSTRAINT fk_incident_log FOREIGN KEY (incident_id) REFERENCES incidents (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- What each server holding the site collected (server_id 0: the control server's panel-side records).
CREATE TABLE incident_parts (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    incident_id     INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    status          ENUM('queued','running','done','failed') NOT NULL DEFAULT 'queued',
    summary         MEDIUMTEXT    NULL,         -- JSON: suspicious files, counts, where the copy is kept
    error           VARCHAR(1000) NULL,
    size            BIGINT UNSIGNED NULL,
    sha256          CHAR(64)      NULL,
    started_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    UNIQUE KEY uq_incident_part (incident_id, server_id),
    KEY idx_incident_part_server (server_id, status),
    CONSTRAINT fk_incident_part FOREIGN KEY (incident_id) REFERENCES incidents (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- A server's evidence archive on its way to the control server, in pieces (removed once assembled).
CREATE TABLE incident_chunks (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    part_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    seq             INT UNSIGNED  NOT NULL,
    data            LONGBLOB      NOT NULL,
    UNIQUE KEY uq_incident_chunk (part_id, seq),
    CONSTRAINT fk_incident_chunk FOREIGN KEY (part_id) REFERENCES incident_parts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
