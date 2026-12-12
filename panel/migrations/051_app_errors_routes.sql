-- Application errors and endpoint performance.
--
-- Each server's agent reads its sites' PHP error logs (and Laravel's logs) and
-- adds what it finds to error_events through its restricted view: insert only,
-- never read back. The control server folds those rows into site_errors, one
-- row per distinct problem (an "issue"), and deletes them.
--
-- route_stats holds each site's requests grouped by route (/product/123 is
-- /product/{id}) an hour at a time, with a latency histogram so hours and
-- servers can be added together and still give a 95th percentile.

CREATE TABLE error_events (
    id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    site_id      INT UNSIGNED    NOT NULL,
    server_id    INT UNSIGNED    NOT NULL,
    fingerprint  CHAR(40)        NOT NULL,
    source       VARCHAR(16)     NOT NULL,   -- php, laravel
    level        VARCHAR(16)     NOT NULL,   -- fatal, error, warning, notice, deprecated
    message      VARCHAR(1000)   NOT NULL,
    file         VARCHAR(500)    NULL,
    line         INT UNSIGNED    NULL,
    trace        TEXT            NULL,
    url          VARCHAR(500)    NULL,
    occurrences  INT UNSIGNED    NOT NULL DEFAULT 1,
    first_at     DATETIME        NOT NULL,
    last_at      DATETIME        NOT NULL,
    PRIMARY KEY (id),
    KEY idx_error_events_server (server_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE site_errors (
    id                   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    site_id              INT UNSIGNED    NOT NULL,
    fingerprint          CHAR(40)        NOT NULL,
    source               VARCHAR(16)     NOT NULL,
    level                VARCHAR(16)     NOT NULL,
    message              VARCHAR(1000)   NOT NULL,
    file                 VARCHAR(500)    NULL,
    line                 INT UNSIGNED    NULL,
    trace                TEXT            NULL,
    last_url             VARCHAR(500)    NULL,
    occurrences          BIGINT UNSIGNED NOT NULL DEFAULT 0,
    first_seen           DATETIME        NOT NULL,
    last_seen            DATETIME        NOT NULL,
    status               ENUM('open','resolved','ignored') NOT NULL DEFAULT 'open',
    resolved_at          DATETIME        NULL,
    regressed_at         DATETIME        NULL,
    first_deployment_id  BIGINT UNSIGNED NULL,   -- the release that was live when it first happened
    new_in_release       TINYINT(1)      NOT NULL DEFAULT 0,  -- first seen within a few days of that release going live
    alerted              TINYINT(1)      NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uq_site_errors (site_id, fingerprint),
    KEY idx_site_errors_seen (site_id, last_seen),
    CONSTRAINT fk_site_errors_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Occurrences an hour, for the sparkline, spikes and the monthly report.
CREATE TABLE site_error_hours (
    error_id     BIGINT UNSIGNED NOT NULL,
    hour         DATETIME        NOT NULL,
    occurrences  INT UNSIGNED    NOT NULL DEFAULT 0,
    PRIMARY KEY (error_id, hour),
    KEY idx_site_error_hours_hour (hour),
    CONSTRAINT fk_site_error_hours FOREIGN KEY (error_id) REFERENCES site_errors (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE route_stats (
    site_id      INT UNSIGNED    NOT NULL,
    server_id    INT UNSIGNED    NOT NULL,
    hour         DATETIME        NOT NULL,
    method       VARCHAR(8)      NOT NULL,
    route        VARCHAR(255)    NOT NULL,
    requests     INT UNSIGNED    NOT NULL DEFAULT 0,
    s4xx         INT UNSIGNED    NOT NULL DEFAULT 0,
    s5xx         INT UNSIGNED    NOT NULL DEFAULT 0,
    total_ms     BIGINT UNSIGNED NOT NULL DEFAULT 0,
    php_ms       BIGINT UNSIGNED NOT NULL DEFAULT 0,   -- $upstream_response_time: time PHP took to answer
    php_requests INT UNSIGNED    NOT NULL DEFAULT 0,   -- requests that reached PHP
    max_ms       INT UNSIGNED    NOT NULL DEFAULT 0,
    -- Latency histogram: under 100ms, 250, 500, 1s, 2.5s, 5s, 10s, and slower.
    h0 INT UNSIGNED NOT NULL DEFAULT 0, h1 INT UNSIGNED NOT NULL DEFAULT 0, h2 INT UNSIGNED NOT NULL DEFAULT 0,
    h3 INT UNSIGNED NOT NULL DEFAULT 0, h4 INT UNSIGNED NOT NULL DEFAULT 0, h5 INT UNSIGNED NOT NULL DEFAULT 0,
    h6 INT UNSIGNED NOT NULL DEFAULT 0, h7 INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, server_id, hour, method, route),
    KEY idx_route_stats_hour (hour)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
