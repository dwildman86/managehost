-- OpenTelemetry tracing (docs/TRACING.md).
--
-- Apps export traces to their server's receiver; the server's agent keeps the
-- failing, slow and sampled ones and adds them here through its restricted
-- view (insert only). Each row is one trace as one server saw it: a request
-- that called a queue job on another server arrives as two rows with the same
-- trace_id, joined up when the trace is opened. The spans themselves are packed
-- into one compressed column; the columns beside it are what the list filters on.

ALTER TABLE sites
    ADD COLUMN tracing_enabled TINYINT(1)       NOT NULL DEFAULT 0,
    ADD COLUMN tracing_sample  TINYINT UNSIGNED NOT NULL DEFAULT 100,   -- % of traces the app records (head sampling)
    ADD COLUMN tracing_keep    TINYINT UNSIGNED NOT NULL DEFAULT 10,    -- % of ordinary traces kept (errors and slow ones always are)
    ADD COLUMN tracing_slow_ms INT UNSIGNED     NOT NULL DEFAULT 1000;  -- a trace this long or longer is always kept

CREATE TABLE traces (
    id             BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
    site_id        INT UNSIGNED     NOT NULL,
    server_id      INT UNSIGNED     NOT NULL,
    trace_id       CHAR(32)         NOT NULL,
    has_root       TINYINT(1)       NOT NULL DEFAULT 1,     -- holds the trace's first span (not a later part of it)
    started_at     DATETIME(3)      NOT NULL,
    duration_ms    INT UNSIGNED     NOT NULL DEFAULT 0,
    name           VARCHAR(255)     NOT NULL,
    kind           ENUM('request','job','other') NOT NULL DEFAULT 'other',
    method         VARCHAR(8)       NULL,
    route          VARCHAR(255)     NULL,                   -- as on the endpoints page (Apm\Routes)
    http_status    SMALLINT UNSIGNED NULL,
    error          TINYINT(1)       NOT NULL DEFAULT 0,
    error_type     VARCHAR(255)     NULL,
    error_message  VARCHAR(500)     NULL,
    span_count     INT UNSIGNED     NOT NULL DEFAULT 0,
    dropped_spans  INT UNSIGNED     NOT NULL DEFAULT 0,
    service        VARCHAR(100)     NOT NULL DEFAULT '',
    reason         ENUM('error','slow','sample') NOT NULL,
    deployment_id  BIGINT UNSIGNED  NULL,
    spans          MEDIUMBLOB       NOT NULL,
    created_at     DATETIME         NOT NULL,
    PRIMARY KEY (id),
    KEY idx_traces_site_time (site_id, started_at),
    KEY idx_traces_trace (site_id, trace_id),
    KEY idx_traces_route (site_id, route, started_at),
    KEY idx_traces_created (created_at),
    CONSTRAINT fk_traces_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
