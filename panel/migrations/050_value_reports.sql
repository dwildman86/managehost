-- Monthly value reports for customers.
--
-- site_daily rolls each site's per-minute figures (kept 30 days) up into one
-- row a day, kept 400 days, so a month's report has the whole month however
-- late it's made. value_reports keeps each customer's report as it was made,
-- so it reads the same later and can be emailed again.

CREATE TABLE site_daily (
    site_id      INT UNSIGNED    NOT NULL,
    day          DATE            NOT NULL,
    requests     BIGINT UNSIGNED NOT NULL DEFAULT 0,
    s4xx         BIGINT UNSIGNED NOT NULL DEFAULT 0,
    s5xx         BIGINT UNSIGNED NOT NULL DEFAULT 0,
    bytes_out    BIGINT UNSIGNED NOT NULL DEFAULT 0,
    p50_ms       INT UNSIGNED    NULL,   -- request-weighted average of the minutes' medians
    p95_ms       INT UNSIGNED    NULL,   -- request-weighted average of the minutes' 95th percentiles
    waf_blocked  INT UNSIGNED    NOT NULL DEFAULT 0,
    waf_detected INT UNSIGNED    NOT NULL DEFAULT 0,
    probes       INT UNSIGNED    NOT NULL DEFAULT 0,  -- probe monitor alerts
    PRIMARY KEY (site_id, day),
    KEY idx_site_daily_day (day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE value_reports (
    id           INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    account_id   INT UNSIGNED  NOT NULL,
    period       CHAR(7)       NOT NULL,   -- YYYY-MM
    data         JSON          NOT NULL,
    created_at   DATETIME      NOT NULL,
    emailed_at   DATETIME      NULL,
    email_error  VARCHAR(500)  NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_value_reports (account_id, period),
    CONSTRAINT fk_value_reports_account FOREIGN KEY (account_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Whether each person gets the monthly report by email (customers and their team).
ALTER TABLE users
    ADD COLUMN report_emails TINYINT(1) NOT NULL DEFAULT 1;
