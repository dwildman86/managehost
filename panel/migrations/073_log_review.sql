-- The daily log review (Security\LogReview): what each server's log lines
-- were, counted per day; things seen for the first time; and each day's review.

CREATE TABLE log_review_counts (
    day          DATE           NOT NULL,
    server_id    INT UNSIGNED   NOT NULL,
    rule         VARCHAR(40)    NOT NULL,
    subject_hash CHAR(40)       NOT NULL,
    subject      VARCHAR(255)   NOT NULL,
    n            BIGINT UNSIGNED NOT NULL DEFAULT 0,
    sample       TEXT           NULL,
    PRIMARY KEY (day, server_id, rule, subject_hash)
);

CREATE TABLE log_review_seen (
    rule         VARCHAR(40)    NOT NULL,
    server_id    INT UNSIGNED   NOT NULL,
    subject_hash CHAR(40)       NOT NULL,
    subject      VARCHAR(255)   NOT NULL,
    first_at     DATETIME       NOT NULL,
    last_at      DATETIME       NOT NULL,
    learned      TINYINT(1)     NOT NULL DEFAULT 0,
    PRIMARY KEY (rule, server_id, subject_hash),
    KEY idx_log_review_seen_first (first_at)
);

CREATE TABLE log_reviews (
    id           INT UNSIGNED   NOT NULL AUTO_INCREMENT,
    day          DATE           NOT NULL,
    verdict      ENUM('clear','attention') NOT NULL,
    attention    INT UNSIGNED   NOT NULL DEFAULT 0,
    line_count   BIGINT UNSIGNED NOT NULL DEFAULT 0,
    findings     MEDIUMTEXT     NOT NULL,
    totals       MEDIUMTEXT     NOT NULL,
    created_at   DATETIME       NOT NULL,
    emailed_at   DATETIME       NULL,
    reviewed_by  INT UNSIGNED   NULL,
    reviewed_at  DATETIME       NULL,
    note         TEXT           NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_log_reviews_day (day)
);
