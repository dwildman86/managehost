-- Email alerts for the platform's administrators (sent through GhostParse).

CREATE TABLE alerts (
    id                INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    alert_key         VARCHAR(190)  NOT NULL,             -- one per condition, e.g. server.offline:3
    kind              VARCHAR(40)   NOT NULL,
    severity          ENUM('critical','warning','info') NOT NULL DEFAULT 'warning',
    subject           VARCHAR(255)  NOT NULL,
    detail            TEXT          NULL,
    url               VARCHAR(255)  NULL,                 -- panel path to look at
    one_shot          TINYINT(1)    NOT NULL DEFAULT 0,   -- an event (a failed job), not a lasting condition
    status            ENUM('open','resolved') NOT NULL DEFAULT 'open',
    opened_at         DATETIME      NOT NULL,
    resolved_at       DATETIME      NULL,
    last_notified_at  DATETIME      NULL,
    notify_count      INT UNSIGNED  NOT NULL DEFAULT 0,
    resolve_notified  TINYINT(1)    NOT NULL DEFAULT 0,
    UNIQUE KEY uq_alert_key (alert_key),
    KEY idx_alerts_status (status, opened_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Every alert email sent (or that failed to send).
CREATE TABLE alert_deliveries (
    id                INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    sent_at           DATETIME      NOT NULL,
    recipients        VARCHAR(1000) NOT NULL,
    subject           VARCHAR(255)  NOT NULL,
    alerts            SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    status            ENUM('sent','failed') NOT NULL,
    provider_id       VARCHAR(100)  NULL,
    error             VARCHAR(1000) NULL,
    KEY idx_alert_deliveries_sent (sent_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Administrators choose whether alerts are emailed to them.
ALTER TABLE users
    ADD COLUMN alert_emails TINYINT(1) NOT NULL DEFAULT 1 AFTER is_active;
