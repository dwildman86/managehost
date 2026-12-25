-- Notifications on administrators' phones and computers: Web Push to the
-- installed panel app (or the browser), encrypted to each device.

-- One row per device that said yes. The endpoint is the push service's URL
-- for that device (Apple, Google, Mozilla, Microsoft); p256dh and auth are the
-- device's keys, so only it can read what we send.
CREATE TABLE push_subscriptions (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id       INT UNSIGNED  NOT NULL,
    endpoint      VARCHAR(1000) NOT NULL,
    endpoint_hash CHAR(64)      NOT NULL,
    p256dh        VARCHAR(128)  NOT NULL,
    auth          VARCHAR(64)   NOT NULL,
    label         VARCHAR(120)  NOT NULL,
    min_severity  ENUM('critical','warning','info') NOT NULL DEFAULT 'warning',
    created_at    DATETIME      NOT NULL,
    last_sent_at  DATETIME      NULL,
    last_ok_at    DATETIME      NULL,
    last_error    VARCHAR(500)  NULL,
    failures      SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    window_start  DATETIME      NULL,       -- the hour being counted against alerts.webpush_per_hour
    window_count  SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    UNIQUE KEY uq_push_subscriptions_endpoint (endpoint_hash),
    KEY idx_push_subscriptions_user (user_id),
    CONSTRAINT fk_push_subscriptions_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- When each alert went to devices, and whether its resolution went too.
ALTER TABLE alerts
    ADD COLUMN webpushed_at DATETIME NULL AFTER push_resolved,
    ADD COLUMN webpush_resolved TINYINT(1) NOT NULL DEFAULT 0 AFTER webpushed_at;
-- What is open now was already emailed: devices start with what happens next.
UPDATE alerts SET webpushed_at = opened_at, webpush_resolved = 1;

-- An administrator's own account notices (a sign-in from a new device or
-- country, a changed password or second factor) also go to their devices.
ALTER TABLE account_notices
    ADD COLUMN webpushed_at DATETIME NULL AFTER sent_at;
UPDATE account_notices SET webpushed_at = created_at;

ALTER TABLE alert_deliveries
    MODIFY COLUMN channel ENUM('email','push','webpush') NOT NULL DEFAULT 'email';
