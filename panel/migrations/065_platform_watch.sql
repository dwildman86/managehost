-- Watching the platform itself: the dead-man's switch, a second alert channel,
-- backups and binary logs that stop running, and the Cloudflare account.

-- Small pieces of state the control server keeps between runs (the last
-- dead-man's switch ping, how far the Cloudflare audit log has been read).
CREATE TABLE platform_watch (
    name        VARCHAR(64)  NOT NULL PRIMARY KEY,
    value       JSON         NOT NULL,
    updated_at  DATETIME     NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Alerts also go to a push channel (ntfy, Slack, a webhook): when each went,
-- and whether its resolution went too.
ALTER TABLE alerts
    ADD COLUMN pushed_at DATETIME NULL AFTER resolve_notified,
    ADD COLUMN push_resolved TINYINT(1) NOT NULL DEFAULT 0 AFTER pushed_at;
-- What is already open was emailed before the channel existed: don't push it all at once.
UPDATE alerts SET pushed_at = opened_at, push_resolved = 1;

ALTER TABLE alert_deliveries
    ADD COLUMN channel ENUM('email','push') NOT NULL DEFAULT 'email' AFTER id,
    ADD KEY idx_alert_deliveries_channel (channel, status, sent_at);

-- Each round of binary log shipping, even one with nothing to ship, so a
-- stopped timer shows. Starts now so servers aren't late the moment this runs.
ALTER TABLE servers
    ADD COLUMN binlog_round_at DATETIME NULL,
    ADD COLUMN binlog_errors VARCHAR(1000) NULL;
UPDATE servers SET binlog_round_at = UTC_TIMESTAMP();
