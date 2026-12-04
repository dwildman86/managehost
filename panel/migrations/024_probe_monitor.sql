-- Behavioural probe monitor: each server scores every site's traffic for
-- automated (often AI-driven) probing and reports alerts here.
-- observe: record only (the default); enforce: throttle on the server, and ban
-- at Cloudflare's edge when the score is high; off: not watched.
ALTER TABLE sites
    ADD COLUMN probe_mode ENUM('off','observe','enforce') NOT NULL DEFAULT 'observe' AFTER waf_autoban;

CREATE TABLE probe_alerts (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    occurred_at     DATETIME      NOT NULL,
    alert_key       CHAR(40)      NOT NULL,             -- sha1 of the alert line: collected once
    client_ip       VARCHAR(45)   NOT NULL,
    score           DECIMAL(5,2)  NOT NULL,
    tier            ENUM('challenge_or_throttle','ban') NOT NULL,
    mode            ENUM('observe','enforce') NOT NULL,  -- the site's mode when it was collected
    action          ENUM('observed','throttled','banned','protected') NOT NULL DEFAULT 'observed',
    events          SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    unique_paths    SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    reasons         JSON          NULL,
    waf_rule_ids    VARCHAR(255)  NOT NULL DEFAULT '',
    UNIQUE KEY uq_probe_alert (server_id, alert_key),
    KEY idx_probe_site (site_id, occurred_at),
    KEY idx_probe_ip (client_ip, occurred_at),
    KEY idx_probe_time (occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

ALTER TABLE blocked_ips
    MODIFY COLUMN source ENUM('fail2ban','manual','waf','probe') NOT NULL DEFAULT 'manual';
