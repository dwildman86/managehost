-- Cloudflare edge security analytics.
--
-- Every 15 minutes the control server asks Cloudflare's GraphQL Analytics API
-- what its edge blocked or challenged on each zone (custom rules, rate limits,
-- Bot Fight Mode, the security level...). Two tables, both kept 90 days:
--
--  edge_counts  how many events each address had per rule and action in each
--               15-minute bucket (the busiest 1,000 combinations), with its
--               country and network: the charts, top lists and correlation.
--  edge_events  a sample of the events themselves (up to 200 a bucket), for
--               the hosts, paths and user agents behind them.

CREATE TABLE edge_counts (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    zone_id     INT UNSIGNED    NOT NULL,
    bucket      DATETIME        NOT NULL,
    action      VARCHAR(40)     NOT NULL,
    source      VARCHAR(40)     NOT NULL,
    rule_id     VARCHAR(64)     NOT NULL DEFAULT '',
    rule        VARCHAR(255)    NOT NULL DEFAULT '',
    client_ip   VARCHAR(45)     NOT NULL,
    country     VARCHAR(8)      NOT NULL DEFAULT '',
    asn         INT UNSIGNED    NULL,
    as_name     VARCHAR(255)    NULL,
    events      INT UNSIGNED    NOT NULL,
    PRIMARY KEY (id),
    KEY idx_edge_counts_zone (zone_id, bucket),
    KEY idx_edge_counts_bucket (bucket),
    KEY idx_edge_counts_ip (client_ip, bucket),
    CONSTRAINT fk_edge_counts_zone FOREIGN KEY (zone_id) REFERENCES zones (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE edge_events (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    zone_id     INT UNSIGNED    NOT NULL,
    occurred_at DATETIME        NOT NULL,
    action      VARCHAR(40)     NOT NULL,
    source      VARCHAR(40)     NOT NULL,
    rule        VARCHAR(255)    NOT NULL DEFAULT '',
    client_ip   VARCHAR(45)     NOT NULL,
    country     VARCHAR(8)      NOT NULL DEFAULT '',
    asn         INT UNSIGNED    NULL,
    host        VARCHAR(253)    NOT NULL DEFAULT '',
    method      VARCHAR(16)     NOT NULL DEFAULT '',
    path        VARCHAR(512)    NOT NULL DEFAULT '',
    user_agent  VARCHAR(512)    NOT NULL DEFAULT '',
    ray         VARCHAR(32)     NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    KEY idx_edge_events_zone (zone_id, occurred_at),
    KEY idx_edge_events_at (occurred_at),
    CONSTRAINT fk_edge_events_zone FOREIGN KEY (zone_id) REFERENCES zones (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Where each zone's collection has got to, and why it stopped if it did.
ALTER TABLE zones
    ADD COLUMN edge_synced_until DATETIME     NULL,
    ADD COLUMN edge_checked_at   DATETIME     NULL,
    ADD COLUMN edge_message      VARCHAR(500) NULL;

-- Addresses banned for being blocked at the edge on several zones.
ALTER TABLE blocked_ips
    MODIFY COLUMN source ENUM('fail2ban','manual','waf','probe','canary','correlation','edge') NOT NULL DEFAULT 'manual';
