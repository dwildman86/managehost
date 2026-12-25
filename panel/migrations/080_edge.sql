-- What stands in front of each site: Cloudflare's proxy (as before), our own
-- WILDYE firewall edge (wildye-firewall), or nothing (direct). DNS stays in
-- the site's Cloudflare zone whichever it is, only the records change.

ALTER TABLE sites
    ADD COLUMN edge          ENUM('cloudflare','wildye','direct') NOT NULL DEFAULT 'cloudflare' AFTER zone_settings,
    -- a switch under way
    ADD COLUMN edge_target   ENUM('cloudflare','wildye','direct') NULL AFTER edge,
    ADD COLUMN edge_message  VARCHAR(500) NULL AFTER edge_target,
    ADD COLUMN edge_mode     ENUM('normal','monitor','under_attack','off') NOT NULL DEFAULT 'normal' AFTER edge_message,
    ADD COLUMN edge_paranoia TINYINT UNSIGNED NOT NULL DEFAULT 1 AFTER edge_mode,
    -- per address, NULL: the edge default
    ADD COLUMN edge_rps      SMALLINT UNSIGNED NULL AFTER edge_paranoia,
    -- Who signed the certificate on the site's servers: Cloudflare's Origin CA
    -- (trusted by Cloudflare only) or Let's Encrypt (trusted by everyone).
    ADD COLUMN cert_issuer   ENUM('cloudflare','letsencrypt') NOT NULL DEFAULT 'cloudflare' AFTER cf_cert_id,
    ADD COLUMN cert_renew_error VARCHAR(500) NULL AFTER cert_expires_at;

-- The edge servers. Each fetches its config from /edge/v1/config and reports
-- to /edge/v1/report, signing both with its own key.
CREATE TABLE edge_nodes (
    id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name         VARCHAR(63)  NOT NULL,
    ipv4         VARCHAR(15)  NOT NULL,
    ipv6         VARCHAR(45)  NULL,
    -- HMAC key, shown once when added
    node_key     CHAR(64)     NOT NULL,
    status       ENUM('new','active','paused','retired') NOT NULL DEFAULT 'new',
    version      VARCHAR(40)  NULL,
    -- last signed request
    last_seen_at DATETIME     NULL,
    -- last config it took
    config_at    DATETIME     NULL,
    config_etag  CHAR(64)     NULL,
    -- its last reports sites and counts
    report       JSON         NULL,
    created_at   DATETIME     NOT NULL,
    UNIQUE KEY uq_edge_nodes_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Secrets every edge shares: the key the site's servers check (X-WFW-Key)
-- and the key that signs Under Attack passes (so a pass works on every edge).
CREATE TABLE edge_settings (
    id               TINYINT UNSIGNED PRIMARY KEY,
    origin_key       CHAR(64) NOT NULL,
    challenge_secret CHAR(64) NOT NULL,
    -- raised when the edges addresses change
    trust_version    INT UNSIGNED NOT NULL DEFAULT 1,
    updated_at       DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- A site's own rules on the WILDYE edge, in order.
CREATE TABLE edge_rules (
    id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id      INT UNSIGNED NOT NULL,
    position     SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    description  VARCHAR(200) NOT NULL,
    action       ENUM('allow','block','challenge','log','rate') NOT NULL,
    -- path prefixes, one per line
    paths        VARCHAR(1000) NOT NULL DEFAULT '',
    -- addresses and ranges, one per line
    ips          VARCHAR(2000) NOT NULL DEFAULT '',
    -- GET POST …
    methods      VARCHAR(100)  NOT NULL DEFAULT '',
    -- regular expression
    user_agent   VARCHAR(255)  NOT NULL DEFAULT '',
    rate_rps     DECIMAL(8,2)  NULL,
    rate_burst   SMALLINT UNSIGNED NULL,
    created_by   INT UNSIGNED NULL,
    created_at   DATETIME NOT NULL,
    KEY idx_edge_rules_site (site_id, position),
    CONSTRAINT fk_edge_rules_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- What the edges stopped, as they report it, until its 15-minute bucket is
-- complete and goes into edge_counts / edge_events with Cloudflare's (so the
-- security pages, threat map and HUD show both).
CREATE TABLE edge_pending (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    node_id     INT UNSIGNED NOT NULL,
    site_id     INT UNSIGNED NOT NULL,
    occurred_at DATETIME     NOT NULL,
    verdict     VARCHAR(20)  NOT NULL,
    rule        VARCHAR(100) NOT NULL DEFAULT '',
    reason      VARCHAR(255) NOT NULL DEFAULT '',
    client_ip   VARCHAR(45)  NOT NULL,
    host        VARCHAR(253) NOT NULL DEFAULT '',
    method      VARCHAR(16)  NOT NULL DEFAULT '',
    uri         VARCHAR(512) NOT NULL DEFAULT '',
    user_agent  VARCHAR(512) NOT NULL DEFAULT '',
    request_id  VARCHAR(32)  NOT NULL DEFAULT '',
    KEY idx_edge_pending_at (occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Which edge addresses each server was last sent (EdgeTrust), the control
-- server sends them again when this differs from edge_settings.trust_version.
ALTER TABLE servers ADD COLUMN edge_trust_version INT UNSIGNED NULL;
