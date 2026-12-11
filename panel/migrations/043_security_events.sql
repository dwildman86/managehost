-- Security events any server reports (programs started by a site's PHP,
-- destructive commands, dropped tables, canary credentials used, attack
-- tools found). The control server emails them and bans addresses.
CREATE TABLE security_events (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    server_id   INT UNSIGNED  NOT NULL,
    site_id     INT UNSIGNED  NULL,
    kind        VARCHAR(40)   NOT NULL,
    severity    ENUM('warning','critical') NOT NULL,
    summary     VARCHAR(255)  NOT NULL,
    detail      TEXT          NULL,
    client_ip   VARCHAR(45)   NULL,
    event_key   VARCHAR(160)  NOT NULL,
    action      ENUM('none','banned','protected') NOT NULL DEFAULT 'none',
    occurred_at DATETIME      NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_security_events (server_id, event_key),
    KEY idx_security_events_time (occurred_at),
    KEY idx_security_events_site (site_id, occurred_at)
);

-- Decoy credentials planted beside each site's files. Nothing legitimate
-- uses them, so any use means someone read the site's files.
CREATE TABLE canaries (
    id           INT UNSIGNED NOT NULL AUTO_INCREMENT,
    site_id      INT UNSIGNED NOT NULL,
    kind         ENUM('db','http','panel') NOT NULL,
    value        VARCHAR(191) NOT NULL,
    created_at   DATETIME     NOT NULL,
    triggered_at DATETIME     NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_canaries (kind, value),
    KEY idx_canaries_site (site_id),
    CONSTRAINT fk_canaries_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

ALTER TABLE sites
    ADD COLUMN compromised_at DATETIME NULL,
    ADD COLUMN compromised_reason VARCHAR(255) NULL;
