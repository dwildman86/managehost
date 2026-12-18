-- Live WAF tests (WafLiveTest): a request sent through the site's real nginx and
-- ModSecurity on one of its servers, and what the firewall made of it.
CREATE TABLE waf_live_tests (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    user_id         INT UNSIGNED  NULL,
    method          VARCHAR(8)    NOT NULL,
    path            VARCHAR(2048) NOT NULL,
    content_type    VARCHAR(100)  NULL,
    body            MEDIUMTEXT    NULL,
    headers         TEXT          NULL,     -- JSON: [[name, value], ...]
    status          ENUM('queued','running','done','failed') NOT NULL DEFAULT 'queued',
    verdict         ENUM('blocked','would_block','allowed') NULL,
    mode            VARCHAR(8)    NULL,     -- the site's WAF mode when it ran
    score           SMALLINT UNSIGNED NULL,
    threshold       SMALLINT UNSIGNED NULL,
    rules           MEDIUMTEXT    NULL,     -- JSON: every rule that matched
    http_status     SMALLINT UNSIGNED NULL,
    error           VARCHAR(500)  NULL,
    created_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    KEY idx_waf_live_site (site_id, id),
    KEY idx_waf_live_server (server_id, status),
    CONSTRAINT fk_waf_live_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
