-- Checkout monitoring (PCI DSS 6.4.3 and 11.6.1, as SAQ A merchants need them).
--
-- Each site lists the pages that link to or frame its payment page. The control
-- server fetches them on a schedule and records every script (with its hash),
-- the security headers and where payment forms, frames and links point. An
-- administrator approves a check as the baseline; later checks that differ from
-- it, or that send payment anywhere but the processor, raise alerts.

CREATE TABLE checkout_pages (
    id              INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    site_id         INT UNSIGNED  NOT NULL,
    path            VARCHAR(255)  NOT NULL,
    processor       VARCHAR(32)   NOT NULL DEFAULT 'stripe',
    -- More hosts payment may go to (one per line; *.example.com for subdomains).
    extra_hosts     TEXT          NULL,
    status          ENUM('new','ok','review','changed','target','error') NOT NULL DEFAULT 'new',
    status_detail   TEXT          NULL,
    baseline_id     BIGINT UNSIGNED NULL,
    last_check_id   BIGINT UNSIGNED NULL,
    last_checked_at DATETIME      NULL,
    created_by      INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_checkout_pages_site_path (site_id, path),
    KEY idx_checkout_pages_due (last_checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE checkout_checks (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    page_id       INT UNSIGNED    NOT NULL,
    checked_at    DATETIME        NOT NULL,
    trigger_type  ENUM('scheduled','manual') NOT NULL DEFAULT 'scheduled',
    http_status   SMALLINT UNSIGNED NULL,
    result        ENUM('ok','review','changed','target','error') NOT NULL,
    error         VARCHAR(1000)   NULL,
    -- JSON: [{"src","kind":"external|inline","sha256","bytes","integrity"}]
    scripts       MEDIUMTEXT      NULL,
    -- JSON: {"content-security-policy": "...", ...}
    headers       TEXT            NULL,
    -- JSON: [{"kind":"iframe|form|link","url","host","allowed"}]
    targets       TEXT            NULL,
    -- JSON: differences from the baseline, in words
    changes       TEXT            NULL,
    approved_by   INT UNSIGNED    NULL,
    approved_at   DATETIME        NULL,
    PRIMARY KEY (id),
    KEY idx_checkout_checks_page (page_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Content-Security-Policy on the checkout pages: off, report only, or enforced.
-- checkout_csp is the compiled header for the servers (JSON {paths, policy}),
-- written by the control server whenever pages or baselines change.
ALTER TABLE sites
    ADD COLUMN checkout_csp_mode ENUM('off','report','enforce') NOT NULL DEFAULT 'off',
    ADD COLUMN checkout_csp TEXT NULL;

-- What browsers reported breaking the policy (sent to the site itself at
-- /.well-known/mh-csp-report, collected on each server).
CREATE TABLE csp_reports (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    site_id       INT UNSIGNED    NOT NULL,
    server_id     INT UNSIGNED    NOT NULL,
    received_at   DATETIME        NOT NULL,
    document_uri  VARCHAR(512)    NOT NULL DEFAULT '',
    directive     VARCHAR(64)     NOT NULL DEFAULT '',
    blocked_uri   VARCHAR(512)    NOT NULL DEFAULT '',
    source_file   VARCHAR(512)    NOT NULL DEFAULT '',
    line_number   INT UNSIGNED    NULL,
    sample        VARCHAR(255)    NOT NULL DEFAULT '',
    disposition   VARCHAR(16)     NOT NULL DEFAULT '',
    client_ip     VARCHAR(45)     NOT NULL DEFAULT '',
    user_agent    VARCHAR(255)    NOT NULL DEFAULT '',
    PRIMARY KEY (id),
    KEY idx_csp_reports_site (site_id, received_at),
    KEY idx_csp_reports_time (received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
