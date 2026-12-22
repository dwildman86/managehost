-- Calls (on customers' own SIP trunks) and meetings of more than 6 people (on GhostParse's media server), billed by the
-- minute on the customer's ManageHost subscription. GhostParse measures them per account and day; the panel copies
-- each day here (hourly), then reports finished days to Stripe's meters once. docs/BILLING.md, Calls and meetings.
ALTER TABLE desk_orgs ADD COLUMN ghostparse_account_id VARCHAR(64) NULL AFTER url, ADD KEY gp_idx (ghostparse_account_id);

CREATE TABLE voice_usage (
    account_id VARCHAR(64) NOT NULL,                 -- GhostParse account: the customer's own, or a Desk organisation's
    day DATE NOT NULL,                               -- UTC
    user_id INT UNSIGNED NOT NULL,
    source VARCHAR(120) NOT NULL,                    -- 'Email', or 'Desk: <slug>'
    phone_minutes INT UNSIGNED NOT NULL DEFAULT 0,
    meeting_seconds INT UNSIGNED NOT NULL DEFAULT 0, -- person-seconds
    fetched_at DATETIME NOT NULL,
    reported_at DATETIME NULL,
    report_note VARCHAR(255) NULL,
    PRIMARY KEY (account_id, day),
    KEY user_day (user_id, day),
    KEY unreported (reported_at, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
