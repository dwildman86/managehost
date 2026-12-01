-- Sites are made ready (files, SFTP, databases) before they take over their DNS.
-- 'pending': not live yet, waiting for an admin's "Go live"; dns_message says why.
ALTER TABLE sites
    ADD COLUMN dns_state ENUM('live','pending') NOT NULL DEFAULT 'live' AFTER dns_replace,
    ADD COLUMN dns_message VARCHAR(500) NULL AFTER dns_state;
