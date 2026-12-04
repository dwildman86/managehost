-- TLS 1.3 (post-quantum key agreement to visitors) is turned on for every zone
-- that serves a site; tls13_at records when it was last confirmed.
ALTER TABLE zones
    ADD COLUMN tls13_at DATETIME NULL,
    ADD COLUMN tls13_message VARCHAR(500) NULL;
