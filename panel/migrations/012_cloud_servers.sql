-- Servers created automatically at a cloud provider (Katapult), for autoscaling pools.

ALTER TABLE servers
    ADD COLUMN provider           ENUM('manual','katapult') NOT NULL DEFAULT 'manual' AFTER role,
    ADD COLUMN provider_vm_id     VARCHAR(64)  NULL AFTER provider,
    ADD COLUMN provider_build_id  VARCHAR(64)  NULL AFTER provider_vm_id,
    -- creating -> building -> enrolling -> ready; failed; destroying -> destroyed
    ADD COLUMN provider_state     VARCHAR(16)  NULL AFTER provider_build_id,
    ADD COLUMN provider_message   VARCHAR(255) NULL AFTER provider_state,
    ADD COLUMN provider_created_at DATETIME    NULL AFTER provider_message,
    -- Single-use enrolment: the panel keeps only a hash; the control worker keeps the token sealed to its vault.
    ADD COLUMN enrol_token_hash   CHAR(64)     NULL AFTER provider_created_at,
    ADD COLUMN enrol_token_sealed TEXT         NULL AFTER enrol_token_hash,
    ADD COLUMN enrol_expires_at   DATETIME     NULL AFTER enrol_token_sealed,
    ADD COLUMN idle_since         DATETIME     NULL AFTER enrol_expires_at,
    ADD KEY idx_servers_provider (provider, provider_state);
