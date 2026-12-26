-- Edge servers the panel creates on Katapult itself, as it does pool servers.
-- A manual edge (added by hand) has provider 'manual' and none of the rest.
ALTER TABLE edge_nodes
    ADD COLUMN provider          ENUM('manual','katapult') NOT NULL DEFAULT 'manual' AFTER status,
    -- creating, building, installing, ready, failed, destroying, destroyed
    ADD COLUMN provider_state    VARCHAR(20)  NULL AFTER provider,
    ADD COLUMN provider_message  VARCHAR(255) NULL AFTER provider_state,
    ADD COLUMN data_center       VARCHAR(100) NULL AFTER provider_message,
    ADD COLUMN provider_build_id VARCHAR(64)  NULL AFTER data_center,
    ADD COLUMN provider_vm_id    VARCHAR(64)  NULL AFTER provider_build_id,
    -- sha256 of the single-use token the new server sets itself up with
    ADD COLUMN enrol_token_hash  CHAR(64)     NULL AFTER provider_vm_id,
    ADD COLUMN enrol_expires_at  DATETIME     NULL AFTER enrol_token_hash,
    ADD COLUMN put_in_service    TINYINT(1)   NOT NULL DEFAULT 0 AFTER enrol_expires_at;

-- Its address isn't known until Katapult has built it.
ALTER TABLE edge_nodes MODIFY ipv4 VARCHAR(15) NOT NULL DEFAULT ''
