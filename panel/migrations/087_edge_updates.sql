-- Updating edge servers in place (EdgeUpdates): one at a time, out of DNS while it happens.
-- queued: waiting its turn. draining: out of DNS, waiting for resolvers to let go.
-- updating: the edge was sent the request. checking: it runs the new build (or restarted)
-- and must answer before going back into DNS. failed: see update_message.
ALTER TABLE edge_nodes
    ADD COLUMN update_state      ENUM('queued','draining','updating','checking','failed') NULL,
    ADD COLUMN update_id         VARCHAR(32)  NULL,
    ADD COLUMN update_target     VARCHAR(40)  NULL,
    ADD COLUMN update_reboot     TINYINT(1)   NOT NULL DEFAULT 0,
    ADD COLUMN update_started_at DATETIME     NULL,
    ADD COLUMN update_step_at    DATETIME     NULL,
    ADD COLUMN update_done_at    DATETIME     NULL,
    ADD COLUMN update_message    VARCHAR(500) NULL;
