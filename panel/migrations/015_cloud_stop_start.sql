-- Idle cloud servers are shut down (not deleted) and started again when needed.
-- provider_state gains: stopping, stopped, starting, refreshing.

ALTER TABLE servers
    ADD COLUMN provider_stopped_at     DATETIME   NULL AFTER provider_created_at,  -- shutdown requested / stopped since
    ADD COLUMN provider_refreshed_at   DATETIME   NULL AFTER provider_stopped_at,  -- the restarted server reported its refresh done
    ADD COLUMN provider_refresh_reboot TINYINT(1) NOT NULL DEFAULT 0 AFTER provider_refreshed_at;
