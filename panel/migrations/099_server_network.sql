-- NOC: each server's network traffic a minute, in and out, from its own interface counters
-- (bits and packets a second, physical interfaces only).
ALTER TABLE server_metrics
    ADD COLUMN rx_bps BIGINT UNSIGNED NULL,
    ADD COLUMN tx_bps BIGINT UNSIGNED NULL,
    ADD COLUMN rx_pps INT UNSIGNED NULL,
    ADD COLUMN tx_pps INT UNSIGNED NULL;
