-- Redis high availability: a replica on every server serving a multi-server site,
-- automatic promotion, and the scheduler following the Redis primary.

ALTER TABLE sites
    ADD COLUMN redis_primary_server_id INT UNSIGNED NULL AFTER redis_maxmemory_mb,
    ADD COLUMN redis_failover_at DATETIME NULL AFTER redis_primary_server_id;

-- Lets several agents share one machine (tests); always 0 in production.
ALTER TABLE servers
    ADD COLUMN port_offset SMALLINT UNSIGNED NOT NULL DEFAULT 0 AFTER mysql_port
