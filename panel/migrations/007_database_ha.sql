-- Database high availability: primary/standby clusters of MySQL (Percona) servers
-- with GTID replication, a stable local endpoint per server, switchover and failover.

CREATE TABLE db_clusters (
    id                      INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name                    VARCHAR(64)   NOT NULL,
    primary_server_id       INT UNSIGNED  NOT NULL,
    status                  ENUM('provisioning','healthy','degraded','switching','failing_over','error') NOT NULL DEFAULT 'provisioning',
    status_message          VARCHAR(500)  NULL,
    auto_failover           TINYINT(1)    NOT NULL DEFAULT 1,
    failover_after_seconds  SMALLINT UNSIGNED NOT NULL DEFAULT 90,
    max_lag_seconds         SMALLINT UNSIGNED NOT NULL DEFAULT 30,
    repl_password_sealed    TEXT          NULL,     -- sealed to the control vault
    last_failover_at        DATETIME      NULL,
    created_by              INT UNSIGNED  NULL,
    created_at              DATETIME      NOT NULL,
    UNIQUE KEY uq_db_cluster_name (name),
    CONSTRAINT fk_db_cluster_primary FOREIGN KEY (primary_server_id) REFERENCES servers (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE db_cluster_events (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    cluster_id  INT UNSIGNED  NOT NULL,
    kind        ENUM('created','ready','switchover','failover','rejoin','fenced','degraded','recovered','removed','error') NOT NULL,
    message     VARCHAR(1000) NOT NULL,
    created_by  INT UNSIGNED  NULL,
    created_at  DATETIME      NOT NULL,
    KEY idx_db_events (cluster_id, id),
    CONSTRAINT fk_db_events_cluster FOREIGN KEY (cluster_id) REFERENCES db_clusters (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

ALTER TABLE servers
    ADD COLUMN mysql_port        SMALLINT UNSIGNED NOT NULL DEFAULT 3306 AFTER private_ip,
    ADD COLUMN db_cluster_id     INT UNSIGNED  NULL,
    ADD COLUMN db_role           ENUM('standalone','primary','replica','joining','failed') NOT NULL DEFAULT 'standalone',
    ADD COLUMN db_healthy        TINYINT(1)    NULL,
    ADD COLUMN db_unhealthy_since DATETIME     NULL,
    ADD COLUMN db_read_only      TINYINT(1)    NULL,
    ADD COLUMN db_replica_io     VARCHAR(20)   NULL,
    ADD COLUMN db_replica_sql    VARCHAR(20)   NULL,
    ADD COLUMN db_lag_seconds    INT           NULL,
    ADD COLUMN db_last_error     VARCHAR(500)  NULL,
    ADD COLUMN db_gtid_executed  TEXT          NULL,
    ADD COLUMN db_fenced         TINYINT(1)    NOT NULL DEFAULT 0,
    ADD COLUMN db_checked_at     DATETIME      NULL,
    ADD COLUMN db_endpoints      TEXT          NULL,      -- local database endpoints last sent to this server
    ADD KEY idx_servers_db_cluster (db_cluster_id);

ALTER TABLE site_placements
    MODIFY rotation_hold ENUM('joining','patching','manual','unhealthy') NULL;

ALTER TABLE jobs
    ADD COLUMN priority TINYINT NOT NULL DEFAULT 0 AFTER status,
    ADD KEY idx_jobs_claim (status, priority, id)
