-- Each edge server's performance, from its reports (every 30 seconds), kept 14 days.
-- requests and stopped are counts for the seconds since the report before. The
-- origin times are the edge's percentiles for the same span.
CREATE TABLE edge_node_metrics (
    id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    node_id          INT UNSIGNED NOT NULL,
    at               DATETIME NOT NULL,
    seconds          SMALLINT UNSIGNED NOT NULL,
    requests         INT UNSIGNED NOT NULL DEFAULT 0,
    stopped          INT UNSIGNED NOT NULL DEFAULT 0,
    responses        INT UNSIGNED NULL,
    p50_ms           DECIMAL(9,1) NULL,
    p95_ms           DECIMAL(9,1) NULL,
    p99_ms           DECIMAL(9,1) NULL,
    errors_5xx       INT UNSIGNED NULL,
    origin_errors    INT UNSIGNED NULL,
    cpu_percent      DECIMAL(5,1) NULL,
    load1            DECIMAL(7,2) NULL,
    mem_percent      DECIMAL(5,1) NULL,
    disk_percent     DECIMAL(5,1) NULL,
    rx_bps           BIGINT UNSIGNED NULL,
    tx_bps           BIGINT UNSIGNED NULL,
    KEY idx_edge_node_metrics (node_id, at),
    KEY idx_edge_node_metrics_at (at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- A rebuild in place of another edge: the old one goes out of DNS once this one
-- is in service, and its server is deleted a little later.
ALTER TABLE edge_nodes ADD COLUMN replaces_id INT UNSIGNED NULL;
