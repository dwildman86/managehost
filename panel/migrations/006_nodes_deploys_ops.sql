-- Multi-node platform: servers (nodes), site placements, git deploys, workers,
-- Redis, environment variables, staging, metrics and patch management.

CREATE TABLE servers (
    id               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name             VARCHAR(100)  NOT NULL,
    role             ENUM('control','node') NOT NULL DEFAULT 'node',
    user_id          INT UNSIGNED  NULL,          -- dedicated to this customer (NULL = shared)
    hostname         VARCHAR(253)  NULL,
    public_ipv4      VARCHAR(45)   NULL,
    public_ipv6      VARCHAR(45)   NULL,
    private_ip       VARCHAR(45)   NULL,
    public_key       VARCHAR(64)   NULL,          -- sodium box public key (secrets are sealed to it)
    status           ENUM('pending','active','offline','retired') NOT NULL DEFAULT 'pending',
    agent_version    VARCHAR(20)   NULL,
    os_release       VARCHAR(100)  NULL,
    kernel           VARCHAR(100)  NULL,
    load1            DECIMAL(6,2)  NULL,
    cpu_count        SMALLINT UNSIGNED NULL,
    mem_used_mb      INT UNSIGNED  NULL,
    mem_total_mb     INT UNSIGNED  NULL,
    disk_used_gb     DECIMAL(10,1) NULL,
    disk_total_gb    DECIMAL(10,1) NULL,
    pending_updates  INT UNSIGNED  NULL,
    security_updates INT UNSIGNED  NULL,
    reboot_required  TINYINT(1)    NOT NULL DEFAULT 0,
    updates_checked_at DATETIME    NULL,
    auto_patch       ENUM('off','security','all') NOT NULL DEFAULT 'security',
    patch_day        TINYINT UNSIGNED NOT NULL DEFAULT 0,   -- 0 = Sunday … 6 = Saturday
    patch_hour       TINYINT UNSIGNED NOT NULL DEFAULT 3,   -- UTC
    auto_reboot      TINYINT(1)    NOT NULL DEFAULT 1,
    last_patched_at  DATETIME      NULL,
    last_seen_at     DATETIME      NULL,
    booted_at        DATETIME      NULL,
    created_at       DATETIME      NOT NULL,
    UNIQUE KEY uq_servers_name (name),
    CONSTRAINT fk_servers_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT INTO servers (id, name, role, status, created_at) VALUES (1, 'control', 'control', 'active', UTC_TIMESTAMP());

CREATE TABLE site_placements (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    status          ENUM('pending','active','error','removing') NOT NULL DEFAULT 'pending',
    status_message  VARCHAR(500)  NULL,
    in_rotation     TINYINT(1)    NOT NULL DEFAULT 1,  -- receives traffic (false while drained for patching)
    rotation_hold   ENUM('joining','patching','manual') NULL,  -- why it is out of rotation
    release_id      VARCHAR(32)   NULL,                -- active git release on this node
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_placement (site_id, server_id),
    KEY idx_placement_server (server_id),
    CONSTRAINT fk_placement_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE,
    CONSTRAINT fk_placement_server FOREIGN KEY (server_id) REFERENCES servers (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT INTO site_placements (site_id, server_id, status, created_at)
    SELECT id, 1, IF(status IN ('active','suspended'), 'active', 'pending'), created_at FROM sites;

ALTER TABLE jobs
    ADD COLUMN server_id INT UNSIGNED NULL AFTER database_id,
    ADD COLUMN next_jobs JSON NULL AFTER payload,
    ADD KEY idx_jobs_server (server_id, status, id);

ALTER TABLE `databases`
    ADD COLUMN server_id INT UNSIGNED NOT NULL DEFAULT 1 AFTER site_id;

ALTER TABLE backups
    ADD COLUMN server_id INT UNSIGNED NOT NULL DEFAULT 1 AFTER site_id;

ALTER TABLE sites
    ADD COLUMN environment ENUM('production','staging') NOT NULL DEFAULT 'production' AFTER app_type,
    ADD COLUMN parent_site_id INT UNSIGNED NULL AFTER environment,
    ADD COLUMN docroot VARCHAR(100) NOT NULL DEFAULT 'public' AFTER parent_site_id,
    ADD COLUMN deploy_repo VARCHAR(500) NULL,
    ADD COLUMN deploy_branch VARCHAR(200) NULL,
    ADD COLUMN deploy_key_public TEXT NULL,
    ADD COLUMN deploy_key_sealed TEXT NULL,          -- private key sealed to the control vault
    ADD COLUMN build_commands TEXT NULL,             -- run in each new release, on every node, as the site user
    ADD COLUMN release_commands TEXT NULL,           -- run once per deploy before activation (e.g. migrations)
    ADD COLUMN shared_paths TEXT NULL,
    ADD COLUMN keep_releases TINYINT UNSIGNED NOT NULL DEFAULT 5,
    ADD COLUMN webhook_secret VARCHAR(64) NULL,
    ADD COLUMN current_release VARCHAR(32) NULL,
    ADD COLUMN scheduler_command VARCHAR(500) NULL,
    ADD COLUMN redis_enabled TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN redis_maxmemory_mb SMALLINT UNSIGNED NOT NULL DEFAULT 128,
    ADD COLUMN basic_auth_user VARCHAR(64) NULL,
    ADD COLUMN basic_auth_hash VARCHAR(255) NULL,
    ADD COLUMN lb_pool_id VARCHAR(64) NULL,
    ADD COLUMN lb_id VARCHAR(64) NULL,
    ADD COLUMN lb_monitor_id VARCHAR(64) NULL,
    ADD KEY idx_sites_parent (parent_site_id);

CREATE TABLE deployments (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    release_id      VARCHAR(32)   NOT NULL,
    kind            ENUM('deploy','rollback') NOT NULL DEFAULT 'deploy',
    commit_sha      CHAR(40)      NULL,
    commit_message  VARCHAR(500)  NULL,
    branch          VARCHAR(200)  NULL,
    status          ENUM('queued','building','built','active','failed','superseded') NOT NULL DEFAULT 'queued',
    trigger_type    ENUM('panel','webhook','cli') NOT NULL DEFAULT 'panel',
    triggered_by    INT UNSIGNED  NULL,
    error           VARCHAR(1000) NULL,
    started_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    KEY idx_deploy_site (site_id, id),
    CONSTRAINT fk_deploy_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE deployment_nodes (
    deployment_id   BIGINT UNSIGNED NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    status          ENUM('queued','building','built','active','failed') NOT NULL DEFAULT 'queued',
    log             MEDIUMTEXT    NULL,
    started_at      DATETIME      NULL,
    finished_at     DATETIME      NULL,
    PRIMARY KEY (deployment_id, server_id),
    CONSTRAINT fk_dn_deploy FOREIGN KEY (deployment_id) REFERENCES deployments (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE site_workers (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    name            VARCHAR(40)   NOT NULL,
    command         VARCHAR(500)  NOT NULL,
    processes       TINYINT UNSIGNED NOT NULL DEFAULT 1,
    created_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_worker (site_id, name),
    CONSTRAINT fk_worker_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE site_env (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id         INT UNSIGNED  NOT NULL,
    name            VARCHAR(64)   NOT NULL,
    value           TEXT          NULL,     -- plain values (not secret)
    sealed          TEXT          NULL,     -- secrets, sealed to the control vault: the panel can write but never read them
    is_secret       TINYINT(1)    NOT NULL DEFAULT 0,
    managed         TINYINT(1)    NOT NULL DEFAULT 0,   -- set by the platform (DB_*, REDIS_*)
    updated_at      DATETIME      NOT NULL,
    UNIQUE KEY uq_env (site_id, name),
    CONSTRAINT fk_env_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE site_metrics (
    site_id         INT UNSIGNED  NOT NULL,
    server_id       INT UNSIGNED  NOT NULL,
    minute          DATETIME      NOT NULL,
    requests        INT UNSIGNED  NOT NULL DEFAULT 0,
    s2xx            INT UNSIGNED  NOT NULL DEFAULT 0,
    s3xx            INT UNSIGNED  NOT NULL DEFAULT 0,
    s4xx            INT UNSIGNED  NOT NULL DEFAULT 0,
    s5xx            INT UNSIGNED  NOT NULL DEFAULT 0,
    p50_ms          INT UNSIGNED  NULL,
    p95_ms          INT UNSIGNED  NULL,
    bytes_out       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    cpu_pct         DECIMAL(7,2)  NULL,
    rss_mb          INT UNSIGNED  NULL,
    disk_mb         INT UNSIGNED  NULL,
    PRIMARY KEY (site_id, server_id, minute),
    KEY idx_metrics_minute (minute)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE server_metrics (
    server_id       INT UNSIGNED  NOT NULL,
    minute          DATETIME      NOT NULL,
    load1           DECIMAL(6,2)  NULL,
    cpu_pct         DECIMAL(6,2)  NULL,
    mem_used_mb     INT UNSIGNED  NULL,
    disk_used_gb    DECIMAL(10,1) NULL,
    PRIMARY KEY (server_id, minute)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE patch_runs (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    server_id       INT UNSIGNED  NOT NULL,
    mode            ENUM('security','all') NOT NULL,
    trigger_type    ENUM('schedule','manual') NOT NULL DEFAULT 'manual',
    status          ENUM('queued','draining','running','waiting','done','failed') NOT NULL DEFAULT 'queued',
    reboot          TINYINT(1)    NOT NULL DEFAULT 0,
    created_by      INT UNSIGNED  NULL,
    log             MEDIUMTEXT    NULL,
    packages        TEXT          NULL,
    package_count   INT UNSIGNED  NOT NULL DEFAULT 0,
    rebooted        TINYINT(1)    NOT NULL DEFAULT 0,
    error           VARCHAR(1000) NULL,
    started_at      DATETIME      NOT NULL,
    finished_at     DATETIME      NULL,
    KEY idx_patch_server (server_id, id),
    CONSTRAINT fk_patch_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
;

-- Fan-out/fan-in for jobs across nodes: children run in parallel on their nodes;
-- the "then" jobs are queued once every child has succeeded.
CREATE TABLE job_barriers (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    remaining       INT UNSIGNED  NOT NULL,
    failed          TINYINT(1)    NOT NULL DEFAULT 0,
    then_jobs       JSON          NOT NULL,
    fail_jobs       JSON          NULL,
    created_by      INT UNSIGNED  NULL,
    created_at      DATETIME      NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

ALTER TABLE jobs
    ADD COLUMN barrier_id BIGINT UNSIGNED NULL AFTER next_jobs,
    ADD COLUMN run_after DATETIME NULL AFTER barrier_id,
    ADD KEY idx_jobs_barrier (barrier_id)
