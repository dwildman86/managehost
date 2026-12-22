-- Hosted Desk sold from the panel: each customer's Desk organisations, run by desk-cloud (its API) and billed on the
-- customer's ManageHost subscription. desk-cloud keeps the organisation; this is what the panel bills and shows.
CREATE TABLE desk_orgs (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    slug VARCHAR(40) NOT NULL UNIQUE,
    name VARCHAR(120) NOT NULL,
    url VARCHAR(300) NULL,
    owner_email VARCHAR(254) NOT NULL,
    plan VARCHAR(20) NOT NULL,                       -- essentials, business
    seats INT UNSIGNED NOT NULL,
    storage_units INT UNSIGNED NOT NULL DEFAULT 0,   -- 100 GB blocks beyond the plan's
    status VARCHAR(20) NOT NULL DEFAULT 'provisioning', -- desk-cloud's: provisioning, ready, failed
    state VARCHAR(20) NOT NULL DEFAULT 'active',     -- active, past_due, read_only, closed
    error VARCHAR(1000) NULL,
    state_pending TINYINT(1) NOT NULL DEFAULT 0,     -- state changed here, not yet told to desk-cloud
    sync_error VARCHAR(500) NULL,
    created_by INT UNSIGNED NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    closed_at DATETIME NULL,
    KEY user_idx (user_id),
    KEY pending_idx (state_pending),
    CONSTRAINT desk_orgs_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
