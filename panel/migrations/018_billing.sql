-- Billing through Stripe: each customer has a plan, one subscription and
-- metered burst usage. Prices live in Stripe; the panel keeps their IDs.

ALTER TABLE users
    ADD COLUMN billing_plan            ENUM('essential','production','critical') NULL,
    ADD COLUMN stripe_customer_id      VARCHAR(64)  NULL,
    ADD COLUMN stripe_subscription_id  VARCHAR(64)  NULL,
    ADD COLUMN billing_status          VARCHAR(32)  NULL,      -- the subscription's Stripe status
    ADD COLUMN billing_period_end      DATETIME     NULL,
    ADD COLUMN billing_term_ends_at    DATE         NULL,      -- minimum term (Critical: 12 months)
    ADD COLUMN billing_cancel_at       DATETIME     NULL,
    ADD COLUMN billing_past_due_since  DATETIME     NULL,
    ADD COLUMN billing_paused_at       DATETIME     NULL,      -- add-ons paused for non-payment
    ADD COLUMN billing_synced_at       DATETIME     NULL,
    ADD COLUMN billing_sync_error      VARCHAR(500) NULL,
    ADD UNIQUE KEY uq_users_stripe_customer (stripe_customer_id);

-- Features switched off for non-payment, to switch back on when paid.
ALTER TABLE sites
    ADD COLUMN billing_paused VARCHAR(100) NULL AFTER backup_retention;

-- Account-level add-ons an admin sets (staging, extra servers, storage blocks...).
CREATE TABLE billing_extras (
    user_id     INT UNSIGNED NOT NULL,
    addon       VARCHAR(40)  NOT NULL,
    quantity    INT UNSIGNED NOT NULL,
    updated_at  DATETIME     NOT NULL,
    PRIMARY KEY (user_id, addon),
    CONSTRAINT fk_billing_extras_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Burst server-minutes per site per day: minutes each autoscaled server served.
CREATE TABLE billing_usage (
    site_id      INT UNSIGNED NOT NULL,
    day          DATE         NOT NULL,
    user_id      INT UNSIGNED NOT NULL,
    minutes      INT UNSIGNED NOT NULL DEFAULT 0,
    reported_at  DATETIME     NULL,
    report_note  VARCHAR(255) NULL,
    PRIMARY KEY (site_id, day),
    KEY idx_billing_usage_user (user_id, day),
    KEY idx_billing_usage_report (reported_at, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Stripe webhook events seen (each is applied once).
CREATE TABLE billing_events (
    id            VARCHAR(255) NOT NULL PRIMARY KEY,
    type          VARCHAR(100) NOT NULL,
    user_id       INT UNSIGNED NULL,
    received_at   DATETIME     NOT NULL,
    error         VARCHAR(500) NULL,
    KEY idx_billing_events_user (user_id, received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Stripe object IDs for the catalogue: prices by lookup key, the VAT rate, meter and portal configuration.
CREATE TABLE billing_catalogue (
    name        VARCHAR(64)  NOT NULL PRIMARY KEY,
    stripe_id   VARCHAR(255) NOT NULL,
    amount      VARCHAR(32)  NULL,   -- pence (or pence per minute for burst)
    updated_at  DATETIME     NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
