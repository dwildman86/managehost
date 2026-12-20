-- Watching sign-ins and what leaves: the browsers and countries each person
-- signs in from, emails to account holders about their account, and
-- passwords that appear in known breaches.

-- A browser someone has signed in from (a long-lived random cookie, stored hashed).
CREATE TABLE user_devices (
    id             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id        INT UNSIGNED NOT NULL,
    token_hash     CHAR(64)     NOT NULL,
    user_agent     VARCHAR(255) NULL,
    first_ip       VARCHAR(45)  NULL,
    last_ip        VARCHAR(45)  NULL,
    country        CHAR(2)      NULL,
    first_seen_at  DATETIME     NOT NULL,
    last_seen_at   DATETIME     NOT NULL,
    UNIQUE KEY uq_user_devices (user_id, token_hash),
    CONSTRAINT fk_user_devices_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Countries each person has signed in from (Cloudflare's CF-IPCountry).
CREATE TABLE user_countries (
    user_id        INT UNSIGNED NOT NULL,
    country        CHAR(2)      NOT NULL,
    first_seen_at  DATETIME     NOT NULL,
    last_seen_at   DATETIME     NOT NULL,
    PRIMARY KEY (user_id, country),
    CONSTRAINT fk_user_countries_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Emails to a person about their own account (a new sign-in, a changed
-- password, an export of their data). The web process queues them; the
-- control worker sends them, a person's waiting notices in one email.
CREATE TABLE account_notices (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id     INT UNSIGNED NOT NULL,
    kind        VARCHAR(40)  NOT NULL,
    subject     VARCHAR(255) NOT NULL,
    body        TEXT         NOT NULL,
    ip          VARCHAR(45)  NULL,
    email       VARCHAR(190) NULL,   -- send here instead (the old address, after an email change)
    created_at  DATETIME     NOT NULL,
    status      ENUM('queued','sent','failed','skipped') NOT NULL DEFAULT 'queued',
    sent_at     DATETIME     NULL,
    error       VARCHAR(500) NULL,
    KEY idx_account_notices_status (status, created_at),
    KEY idx_account_notices_user (user_id, kind, created_at),
    CONSTRAINT fk_account_notices_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- The password was found in a known breach (checked at sign-in, at most weekly).
ALTER TABLE users
    ADD COLUMN password_breached_at DATETIME NULL,
    ADD COLUMN password_checked_at DATETIME NULL;
