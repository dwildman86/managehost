-- Self-service sign-up: a sign-up waits here until its email address is
-- confirmed, so an unconfirmed address never holds a customer account.
CREATE TABLE signups (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email           VARCHAR(190)  NOT NULL,
    name            VARCHAR(120)  NOT NULL,
    company         VARCHAR(190)  NULL,
    password_hash   VARCHAR(255)  NOT NULL,
    plan            VARCHAR(20)   NOT NULL,
    token_hash      CHAR(64)      NULL,
    ip              VARCHAR(45)   NOT NULL,
    created_at      DATETIME      NOT NULL,
    used_at         DATETIME      NULL,
    UNIQUE KEY uq_signups_token (token_hash),
    KEY ix_signups_ip (ip, created_at),
    KEY ix_signups_email (email, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Accounts made by signing up online: closed until the first payment clears.
-- NULL for accounts an admin created.
ALTER TABLE users
    ADD COLUMN signup_status ENUM('awaiting_payment','open') NULL,
    ADD COLUMN signed_up_at  DATETIME NULL,
    ADD COLUMN opened_at     DATETIME NULL,
    ADD KEY ix_users_opened (opened_at);
