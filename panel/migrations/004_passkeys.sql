-- Passkeys (WebAuthn credentials). One user can have several (laptop, phone, security key).
ALTER TABLE users
    ADD COLUMN webauthn_handle VARCHAR(64) NULL AFTER totp_secret,
    ADD UNIQUE KEY uq_users_webauthn_handle (webauthn_handle);

CREATE TABLE passkeys (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id         INT UNSIGNED  NOT NULL,
    name            VARCHAR(100)  NOT NULL,
    credential_id   VARCHAR(1400) NOT NULL,
    credential_hash CHAR(64)      NOT NULL,
    public_key      TEXT          NOT NULL,
    algorithm       SMALLINT      NOT NULL,
    sign_count      BIGINT UNSIGNED NOT NULL DEFAULT 0,
    backup_eligible TINYINT(1)    NOT NULL DEFAULT 0,
    aaguid          CHAR(36)      NULL,
    created_at      DATETIME      NOT NULL,
    last_used_at    DATETIME      NULL,
    UNIQUE KEY uq_passkeys_credential (credential_hash),
    KEY idx_passkeys_user (user_id),
    CONSTRAINT fk_passkeys_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
