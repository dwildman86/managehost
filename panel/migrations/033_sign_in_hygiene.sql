-- Sign-in hygiene: an authenticator code works once (the last accepted 30-second
-- step is remembered), and changing a password or second factor signs out the
-- account's other sessions (sessions carry the epoch they started in).
ALTER TABLE users
    ADD COLUMN totp_last_step BIGINT UNSIGNED NULL AFTER totp_secret,
    ADD COLUMN session_epoch  INT UNSIGNED    NOT NULL DEFAULT 0 AFTER totp_last_step;
