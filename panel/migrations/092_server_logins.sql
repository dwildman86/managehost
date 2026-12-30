-- Administrators' own Linux logins on every server: a username and SSH keys,
-- set on their Account page and kept in step on each server by the worker.
ALTER TABLE users
    ADD COLUMN unix_user VARCHAR(32) NULL,
    ADD UNIQUE KEY uq_users_unix_user (unix_user);

CREATE TABLE admin_ssh_keys (
    id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id     INT UNSIGNED  NOT NULL,
    name        VARCHAR(100)  NOT NULL,
    public_key  TEXT          NOT NULL,
    fingerprint VARCHAR(100)  NOT NULL,
    created_at  DATETIME      NOT NULL,
    UNIQUE KEY uq_admin_ssh_keys (user_id, fingerprint),
    CONSTRAINT fk_admin_ssh_keys_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- What each server was last sent (a hash of every admin login), so a change reaches each once.
ALTER TABLE servers
    ADD COLUMN logins_hash CHAR(64) NULL;
