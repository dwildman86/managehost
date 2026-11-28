-- Fully managed by default: customers are records the admins work for, and only
-- sign in to the panel if portal_access is switched on for them.

ALTER TABLE users
    ADD COLUMN company       VARCHAR(190) NULL AFTER name,
    ADD COLUMN phone         VARCHAR(50)  NULL AFTER email,
    ADD COLUMN notes         TEXT         NULL AFTER phone,
    ADD COLUMN portal_access TINYINT(1)   NOT NULL DEFAULT 0 AFTER role;

-- Accounts that existed before this migration keep the access they had.
UPDATE users SET portal_access = 1
