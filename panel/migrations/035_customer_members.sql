-- More than one person per customer: a member is a login of its own (email,
-- password, two-factor, view-only or not) that works on its customer
-- account's sites, databases and DNS. Members are removed with the account.
ALTER TABLE users
    MODIFY COLUMN role ENUM('admin','customer','member') NOT NULL DEFAULT 'customer',
    ADD COLUMN account_id INT UNSIGNED NULL AFTER role,
    ADD KEY idx_users_account (account_id),
    ADD CONSTRAINT fk_users_account FOREIGN KEY (account_id) REFERENCES users (id) ON DELETE CASCADE;
