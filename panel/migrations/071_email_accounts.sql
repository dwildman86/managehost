-- Email (GhostParse) managed from the panel: which GhostParse account is each customer's. An admin links them
-- (Email ops → Accounts); the customer's Email pages then act on that account.
ALTER TABLE users
    ADD COLUMN ghostparse_account_id VARCHAR(64) NULL,
    ADD UNIQUE KEY users_ghostparse_account (ghostparse_account_id);
