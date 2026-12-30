-- Non-payment and cancellation (Billing\Closure, docs/BILLING.md): reminders, suspension, a final backup, then deletion.
ALTER TABLE users
    ADD COLUMN billing_hold TINYINT(1) NOT NULL DEFAULT 0 AFTER billing_paused_at,
    ADD COLUMN billing_notices VARCHAR(255) NULL AFTER billing_hold,
    ADD COLUMN billing_suspended_at DATETIME NULL AFTER billing_notices,
    ADD COLUMN billing_closed_at DATETIME NULL AFTER billing_suspended_at,
    ADD COLUMN billing_final_backups VARCHAR(1000) NULL AFTER billing_closed_at;
-- Sites suspended for non-payment (not by an admin by hand).
ALTER TABLE sites
    ADD COLUMN billing_suspended TINYINT(1) NOT NULL DEFAULT 0;
