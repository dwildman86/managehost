-- NOC: an administrator takes an open alert (acknowledges it). Repeat reminders stop while
-- it is taken, and a fresh alert for the same condition starts untaken again.
ALTER TABLE alerts
    ADD COLUMN acked_by INT UNSIGNED NULL,
    ADD COLUMN acked_at DATETIME NULL,
    ADD COLUMN ack_note VARCHAR(255) NULL;
