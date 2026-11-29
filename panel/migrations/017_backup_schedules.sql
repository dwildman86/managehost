-- Per-site backup schedules: frequent backups (databases hourly, files every
-- 6 hours) and extended retention (weekly and monthly copies).

ALTER TABLE sites
    ADD COLUMN backup_frequency ENUM('daily','frequent') NOT NULL DEFAULT 'daily' AFTER autoscale_warm,
    ADD COLUMN backup_retention ENUM('standard','extended') NOT NULL DEFAULT 'standard' AFTER backup_frequency;

ALTER TABLE backups
    ADD COLUMN scope ENUM('full','database') NOT NULL DEFAULT 'full' AFTER kind;
