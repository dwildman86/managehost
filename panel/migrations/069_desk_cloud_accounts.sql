-- GhostParse Desk cloud: desk-cloud's code and settings, managed from the panel and put on each server by
-- ManageHost as root, readable by desk-cloud's own account (and, apart from admin.php, the site's).
ALTER TABLE sites
    ADD COLUMN desk_cloud_repo VARCHAR(500) NULL,
    ADD COLUMN desk_cloud_branch VARCHAR(255) NULL,
    ADD COLUMN desk_cloud_key_public TEXT NULL,             -- the deploy key GitHub (or another host) is given
    ADD COLUMN desk_cloud_key_sealed TEXT NULL,             -- its private half, sealed to the control vault
    ADD COLUMN desk_cloud_config MEDIUMTEXT NULL,           -- config.php (no secrets beyond the read-only registry user)
    ADD COLUMN desk_cloud_admin_sealed MEDIUMTEXT NULL,     -- admin.php, sealed: the panel writes it, never shows it
    ADD COLUMN desk_cloud_platform_key_sealed TEXT NULL,    -- platform.key, made once, sealed
    ADD COLUMN desk_cloud_settings_at DATETIME NULL;
