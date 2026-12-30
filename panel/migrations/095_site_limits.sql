-- Per-site limits on shared hosts (SiteLimits). NULL on a customer means the hosting.site_limits default.
ALTER TABLE users
    ADD COLUMN site_php_workers SMALLINT UNSIGNED NULL AFTER max_databases,
    ADD COLUMN site_memory_mb INT UNSIGNED NULL AFTER site_php_workers,
    ADD COLUMN site_disk_gb INT UNSIGNED NULL AFTER site_memory_mb,
    ADD COLUMN site_db_connections SMALLINT UNSIGNED NULL AFTER site_disk_gb;
-- What each site's files use on its server (SiteUsage). Databases already have databases.size_mb.
ALTER TABLE sites
    ADD COLUMN disk_bytes BIGINT UNSIGNED NULL,
    ADD COLUMN disk_files BIGINT UNSIGNED NULL,
    ADD COLUMN usage_checked_at DATETIME NULL;
