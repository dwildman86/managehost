-- Only run the PHP files a site shipped with (each release's list is taken when it's built).
ALTER TABLE sites
    ADD COLUMN php_lock TINYINT(1) NOT NULL DEFAULT 0 AFTER probe_mode;
