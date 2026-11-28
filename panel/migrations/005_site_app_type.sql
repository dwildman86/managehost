-- Websites and APIs need different edge protection (APIs can't answer browser challenges).
ALTER TABLE sites
    ADD COLUMN app_type ENUM('website','api') NOT NULL DEFAULT 'website' AFTER include_www
