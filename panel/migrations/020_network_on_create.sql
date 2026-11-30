-- A new site asked to keep its files on network storage: moved there as soon as it is active.
ALTER TABLE sites
    ADD COLUMN network_requested TINYINT(1) NOT NULL DEFAULT 0 AFTER shared_storage;
