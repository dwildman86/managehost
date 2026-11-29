-- Shared paths on network file storage (NFS, e.g. Krystal File Storage) so every
-- server serving a site sees the same uploads.

ALTER TABLE servers
    ADD COLUMN shared_storage_path VARCHAR(255) NULL AFTER port_offset,   -- where the NFS export is mounted on this server
    ADD COLUMN shared_storage_ok   TINYINT(1)   NULL AFTER shared_storage_path;

ALTER TABLE sites
    ADD COLUMN shared_storage ENUM('local','network') NOT NULL DEFAULT 'local' AFTER shared_paths
