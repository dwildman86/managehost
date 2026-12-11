-- Phase 4: read-only releases, sign-in hardening, network IDS.
ALTER TABLE sites
    ADD COLUMN code_lock TINYINT(1) NOT NULL DEFAULT 0 AFTER php_lock;
