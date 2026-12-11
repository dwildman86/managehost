-- Runtime database users without schema rights (defence plan, phase 1).
--
-- 'deploys': the app's user can read and write rows but not create, alter or
-- drop tables. The platform opens a short window with full rights while a
-- deploy's release commands or a console command run (schema_open_until),
-- and closes it afterwards; each server also closes any window whose time is
-- up. One SQL injection can then no longer drop the database.
-- 'always': full rights all the time, for apps that change their own tables
-- (WordPress installs plugins that do) and databases with no site to deploy.

ALTER TABLE `databases`
    ADD COLUMN schema_changes ENUM('deploys','always') NOT NULL DEFAULT 'deploys' AFTER status,
    ADD COLUMN schema_open_until DATETIME NULL AFTER schema_changes;

UPDATE `databases` d
    LEFT JOIN sites s ON s.id = d.site_id
    SET d.schema_changes = 'always'
    WHERE d.site_id IS NULL OR s.app_preset IN ('wordpress', 'wordpress-bedrock', 'ghostparse-desk');
