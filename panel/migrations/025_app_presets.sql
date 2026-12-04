-- Application presets: web server, PHP and deployment settings for a known
-- application (GhostParse Desk). NULL: none, the settings are the site's own.
ALTER TABLE sites
    ADD COLUMN app_preset VARCHAR(40) NULL AFTER docroot;
