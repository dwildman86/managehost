-- An admin's choice to replace DNS records ManageHost didn't create (an old
-- host's A record or a CNAME) at the site's name and www.
ALTER TABLE sites
    ADD COLUMN dns_replace TINYINT(1) NOT NULL DEFAULT 0 AFTER include_www;
