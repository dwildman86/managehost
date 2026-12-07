-- Security checkup: each server reports its own host settings (SSH, time sync,
-- firewall, fail2ban) with its update check; the panel's checkup page reads them.
ALTER TABLE servers
    ADD COLUMN host_checks     TEXT     NULL AFTER waf_available,
    ADD COLUMN host_checked_at DATETIME NULL AFTER host_checks;
