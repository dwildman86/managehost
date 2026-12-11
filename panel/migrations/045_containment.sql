-- Phase 3: harder to start, faster to stop.

-- Bans from decoy credentials (SecurityEvents) and from adding up signals
-- across every site (Correlator).
ALTER TABLE blocked_ips
    MODIFY COLUMN source ENUM('fail2ban','manual','waf','probe','canary','correlation') NOT NULL DEFAULT 'manual';

-- How often an address has been banned automatically: each ban lasts twice as
-- long as the one before (Firewall::ban), forgotten after 30 quiet days.
CREATE TABLE ban_strikes (
    ip          VARCHAR(49)  NOT NULL,
    strikes     INT UNSIGNED NOT NULL DEFAULT 0,
    last_at     DATETIME     NOT NULL,
    PRIMARY KEY (ip),
    KEY idx_ban_strikes_last (last_at)
);

-- An address refused a few times on one site (mh-probe "notice"). Nothing on
-- its own; the control server adds them up across sites and servers.
CREATE TABLE probe_touches (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    server_id   INT UNSIGNED    NOT NULL,
    site_id     INT UNSIGNED    NOT NULL,
    client_ip   VARCHAR(45)     NOT NULL,
    score       DECIMAL(5,2)    NOT NULL,
    occurred_at DATETIME        NOT NULL,
    PRIMARY KEY (id),
    KEY idx_probe_touches_time (occurred_at),
    KEY idx_probe_touches_ip (client_ip, occurred_at)
);

-- Containment.
ALTER TABLE servers
    ADD COLUMN isolated_at DATETIME NULL,
    ADD COLUMN isolated_reason VARCHAR(255) NULL;

ALTER TABLE sites
    ADD COLUMN frozen_at DATETIME NULL,
    ADD COLUMN frozen_reason VARCHAR(255) NULL,
    ADD COLUMN source_maps TINYINT(1) NOT NULL DEFAULT 0;

-- Who ran a command the sentinel reported, when someone signed in (auditd's
-- login uid). Unset for a site's PHP or a service.
ALTER TABLE security_events
    ADD COLUMN person VARCHAR(64) NULL AFTER client_ip;

-- A frozen site's database users may only read (DatabaseProvisioner).
ALTER TABLE `databases`
    ADD COLUMN frozen TINYINT(1) NOT NULL DEFAULT 0;

-- When the isolated server's control-database account was locked.
ALTER TABLE servers
    ADD COLUMN isolated_locked_at DATETIME NULL;

ALTER TABLE site_placements
    MODIFY rotation_hold ENUM('joining','patching','manual','unhealthy','warming','warm','isolated') NULL;
