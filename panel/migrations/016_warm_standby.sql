-- Warm standby: an autoscaling site kept installed and deployed on one more
-- server, out of rotation, so scaling out only has to put it in rotation.

ALTER TABLE site_placements
    MODIFY rotation_hold ENUM('joining','patching','manual','unhealthy','warming','warm') NULL;

ALTER TABLE sites
    ADD COLUMN autoscale_warm TINYINT(1) NOT NULL DEFAULT 0 AFTER autoscale_cooldown;

ALTER TABLE autoscale_events
    MODIFY action ENUM('scale_out','scale_in','blocked','warm') NOT NULL;
