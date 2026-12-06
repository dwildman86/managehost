-- WordPress sites managed from the panel (WP-CLI on the site's server): what each one has, and the last integrity check.
CREATE TABLE wordpress_sites (
    site_id          INT UNSIGNED  NOT NULL PRIMARY KEY,
    status           ENUM('installing','adopting','ready','error') NOT NULL DEFAULT 'ready',
    core_version     VARCHAR(40)   NULL,
    core_update      VARCHAR(40)   NULL,      -- newer version available, when there is one
    site_url         VARCHAR(255)  NULL,
    plugins          MEDIUMTEXT    NULL,      -- JSON from wp plugin list
    themes           MEDIUMTEXT    NULL,
    users            MEDIUMTEXT    NULL,
    integrity        ENUM('unknown','ok','changed') NOT NULL DEFAULT 'unknown',
    integrity_detail MEDIUMTEXT    NULL,      -- what didn't match, one per line
    inventory_at     DATETIME      NULL,
    checked_at       DATETIME      NULL,
    last_error       TEXT          NULL,
    updated_at       DATETIME      NOT NULL,
    KEY idx_wp_checked (checked_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
