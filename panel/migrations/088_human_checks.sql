-- The browser check on public forms (HumanCheck): each puzzle the panel hands out, until it is
-- solved once or expires. A row is deleted when it is used, so a puzzle can't be solved twice.
CREATE TABLE human_checks (
    salt       CHAR(32)    NOT NULL PRIMARY KEY,
    form       VARCHAR(20) NOT NULL,
    bits       TINYINT UNSIGNED NOT NULL,
    ip         VARCHAR(45) NOT NULL,
    expires_at DATETIME    NOT NULL,
    KEY human_checks_expires (expires_at),
    KEY human_checks_ip (ip, expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
