-- Automatic "I'm Under Attack" mode: per-zone state, and a history that the
-- alerting emails to administrators.
ALTER TABLE zones
    ADD COLUMN attack_mode_since        DATETIME     NULL,
    ADD COLUMN attack_mode_last_seen    DATETIME     NULL,
    ADD COLUMN attack_mode_hold_minutes INT UNSIGNED NULL,
    ADD COLUMN attack_mode_reason       VARCHAR(255) NULL,
    ADD COLUMN attack_mode_snooze_until DATETIME     NULL;

CREATE TABLE attack_mode_events (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    zone_id     INT UNSIGNED  NOT NULL,
    action      ENUM('on','off','detected','failed') NOT NULL,
    message     VARCHAR(1000) NOT NULL,
    created_at  DATETIME      NOT NULL,
    KEY idx_attack_mode_zone (zone_id, created_at),
    CONSTRAINT fk_attack_mode_zone FOREIGN KEY (zone_id) REFERENCES zones (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
