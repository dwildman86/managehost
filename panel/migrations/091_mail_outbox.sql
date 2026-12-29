-- Email the panel's web process queues for the control worker to send
-- (it can't read the GhostParse key in secrets.php).
CREATE TABLE mail_outbox (
    id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    from_email  VARCHAR(190)  NOT NULL,
    from_name   VARCHAR(190)  NOT NULL DEFAULT '',
    recipients  TEXT          NOT NULL,
    subject     VARCHAR(998)  NOT NULL,
    text_body   MEDIUMTEXT    NOT NULL,
    html_body   MEDIUMTEXT    NOT NULL,
    idem_key    VARCHAR(190)  NULL,
    status      ENUM('queued','sent','failed') NOT NULL DEFAULT 'queued',
    attempts    INT UNSIGNED  NOT NULL DEFAULT 0,
    error       VARCHAR(500)  NULL,
    created_at  DATETIME      NOT NULL,
    sent_at     DATETIME      NULL,
    UNIQUE KEY uq_mail_outbox_key (idem_key),
    KEY ix_mail_outbox_status (status, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
