-- Card fraud on hosting payments (docs/BILLING.md, "Card fraud").
--
-- GhostParse bills through the same Stripe account, so both platforms get
-- every webhook. Fraud on a ManageHost customer's payment is handled here; the
-- card is blocked by Stripe's fingerprint and the block shared with GhostParse
-- (and theirs with us), so a stolen card is refused on both.

-- Cards refused for fraud. source: 'local' = blocked here, 'peer' = by GhostParse.
CREATE TABLE blocked_cards (
    fingerprint  VARCHAR(64)  NOT NULL PRIMARY KEY,
    reason       VARCHAR(200) NOT NULL,
    user_id      INT UNSIGNED NULL,
    source       ENUM('local','peer') NOT NULL DEFAULT 'local',
    created_at   DATETIME     NOT NULL,
    KEY idx_blocked_cards_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Blocks and unblocks made here, waiting to reach GhostParse (sent in order).
CREATE TABLE card_blocklist_outbox (
    id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    fingerprint  VARCHAR(64)  NOT NULL,
    action       ENUM('block','unblock') NOT NULL,
    reason       VARCHAR(200) NOT NULL DEFAULT '',
    created_at   DATETIME     NOT NULL,
    sent_at      DATETIME     NULL,
    attempts     INT UNSIGNED NOT NULL DEFAULT 0,
    last_error   VARCHAR(300) NULL,
    KEY idx_card_outbox_waiting (sent_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- What happened, for the admins' alert email (each emailed once) and the customer's billing card.
CREATE TABLE billing_fraud_events (
    id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id      INT UNSIGNED NULL,
    kind         ENUM('fraud_warning','dispute','review','blocked_card') NOT NULL,
    severity     ENUM('critical','warning') NOT NULL,
    charge_id    VARCHAR(255) NULL,
    amount       INT          NULL,
    currency     VARCHAR(8)   NULL,
    card         VARCHAR(100) NULL,
    message      VARCHAR(600) NOT NULL,
    created_at   DATETIME     NOT NULL,
    KEY idx_billing_fraud_created (created_at),
    KEY idx_billing_fraud_user (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
