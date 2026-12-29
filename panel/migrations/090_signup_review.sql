-- Sign-ups an admin reviews before an account is made (billing.signup.review).
-- confirmed_at is when the email address was confirmed, decision is the admin's.
ALTER TABLE signups
    ADD COLUMN country      CHAR(2)       NULL,
    ADD COLUMN confirmed_at DATETIME      NULL,
    ADD COLUMN decision     ENUM('approved','declined') NULL,
    ADD COLUMN reviewed_at  DATETIME      NULL,
    ADD COLUMN reviewed_by  INT UNSIGNED  NULL,
    ADD COLUMN user_id      INT UNSIGNED  NULL,
    ADD KEY ix_signups_review (confirmed_at, decision);
