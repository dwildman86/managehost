-- Customers who sign in only to see their sites (transparency): every change is refused.
ALTER TABLE users
    ADD COLUMN view_only TINYINT(1) NOT NULL DEFAULT 0 AFTER portal_access;
