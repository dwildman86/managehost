-- Customers no longer get servers of their own (shared hosting grows instead):
-- the "additional server" add-on is withdrawn. The next billing sync removes it
-- from any subscription that still has it, prorated.
DELETE FROM billing_extras WHERE addon = 'dedicated_server';
