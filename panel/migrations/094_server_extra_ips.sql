-- A server's further public addresses, beyond public_ipv4 and public_ipv6 (comma-separated).
-- Servers with more than one address (the API email server) may send from any of them.
ALTER TABLE servers ADD COLUMN extra_ips VARCHAR(500) NULL AFTER public_ipv6;
