-- Shared hosting that grows: new sites go to the shared server with the most
-- room, and a new one is built at Katapult when room runs low.
ALTER TABLE servers
    ADD COLUMN shared_host TINYINT(1) NOT NULL DEFAULT 0;

-- Until now every shared site went on the control server.
UPDATE servers SET shared_host = 1 WHERE role = 'control';
