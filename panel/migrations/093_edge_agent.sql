-- The WILDYE edge servers run the ManageHost agent too: they join as servers of kind edge,
-- linked to their edge_nodes row (health, logs, OS updates and administrators' logins).
ALTER TABLE servers
    MODIFY COLUMN kind ENUM('web','email','edge') NOT NULL DEFAULT 'web';

ALTER TABLE servers
    ADD COLUMN edge_status JSON NULL,
    ADD COLUMN edge_status_at DATETIME NULL;

ALTER TABLE edge_nodes
    ADD COLUMN server_id INT UNSIGNED NULL,
    ADD UNIQUE KEY uq_edge_nodes_server (server_id);
