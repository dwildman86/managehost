-- Point-in-time recovery: each database's changes from the binary log, shipped
-- every few minutes as encrypted segments (backups of kind 'binlog', labelled
-- with the database name). from/to are positions in the binary log of the
-- server that wrote them: a segment holds every change to its database
-- between the two, so segments chain from a backup's dump to a moment.
ALTER TABLE backups
    MODIFY kind ENUM('site','server','binlog') NOT NULL,
    ADD COLUMN binlog_from_file VARCHAR(64) NULL,
    ADD COLUMN binlog_from_pos BIGINT UNSIGNED NULL,
    ADD COLUMN binlog_to_file VARCHAR(64) NULL,
    ADD COLUMN binlog_to_pos BIGINT UNSIGNED NULL,
    ADD KEY idx_backups_binlog (kind, label, server_id, binlog_from_file, binlog_from_pos);
