# The proper term is pseudo_replica_mode, but we use this compatibility alias
# to make the statement usable on server versions 8.0.24 and older.
/*!50530 SET @@SESSION.PSEUDO_SLAVE_MODE=1*/;
/*!50003 SET @OLD_COMPLETION_TYPE=@@COMPLETION_TYPE,COMPLETION_TYPE=0*/;
DELIMITER /*!*/;
# at 4
#261211 12:41:40 server id 1  end_log_pos 126 CRC32 0x310c266b 	Start: binlog v 4, server v 8.0.46-0ubuntu0.24.04.5 created 261211 12:41:40
# Warning: this binlog is either in use or was not closed properly.
BINLOG '
hO8baw8BAAAAegAAAH4AAAABAAQAOC4wLjQ2LTB1YnVudHUwLjI0LjA0LjUAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAEwANAAgAAAAABAAEAAAAYgAEGggAAAAICAgCAAAACgoKKioAEjQA
CigAAWsmDDE=
'/*!*/;
/*!50616 SET @@SESSION.GTID_NEXT='AUTOMATIC'*//*!*/;
# at 126
# at 237
# at 316
#261211 12:41:40 server id 1  end_log_pos 387 CRC32 0x536a46b3 	Query	thread_id=582	exec_time=0	error_code=0
SET TIMESTAMP=1796992900/*!*/;
SET @@session.pseudo_thread_id=582/*!*/;
SET @@session.foreign_key_checks=1, @@session.sql_auto_is_null=0, @@session.unique_checks=1, @@session.autocommit=1/*!*/;
SET @@session.sql_mode=1168113696/*!*/;
SET @@session.auto_increment_increment=1, @@session.auto_increment_offset=1/*!*/;
/*!\C latin1 *//*!*/;
SET @@session.character_set_client=8,@@session.collation_connection=8,@@session.collation_server=255/*!*/;
SET @@session.lc_time_names=0/*!*/;
SET @@session.collation_database=DEFAULT/*!*/;
/*!80011 SET @@session.default_collation_for_utf8mb4=255*//*!*/;
BEGIN
/*!*/;
# at 387
#261211 12:41:40 server id 1  end_log_pos 444 CRC32 0x495688c9 	Table_map: `pitr_a`.`t` mapped to number 4831
# at 444
#261211 12:41:40 server id 1  end_log_pos 486 CRC32 0x75d693b2 	Write_rows: table id 4831 flags: STMT_END_F

BINLOG '
hO8baxMBAAAAOQAAALwBAAAAAN8SAAAAAAEABnBpdHJfYQABdAACAw8CUAACAQEAAgP8/wDJiFZJ
hO8bax4BAAAAKgAAAOYBAAAAAN8SAAAAAAEAAgAC/wABAAAAAWGyk9Z1
'/*!*/;
# at 486
#261211 12:41:40 server id 1  end_log_pos 517 CRC32 0x5fb487fd 	Xid = 420613
COMMIT/*!*/;
# at 517
# at 594
# at 710
# at 789
#261211 12:41:40 server id 1  end_log_pos 860 CRC32 0x066a1a63 	Query	thread_id=582	exec_time=0	error_code=0
SET TIMESTAMP=1796992900/*!*/;
BEGIN
/*!*/;
# at 860
# at 909
# at 949
#261211 12:41:40 server id 1  end_log_pos 980 CRC32 0xf9709c0c 	Xid = 420615
COMMIT/*!*/;
# at 980
# at 1059
#261211 12:41:40 server id 1  end_log_pos 1136 CRC32 0xecb98fac 	Query	thread_id=582	exec_time=0	error_code=0
SET TIMESTAMP=1796992900/*!*/;
BEGIN
/*!*/;
# at 1136
#261211 12:41:40 server id 1  end_log_pos 1193 CRC32 0x6da879e3 	Table_map: `pitr_a`.`t` mapped to number 4831
# at 1193
#261211 12:41:40 server id 1  end_log_pos 1235 CRC32 0x3467f899 	Write_rows: table id 4831 flags: STMT_END_F

BINLOG '
hO8baxMBAAAAOQAAAKkEAAAAAN8SAAAAAAEABnBpdHJfYQABdAACAw8CUAACAQEAAgP8/wDjeaht
hO8bax4BAAAAKgAAANMEAAAAAN8SAAAAAAEAAgAC/wACAAAAAWKZ+Gc0
'/*!*/;
# at 1235
#261211 12:41:40 server id 1  end_log_pos 1266 CRC32 0x2aa0bceb 	Xid = 420618
COMMIT/*!*/;
# at 1266
# at 1345
#261211 12:41:41 server id 1  end_log_pos 1425 CRC32 0x93a4cbcd 	Query	thread_id=583	exec_time=0	error_code=0
SET TIMESTAMP=1796992901/*!*/;
BEGIN
/*!*/;
# at 1425
#261211 12:41:41 server id 1  end_log_pos 1482 CRC32 0x20847044 	Table_map: `pitr_a`.`t` mapped to number 4831
# at 1482
#261211 12:41:41 server id 1  end_log_pos 1532 CRC32 0xe679ec46 	Update_rows: table id 4831 flags: STMT_END_F

BINLOG '
he8baxMBAAAAOQAAAMoFAAAAAN8SAAAAAAEABnBpdHJfYQABdAACAw8CUAACAQEAAgP8/wBEcIQg
he8bax8BAAAAMgAAAPwFAAAAAN8SAAAAAAEAAgAC//8AAQAAAAFhAAEAAAABY0bseeY=
'/*!*/;
# at 1532
#261211 12:41:41 server id 1  end_log_pos 1563 CRC32 0x8f4d8473 	Xid = 420621
COMMIT/*!*/;
DELIMITER ;
# End of log file
/*!50003 SET COMPLETION_TYPE=@OLD_COMPLETION_TYPE*/;
/*!50530 SET @@SESSION.PSEUDO_SLAVE_MODE=0*/;
