<?php
declare(strict_types=1);

use ManageHost\Provisioning\SqlImporter;

function sql_importer(): SqlImporter
{
    $pdo = new PDO('sqlite::memory:');
    return new SqlImporter(new \ManageHost\Core\Database($pdo), $pdo, new \ManageHost\Provisioning\System(), 1);
}

test('sql import: statements that would leave the target database or touch replication are dropped; definers stripped', function () {
    $f = sql_importer();
    $drop = [
        "USE `customer_old`;\n", "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop` /*!40100 DEFAULT CHARACTER SET utf8mb4 */;\n",
        "DROP DATABASE IF EXISTS `shop`;\n", "SET @@SESSION.SQL_LOG_BIN= 0;\n", "SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;\n",
        "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '3e11fa47-71ca-11e1-9e33-c80aa9429562:1-5';\n", "/*!40000 USE `other`*/;\n", "use other;\n",
    ];
    foreach ($drop as $line) {
        assert_same(null, $f->filter($line), $line);
    }
    // A long GTID list over several lines is skipped to its end, and nothing after it is lost.
    assert_same(null, $f->filter("SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '3e11fa47:1-5,\n"));
    assert_same(null, $f->filter("8b2c1e04:1-90';\n"));
    assert_same("INSERT INTO `posts` VALUES (1,'USE this');\n", $f->filter("INSERT INTO `posts` VALUES (1,'USE this');\n"));
    $keep = ["SET NAMES utf8mb4;\n", "SET @MYSQLDUMP_TEMP_LOG_BIN = @@SESSION.SQL_LOG_BIN;\n", "CREATE TABLE `users` (\n", "LOCK TABLES `users` WRITE;\n", "/*!40101 SET character_set_client = utf8 */;\n"];
    foreach ($keep as $line) {
        assert_same($line, $f->filter($line), $line);
    }
    assert_same("/*!50013  SQL SECURITY DEFINER */\n", $f->filter("/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n"));
    assert_same("CREATE  PROCEDURE `p`()\n", $f->filter("CREATE DEFINER=`root`@`%` PROCEDURE `p`()\n"));
    assert_same("/*!50003 CREATE*/ /*!50017 */ /*!50003 TRIGGER t\n", $f->filter("/*!50003 CREATE*/ /*!50017 DEFINER='admin'@'10.0.0.%'*/ /*!50003 TRIGGER t\n"));
});

test('sql import: files are read as lines, gzip decompressed on the fly (several members too), with progress in file bytes', function () {
    $dir = sys_get_temp_dir() . '/mh-sqlimport-test';
    @mkdir($dir);
    $sql = '';
    for ($i = 0; $i < 30000; $i++) {
        $sql .= "INSERT INTO t VALUES ({$i},'" . str_repeat('x', 40) . "');\n";
    }
    $sql .= 'SELECT 1;'; // no newline at the end
    file_put_contents("{$dir}/plain.sql", $sql);
    file_put_contents("{$dir}/dump.sql.gz", gzencode(substr($sql, 0, 500000)) . gzencode(substr($sql, 500000)));
    foreach (["{$dir}/plain.sql", "{$dir}/dump.sql.gz"] as $file) {
        $read = 0;
        $out = '';
        $n = 0;
        foreach (sql_importer()->lines($file, $read) as $line) {
            $out .= $line;
            $n++;
        }
        assert_same($sql . "\n", $out, basename($file));
        assert_same(30001, $n);
        assert_same(filesize($file), $read, 'progress counts bytes of the file as stored');
    }
    file_put_contents("{$dir}/broken.sql.gz", substr(gzencode($sql), 0, 2000) . 'garbage');
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, function () use ($dir) {
        $read = 0;
        foreach (sql_importer()->lines("{$dir}/broken.sql.gz", $read) as $line) {
        }
    });
    array_map('unlink', glob("{$dir}/*"));
    rmdir($dir);
});
