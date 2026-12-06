<?php
// Loads ManageHost's WordPress wp-config.php from a site home (argv[1]) with a stand-in wp-settings.php,
// and prints the settings it defined as JSON.
define('ABSPATH', $argv[2] . '/');
if (($argv[3] ?? '') === 'cli') {
    define('WP_CLI', true);
}
require $argv[1] . '/wp-config.php';
