<?php
declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use ManageHost\Core\App;
use ManageHost\Core\Config;
use ManageHost\Core\Request;

App::sendSecurityHeaders();

// During an update the panel answers with a static page; nothing touches the
// database while code and schema are being replaced.
if (@is_file((string) Config::get('app.maintenance_file', '/var/lib/managehost-state/maintenance'))) {
    http_response_code(503);
    header('Retry-After: 60');
    header('Content-Type: text/html; charset=utf-8');
    readfile(dirname(__DIR__) . '/views/maintenance.html');
    return;
}

App::handle(Request::fromGlobals())->send();
