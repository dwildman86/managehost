<?php
declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use ManageHost\Core\App;
use ManageHost\Core\Request;

App::sendSecurityHeaders();
App::handle(Request::fromGlobals())->send();
