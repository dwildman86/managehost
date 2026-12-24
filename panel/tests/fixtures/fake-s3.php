<?php
// A tiny S3 stand-in for tests: path-style PUT/GET/HEAD/DELETE of objects kept in a folder.
// Run with: MH_FAKE_S3_DIR=/tmp/x php -S 127.0.0.1:PORT tests/fixtures/fake-s3.php
$dir = getenv('MH_FAKE_S3_DIR') ?: sys_get_temp_dir() . '/mh-fake-s3';
@mkdir($dir, 0700, true);
$path = rawurldecode((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH));
$file = $dir . '/' . str_replace(['/', '..'], ['%2F', '__'], ltrim($path, '/'));
if (!str_contains($_SERVER['HTTP_AUTHORIZATION'] ?? '', 'Credential=AKTEST/') && !str_contains($_SERVER['QUERY_STRING'] ?? '', 'AKTEST')) {
    http_response_code(403);
    echo '<Error><Code>InvalidAccessKeyId</Code><Message>The AWS Access Key Id you provided does not exist in our records.</Message></Error>';
    return true;
}
switch ($_SERVER['REQUEST_METHOD']) {
    case 'PUT':
        file_put_contents($file, file_get_contents('php://input'));
        header('ETag: "' . md5_file($file) . '"');
        break;
    case 'GET':
    case 'HEAD':
        if (!is_file($file)) {
            http_response_code(404);
            break;
        }
        header('Content-Length: ' . filesize($file));
        if ($_SERVER['REQUEST_METHOD'] === 'GET') {
            readfile($file);
        }
        break;
    case 'DELETE':
        @unlink($file);
        http_response_code(204);
        break;
}
return true;
