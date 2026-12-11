<?php
declare(strict_types=1);

use ManageHost\Backup\Encryptor;
use ManageHost\Backup\S3Client;

// Expected signatures were produced by botocore's S3SigV4Auth for the same requests.
test('s3: SigV4 signatures match botocore (R2, AWS virtual-host, path style, MinIO)', function () {
    $t = 1764331200;
    $secret = 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY';
    $cases = [
        ['https://acct123.r2.cloudflarestorage.com', 'auto', null, 'PUT', 'backups/panel.example.com/sites/shop.test/2026/x y+z@1.tar.mhenc', [], ['Content-Type' => 'application/octet-stream'], 'UNSIGNED-PAYLOAD', 'ce78244ee612c7519ae34b6b9bf0c74ba50b1aa0b63be0c1c644baf774bf5f37'],
        ['https://s3.eu-west-2.amazonaws.com', 'eu-west-2', null, 'GET', '', ['list-type' => '2', 'prefix' => 'backups/a b/', 'max-keys' => '1000'], [], hash('sha256', ''), '4681648286cce7197ecd9962b9787f194b51382f28dc577e9ca8188d95af9012'],
        ['https://s3.eu-west-2.amazonaws.com', 'eu-west-2', true, 'POST', 'big/file.tar', ['uploads' => ''], [], hash('sha256', ''), 'ed58109b96aa7871c07f2f8f22c34a12f097b43dcb9335fed72b065111340f14'],
        ['http://127.0.0.1:9000', 'us-east-1', null, 'PUT', 'k/part', ['partNumber' => '2', 'uploadId' => 'abc/def+=='], [], 'UNSIGNED-PAYLOAD', '93fdc6b56212090ce32c2be049fade4b30b10654868c37d19b519277851ef00f'],
    ];
    foreach ($cases as $i => [$ep, $region, $path, $method, $key, $query, $headers, $payload, $expected]) {
        $signed = (new S3Client($ep, $region, 'mh-backups', 'AKIDEXAMPLE', $secret, $path))->sign($method, $key, $query, $headers, $payload, $t);
        assert_true(str_ends_with($signed['authorization'], "Signature={$expected}"), "case {$i}: {$signed['authorization']}");
    }
    [$host] = (new S3Client('https://s3.eu-west-2.amazonaws.com', 'eu-west-2', 'mh-backups', 'a', 'b'))->target('x');
    assert_same('mh-backups.s3.eu-west-2.amazonaws.com', $host, 'AWS defaults to virtual-hosted style');
});

test('s3: presigned links match the AWS documentation example and carry the query they were signed for', function () {
    // docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
    $aws = new S3Client('https://s3.amazonaws.com', 'us-east-1', 'examplebucket', 'AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', false);
    $url = $aws->presign('GET', 'test.txt', 86400, [], gmmktime(0, 0, 0, 5, 24, 2013));
    assert_same('https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404', $url);
    $part = (new S3Client('https://objects.example', 'uk-lon-1', 'mh-backups', 'AK', 'SK'))->presign('PUT', 'a/b c.tar', 999999999, ['partNumber' => '3', 'uploadId' => 'x/y+z'], 1764331200);
    assert_true(str_starts_with($part, 'https://objects.example/mh-backups/a/b%20c.tar?X-Amz-Algorithm='), $part);
    assert_true(str_contains($part, '&X-Amz-Expires=604800&') && str_contains($part, '&partNumber=3&') && str_contains($part, '&uploadId=x%2Fy%2Bz&'), 'capped at 7 days; part and upload signed in');
});

test('backup encryption: round trip, wrong key and tampering are detected', function () {
    $dir = sys_get_temp_dir() . '/mh-enc-' . bin2hex(random_bytes(4));
    mkdir($dir);
    $plain = random_bytes(2 * 1024 * 1024 + 123); // spans several chunks
    file_put_contents("{$dir}/in", $plain);
    $key = Encryptor::generateKey();
    $enc = new Encryptor($key);
    $enc->encryptFile("{$dir}/in", "{$dir}/enc");
    assert_true(!str_contains((string) file_get_contents("{$dir}/enc"), substr($plain, 1000, 64)), 'ciphertext differs');
    $enc->decryptFile("{$dir}/enc", "{$dir}/out");
    assert_same(hash('sha256', $plain), hash_file('sha256', "{$dir}/out"));

    assert_throws(RuntimeException::class, fn () => (new Encryptor(Encryptor::generateKey()))->decryptFile("{$dir}/enc", "{$dir}/x"));
    assert_true(!is_file("{$dir}/x"), 'no partial output on failure');
    $bytes = (string) file_get_contents("{$dir}/enc");
    $bytes[5000] = chr(ord($bytes[5000]) ^ 1);
    file_put_contents("{$dir}/tampered", $bytes);
    assert_throws(RuntimeException::class, fn () => $enc->decryptFile("{$dir}/tampered", "{$dir}/x"));
    file_put_contents("{$dir}/truncated", substr((string) file_get_contents("{$dir}/enc"), 0, -500));
    assert_throws(RuntimeException::class, fn () => $enc->decryptFile("{$dir}/truncated", "{$dir}/x"));
    assert_throws(InvalidArgumentException::class, fn () => new Encryptor('short'));
    exec('rm -rf ' . escapeshellarg($dir));
});

test('backup encryption: a customer key id is in the file, authenticated, and can\'t be swapped', function () {
    $dir = sys_get_temp_dir() . '/mh-enc-' . bin2hex(random_bytes(4));
    mkdir($dir);
    $plain = random_bytes(1024 * 1024 + 7);
    file_put_contents("{$dir}/in", $plain);
    $key = Encryptor::generateKey();
    (new Encryptor($key, 'c12-ab12cd34'))->encryptFile("{$dir}/in", "{$dir}/enc");
    assert_same('c12-ab12cd34', Encryptor::keyIdOf("{$dir}/enc"));
    assert_true(str_starts_with((string) file_get_contents("{$dir}/enc"), "MHBACKUP2\n\x0cc12-ab12cd34"));
    (new Encryptor($key, 'c12-ab12cd34'))->decryptFile("{$dir}/enc", "{$dir}/out");
    assert_same(hash('sha256', $plain), hash_file('sha256', "{$dir}/out"));
    (new Encryptor($key))->decryptFile("{$dir}/enc", "{$dir}/out2"); // a key given by hand (--key)
    assert_same(hash('sha256', $plain), hash_file('sha256', "{$dir}/out2"));
    assert_throws(RuntimeException::class, fn () => (new Encryptor($key, 'c13-ffffffff'))->decryptFile("{$dir}/enc", "{$dir}/x"));

    // Relabelling the file with another key id breaks authentication.
    $bytes = (string) file_get_contents("{$dir}/enc");
    file_put_contents("{$dir}/relabelled", str_replace('c12-ab12cd34', 'c12-ab12cd35', $bytes));
    assert_throws(RuntimeException::class, fn () => (new Encryptor($key))->decryptFile("{$dir}/relabelled", "{$dir}/x"));

    // Platform-key files (older format) still open, and have no key id.
    (new Encryptor($key))->encryptFile("{$dir}/in", "{$dir}/old");
    assert_same(null, Encryptor::keyIdOf("{$dir}/old"));
    (new Encryptor($key))->decryptFile("{$dir}/old", "{$dir}/out3");
    assert_same(hash('sha256', $plain), hash_file('sha256', "{$dir}/out3"));
    assert_throws(InvalidArgumentException::class, fn () => new Encryptor($key, 'Bad Id!'));
    exec('rm -rf ' . escapeshellarg($dir));
});

test('backup: streams from a pipe, at every size, without writing plain data', function () {
    $dir = sys_get_temp_dir() . '/mh-stream-' . bin2hex(random_bytes(4));
    mkdir($dir);
    $enc = new Encryptor(Encryptor::generateKey());
    $system = new \ManageHost\Provisioning\System();
    foreach ([0, 1, 1024 * 1024, 1024 * 1024 + 1, 3 * 1024 * 1024 - 7] as $size) {
        file_put_contents("{$dir}/in", $size > 0 ? random_bytes($size) : "");
        $system->runStream(['cat', "{$dir}/in"], fn ($out) => $enc->encryptStream($out, "{$dir}/enc"));
        $enc->decryptFile("{$dir}/enc", "{$dir}/out");
        assert_same(hash_file('sha256', "{$dir}/in"), hash_file('sha256', "{$dir}/out"), "size {$size}");
    }
    assert_throws(\ManageHost\Provisioning\ProvisioningException::class, fn () => $system->runStream(['tar', '-czf', '-', '-C', $dir, 'missing'], fn ($out) => $enc->encryptStream($out, "{$dir}/enc")));
    exec('rm -rf ' . escapeshellarg($dir));
});

// Opt-in: MH_TEST_S3=http://127.0.0.1:9000 (e.g. `moto_server -p 9000` or MinIO).
test('s3: put (single + multipart), list, get, delete against a live S3 endpoint', function () {
    $endpoint = getenv('MH_TEST_S3');
    if (!$endpoint) {
        return;
    }
    $s3 = new S3Client($endpoint, 'us-east-1', 'mh-test', 'testing', 'testing', true, 5 * 1024 * 1024);
    // Create the bucket (moto/MinIO accept a signed PUT on the bucket).
    $ch = curl_init("{$endpoint}/mh-test");
    curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => 'PUT', CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => array_map(fn ($k, $v) => "{$k}: {$v}", array_keys($h = $s3->sign('PUT', '', [], [], hash('sha256', ''))), $h)]);
    curl_exec($ch);

    $dir = sys_get_temp_dir() . '/mh-s3-' . bin2hex(random_bytes(4));
    mkdir($dir);
    file_put_contents("{$dir}/small", 'hello');
    file_put_contents("{$dir}/big", random_bytes(12 * 1024 * 1024 + 7)); // 3 parts
    $s3->putFile('backups/a b/small.txt', "{$dir}/small");
    $s3->putFile('backups/big.bin', "{$dir}/big");
    $keys = array_column($s3->list('backups/'), 'size', 'key');
    assert_same(5, $keys['backups/a b/small.txt'] ?? null);
    assert_same(12 * 1024 * 1024 + 7, $keys['backups/big.bin'] ?? null);
    $s3->getFile('backups/big.bin', "{$dir}/big.out");
    assert_same(hash_file('sha256', "{$dir}/big"), hash_file('sha256', "{$dir}/big.out"));
    $s3->delete('backups/big.bin');
    assert_same(['backups/a b/small.txt'], array_column($s3->list('backups/'), 'key'));
    assert_throws(\ManageHost\Backup\S3Exception::class, fn () => $s3->getFile('backups/missing', "{$dir}/m"));
    exec('rm -rf ' . escapeshellarg($dir));
});

test('s3: endpoints pasted as host:443 or with a default port sign the host the service sees', function () {
    $sign = fn (string $endpoint) => (new S3Client($endpoint, 'uk-lon-1', 'uk-backups', 'AK', 'SK'))->target('managehost/x')[0];
    assert_same('uk-lon-1.katapultobjects.com', $sign('uk-lon-1.katapultobjects.com:443'), 'no scheme, :443 → https, port dropped');
    assert_same('uk-lon-1.katapultobjects.com', $sign('https://uk-lon-1.katapultobjects.com:443/'));
    assert_same('uk-lon-1.katapultobjects.com', $sign('https://uk-lon-1.katapultobjects.com'));
    assert_same('minio.local:9000', $sign('http://minio.local:9000'), 'other ports are kept');
    assert_same('127.0.0.1', $sign('http://127.0.0.1:80'));
});
