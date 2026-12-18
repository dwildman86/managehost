<?php
declare(strict_types=1);

namespace ManageHost\Backup;

/**
 * Small S3 client (AWS Signature Version 4) for any S3-compatible storage:
 * AWS S3, Cloudflare R2, Backblaze B2, Wasabi, MinIO. Uploads stream from
 * disk; files above the multipart threshold are sent in parts.
 */
final class S3Client
{
    public const PART_SIZE = 64 * 1024 * 1024;

    private readonly string $endpoint;
    private readonly bool $pathStyle;

    public function __construct(
        string $endpoint,
        private readonly string $region,
        private readonly string $bucket,
        private readonly string $accessKey,
        private readonly string $secretKey,
        ?bool $pathStyle = null,
        private readonly int $partSize = self::PART_SIZE,
    ) {
        $endpoint = rtrim(trim($endpoint), '/');
        // "host:443" without a scheme is a common paste: treat it as https://host.
        if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $endpoint)) {
            $endpoint = 'https://' . $endpoint;
        }
        // Default ports are dropped: the Host header sent leaves them out, so a signature over
        // "host:443" never matches what the service checks (botocore strips them too).
        $endpoint = (string) preg_replace('#^(https://[^/:]+):443(?=/|$)#i', '$1', $endpoint);
        $endpoint = (string) preg_replace('#^(http://[^/:]+):80(?=/|$)#i', '$1', $endpoint);
        $this->endpoint = $endpoint;
        // AWS prefers virtual-hosted URLs; R2, MinIO and most others use path style.
        $this->pathStyle = $pathStyle ?? !str_contains($this->endpoint, 'amazonaws.com');
        if (!preg_match('/^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$/', $bucket)) {
            throw new S3Exception("Invalid bucket name: {$bucket}");
        }
    }

    /** @param array<string, mixed> $config */
    public static function fromConfig(array $config): self
    {
        foreach (['endpoint', 'bucket', 'access_key', 'secret_key'] as $k) {
            if (empty($config[$k]) || !is_string($config[$k])) {
                throw new S3Exception("backups.s3.{$k} is not configured");
            }
        }
        return new self(
            $config['endpoint'],
            (string) ($config['region'] ?? 'us-east-1'),
            $config['bucket'],
            $config['access_key'],
            $config['secret_key'],
            isset($config['path_style']) ? (bool) $config['path_style'] : null,
        );
    }

    public function putFile(string $key, string $path): void
    {
        $this->upload($key, $path, [], false);
    }

    /**
     * Upload with an S3 Object Lock: nobody can delete or overwrite this version until $retainUntil, not even
     * with these credentials (COMPLIANCE), or only with the bypass permission (GOVERNANCE). The bucket must
     * have Object Lock on. Returns the version written.
     */
    public function putLocked(string $key, string $path, int $retainUntil, string $mode = 'COMPLIANCE'): ?string
    {
        if (!in_array($mode, ['COMPLIANCE', 'GOVERNANCE'], true)) {
            throw new S3Exception("Unknown Object Lock mode {$mode}");
        }
        return $this->upload($key, $path, [
            'x-amz-object-lock-mode' => $mode,
            'x-amz-object-lock-retain-until-date' => gmdate('Y-m-d\TH:i:s\Z', $retainUntil),
        ], true);
    }

    /**
     * @param array<string, string> $headers sent when the object is created
     * @param bool $md5 send Content-MD5 with each body (S3 requires it, or a checksum, when Object Lock applies)
     */
    private function upload(string $key, string $path, array $headers, bool $md5): ?string
    {
        clearstatcache(true, $path);
        $size = filesize($path);
        if ($size === false) {
            throw new S3Exception("Cannot read {$path}");
        }
        if ($size <= $this->partSize) {
            $fh = fopen($path, 'rb');
            try {
                $extra = $md5 ? ['Content-MD5' => self::md5($fh, 0, $size)] : [];
                [$response] = $this->request('PUT', $key, [], ['Content-Type' => 'application/octet-stream'] + $headers + $extra, null, $fh, $size);
            } finally {
                fclose($fh);
            }
            return $response['x-amz-version-id'] ?? null;
        }
        return $this->multipartUpload($key, $path, $size, $headers, $md5);
    }

    /** Base64 MD5 of $length bytes from $offset (Content-MD5); leaves the handle at $offset. @param resource $fh */
    private static function md5($fh, int $offset, int $length): string
    {
        fseek($fh, $offset);
        $ctx = hash_init('md5');
        $left = $length;
        while ($left > 0 && !feof($fh)) {
            $chunk = (string) fread($fh, min(1048576, $left));
            if ($chunk === '') {
                break;
            }
            hash_update($ctx, $chunk);
            $left -= strlen($chunk);
        }
        fseek($fh, $offset);
        return base64_encode(hash_final($ctx, true));
    }

    /**
     * The bucket's Object Lock setting: null when it has none (it can't hold locked objects), else whether
     * it's on and its default retention, if any.
     * @return array{enabled: bool, mode: ?string, days: ?int}|null
     */
    public function objectLock(): ?array
    {
        try {
            [, $body] = $this->request('GET', '', ['object-lock' => '']);
        } catch (S3Exception $e) {
            if (in_array($e->getCode(), [400, 404], true) || str_contains($e->getMessage(), 'ObjectLockConfigurationNotFound')) {
                return null;
            }
            throw $e;
        }
        $xml = $this->xml($body);
        $rule = $xml->Rule->DefaultRetention ?? null;
        $days = $rule !== null ? ((int) $rule->Days ?: ((int) $rule->Years ? (int) $rule->Years * 365 : 0)) : 0;
        return [
            'enabled' => (string) ($xml->ObjectLockEnabled ?? '') === 'Enabled',
            'mode' => $rule !== null && (string) $rule->Mode !== '' ? (string) $rule->Mode : null,
            'days' => $days > 0 ? $days : null,
        ];
    }

    /**
     * An object's lock, from its headers: its mode and until when (UTC timestamp), or null when it isn't
     * locked (or doesn't exist).
     * @return array{mode: string, until: int}|null
     */
    public function retention(string $key, ?string $versionId = null): ?array
    {
        try {
            [$headers] = $this->request('HEAD', $key, $versionId !== null ? ['versionId' => $versionId] : []);
        } catch (S3Exception $e) {
            if (in_array($e->getCode(), [400, 403, 404], true)) {
                return null;
            }
            throw $e;
        }
        $mode = (string) ($headers['x-amz-object-lock-mode'] ?? '');
        $until = strtotime((string) ($headers['x-amz-object-lock-retain-until-date'] ?? '')) ?: 0;
        return $mode !== '' && $until > 0 ? ['mode' => $mode, 'until' => $until] : null;
    }

    /** Lock a version that's already there (PutObjectRetention), for storage that ignores the upload's lock headers. */
    public function lock(string $key, ?string $versionId, int $retainUntil, string $mode = 'COMPLIANCE'): void
    {
        $xml = '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>' . $mode . '</Mode><RetainUntilDate>' . gmdate('Y-m-d\TH:i:s\Z', $retainUntil) . '</RetainUntilDate></Retention>';
        $this->request('PUT', $key, ['retention' => ''] + ($versionId !== null ? ['versionId' => $versionId] : []), ['Content-Type' => 'application/xml', 'Content-MD5' => base64_encode(md5($xml, true))], $xml);
    }

    public function getFile(string $key, string $path): void
    {
        $fh = fopen($path, 'wb');
        try {
            $this->request('GET', $key, [], [], null, null, 0, $fh);
        } finally {
            fclose($fh);
        }
    }

    public function delete(string $key): void
    {
        $this->request('DELETE', $key);
    }

    /** @return list<array{key: string, size: int, modified: string}> */
    public function list(string $prefix = '', int $max = 10000): array
    {
        $items = [];
        $token = null;
        do {
            $query = ['list-type' => '2', 'prefix' => $prefix, 'max-keys' => (string) min(1000, $max)];
            if ($token !== null) {
                $query['continuation-token'] = $token;
            }
            [, $body] = $this->request('GET', '', $query);
            $xml = $this->xml($body);
            foreach ($xml->Contents ?? [] as $c) {
                $items[] = ['key' => (string) $c->Key, 'size' => (int) $c->Size, 'modified' => (string) $c->LastModified];
            }
            $token = ((string) ($xml->IsTruncated ?? 'false')) === 'true' ? (string) $xml->NextContinuationToken : null;
        } while ($token !== null && count($items) < $max);
        return $items;
    }

    /** @param array<string, string> $headers */
    private function multipartUpload(string $key, string $path, int $size, array $headers = [], bool $md5 = false): ?string
    {
        [, $body] = $this->request('POST', $key, ['uploads' => ''], ['Content-Type' => 'application/octet-stream'] + $headers);
        $uploadId = (string) $this->xml($body)->UploadId;
        if ($uploadId === '') {
            throw new S3Exception('S3 did not return an UploadId');
        }
        $parts = [];
        $fh = fopen($path, 'rb');
        try {
            for ($n = 1, $offset = 0; $offset < $size; $n++, $offset += $this->partSize) {
                $len = min($this->partSize, $size - $offset);
                $sum = $md5 ? ['Content-MD5' => self::md5($fh, $offset, $len)] : [];
                fseek($fh, $offset);
                [$partHeaders] = $this->request('PUT', $key, ['partNumber' => (string) $n, 'uploadId' => $uploadId], $sum, null, $fh, $len);
                $parts[$n] = trim($partHeaders['etag'] ?? '', '"');
            }
            $xml = '<CompleteMultipartUpload>';
            foreach ($parts as $n => $etag) {
                $xml .= "<Part><PartNumber>{$n}</PartNumber><ETag>\"{$etag}\"</ETag></Part>";
            }
            $xml .= '</CompleteMultipartUpload>';
            [$done, $body] = $this->request('POST', $key, ['uploadId' => $uploadId], ['Content-Type' => 'application/xml'], $xml);
            if (str_contains($body, '<Error>')) {
                throw new S3Exception('S3 rejected CompleteMultipartUpload: ' . $body);
            }
            return $done['x-amz-version-id'] ?? null;
        } catch (\Throwable $e) {
            try {
                $this->request('DELETE', $key, ['uploadId' => $uploadId]);
            } catch (\Throwable) {
            }
            throw $e;
        } finally {
            fclose($fh);
        }
    }

    /** Size and whether it exists, without fetching it. */
    public function head(string $key): ?int
    {
        try {
            [$headers] = $this->request('HEAD', $key);
        } catch (S3Exception $e) {
            if ($e->getCode() === 404) {
                return null;
            }
            throw $e;
        }
        return (int) ($headers['content-length'] ?? 0);
    }

    /** Start a multipart upload whose parts someone else sends (BackupBroker); returns its UploadId. */
    public function createMultipart(string $key): string
    {
        [, $body] = $this->request('POST', $key, ['uploads' => ''], ['Content-Type' => 'application/octet-stream']);
        $uploadId = (string) $this->xml($body)->UploadId;
        if ($uploadId === '') {
            throw new S3Exception('S3 did not return an UploadId');
        }
        return $uploadId;
    }

    public function abortMultipart(string $key, string $uploadId): void
    {
        $this->request('DELETE', $key, ['uploadId' => $uploadId]);
    }

    /**
     * A presigned URL (SigV4 query-string authentication): whoever holds it can
     * make exactly this request (method, object, query) until it expires, and
     * nothing else. The body is not signed (UNSIGNED-PAYLOAD).
     * @param array<string, string> $query
     */
    public function presign(string $method, string $key, int $expires, array $query = [], ?int $time = null): string
    {
        $time ??= time();
        $expires = max(1, min(604800, $expires)); // SigV4's limit is 7 days
        $amzDate = gmdate('Ymd\THis\Z', $time);
        $date = gmdate('Ymd', $time);
        [$host, $uri] = $this->target($key);
        $scope = "{$date}/{$this->region}/s3/aws4_request";
        $query += [
            'X-Amz-Algorithm' => 'AWS4-HMAC-SHA256',
            'X-Amz-Credential' => "{$this->accessKey}/{$scope}",
            'X-Amz-Date' => $amzDate,
            'X-Amz-Expires' => (string) $expires,
            'X-Amz-SignedHeaders' => 'host',
        ];
        ksort($query);
        $canonicalQuery = implode('&', array_map(static fn ($k, $v) => rawurlencode((string) $k) . '=' . rawurlencode((string) $v), array_keys($query), $query));
        $canonicalRequest = implode("\n", [$method, $uri, $canonicalQuery, "host:{$host}\n", 'host', 'UNSIGNED-PAYLOAD']);
        $stringToSign = "AWS4-HMAC-SHA256\n{$amzDate}\n{$scope}\n" . hash('sha256', $canonicalRequest);
        $signature = hash_hmac('sha256', $stringToSign, $this->signingKey($date));
        $scheme = parse_url($this->endpoint, PHP_URL_SCHEME) ?: 'https';
        return "{$scheme}://{$host}{$uri}?{$canonicalQuery}&X-Amz-Signature={$signature}";
    }

    private function signingKey(string $date): string
    {
        $k = hash_hmac('sha256', $date, 'AWS4' . $this->secretKey, true);
        $k = hash_hmac('sha256', $this->region, $k, true);
        $k = hash_hmac('sha256', 's3', $k, true);
        return hash_hmac('sha256', 'aws4_request', $k, true);
    }

    // ---------------------------------------------------------------- signing

    /** @return array{string, string} host and canonical URI */
    public function target(string $key): array
    {
        $host = (string) parse_url($this->endpoint, PHP_URL_HOST);
        $port = parse_url($this->endpoint, PHP_URL_PORT);
        if ($port) {
            $host .= ":{$port}";
        }
        $encodedKey = implode('/', array_map('rawurlencode', explode('/', $key)));
        if ($this->pathStyle) {
            return [$host, '/' . $this->bucket . ($key !== '' ? '/' . $encodedKey : '/')];
        }
        return ["{$this->bucket}.{$host}", '/' . $encodedKey];
    }

    /**
     * Build SigV4 headers for a request.
     * @param array<string, string> $query
     * @param array<string, string> $headers
     * @return array<string, string> headers to send (including Authorization)
     */
    public function sign(string $method, string $key, array $query, array $headers, string $payloadHash, ?int $time = null): array
    {
        $time ??= time();
        $amzDate = gmdate('Ymd\THis\Z', $time);
        $date = gmdate('Ymd', $time);
        [$host, $uri] = $this->target($key);

        $headers = array_change_key_case($headers, CASE_LOWER) + [
            'host' => $host,
            'x-amz-content-sha256' => $payloadHash,
            'x-amz-date' => $amzDate,
        ];
        ksort($headers);
        $canonicalHeaders = '';
        foreach ($headers as $k => $v) {
            $canonicalHeaders .= $k . ':' . trim(preg_replace('/\s+/', ' ', $v)) . "\n";
        }
        $signedHeaders = implode(';', array_keys($headers));

        ksort($query);
        $canonicalQuery = implode('&', array_map(static fn ($k, $v) => rawurlencode((string) $k) . '=' . rawurlencode((string) $v), array_keys($query), $query));

        $canonicalRequest = implode("\n", [$method, $uri, $canonicalQuery, $canonicalHeaders, $signedHeaders, $payloadHash]);
        $scope = "{$date}/{$this->region}/s3/aws4_request";
        $stringToSign = "AWS4-HMAC-SHA256\n{$amzDate}\n{$scope}\n" . hash('sha256', $canonicalRequest);

        $signature = hash_hmac('sha256', $stringToSign, $this->signingKey($date));

        $headers['authorization'] = "AWS4-HMAC-SHA256 Credential={$this->accessKey}/{$scope}, SignedHeaders={$signedHeaders}, Signature={$signature}";
        return $headers;
    }

    /**
     * @param array<string, string> $query
     * @param array<string, string> $headers
     * @param resource|null $upload
     * @param resource|null $download
     * @return array{array<string, string>, string} response headers and body
     */
    private function request(string $method, string $key, array $query = [], array $headers = [], ?string $body = null, $upload = null, int $uploadSize = 0, $download = null): array
    {
        $payloadHash = $upload !== null ? 'UNSIGNED-PAYLOAD' : hash('sha256', $body ?? '');
        $signed = $this->sign($method, $key, $query, $headers, $payloadHash);
        [, $uri] = $this->target($key);
        $scheme = parse_url($this->endpoint, PHP_URL_SCHEME) ?: 'https';
        $qs = $query ? '?' . implode('&', array_map(static fn ($k, $v) => rawurlencode((string) $k) . ($v === '' ? '' : '=' . rawurlencode((string) $v)), array_keys($query), $query)) : '';
        $url = "{$scheme}://{$signed['host']}{$uri}{$qs}";

        $responseHeaders = [];
        $ch = curl_init($url);
        $httpHeaders = [];
        foreach ($signed as $k => $v) {
            if ($k !== 'host') {
                $httpHeaders[] = "{$k}: {$v}";
            }
        }
        $opts = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => [...$httpHeaders, 'Expect:'],
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT => 0,
            CURLOPT_LOW_SPEED_LIMIT => 1024,
            CURLOPT_LOW_SPEED_TIME => 120,
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$responseHeaders): int {
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $responseHeaders[strtolower(trim($k))] = trim($v);
                }
                return strlen($line);
            },
        ];
        if ($upload !== null) {
            $remaining = $uploadSize;
            $opts[CURLOPT_UPLOAD] = true;
            $opts[CURLOPT_INFILESIZE] = $uploadSize;
            $opts[CURLOPT_READFUNCTION] = static function ($ch, $fh, int $length) use ($upload, &$remaining): string {
                if ($remaining <= 0) {
                    return '';
                }
                $chunk = (string) fread($upload, min($length, $remaining));
                $remaining -= strlen($chunk);
                return $chunk;
            };
        } elseif ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $body;
        } elseif ($method === 'HEAD') {
            $opts[CURLOPT_NOBODY] = true;
        }
        if ($download !== null) {
            $opts[CURLOPT_FILE] = $download;
        } else {
            $opts[CURLOPT_RETURNTRANSFER] = true;
        }
        curl_setopt_array($ch, $opts);

        $result = curl_exec($ch);
        if ($result === false) {
            throw new S3Exception('S3 request failed: ' . curl_error($ch));
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $responseBody = is_string($result) ? $result : '';
        if ($status >= 300) {
            if ($download !== null) {
                $responseBody = 'see response';
            }
            $code = preg_match('#<Code>([^<]+)</Code>#', $responseBody, $m) ? $m[1] : "HTTP {$status}";
            $msg = preg_match('#<Message>([^<]+)</Message>#', $responseBody, $m) ? $m[1] : '';
            throw new S3Exception(trim("S3 {$method} {$key}: {$code} {$msg}"), $status);
        }
        return [$responseHeaders, $responseBody];
    }

    private function xml(string $body): \SimpleXMLElement
    {
        $prev = libxml_use_internal_errors(true);
        $xml = simplexml_load_string($body, \SimpleXMLElement::class, LIBXML_NONET);
        libxml_use_internal_errors($prev);
        if ($xml === false) {
            throw new S3Exception('Unreadable response from S3');
        }
        return $xml;
    }
}
