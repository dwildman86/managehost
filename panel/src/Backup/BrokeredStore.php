<?php
declare(strict_types=1);

namespace ManageHost\Backup;

use ManageHost\Core\Database;
use ManageHost\Services\Placements;

/**
 * A server without storage credentials: each upload or download is a request
 * the control server's broker answers with presigned links (BackupBroker).
 */
final class BrokeredStore implements BackupStore
{
    /** @var callable(): void */
    private $wait;

    /** @param (callable(): void)|null $wait called between polls (tests run the broker here) */
    public function __construct(private readonly Database $db, ?callable $wait = null, private readonly int $timeout = 180)
    {
        $this->wait = $wait ?? static fn () => usleep(500_000);
    }

    public function put(array $backup, string $path): string
    {
        $size = (int) filesize($path);
        $grant = $this->ask('put', (int) $backup['id'], $size);
        $urls = json_decode((string) $grant['urls'], true, 16, JSON_THROW_ON_ERROR);
        try {
            if (isset($urls['put'])) {
                $this->send('PUT', (string) $urls['put'], $path, 0, $size);
            } else {
                $partSize = (int) $urls['part_size'];
                $etags = [];
                foreach ((array) $urls['parts'] as $i => $url) {
                    $offset = $i * $partSize;
                    $headers = $this->send('PUT', (string) $url, $path, $offset, min($partSize, $size - $offset));
                    $etags[$i + 1] = trim($headers['etag'] ?? '', '"');
                }
                $xml = '<CompleteMultipartUpload>';
                foreach ($etags as $n => $etag) {
                    $xml .= "<Part><PartNumber>{$n}</PartNumber><ETag>\"{$etag}\"</ETag></Part>";
                }
                $xml .= '</CompleteMultipartUpload>';
                $body = $this->request('POST', (string) $urls['complete'], $xml);
                if (str_contains($body, '<Error>')) {
                    throw new S3Exception('S3 rejected CompleteMultipartUpload: ' . mb_substr($body, 0, 300));
                }
            }
        } catch (\Throwable $e) {
            $this->db->update('backup_grants', ['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000)], 'id = ?', [$grant['id']]);
            throw $e;
        }
        // The control server checks the object is there before it counts as a good backup.
        $this->db->update('backup_grants', ['status' => 'done'], 'id = ?', [$grant['id']]);
        return (string) $grant['object_key'];
    }

    public function get(array $backup, string $dest): void
    {
        $grant = $this->ask('get', (int) $backup['id'], 0);
        $urls = json_decode((string) $grant['urls'], true, 16, JSON_THROW_ON_ERROR);
        $this->receive((string) $urls['get'], $dest);
        $this->db->update('backup_grants', ['status' => 'done'], 'id = ?', [$grant['id']]);
    }

    public function canDelete(): bool
    {
        return false;
    }

    public function delete(string $key, ?int $targetId = null): void
    {
        throw new S3Exception('This server cannot delete backups: retention runs on the control server');
    }

    public function test(): string
    {
        $probe = tempnam(sys_get_temp_dir(), 'mh');
        $back = tempnam(sys_get_temp_dir(), 'mh');
        $text = 'managehost connectivity test ' . gmdate('c');
        file_put_contents($probe, $text);
        try {
            $grant = $this->ask('test', null, strlen($text));
            $urls = json_decode((string) $grant['urls'], true, 16, JSON_THROW_ON_ERROR);
            $this->send('PUT', (string) $urls['put'], $probe, 0, strlen($text));
            $this->receive((string) $urls['get'], $back);
            if (file_get_contents($back) !== $text) {
                throw new S3Exception('The test object read back differs from what was uploaded');
            }
            $this->db->update('backup_grants', ['status' => 'done'], 'id = ?', [$grant['id']]);
        } finally {
            @unlink($probe);
            @unlink($back);
        }
        return 'upload and read back OK through the control server (this server holds no storage credentials)';
    }

    /** @return array<string, mixed> the answered grant */
    private function ask(string $op, ?int $backupId, int $size): array
    {
        $id = $this->db->insert('backup_grants', ['server_id' => Placements::localServerId(), 'op' => $op, 'backup_id' => $backupId, 'size_bytes' => $size]);
        $deadline = time() + $this->timeout;
        while (true) {
            $grant = $this->db->first('SELECT * FROM backup_grants WHERE id = ?', [$id]);
            if ($grant !== null && $grant['answered_at'] !== null) {
                if ($grant['status'] !== 'ready') {
                    throw new S3Exception('The control server refused: ' . ($grant['error'] ?: 'no reason given'));
                }
                return $grant;
            }
            if (time() >= $deadline) {
                throw new S3Exception("The control server did not answer within {$this->timeout}s (is managehost-backup-broker running there?)");
            }
            ($this->wait)();
        }
    }

    /** @return array<string, string> response headers */
    private function send(string $method, string $url, string $path, int $offset, int $length): array
    {
        $fh = fopen($path, 'rb') ?: throw new S3Exception("Cannot read {$path}");
        try {
            fseek($fh, $offset);
            $remaining = $length;
            return $this->curl($method, $url, [
                CURLOPT_UPLOAD => true,
                CURLOPT_INFILESIZE => $length,
                CURLOPT_READFUNCTION => static function ($ch, $in, int $max) use ($fh, &$remaining): string {
                    if ($remaining <= 0) {
                        return '';
                    }
                    $chunk = (string) fread($fh, min($max, $remaining));
                    $remaining -= strlen($chunk);
                    return $chunk;
                },
                CURLOPT_RETURNTRANSFER => true,
            ])[0];
        } finally {
            fclose($fh);
        }
    }

    private function request(string $method, string $url, string $body): string
    {
        return $this->curl($method, $url, [CURLOPT_POSTFIELDS => $body, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => ['Content-Type: application/xml', 'Expect:']])[1];
    }

    private function receive(string $url, string $dest): void
    {
        $fh = fopen($dest, 'wb') ?: throw new S3Exception("Cannot write {$dest}");
        try {
            $this->curl('GET', $url, [CURLOPT_FILE => $fh]);
        } finally {
            fclose($fh);
        }
    }

    /**
     * @param array<int, mixed> $opts
     * @return array{array<string, string>, string}
     */
    private function curl(string $method, string $url, array $opts): array
    {
        $headers = [];
        $ch = curl_init($url);
        curl_setopt_array($ch, $opts + [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => ['Expect:'],
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT => 0,
            CURLOPT_LOW_SPEED_LIMIT => 1024,
            CURLOPT_LOW_SPEED_TIME => 120,
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$headers): int {
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $headers[strtolower(trim($k))] = trim($v);
                }
                return strlen($line);
            },
        ]);
        $result = curl_exec($ch);
        if ($result === false) {
            throw new S3Exception('S3 request failed: ' . curl_error($ch));
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $body = is_string($result) ? $result : '';
        if ($status >= 300) {
            $code = preg_match('#<Code>([^<]+)</Code>#', $body, $m) ? $m[1] : "HTTP {$status}";
            throw new S3Exception("S3 {$method} through a presigned link: {$code}", $status);
        }
        return [$headers, $body];
    }
}
