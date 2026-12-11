<?php
declare(strict_types=1);

namespace ManageHost\Backup;

/**
 * Streaming authenticated encryption for backup archives
 * (libsodium secretstream: XChaCha20-Poly1305). Files are encrypted on the
 * server before upload, so the storage provider only ever sees ciphertext.
 *
 * Format: "MHBACKUP1\n" | 24-byte header | { uint32 length | ciphertext chunk }*
 * or, with a key id (per-customer keys, BackupKeys):
 *         "MHBACKUP2\n" | uint8 id length | key id | 24-byte header | chunks…
 * The key id is a label, not a secret: it says which key opens the file. It
 * is authenticated as additional data on the first chunk, so it can't be
 * swapped. The last chunk carries the FINAL tag; truncation or tampering
 * fails decryption.
 */
final class Encryptor
{
    private const MAGIC = "MHBACKUP1\n";
    private const MAGIC2 = "MHBACKUP2\n";
    private const CHUNK = 1024 * 1024;

    private readonly string $key;

    public function __construct(string $base64Key, public readonly ?string $keyId = null)
    {
        if ($keyId !== null && !preg_match('/^[a-z0-9-]{1,64}$/', $keyId)) {
            throw new \InvalidArgumentException('Invalid backup key id');
        }
        $key = base64_decode($base64Key, true);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES) {
            throw new \InvalidArgumentException('backups.encryption_key must be 32 random bytes, base64-encoded (run: mh backup key)');
        }
        $this->key = $key;
    }

    public static function generateKey(): string
    {
        return base64_encode(sodium_crypto_secretstream_xchacha20poly1305_keygen());
    }

    public function encryptFile(string $in, string $out): void
    {
        $src = fopen($in, 'rb');
        if (!$src) {
            throw new \RuntimeException('Cannot open files for encryption');
        }
        try {
            $this->encryptStream($src, $out);
        } finally {
            fclose($src);
        }
    }

    /**
     * Encrypt everything read from $src (a file or a pipe) into $out, so
     * plain data never has to be written to disk. Reads one chunk ahead to
     * know which chunk is the last.
     * @param resource $src
     */
    public function encryptStream($src, string $out): void
    {
        $dst = fopen($out, 'wb');
        if (!$dst) {
            throw new \RuntimeException('Cannot open files for encryption');
        }
        try {
            [$state, $header] = sodium_crypto_secretstream_xchacha20poly1305_init_push($this->key);
            fwrite($dst, ($this->keyId === null ? self::MAGIC : self::MAGIC2 . chr(strlen($this->keyId)) . $this->keyId) . $header);
            $chunk = self::read($src);
            $ad = (string) $this->keyId;
            do {
                $next = $chunk === '' ? '' : self::read($src);
                $final = $next === '';
                $tag = $final ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
                $cipher = sodium_crypto_secretstream_xchacha20poly1305_push($state, $chunk, $ad, $tag);
                $ad = '';
                if (fwrite($dst, pack('N', strlen($cipher)) . $cipher) === false) {
                    throw new \RuntimeException('Could not write the encrypted file');
                }
                $chunk = $next;
            } while (!$final);
        } finally {
            fclose($dst);
        }
    }

    /** Up to one chunk; pipes return short reads, so keep reading until full or the end. */
    private static function read($src): string
    {
        $buf = '';
        while (strlen($buf) < self::CHUNK && !feof($src)) {
            $part = fread($src, self::CHUNK - strlen($buf));
            if ($part === false || ($part === '' && feof($src))) {
                break;
            }
            $buf .= $part;
        }
        return $buf;
    }

    public function decryptFile(string $in, string $out): void
    {
        $src = fopen($in, 'rb');
        $dst = fopen($out, 'wb');
        if (!$src || !$dst) {
            throw new \RuntimeException('Cannot open files for decryption');
        }
        try {
            $ad = self::readKeyId($src);
            if ($ad !== (string) $this->keyId && $this->keyId !== null) {
                throw new \RuntimeException("This backup was encrypted with key {$ad}, not {$this->keyId}");
            }
            $header = (string) fread($src, SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES);
            $state = sodium_crypto_secretstream_xchacha20poly1305_init_pull($header, $this->key);
            $finished = false;
            while (!$finished) {
                $lenBytes = fread($src, 4);
                if ($lenBytes === false || strlen($lenBytes) !== 4) {
                    throw new \RuntimeException('Backup is truncated');
                }
                $len = unpack('N', $lenBytes)[1];
                if ($len > self::CHUNK + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES) {
                    throw new \RuntimeException('Backup is corrupt');
                }
                $result = sodium_crypto_secretstream_xchacha20poly1305_pull($state, (string) fread($src, $len), $ad);
                $ad = '';
                if ($result === false) {
                    throw new \RuntimeException('Backup failed authentication (wrong key or tampered file)');
                }
                [$plain, $tag] = $result;
                fwrite($dst, $plain);
                $finished = $tag === SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL;
            }
            if (!feof($src) && fread($src, 1) !== '') {
                throw new \RuntimeException('Unexpected data after the end of the backup');
            }
        } catch (\Throwable $e) {
            fclose($dst);
            $dst = null;
            @unlink($out);
            throw $e;
        } finally {
            fclose($src);
            if ($dst) {
                fclose($dst);
            }
        }
    }

    /** The id of the key a backup file was encrypted with: null for the platform key (older files). */
    public static function keyIdOf(string $path): ?string
    {
        $src = @fopen($path, 'rb');
        if (!$src) {
            throw new \RuntimeException("Cannot open {$path}");
        }
        try {
            $id = self::readKeyId($src);
            return $id === '' ? null : $id;
        } finally {
            fclose($src);
        }
    }

    /** @param resource $src */
    private static function readKeyId($src): string
    {
        $magic = fread($src, strlen(self::MAGIC));
        if ($magic === self::MAGIC) {
            return '';
        }
        if ($magic !== self::MAGIC2) {
            throw new \RuntimeException('Not a ManageHost encrypted backup');
        }
        $len = ord((string) fread($src, 1));
        $id = $len > 0 ? (string) fread($src, $len) : '';
        if (!preg_match('/^[a-z0-9-]{1,64}$/', $id)) {
            throw new \RuntimeException('Backup is corrupt (bad key id)');
        }
        return $id;
    }
}
