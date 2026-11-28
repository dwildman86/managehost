<?php
declare(strict_types=1);

namespace ManageHost\Backup;

/**
 * Streaming authenticated encryption for backup archives
 * (libsodium secretstream: XChaCha20-Poly1305). Files are encrypted on the
 * server before upload, so the storage provider only ever sees ciphertext.
 *
 * Format: "MHBACKUP1\n" | 24-byte header | { uint32 length | ciphertext chunk }*
 * The last chunk carries the FINAL tag; truncation or tampering fails decryption.
 */
final class Encryptor
{
    private const MAGIC = "MHBACKUP1\n";
    private const CHUNK = 1024 * 1024;

    private readonly string $key;

    public function __construct(string $base64Key)
    {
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
        $dst = fopen($out, 'wb');
        if (!$src || !$dst) {
            throw new \RuntimeException('Cannot open files for encryption');
        }
        try {
            [$state, $header] = sodium_crypto_secretstream_xchacha20poly1305_init_push($this->key);
            fwrite($dst, self::MAGIC . $header);
            $size = filesize($in);
            $done = 0;
            do {
                $chunk = (string) fread($src, self::CHUNK);
                $done += strlen($chunk);
                $final = $done >= $size;
                $tag = $final ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
                $cipher = sodium_crypto_secretstream_xchacha20poly1305_push($state, $chunk, '', $tag);
                fwrite($dst, pack('N', strlen($cipher)) . $cipher);
            } while (!$final);
        } finally {
            fclose($src);
            fclose($dst);
        }
    }

    public function decryptFile(string $in, string $out): void
    {
        $src = fopen($in, 'rb');
        $dst = fopen($out, 'wb');
        if (!$src || !$dst) {
            throw new \RuntimeException('Cannot open files for decryption');
        }
        try {
            if (fread($src, strlen(self::MAGIC)) !== self::MAGIC) {
                throw new \RuntimeException('Not a ManageHost encrypted backup');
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
                $result = sodium_crypto_secretstream_xchacha20poly1305_pull($state, (string) fread($src, $len));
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
}
