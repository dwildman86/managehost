<?php
declare(strict_types=1);

namespace ManageHost\Core;

/**
 * Parses and validates an OpenSSH public key line. Options (command=,
 * from=, …) are rejected; the key is re-serialised in canonical form so
 * nothing but "type base64 comment" ever reaches an authorized_keys file.
 */
final class SshKey
{
    public const TYPES = [
        'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
        'ssh-rsa', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com',
    ];

    private function __construct(
        public readonly string $type,
        public readonly string $blob,
        public readonly string $comment,
    ) {
    }

    public static function parse(string $line): ?self
    {
        $line = trim(str_replace(["\r", "\n"], ' ', $line));
        if (!preg_match('/^(\S+)\s+([A-Za-z0-9+\/]+={0,2})(?:\s+(.*))?$/', $line, $m)) {
            return null;
        }
        [, $type, $b64] = $m;
        if (!in_array($type, self::TYPES, true)) {
            return null;
        }
        $blob = base64_decode($b64, true);
        if ($blob === false || strlen($blob) < 32 || strlen($blob) > 16384) {
            return null;
        }
        // The blob starts with a length-prefixed copy of the key type.
        $len = unpack('N', substr($blob, 0, 4))[1] ?? 0;
        if (substr($blob, 4, $len) !== $type) {
            return null;
        }
        if ($type === 'ssh-rsa' && strlen($blob) < 270) {
            return null; // smaller than 2048-bit
        }
        $comment = preg_replace('/[^A-Za-z0-9@._+\-]/', '', (string) ($m[3] ?? '')) ?? '';
        return new self($type, $blob, substr($comment, 0, 100));
    }

    public function fingerprint(): string
    {
        return 'SHA256:' . rtrim(base64_encode(hash('sha256', $this->blob, true)), '=');
    }

    public function line(): string
    {
        return trim($this->type . ' ' . base64_encode($this->blob) . ' ' . $this->comment);
    }
}
