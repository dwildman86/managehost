<?php
declare(strict_types=1);

namespace ManageHost\Nodes;

use ManageHost\Core\Config;

/**
 * Public-key sealing (libsodium sealed boxes) for secrets that cross trust
 * boundaries:
 *
 *  - the control vault: the panel seals environment secrets and deploy keys
 *    with the vault's public key; only the root control worker can open them;
 *  - node keys: the control worker re-seals what a node needs (TLS keys,
 *    .env contents, deploy keys) to that node's public key, so each node can
 *    only read secrets for the sites placed on it.
 */
final class Sealer
{
    public static function seal(string $plaintext, string $publicKeyB64): string
    {
        $pk = base64_decode($publicKeyB64, true);
        if ($pk === false || strlen($pk) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
            throw new \RuntimeException('Invalid public key for sealing');
        }
        return base64_encode(sodium_crypto_box_seal($plaintext, $pk));
    }

    public static function open(string $sealedB64, string $keypair): string
    {
        $sealed = base64_decode($sealedB64, true);
        $plain = $sealed === false ? false : sodium_crypto_box_seal_open($sealed, $keypair);
        if ($plain === false) {
            throw new \RuntimeException('Could not open sealed data (wrong key or corrupted)');
        }
        return $plain;
    }

    /** Create the key file if missing (0600, root); returns the public key (base64). */
    public static function ensureKeyFile(string $path, ?string $publicPath = null): string
    {
        if (!is_file($path)) {
            $dir = dirname($path);
            if (!is_dir($dir)) {
                mkdir($dir, 0750, true);
            }
            $old = umask(0077);
            file_put_contents($path, base64_encode(sodium_crypto_box_keypair()));
            umask($old);
            chmod($path, 0600);
        }
        $public = base64_encode(sodium_crypto_box_publickey(self::loadKeypair($path)));
        if ($publicPath !== null && @file_get_contents($publicPath) !== $public) {
            file_put_contents($publicPath, $public);
            chmod($publicPath, 0640);
            @chgrp($publicPath, 'managehost');
        }
        return $public;
    }

    public static function loadKeypair(string $path): string
    {
        $kp = base64_decode(trim((string) @file_get_contents($path)), true);
        if ($kp === false || strlen($kp) !== SODIUM_CRYPTO_BOX_KEYPAIRBYTES) {
            throw new \RuntimeException("Key file {$path} is missing or invalid");
        }
        return $kp;
    }

    public static function nodeKeyPath(): string
    {
        return (string) Config::get('paths.node_key', '/etc/managehost/node.key');
    }

    public static function vaultKeyPath(): string
    {
        return (string) Config::get('paths.vault_key', '/etc/managehost/vault.key');
    }

    /** The vault's public key, readable by the panel (root:managehost 0640). */
    public static function vaultPublicPath(): string
    {
        return (string) Config::get('paths.vault_pub', '/etc/managehost/vault.pub');
    }

    public static function vaultPublicKey(): string
    {
        $pk = trim((string) @file_get_contents(self::vaultPublicPath()));
        if ($pk === '') {
            throw new \RuntimeException('The control vault public key is missing (run: mh vault --ensure)');
        }
        return $pk;
    }

    /** Seal to the control vault (used by the panel). */
    public static function toVault(string $plaintext): string
    {
        return self::seal($plaintext, self::vaultPublicKey());
    }

    /** Open something sealed to the control vault (control worker only). */
    public static function fromVault(string $sealedB64): string
    {
        return self::open($sealedB64, self::loadKeypair(self::vaultKeyPath()));
    }

    /** Open something sealed to this node (node agent). */
    public static function fromNode(string $sealedB64): string
    {
        return self::open($sealedB64, self::loadKeypair(self::nodeKeyPath()));
    }
}
