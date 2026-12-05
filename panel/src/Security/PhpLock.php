<?php
declare(strict_types=1);

namespace ManageHost\Security;

/**
 * "Only run the site's own PHP": with the lock on, nginx hands a .php request
 * to PHP only if that file shipped with the site, so a web shell planted later
 * (through an upload flaw, say) is never executed.
 *
 * The list is taken when a release is built, before it takes traffic, and kept
 * in a root-owned file beside it. For a site without git deploys, it's taken
 * when the lock is switched on or refreshed. PHP under an uploads/ folder is
 * never listed (and never run, lock or not).
 */
final class PhpLock
{
    public const MAX_FILES = 20000;
    /** Folder names whose PHP never runs: where applications keep what visitors upload. */
    public const UPLOAD_DIRS = ['uploads', 'upload'];

    /**
     * Request paths (/admin/index.php) of the PHP files under a document root.
     * Symlinks are not followed (shared storage is linked in), dot-folders and upload folders are skipped.
     * @return list<string>
     */
    public static function scan(string $docroot): array
    {
        $docroot = rtrim($docroot, '/');
        if (!is_dir($docroot) || is_link($docroot) && !is_dir(realpath($docroot) ?: '')) {
            return [];
        }
        $out = [];
        $walk = static function (string $dir, string $rel) use (&$walk, &$out): void {
            $items = @scandir($dir);
            if ($items === false) {
                return;
            }
            foreach ($items as $name) {
                if ($name === '.' || $name === '..' || count($out) >= self::MAX_FILES) {
                    continue;
                }
                $path = "{$dir}/{$name}";
                if (is_link($path)) {
                    continue;
                }
                if (is_dir($path)) {
                    if ($name[0] === '.' || in_array(strtolower($name), self::UPLOAD_DIRS, true)) {
                        continue;
                    }
                    $walk($path, "{$rel}/{$name}");
                } elseif (is_file($path) && str_ends_with($name, '.php') && self::safe("{$rel}/{$name}")) {
                    $out[] = "{$rel}/{$name}";
                }
            }
        };
        // The document root may itself be a link (current/ → releases/<id>): start from where it points.
        $walk(is_link($docroot) ? (string) realpath($docroot) : $docroot, '');
        sort($out);
        return $out;
    }

    /** Characters a listed path may use, so it can sit in an nginx map unquoted-safe. */
    public static function safe(string $uri): bool
    {
        return (bool) preg_match('#^(/[A-Za-z0-9._~@+-]+)+$#', $uri) && !str_contains($uri, '/../') && !str_contains($uri, '/./');
    }

    /** @param list<string> $uris */
    public static function encode(array $uris): string
    {
        return implode("\n", array_values(array_filter($uris, [self::class, 'safe']))) . "\n";
    }

    /** @return list<string>|null null when there is no list (yet) */
    public static function read(string $file): ?array
    {
        if (!is_file($file) || is_link($file)) {
            return null;
        }
        $lines = preg_split('/\R/', (string) file_get_contents($file)) ?: [];
        return array_values(array_filter(array_map('trim', $lines), [self::class, 'safe']));
    }

    /** Where a site's list lives: beside the live release, or in its home for a site without releases. */
    public static function listFile(string $home, ?string $releaseId): string
    {
        return $releaseId !== null ? "{$home}/releases/{$releaseId}.php-files" : "{$home}/php-files";
    }

    /** The nginx variable for a site's map (unique per site, as maps are server-wide). */
    public static function mapVar(int $siteId): string
    {
        return 'mh_php_' . $siteId;
    }
}
