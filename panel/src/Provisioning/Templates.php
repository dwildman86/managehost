<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/**
 * Renders nginx and PHP-FPM configuration. Every value interpolated here has
 * already passed Validator (domains, system users, PHP versions), so none of
 * them can contain whitespace, quotes, semicolons or braces.
 */
final class Templates
{
    /** @param array<string, mixed> $vars */
    public static function render(string $name, array $vars): string
    {
        $file = MH_ROOT . "/templates/{$name}.php";
        if (!is_file($file)) {
            throw new ProvisioningException("Missing template {$name}");
        }
        array_walk_recursive($vars, static function (mixed $value, string|int $key): void {
            if (is_string($value) && preg_match('/[\s;{}"\'\\\\$`#]/', $value)) {
                throw new ProvisioningException("Unsafe value for template variable {$key}");
            }
        });
        extract($vars, EXTR_SKIP);
        ob_start();
        require $file;
        return (string) ob_get_clean();
    }
}
