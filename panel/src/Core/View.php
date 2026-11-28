<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class View
{
    /** @param array<string, mixed> $data */
    public static function render(string $template, array $data = [], ?string $layout = 'layouts/app'): string
    {
        [$old, $errors] = Session::pullInput();
        $shared = [
            'user' => Auth::user(),
            'flash' => Session::pullFlash(),
            'old' => $old,
            'errors' => $errors,
            'title' => 'ManageHost',
            'currentPath' => parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/',
        ];
        $data = [...$shared, ...$data];
        $content = self::capture($template, $data);
        if ($layout === null) {
            return $content;
        }
        return self::capture($layout, [...$data, 'content' => $content]);
    }

    /** @param array<string, mixed> $data */
    public static function capture(string $template, array $data): string
    {
        $file = MH_ROOT . '/views/' . $template . '.php';
        if (!is_file($file)) {
            throw new \RuntimeException("View not found: {$template}");
        }
        extract($data, EXTR_SKIP);
        ob_start();
        try {
            require $file;
        } catch (\Throwable $e) {
            ob_end_clean();
            throw $e;
        }
        return (string) ob_get_clean();
    }
}
