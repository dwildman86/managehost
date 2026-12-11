<?php
declare(strict_types=1);

namespace ManageHost\Core;

final class Router
{
    /** @var list<array{string, string, string, array{class-string, string}, array<string,mixed>}> */
    private array $routes = [];

    /** @param array<string, mixed> $opts */
    public function get(string $pattern, array $handler, array $opts = []): void
    {
        $this->add('GET', $pattern, $handler, $opts);
    }

    /** @param array<string, mixed> $opts */
    public function post(string $pattern, array $handler, array $opts = []): void
    {
        $this->add('POST', $pattern, $handler, $opts);
    }

    /** Every method (decoys answer whatever a tool sends). @param array<string, mixed> $opts */
    public function any(string $pattern, array $handler, array $opts = []): void
    {
        foreach (['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'PATCH', 'OPTIONS'] as $method) {
            $this->add($method, $pattern, $handler, $opts);
        }
    }

    /** @param array<string, mixed> $opts */
    /** @return list<array{string, string, string, array<int, string>, array<string, mixed>}> method, pattern, regex, handler, options */
    public function all(): array
    {
        return $this->routes;
    }

    private function add(string $method, string $pattern, array $handler, array $opts): void
    {
        $regex = '#^' . preg_replace('#\{(\w+)\}#', '(?P<$1>[^/]+)', $pattern) . '$#';
        $this->routes[] = [$method, $pattern, $regex, $handler, $opts];
    }

    /** @return array{array{class-string, string}, array<string, mixed>} */
    public function match(Request $request): array
    {
        $allowed = false;
        foreach ($this->routes as [$method, , $regex, $handler, $opts]) {
            if (!preg_match($regex, $request->path, $m)) {
                continue;
            }
            if ($method !== $request->method) {
                $allowed = true;
                continue;
            }
            foreach ($m as $k => $v) {
                if (is_string($k)) {
                    $request->params[$k] = rawurldecode($v);
                }
            }
            return [$handler, $opts];
        }
        throw new HttpException($allowed ? 405 : 404);
    }
}
