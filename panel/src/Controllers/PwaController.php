<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Request;
use ManageHost\Core\Response;

/**
 * Installable app: the web app manifest, the service worker and the offline
 * page. The service worker caches only the app's static files and the offline
 * page; panel pages and data are never stored on the device.
 */
final class PwaController extends Controller
{
    public function manifest(Request $request): Response
    {
        $name = (string) config('app.name', 'ManageHost');
        $icon = static fn (string $file, string $size, string $purpose = 'any') => ['src' => "/assets/icons/{$file}?v=" . MH_VERSION, 'sizes' => $size, 'type' => 'image/png', 'purpose' => $purpose];
        $manifest = [
            'id' => '/',
            'name' => $name,
            'short_name' => mb_substr($name, 0, 12),
            'description' => 'Run your sites, DNS, databases and servers.',
            'start_url' => '/?source=app',
            'scope' => '/',
            'display' => 'standalone',
            'orientation' => 'any',
            'background_color' => '#0a0c0f',
            'theme_color' => '#0a0c0f',
            'icons' => [
                $icon('icon-192.png', '192x192'),
                $icon('icon-512.png', '512x512'),
                $icon('maskable-512.png', '512x512', 'maskable'),
            ],
            'shortcuts' => [
                ['name' => 'Sites', 'url' => '/sites', 'icons' => [$icon('icon-192.png', '192x192')]],
                ['name' => 'DNS & Cloudflare', 'url' => '/dns', 'icons' => [$icon('icon-192.png', '192x192')]],
                ['name' => 'Activity', 'url' => '/jobs', 'icons' => [$icon('icon-192.png', '192x192')]],
            ],
        ];
        return new Response(json_encode($manifest, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), 200, [
            'Content-Type' => 'application/manifest+json',
            'Cache-Control' => 'no-cache',
        ]);
    }

    public function serviceWorker(Request $request): Response
    {
        $v = MH_VERSION;
        $shell = json_encode([
            '/offline',
            "/assets/app.css?v={$v}",
            "/assets/app.js?v={$v}",
            '/assets/favicon.svg',
            "/assets/icons/icon-192.png?v={$v}",
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $js = <<<JS
        // ManageHost service worker {$v}. Caches only static files and the offline page:
        // panel pages and data always come from the network and are never stored.
        const CACHE = 'mh-static-{$v}';
        const SHELL = {$shell};
        self.addEventListener('install', (e) => {
          e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
        });
        self.addEventListener('activate', (e) => {
          e.waitUntil(caches.keys()
            .then((keys) => Promise.all(keys.filter((k) => k.startsWith('mh-') && k !== CACHE).map((k) => caches.delete(k))))
            .then(() => self.clients.claim()));
        });
        self.addEventListener('fetch', (e) => {
          const req = e.request;
          if (req.method !== 'GET') return;
          const url = new URL(req.url);
          if (url.origin !== self.location.origin) return;
          if (req.mode === 'navigate') {
            e.respondWith(fetch(req).catch(() => caches.match('/offline')));
            return;
          }
          if (url.pathname.startsWith('/assets/')) {
            e.respondWith(caches.match(req).then((hit) => hit || fetch(req).then((res) => {
              if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
              return res;
            })));
          }
        });
        // Alerts for administrators (Web Push). The message is encrypted to this device;
        // nothing is stored here beyond the notification itself.
        self.addEventListener('push', (e) => {
          let m = {};
          try { m = e.data ? e.data.json() : {}; } catch (_) { m = { title: e.data ? e.data.text() : '' }; }
          const critical = m.severity === 'critical';
          const title = m.title || 'ManageHost alert';
          e.waitUntil(self.registration.showNotification(title, {
            body: m.body || '',
            tag: m.tag || undefined,
            renotify: !!m.tag && !m.quiet,
            silent: !!m.quiet,
            requireInteraction: critical,
            timestamp: m.ts || Date.now(),
            icon: '/assets/icons/icon-192.png?v={$v}',
            vibrate: critical ? [200, 100, 200, 100, 400] : [120],
            data: { url: typeof m.url === 'string' && m.url.startsWith('/') ? m.url : '/alerts' },
          }));
        });
        self.addEventListener('notificationclick', (e) => {
          e.notification.close();
          const target = new URL((e.notification.data && e.notification.data.url) || '/alerts', self.location.origin).href;
          e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((wins) => {
            const open = wins.find((w) => new URL(w.url).origin === self.location.origin);
            if (open) return open.focus().then((w) => (w || open).navigate(target)).catch(() => self.clients.openWindow(target));
            return self.clients.openWindow(target);
          }));
        });
        // The browser renewed the subscription: take the new one; the panel picks it up
        // the next time an administrator opens it on this device.
        self.addEventListener('pushsubscriptionchange', (e) => {
          const key = e.oldSubscription && e.oldSubscription.options && e.oldSubscription.options.applicationServerKey;
          if (key) e.waitUntil(self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key }).catch(() => {}));
        });
        JS;
        return new Response($js, 200, [
            'Content-Type' => 'text/javascript; charset=utf-8',
            'Cache-Control' => 'no-cache',
        ]);
    }

    public function offline(Request $request): Response
    {
        $name = e((string) config('app.name', 'ManageHost'));
        $v = MH_VERSION;
        return new Response(<<<HTML
        <!doctype html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
        <meta name="theme-color" content="#0a0c0f">
        <title>Offline · {$name}</title>
        <link rel="stylesheet" href="/assets/app.css?v={$v}">
        <link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
        </head>
        <body class="guest">
        <main class="auth-wrap">
          <div class="auth-card">
            <h2 class="auth-title">You're offline</h2>
            <p class="muted">{$name} needs a connection: nothing about your sites is stored on this device. Your sites keep running.</p>
            <a class="btn btn-primary btn-block" href="/">Try again</a>
          </div>
        </main>
        </body>
        </html>
        HTML, 200, ['Content-Type' => 'text/html; charset=utf-8', 'Cache-Control' => 'no-cache']);
    }
}
