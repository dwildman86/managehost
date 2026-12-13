# Tracing

A trace follows one request, or one queue job, through a site's code: every database query, cache call and outside HTTP request it made, how long each took, and where it failed. The endpoints list on the Metrics tab shows *which* pages are slow; a trace shows *why*.

ManageHost collects [OpenTelemetry](https://opentelemetry.io) traces, the open standard, so the app uses the official OpenTelemetry SDK and nothing ManageHost-specific.

## Turning it on

On the site's **Traces** tab, an administrator ticks **Collect traces from this site** and saves. Every server the site runs on then rewrites its PHP pool, queue workers and scheduler with these variables:

| Variable | Value |
| --- | --- |
| `OTEL_PHP_AUTOLOAD_ENABLED` | `true` |
| `OTEL_SERVICE_NAME` | the site's domain |
| `OTEL_RESOURCE_ATTRIBUTES` | `deployment.environment.name=production` (or `staging`) |
| `OTEL_TRACES_EXPORTER` | `otlp` (metrics and logs exporters `none`) |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | `http://127.0.0.1:4318/v1/traces`: the server's own receiver |
| `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` | `http/protobuf` |
| `OTEL_EXPORTER_OTLP_TRACES_HEADERS` | `x-mh-token=…`: says which site is sending |
| `OTEL_TRACES_SAMPLER` / `_ARG` | `parentbased_always_on`, or `parentbased_traceidratio` with the share to record |

Turning it off removes them again. Either way the site's queue workers restart gracefully. Release commands and the site console don't get the variables, so migrations and one-off commands don't send traces.

These are real environment variables, not `.env` entries: the SDK starts before Laravel or Symfony read `.env`, so it would never see them there.

## Setting up the app

Add the SDK, the OTLP exporter and the instrumentation for the framework, commit the lockfile and deploy:

```sh
# Laravel
composer require open-telemetry/sdk open-telemetry/exporter-otlp \
  open-telemetry/opentelemetry-auto-laravel open-telemetry/opentelemetry-auto-pdo \
  open-telemetry/opentelemetry-auto-guzzle php-http/guzzle7-adapter

# Symfony
composer require open-telemetry/sdk open-telemetry/exporter-otlp \
  open-telemetry/opentelemetry-auto-symfony open-telemetry/opentelemetry-auto-pdo \
  open-telemetry/opentelemetry-auto-psr18 php-http/guzzle7-adapter

# WordPress, or any PHP app
composer require open-telemetry/sdk open-telemetry/exporter-otlp \
  open-telemetry/opentelemetry-auto-wordpress open-telemetry/opentelemetry-auto-pdo \
  php-http/guzzle7-adapter
```

Every recipe needs an HTTP client for the exporter to send traces with: `php-http/guzzle7-adapter`, or any other PSR-18 client with PSR-17 factories. Without one, the SDK starts (ManageHost sets `OTEL_PHP_AUTOLOAD_ENABLED`), can't build the exporter, and logs `Error during opentelemetry initialization: No PSR-18 clients found` on every request. The Errors tab recognises that message and says what to install, and the Traces tab shows a warning while it's open.

The `opentelemetry-auto-*` packages hook into the framework through PHP's `opentelemetry` extension. The installer and every update install it, with `protobuf` (which makes exporting faster), for each PHP version that has a package. Where a brand-new PHP version doesn't have one yet, the SDK still sends spans the app creates itself:

```php
$tracer = \OpenTelemetry\API\Globals::tracerProvider()->getTracer('app');
$span = $tracer->spanBuilder('import products')->startSpan();
try {
    // ...
} finally {
    $span->end();
}
```

The Traces tab shows the instructions too, and when the first trace arrived.

## How traces reach the panel

1. The app exports each request's spans when it ends (and a queue worker's every few seconds) to `127.0.0.1:4318`, the standard OTLP port, on its own server. Only that server can reach it.
2. nginx answers straight away and writes the export to `/var/log/managehost-otel/traces.log`. Exports need a token of the right form, are limited to 4 MB, and are rate-limited per token. Nothing else in the request reaches PHP.
3. Every minute the agent reads the new lines. It works out each export's site from its token and decodes it: protobuf or JSON, gzipped or not. It groups the spans by trace and decides which traces to keep.
4. The kept traces are added through the server's restricted database view, which can only insert them. The spans themselves are packed into one compressed column, about 1 KB for a typical request.

The token is an HMAC of the site's id with a key that only that server holds (`/var/lib/managehost-agent/otel.key`). No table stores tokens, and one site can't send traces as another: it can't read another site's PHP pool, Supervisor or cron files, which are readable by root only.

## Which traces are kept

| Kept | When |
| --- | --- |
| **Error** | always: a span ended with an error status, or the response was a 5xx |
| **Slow** | always: the trace took at least the site's **Slow at** (1,000 ms by default) |
| **Sample** | the site's **Keep** share (10% by default) of everything else |

The sample is picked from the trace id, so every part of a trace gets the same answer on every server and in every process. Each server keeps at most `tracing.max_per_site_hour` traces per site an hour, errors first, then the slowest.

**Record** is head sampling, in the app: the share of requests traced at all. Leave it at 100% unless a site is very busy, because traces that aren't recorded can't be kept even when they fail.

A trace whose parts ran in different places, such as a request that queued a job another server ran, arrives in parts. They are joined up when it's opened. A part that wasn't kept shows as a gap, and spans whose parent is missing are marked *detached*.

## Reading a trace

The list shows each kept trace with its route (grouped like the endpoints list: `/orders/{id}`), status, duration, span count and why it was kept. Filter by error or slow, kind (requests, jobs, other), route, or search names, errors and trace ids. On the Metrics tab, each endpoint links to its traces.

A trace opens as a waterfall: each span in tree order, coloured by what it is (database, outside HTTP, queue, cache, the app's own code), with a summary of where the time went. Click a span for its attributes (the SQL, the URL called, the status code) and any exception with its stack trace. The page also shows the release that was live, which servers it ran on, and a link to other traces of the same route.

## Privacy

Before a trace is stored, attribute values whose keys look like secrets (password, token, secret, auth, cookie, session, API key, private key, credential, signature, OTP, CSRF) are replaced with `[redacted]`. So are the values of URL parameters with such names, in `url.full`, `url.query` and similar. Values are cut to 1,000 characters (2,000 for SQL, 8,000 for stack traces), and a trace keeps at most 1,000 spans, failing ones first. With PDO instrumented, SQL is recorded as the app sends it: prepared statements keep their `?` placeholders, but values written into the SQL itself are recorded.

Traces are kept for `tracing.retention_days` (7) days, and deleted with their site.

## Settings

```php
'tracing' => [
    'retention_days' => 7,        // how long kept traces stay
    'max_per_site_hour' => 200,   // traces kept per site per server an hour at most
],
```

Per site, on the Traces tab: on or off, **Record** (1–100%), **Keep** (0–100%) and **Slow at** (50 ms to 10 minutes).
