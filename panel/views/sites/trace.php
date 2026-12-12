<?php
/** @var array $site @var array $found @var ?array $deployment @var array<int, string> $servers @var array $user */
$id = (int) $site['id'];
$t = $found['trace'];
$spans = $found['spans'];
$total = max(1, (int) $found['total_us']);
$dur = static function (int $us): string {
    return match (true) {
        $us >= 10_000_000 => number_format($us / 1e6, 1) . ' s',
        $us >= 1000 => number_format($us / 1000, $us >= 100_000 ? 0 : 1) . ' ms',
        default => number_format($us) . ' µs',
    };
};
$kindName = [0 => '', 1 => 'internal', 2 => 'server', 3 => 'client', 4 => 'producer', 5 => 'consumer'];
// What kind of work a span is, from its attributes: drives its colour and the short tag beside it.
$what = static function (array $s): array {
    $a = (array) ($s['a'] ?? []);
    return match (true) {
        isset($a['db.system']) || isset($a['db.system.name']) => ['db', (string) ($a['db.system.name'] ?? $a['db.system'])],
        isset($a['messaging.system']) => ['queue', (string) $a['messaging.system']],
        (int) ($s['k'] ?? 0) === 3 && (isset($a['http.request.method']) || isset($a['http.method'])) => ['http', 'HTTP'],
        isset($a['cache.system']) || str_starts_with((string) ($s['n'] ?? ''), 'cache') => ['cache', 'cache'],
        default => ['code', ''],
    };
};
$errorSpans = array_filter($spans, static fn ($s) => (int) ($s['st'] ?? 0) === 2);
$services = array_values(array_unique(array_filter(array_map(static fn ($s) => (string) ($s['svc'] ?? ''), $spans))));
// Time spent by kind of work, counting only time not covered by a child (self time).
$self = [];
$childTime = [];
foreach ($spans as $s) {
    if (($s['p'] ?? '') !== '') {
        $childTime[$s['p']] = ($childTime[$s['p']] ?? 0) + (int) $s['d'];
    }
}
foreach ($spans as $s) {
    [$k] = $what($s);
    $self[$k] = ($self[$k] ?? 0) + max(0, (int) $s['d'] - ($childTime[$s['id']] ?? 0));
}
arsort($self);
$selfTotal = max(1, array_sum($self));
$labels = ['db' => 'Database', 'http' => 'Outside HTTP calls', 'queue' => 'Queues', 'cache' => 'Cache', 'code' => 'Your code'];
$ticks = [0, 0.25, 0.5, 0.75, 1];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Trace ' . substr((string) $t['trace_id'], 0, 16) . '…']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'traces']) ?>

<p class="small"><a class="link" href="/sites/<?= $id ?>/traces">← All traces</a></p>

<section class="card">
  <header class="card-head">
    <h3><?= e(mb_strimwidth((string) $t['name'], 0, 160, '…')) ?></h3>
    <?= (int) $t['error'] ? status_badge('error', 'Error') : ($t['reason'] === 'slow' ? status_badge('degraded', 'Slow') : status_badge('active', 'OK')) ?>
  </header>
  <dl class="kv">
    <dt>Duration</dt><dd><strong><?= e($dur((int) $t['duration_ms'] * 1000)) ?></strong><?= $found['parts'] > 1 ? ' <span class="muted small">(' . e($dur($total)) . ' with the parts that ran later)</span>' : '' ?></dd>
    <dt>Started</dt><dd><?= e((string) $t['started_at']) ?> UTC</dd>
    <?php if ($t['route'] !== null): ?><dt>Route</dt><dd><span class="route-method"><?= e((string) $t['method']) ?></span><code><?= e((string) $t['route']) ?></code><?= $t['http_status'] !== null ? ' → ' . (int) $t['http_status'] : '' ?> · <a class="link" href="/sites/<?= $id ?>/traces?<?= e(http_build_query(['route' => $t['route'], 'range' => '7d'])) ?>">other traces of this route</a></dd><?php endif; ?>
    <dt>Spans</dt><dd><?= number_format(count($spans)) ?><?= (int) $t['dropped_spans'] > 0 ? ' <span class="muted small">(' . number_format((int) $t['dropped_spans']) . ' more left out: a trace keeps ' . \ManageHost\Apm\Tracing::MAX_SPANS . ' at most)</span>' : '' ?></dd>
    <dt>Ran on</dt><dd><?= e(implode(', ', $servers)) ?><?= $services !== [] ? ' · ' . e(implode(', ', $services)) : '' ?></dd>
    <?php if ($deployment): ?><dt>Release</dt><dd><a class="link" href="/deployments/<?= (int) $deployment['id'] ?>"><code><?= e(substr((string) $deployment['commit_sha'], 0, 7)) ?></code></a> <span class="muted"><?= e(mb_strimwidth((string) $deployment['commit_message'], 0, 80, '…')) ?></span></dd><?php endif; ?>
    <dt>Trace ID</dt><dd><code class="small"><?= e((string) $t['trace_id']) ?></code></dd>
  </dl>
  <?php if ($t['error_message'] !== null || $t['error_type'] !== null): ?>
    <div class="alert alert-error mt"><strong><?= e((string) ($t['error_type'] ?? 'Error')) ?></strong><?= $t['error_message'] !== null ? ': ' . e((string) $t['error_message']) : '' ?>
      <?php if ($t['error_message'] !== null): ?><div class="small mt"><a class="link" href="/sites/<?= $id ?>/errors">Find it on the Errors tab</a></div><?php endif; ?></div>
  <?php endif; ?>
  <?php if (count($self) > 1): ?>
    <div class="time-split mt" aria-label="Where the time went">
      <?php foreach ($self as $k => $us): ?>
        <div class="time-split-item"><span class="wf-key wf-<?= e($k) ?>"></span> <?= e($labels[$k] ?? $k) ?> <strong><?= round($us / $selfTotal * 100) ?>%</strong> <span class="muted small"><?= e($dur($us)) ?></span></div>
      <?php endforeach; ?>
    </div>
  <?php endif; ?>
</section>

<section class="card waterfall-card">
  <div class="waterfall" role="table" aria-label="Spans">
    <div class="wf-row wf-head" role="row">
      <div class="wf-label" role="columnheader">Span</div>
      <div class="wf-time" role="columnheader">
        <div class="wf-ticks"><?php foreach ($ticks as $tk): ?><span><?= $tk === 0 ? '0' : e($dur((int) round($total * $tk))) ?></span><?php endforeach; ?></div>
      </div>
    </div>
    <?php foreach ($spans as $s):
        [$k, $tag] = $what($s);
        $x = round((int) $s['s'] / $total * 1000, 2);
        $w = max(2, round((int) $s['d'] / $total * 1000, 2));
        $x = min($x, 1000 - $w);
        $err = (int) ($s['st'] ?? 0) === 2;
        $depth = min(12, (int) $s['depth']);
        $attrs = (array) ($s['a'] ?? []);
        $events = (array) ($s['e'] ?? []);
    ?>
    <details class="wf-span" role="row">
      <summary class="wf-row">
        <div class="wf-label wf-d<?= $depth ?>" role="cell">
          <span class="wf-name<?= $err ? ' text-danger' : '' ?>"><?= e(mb_strimwidth((string) $s['n'], 0, 90, '…')) ?></span>
          <?php if ($tag !== ''): ?><span class="wf-tag"><?= e($tag) ?></span><?php endif; ?>
          <?php if (!empty($s['orphan'])): ?><span class="wf-tag" title="Its parent span didn't arrive">detached</span><?php endif; ?>
        </div>
        <div class="wf-time" role="cell">
          <svg class="wf-bar" viewBox="0 0 1000 12" preserveAspectRatio="none" aria-hidden="true"><rect x="<?= $x ?>" y="1" width="<?= $w ?>" height="10" rx="2" class="wf-<?= $err ? 'err' : e($k) ?>"/></svg>
          <span class="wf-dur small"><?= e($dur((int) $s['d'])) ?></span>
        </div>
      </summary>
      <div class="wf-detail">
        <dl class="kv small">
          <dt>Started</dt><dd>+<?= e($dur((int) $s['s'])) ?></dd>
          <dt>Kind</dt><dd><?= e($kindName[(int) ($s['k'] ?? 0)] ?? '') ?: '—' ?><?= ($s['sc'] ?? '') !== '' ? ' · ' . e((string) $s['sc']) : '' ?></dd>
          <?php if ($err || ($s['sm'] ?? '') !== ''): ?><dt>Status</dt><dd class="<?= $err ? 'text-danger' : '' ?>"><?= $err ? 'Error' : 'OK' ?><?= ($s['sm'] ?? '') !== '' ? ': ' . e((string) $s['sm']) : '' ?></dd><?php endif; ?>
          <?php foreach ($attrs as $ak => $av): ?>
            <dt><code><?= e((string) $ak) ?></code></dt>
            <dd><?php if (is_string($av) && (str_starts_with((string) $ak, 'db.') && strlen($av) > 60 || strlen($av) > 160)): ?><pre class="log-pre small"><?= e($av) ?></pre><?php else: ?><?= e(is_bool($av) ? ($av ? 'true' : 'false') : (is_scalar($av) ? (string) $av : json_encode($av))) ?><?php endif; ?></dd>
          <?php endforeach; ?>
        </dl>
        <?php foreach ($events as $ev): $ea = (array) ($ev['a'] ?? []); ?>
          <div class="wf-event">
            <strong><?= e((string) ($ev['n'] ?? 'event')) ?></strong> <span class="muted small">+<?= e($dur((int) ($ev['t'] ?? 0))) ?></span>
            <?php if (($ev['n'] ?? '') === 'exception'): ?>
              <div class="text-danger"><?= e(trim(($ea['exception.type'] ?? '') . ': ' . ($ea['exception.message'] ?? ''), ': ')) ?></div>
              <?php if (isset($ea['exception.stacktrace'])): ?><pre class="log-pre small"><?= e((string) $ea['exception.stacktrace']) ?></pre><?php endif; ?>
            <?php else: ?>
              <dl class="kv small"><?php foreach ($ea as $ak => $av): ?><dt><code><?= e((string) $ak) ?></code></dt><dd><?= e(is_scalar($av) ? (string) $av : json_encode($av)) ?></dd><?php endforeach; ?></dl>
            <?php endif; ?>
          </div>
        <?php endforeach; ?>
      </div>
    </details>
    <?php endforeach; ?>
  </div>
  <p class="hint">Click a span for its details. Values that look like passwords, tokens, keys or cookies are replaced before a trace is stored, in attributes and in URLs.<?= $errorSpans ? ' Spans in red ended with an error.' : '' ?></p>
</section>
