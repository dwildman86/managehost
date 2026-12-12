<?php /** @var array $site @var array $pages @var array $checks @var array $history @var array $reports @var int $reportCount @var bool $checking @var bool $pending @var ?array $policy @var int $hours @var array $user */
use ManageHost\Security\CheckoutMonitor;
$isAdmin = $user['role'] === 'admin';
$id = (int) $site['id'];
$mode = (string) $site['checkout_csp_mode'];
$badge = static fn (string $s): string => match ($s) {
    'ok' => status_badge('active', 'Matches baseline'),
    'review' => status_badge('degraded', 'Needs approval'),
    'changed' => status_badge('degraded', 'Changed'),
    'target' => status_badge('error', 'Wrong payment target'),
    'error' => status_badge('error', 'Check failed'),
    default => status_badge('pending', 'Not checked yet'),
};
$paths = array_column($pages, 'path', 'id');
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Checkout monitoring: the scripts, headers and payment targets on the pages that lead to payment']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'checkout']) ?>
<?php if ($checking): ?><div class="alert alert-info" data-autorefresh="4000">Checking checkout pages…</div><?php endif; ?>
<?php if ($pending): ?><div class="alert alert-info" data-autorefresh="4000">Applying the Content-Security-Policy on the server(s)…</div><?php endif; ?>

<p class="muted small">For card payments taken on the processor's own page or in its iframe (SAQ A). Each page below is fetched every <?= $hours ?> hours as a visitor sees it. Every script is recorded with its SHA-256 hash, with the security headers and where payment frames, forms and links point. Once you approve a check, its scripts are the page's authorised list: any later change, or payment going anywhere but the processor, raises an alert. This is the evidence PCI DSS 6.4.3 and 11.6.1 ask for.</p>

<?php if ($pages === []): ?>
  <section class="card"><p class="muted">No checkout pages are monitored on this site.</p></section>
<?php endif; ?>

<?php foreach ($pages as $p): $last = $checks[(int) $p['last_check_id']] ?? null; $base = $checks[(int) $p['baseline_id']] ?? null; ?>
<section class="card" id="page-<?= (int) $p['id'] ?>">
  <header class="card-head">
    <h3><?= icon('lock') ?> <code><?= e($p['path']) ?></code> <span class="muted small"><?= e(CheckoutMonitor::PROCESSORS[$p['processor']]['label'] ?? $p['processor']) ?></span></h3>
    <?= $badge((string) $p['status']) ?>
  </header>
  <p class="small"><?= e((string) ($p['status_detail'] ?? '')) ?></p>
  <p class="small muted">
    Last checked <?= $p['last_checked_at'] ? e(time_ago($p['last_checked_at'])) : 'never' ?>.
    <?= $base ? 'Baseline: check #' . (int) $base['id'] . ', approved ' . e(time_ago((string) $base['approved_at'])) . ($base['approver'] ? ' by ' . e($base['approver']) : '') . '.' : 'No baseline approved yet.' ?>
    Payment may go to: <code><?= e(implode(' ', CheckoutMonitor::allowedHosts($p))) ?></code>
  </p>
  <?php if ($last !== null && $last['result'] !== 'error'): $scripts = json_decode((string) $last['scripts'], true) ?: []; $targets = json_decode((string) $last['targets'], true) ?: []; $headers = json_decode((string) $last['headers'], true) ?: []; ?>
    <details<?= in_array($p['status'], ['review', 'changed', 'target'], true) ? ' open' : '' ?>>
      <summary>Check #<?= (int) $last['id'] ?>: <?= count($scripts) ?> script<?= count($scripts) === 1 ? '' : 's' ?>, <?= count($targets) ?> payment target<?= count($targets) === 1 ? '' : 's' ?></summary>
      <?php if ($changes = json_decode((string) $last['changes'], true)): ?>
        <h4 class="mt">Different from the baseline</h4>
        <ul class="plain-list small"><?php foreach ($changes as $c): ?><li><?= e($c) ?></li><?php endforeach; ?></ul>
      <?php endif; ?>
      <h4 class="mt">Scripts</h4>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Script</th><th>SHA-256</th><th class="right">Size</th></tr></thead>
        <tbody>
        <?php foreach ($scripts as $s): ?>
          <tr>
            <td class="small"><code><?= e(mb_strimwidth((string) $s['src'], 0, 110, '…')) ?></code><?= !empty($s['integrity']) ? ' <span class="badge">SRI</span>' : '' ?><?= !empty($s['error']) ? ' <span class="small muted">(' . e($s['error']) . ')</span>' : '' ?></td>
            <td class="small"><code><?= e(substr((string) ($s['sha256'] ?? '—'), 0, 16)) ?></code></td>
            <td class="right small"><?= isset($s['bytes']) ? e(number_format((int) $s['bytes'])) : '—' ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
      <h4 class="mt">Payment targets</h4>
      <?php if ($targets === []): ?>
        <p class="small muted">None in the page itself (a payment page opened by a script, such as a redirect to a hosted checkout, isn't visible here; its script is in the list above).</p>
      <?php else: ?>
        <ul class="plain-list small"><?php foreach ($targets as $t): ?><li><?= e($t['kind']) ?> → <code><?= e(mb_strimwidth((string) $t['url'], 0, 110, '…')) ?></code> <?= !empty($t['allowed']) ? '' : status_badge('error', 'not the processor') ?></li><?php endforeach; ?></ul>
      <?php endif; ?>
      <h4 class="mt">Security headers</h4>
      <ul class="plain-list small">
        <?php foreach (CheckoutMonitor::HEADERS as $h): ?><li><code><?= e($h) ?></code>: <?= isset($headers[$h]) ? '<code>' . e(mb_strimwidth((string) $headers[$h], 0, 160, '…')) . '</code>' : '<span class="muted">not sent</span>' ?></li><?php endforeach; ?>
      </ul>
    </details>
  <?php endif; ?>
  <?php if ($isAdmin): ?>
    <div class="actions actions-start mt">
      <?php if ($last !== null && $last['result'] !== 'error' && (int) $p['baseline_id'] !== (int) $last['id'] && $p['status'] !== 'target'): ?>
        <form method="post" action="/sites/<?= $id ?>/checkout/checks/<?= (int) $last['id'] ?>/approve"><?= csrf_field() ?><button class="btn btn-sm">Approve check #<?= (int) $last['id'] ?> as the baseline</button></form>
      <?php endif; ?>
      <form method="post" action="/sites/<?= $id ?>/checkout/pages/<?= (int) $p['id'] ?>/check"><?= csrf_field() ?><button class="btn btn-sm btn-ghost">Check now</button></form>
      <form method="post" action="/sites/<?= $id ?>/checkout/pages/<?= (int) $p['id'] ?>/delete" data-confirm="Stop monitoring <?= e($p['path']) ?>? Its check history is deleted."><?= csrf_field() ?><button class="btn btn-sm btn-danger">Stop monitoring</button></form>
    </div>
  <?php endif; ?>
</section>
<?php endforeach; ?>

<?php if ($isAdmin): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('plus') ?> Monitor a page</h3></header>
  <form method="post" action="/sites/<?= $id ?>/checkout/pages" class="stack">
    <?= csrf_field() ?>
    <div class="grid-2 tight">
      <label class="field"><span>Page</span><input name="path" placeholder="/checkout/" required maxlength="255"></label>
      <label class="field"><span>Payment processor</span>
        <select name="processor"><?php foreach (CheckoutMonitor::PROCESSORS as $k => $proc): ?><option value="<?= e($k) ?>"><?= e($proc['label']) ?></option><?php endforeach; ?></select>
      </label>
    </div>
    <label class="field"><span>Other hosts payment may go to <span class="muted">(optional, one per line; *.example.com for subdomains)</span></span><textarea name="extra_hosts" rows="2" placeholder="pay.example-psp.com"></textarea></label>
    <div><button class="btn btn-sm">Start monitoring</button></div>
  </form>
  <p class="hint">Add each page that links to, redirects to or frames the payment page: usually the basket and the checkout.</p>
</section>
<?php endif; ?>

<section class="card" id="csp">
  <header class="card-head"><h3><?= icon('shield') ?> Content-Security-Policy</h3><?= status_badge($mode === 'enforce' ? 'active' : ($mode === 'report' ? 'pending' : 'off'), ['enforce' => 'Enforcing', 'report' => 'Report only', 'off' => 'Off'][$mode] ?? $mode) ?></header>
  <p class="small muted">Sent on the checkout pages only, built from their approved scripts and the processor's hosts. Browsers report anything outside it to this site (<code><?= e(CheckoutMonitor::REPORT_PATH) ?></code>) and the reports appear below. Start with <strong>report only</strong>; enforce once a week or two has passed without reports from legitimate scripts.</p>
  <?php if ($policy !== null): ?><pre class="log-pre small"><?= e($policy['policy']) ?></pre><?php endif; ?>
  <?php if ($isAdmin): ?>
    <form method="post" action="/sites/<?= $id ?>/checkout/csp" class="inline-form">
      <?= csrf_field() ?>
      <select name="checkout_csp_mode">
        <?php foreach (['off' => 'Off', 'report' => 'Report only', 'enforce' => 'Enforce'] as $k => $label): ?><option value="<?= $k ?>"<?= $mode === $k ? ' selected' : '' ?>><?= $label ?></option><?php endforeach; ?>
      </select>
      <button class="btn btn-sm">Save</button>
    </form>
  <?php endif; ?>
  <h4 class="mt">Reports <span class="muted small"><?= $reportCount ?> in the last 7 days</span></h4>
  <?php if ($reports === []): ?>
    <p class="small muted">None.</p>
  <?php else: ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>When</th><th>Directive</th><th>Blocked</th><th>Page</th><th>Mode</th></tr></thead>
      <tbody>
      <?php foreach ($reports as $r): ?>
        <tr>
          <td class="small"><?= e(time_ago($r['received_at'])) ?></td>
          <td class="small"><code><?= e($r['directive']) ?></code></td>
          <td class="small"><code><?= e(mb_strimwidth($r['blocked_uri'], 0, 80, '…')) ?></code><?= $r['sample'] !== '' ? '<br><span class="muted">' . e(mb_strimwidth($r['sample'], 0, 80, '…')) . '</span>' : '' ?></td>
          <td class="small"><code><?= e(mb_strimwidth((string) parse_url($r['document_uri'], PHP_URL_PATH), 0, 50, '…')) ?></code></td>
          <td class="small"><?= e($r['disposition']) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php endif; ?>
</section>

<?php if ($history !== []): ?>
<section class="card">
  <header class="card-head"><h3><?= icon('list') ?> Check history</h3><span class="muted small">kept 12 months</span></header>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>#</th><th>Page</th><th>When</th><th>Result</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($history as $h): ?>
      <tr>
        <td><?= (int) $h['id'] ?></td>
        <td><code><?= e($paths[(int) $h['page_id']] ?? '') ?></code></td>
        <td class="small"><?= e($h['checked_at']) ?> UTC <span class="muted">(<?= e($h['trigger_type']) ?>)</span></td>
        <td><?= $badge((string) $h['result']) ?></td>
        <td class="small"><?= $h['approved_at'] ? 'baseline' : '' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</section>
<?php endif; ?>
