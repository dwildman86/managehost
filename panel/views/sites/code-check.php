<?php /** @var array $site @var array $check @var array $findings @var ?array $deployment @var string $filter */
$id = (int) $site['id'];
$all = (array) json_decode((string) $check['findings'], true);
$count = static fn (string $sev) => count(array_filter($all, static fn ($f) => ($f['severity'] ?? '') === $sev && empty($f['blocking'])));
$blocking = count(array_filter($all, static fn ($f) => !empty($f['blocking'])));
$checkLabel = ['syntax' => 'Syntax', 'composer' => 'Composer', 'secret' => 'Secret', 'owasp' => 'Security'];
$owasp = [
    'A01' => 'Broken access control', 'A02' => 'Cryptographic failures', 'A03' => 'Injection', 'A05' => 'Security misconfiguration',
    'A06' => 'Outdated components', 'A07' => 'Authentication failures', 'A08' => 'Integrity failures', 'A10' => 'Server-side request forgery',
];
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= e(strtoupper($site['domain'][0])) ?></span>
    <div>
      <h2>Code check <?= status_badge(match ($check['status']) { 'passed' => 'active', 'warnings' => 'degraded', default => 'error' }, $check['blocked'] ? 'Stopped the deploy' : match ($check['status']) { 'passed' => 'Passed', 'warnings' => 'Findings', default => 'Problems found' }) ?></h2>
      <p class="muted"><?= e($site['domain']) ?> · <?= $check['commit_sha'] ? '<span class="sha">' . e(substr((string) $check['commit_sha'], 0, 10)) . '</span>' : '' ?>
        <?php if ($deployment): ?> · <a class="link" href="/deployments/<?= (int) $deployment['id'] ?>">release <?= e($deployment['release_id']) ?></a><?php endif; ?>
        · <?= e(time_ago($check['created_at'])) ?></p>
    </div>
  </div>
  <div class="site-actions"><a class="btn" href="/sites/<?= $id ?>/deploy#code">Back to deployments</a></div>
</section>

<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'deploy']) ?>

<section class="card">
  <p><?= e($check['summary']) ?><?= (int) $check['files'] > 0 ? ' · ' . (int) $check['files'] . ' PHP files scanned' : '' ?>.</p>
  <div class="tally">
    <div class="tally-item"><span class="muted">Stops a deploy</span><b class="<?= $blocking ? 'text-danger' : '' ?>"><?= $blocking ?></b></div>
    <div class="tally-item"><span class="muted">High</span><b class="<?= $count('high') ? 'text-danger' : '' ?>"><?= $count('high') ?></b></div>
    <div class="tally-item"><span class="muted">Medium</span><b><?= $count('medium') ?></b></div>
    <div class="tally-item"><span class="muted">Low</span><b><?= $count('low') ?></b></div>
  </div>
  <nav class="actions actions-start" aria-label="Filter">
    <?php foreach (['' => 'All', 'high' => 'High', 'medium' => 'Medium', 'low' => 'Low'] as $k => $label): ?>
      <a class="btn btn-sm<?= $filter === $k ? ' btn-primary' : '' ?>" href="/sites/<?= $id ?>/code-checks/<?= (int) $check['id'] ?><?= $k !== '' ? '?severity=' . $k : '' ?>"><?= e($label) ?></a>
    <?php endforeach; ?>
  </nav>
</section>

<section class="card">
  <?php if (!$findings): ?>
    <p class="muted">Nothing found<?= $filter !== '' ? ' at this level' : '' ?>.</p>
  <?php endif; ?>
  <?php foreach ($findings as $f): ?>
    <article class="finding">
      <div class="finding-head">
        <?php if (!empty($f['blocking'])): ?><span class="chip chip-danger">Stops the deploy</span><?php endif; ?>
        <?= status_badge(match ($f['severity'] ?? '') { 'high' => 'error', 'medium' => 'degraded', default => 'off' }, ucfirst((string) ($f['severity'] ?? ''))) ?>
        <span class="chip"><?= e($checkLabel[$f['check'] ?? ''] ?? (string) ($f['check'] ?? '')) ?></span>
        <?php if (!empty($f['owasp'])): ?><span class="chip" title="OWASP Top 10 (2021)"><?= e($f['owasp']) ?> <?= e($owasp[$f['owasp']] ?? '') ?></span><?php endif; ?>
        <span class="finding-file"><?= e((string) $f['file']) ?><?= !empty($f['line']) ? ':' . (int) $f['line'] : '' ?></span>
      </div>
      <p><?= e((string) $f['message']) ?></p>
      <?php if (!empty($f['code'])): ?><pre><?= e((string) $f['code']) ?></pre><?php endif; ?>
    </article>
  <?php endforeach; ?>
  <p class="hint">The security scan reads the code; it doesn't run it, and doesn't follow values between functions. Treat each finding as a place to look. To silence one you've checked, end its line with <code>// mh-ignore</code>.</p>
</section>
