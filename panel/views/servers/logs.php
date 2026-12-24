<?php /** @var array $server @var string $range @var string $source @var array $sources @var string $q @var array $lines @var int $matched @var ?string $error @var ?string $lastSeen @var bool $shipping */
use ManageHost\Controllers\EmailServerController;
$id = (int) $server['id'];
$labels = ['15m' => '15 min', '1h' => 'Hour', '6h' => '6 hours', '24h' => '24 hours'];
$names = ['ghostparse' => 'GhostParse', 'mail' => 'Mail (Postfix)', 'nginx-access' => 'Nginx access', 'nginx-error' => 'Nginx errors', 'mysql-error' => 'MySQL errors', 'auth' => 'Sign-ins (auth)', 'fail2ban' => 'fail2ban', 'ufw' => 'Firewall', 'rspamd' => 'Rspamd', 'clamav' => 'ClamAV', 'audit' => 'Audit'];
$qs = static fn (array $over): string => '?' . http_build_query(array_filter(array_merge(['range' => $range, 'source' => $source, 'q' => $q], $over), 'strlen'));
?>
<section class="site-head card">
  <div class="site-title">
    <span class="favicon lg"><?= icon(($server['kind'] ?? 'web') === 'email' ? 'mail' : 'server') ?></span>
    <div>
      <h2>Logs · <?= e($server['name']) ?></h2>
      <p class="muted"><?= $lastSeen ? 'Last line received ' . e(time_ago($lastSeen)) : 'Nothing received yet' ?><?= $shipping ? '' : ' · log shipping is off (logs.ship)' ?></p>
    </div>
  </div>
  <div class="site-actions"><a class="btn btn-sm" href="/servers/<?= $id ?>"><?= icon('server', 15) ?> Server</a></div>
</section>

<section class="card">
  <form method="get" class="toolbar wrap">
    <div class="segmented" role="tablist" aria-label="Time range">
      <?php foreach ($labels as $k => $l): ?><a href="<?= e($qs(['range' => $k])) ?>" class="seg-link<?= $k === $range ? ' is-on' : '' ?>"><span><?= e($l) ?></span></a><?php endforeach; ?>
    </div>
    <input type="hidden" name="range" value="<?= e($range) ?>">
    <select name="source" aria-label="Log">
      <option value="">Every log</option>
      <?php foreach ($sources as $s): ?><option value="<?= e($s) ?>" <?= $s === $source ? 'selected' : '' ?>><?= e($names[$s] ?? $s) ?></option><?php endforeach; ?>
    </select>
    <input type="search" name="q" value="<?= e($q) ?>" placeholder="Filter: an address, a message ID, an error…" spellcheck="false" class="grow">
    <button class="btn btn-sm">Show</button>
  </form>
  <?php if ($error): ?><div class="alert alert-warning small">Older logs couldn't be read: <?= e($error) ?>. Recent lines are below; on the control server <code>mh logs fetch --server=<?= $id ?></code> reads the archives.</div><?php endif; ?>
  <p class="small muted"><?= number_format($matched) ?> line(s)<?= $matched > count($lines) ? ', the last ' . number_format(count($lines)) . ' shown' : '' ?>, newest at the bottom.</p>
  <?php if ($lines): ?>
    <pre class="log log-tall" data-scroll-end><?php foreach ($lines as [$src, $line]) { echo '<span class="muted">[', e($src), ']</span> ', e($line), "\n"; } ?></pre>
  <?php else: ?>
    <p class="muted">No lines<?= $q !== '' ? ' match that filter' : '' ?> in this time.</p>
  <?php endif; ?>
  <p class="hint">Logs leave the server within seconds of being written and are kept on the control server, then archived to the backup bucket each hour for <?= (int) \ManageHost\Security\LogArchive::retentionDays() ?> days. This page shows up to <?= number_format(EmailServerController::MAX_LINES) ?> lines; longer ranges: <code>mh logs fetch</code>.</p>
</section>
