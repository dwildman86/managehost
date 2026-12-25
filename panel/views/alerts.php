<?php /** @var array $open @var array $recent @var array $deliveries @var array $recipients @var array $admins @var string $from @var bool $enabled @var bool $testPending @var ?array $deadman @var ?array $pushLast @var array $user */
$sev = static fn (string $s) => status_badge(['critical' => 'failed', 'warning' => 'pending', 'info' => 'neutral'][$s] ?? 'neutral', ucfirst($s));
$lastSent = null;
$emails = array_values(array_filter($deliveries, static fn ($d) => ($d['channel'] ?? 'email') === 'email'));
foreach ($emails as $d) { if ($d['status'] === 'sent') { $lastSent = $d; break; } }
$lastFailed = $emails && $emails[0]['status'] === 'failed' ? $emails[0] : null;
$deadmanLate = $deadman !== null && strtotime($deadman['at'] . ' UTC') < time() - 300;
?>
<section class="hero">
  <div>
    <h2>Alerts</h2>
    <p class="muted">The platform checks every minute for servers offline, full disks, storage or WAF problems, database and Redis failovers, broken replication, stuck jobs, and failed jobs, backups and cloud servers. New problems are emailed to administrators straight away through GhostParse, reminders every <?= (int) config('alerts.repeat_hours', 6) ?> hours while they last, and a note when they clear.</p>
  </div>
  <div class="site-actions">
    <form method="post" action="/alerts/test"><?= csrf_field() ?><button class="btn" <?= $testPending ? 'disabled' : '' ?>><?= icon('zap') ?> Send a test alert</button></form>
  </div>
</section>

<?php if (!$enabled): ?>
  <div class="alert alert-warning">Alert emails are switched off (<code>alerts.enabled</code>). Alerts are still recorded here.</div>
<?php elseif ($from === ''): ?>
  <div class="alert alert-warning">Alert emails aren't set up yet: set <code>alerts.from</code> in <code>/etc/managehost/config.php</code> and <code>mail.ghostparse.api_key</code> in <code>secrets.php</code> on the control server. Alerts are still recorded here.</div>
<?php elseif ($lastFailed): ?>
  <div class="alert alert-error">The last alert email failed: <?= e((string) $lastFailed['error']) ?></div>
<?php endif; ?>

<section class="card">
  <header class="card-head"><h3><?= icon('shield') ?> If the alerts themselves stop</h3></header>
  <div class="grid-2">
    <div>
      <p><strong>Dead-man's switch</strong>
      <?php if ($deadman === null): ?>
        <?= status_badge('pending', 'Not set up') ?></p>
        <p class="hint">Nothing outside this platform notices if the control server stops, so nobody is told. Create a check at healthchecks.io (or Better Stack, Cronitor) expecting a ping every minute, and set <code>alerts.deadman_url</code> in <code>/etc/managehost/secrets.php</code>. That service then alerts you, by SMS, push or a call, when the pings stop or report a problem.</p>
      <?php else: ?>
        <?= $deadmanLate ? status_badge('failed', 'Not pinging') : ($deadman['ok'] ? status_badge('active', 'Healthy') : status_badge('failed', 'Reporting a problem')) ?></p>
        <p class="hint">Last ping <?= e((string) $deadman['at']) ?> UTC<?= $deadman['error'] ? ' · ' . e((string) $deadman['error']) : '' ?>.<?= $deadmanLate ? ' The heartbeat on the control server isn\'t pinging: check <code>systemctl status managehost-heartbeat</code>.' : '' ?></p>
        <?php foreach ((array) ($deadman['problems'] ?? []) as $p): ?><p class="small"><?= e((string) $p) ?></p><?php endforeach; ?>
      <?php endif; ?>
    </div>
    <div>
      <p><strong>Push alerts</strong>
      <?php if ($pushLast === null): ?>
        <?= status_badge('neutral', 'Not set up') ?></p>
        <p class="hint">A second way for critical alerts to reach you if email doesn't: set <code>alerts.push_url</code> to an ntfy topic, a Slack incoming webhook or any webhook, then send a test alert.</p>
      <?php else: ?>
        <?= $pushLast['status'] === 'sent' ? status_badge('active', 'Working') : status_badge('failed', 'Failing') ?></p>
        <p class="hint">Last <?= e(substr((string) $pushLast['sent_at'], 0, 16)) ?> UTC to <?= e((string) $pushLast['recipients']) ?><?= $pushLast['error'] ? ': ' . e((string) $pushLast['error']) : '' ?>.</p>
      <?php endif; ?>
    </div>
    <div>
      <p><strong>Notifications on devices</strong>
      <?= $webpushDevices > 0 ? status_badge('active', $webpushDevices . ' device' . ($webpushDevices === 1 ? '' : 's')) : status_badge('neutral', 'None yet') ?></p>
      <p class="hint">Each administrator turns them on for their phone or computer under <a class="link" href="/account#notifications">Account → Notifications on your devices</a>, and picks critical only, critical and warnings, or everything.<?= $webpushLast && $webpushLast['error'] ? ' Last problem: ' . e((string) $webpushLast['error']) : '' ?></p>
    </div>
  </div>
</section>

<section class="card">
  <header class="card-head"><h3><?= icon('activity') ?> Open now</h3><span class="muted small"><?= count($open) ?> open</span></header>
  <?php if ($open): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Severity</th><th>What</th><th>Since</th><th>Emailed</th></tr></thead>
      <tbody>
      <?php foreach ($open as $a): ?>
        <tr>
          <td><?= $sev((string) $a['severity']) ?></td>
          <td><?= $a['url'] ? '<a class="link" href="' . e((string) $a['url']) . '">' . e((string) $a['subject']) . '</a>' : e((string) $a['subject']) ?><?php if ($a['detail']): ?><br><span class="small muted"><?= e(mb_strimwidth((string) $a['detail'], 0, 300, '…')) ?></span><?php endif; ?></td>
          <td class="small nowrap"><?= e(substr((string) $a['opened_at'], 0, 16)) ?></td>
          <td class="small"><?= $a['last_notified_at'] ? e(substr((string) $a['last_notified_at'], 5, 11)) . ((int) $a['notify_count'] > 1 ? ' · ' . (int) $a['notify_count'] . '×' : '') : '<span class="muted">not yet</span>' ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php else: ?>
    <p class="muted">Nothing wrong right now.</p>
  <?php endif; ?>
</section>

<div class="grid-2">
  <section class="card">
    <header class="card-head"><h3><?= icon('users') ?> Who gets them</h3></header>
    <?php if ($recipients): ?>
      <ul class="plain-list small"><?php foreach ($recipients as $r): ?><li><?= e($r) ?></li><?php endforeach; ?></ul>
    <?php else: ?>
      <p class="muted">Nobody: no active administrator has alert emails on, and <code>alerts.recipients</code> is empty.</p>
    <?php endif; ?>
    <?php $off = array_filter($admins, static fn ($a) => !(int) $a['alert_emails']); if ($off): ?>
      <p class="hint">Switched off by: <?= e(implode(', ', array_column($off, 'name'))) ?>. Each administrator chooses on their Account page.</p>
    <?php else: ?>
      <p class="hint">Every administrator gets them unless they switch them off on their Account page.</p>
    <?php endif; ?>
    <p class="hint">From <code><?= e($from !== '' ? $from : 'not set') ?></code> via GhostParse<?= $lastSent ? ' · last sent ' . e(substr((string) $lastSent['sent_at'], 0, 16)) . ' UTC' : '' ?>. At most <?= (int) config('alerts.max_per_hour', 12) ?> emails an hour; anything held back goes in the next.</p>
  </section>

  <section class="card">
    <header class="card-head"><h3><?= icon('file') ?> Recently sent</h3></header>
    <?php if ($deliveries): ?>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>When</th><th>Subject</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($deliveries as $d): ?>
          <tr>
            <td class="small nowrap"><?= e(substr((string) $d['sent_at'], 5, 11)) ?></td>
            <td class="small"><?= ($d['channel'] ?? 'email') === 'push' ? '<span class="muted">Push · </span>' : '' ?><?= e((string) $d['subject']) ?><?= $d['error'] ? '<br><span class="muted">' . e((string) $d['error']) . '</span>' : '' ?></td>
            <td><?= $d['status'] === 'sent' ? status_badge('active', 'Sent') : status_badge('failed', 'Failed') ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php else: ?>
      <p class="muted">None yet.</p>
    <?php endif; ?>
  </section>
</div>

<section class="card">
  <header class="card-head"><h3><?= icon('list') ?> Resolved in the last 7 days</h3></header>
  <?php if ($recent): ?>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Severity</th><th>What</th><th>Opened</th><th>Resolved</th></tr></thead>
      <tbody>
      <?php foreach ($recent as $a): ?>
        <tr>
          <td><?= $sev((string) $a['severity']) ?></td>
          <td class="small"><?= $a['url'] ? '<a class="link" href="' . e((string) $a['url']) . '">' . e((string) $a['subject']) . '</a>' : e((string) $a['subject']) ?></td>
          <td class="small nowrap"><?= e(substr((string) $a['opened_at'], 5, 11)) ?></td>
          <td class="small nowrap"><?= (int) $a['one_shot'] ? '<span class="muted">event</span>' : e(substr((string) $a['resolved_at'], 5, 11)) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>
  <?php else: ?>
    <p class="muted">Nothing in the last week.</p>
  <?php endif; ?>
</section>
