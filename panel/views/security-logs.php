<?php
/**
 * @var array<string, mixed>|null $review
 * @var list<array<string, mixed>> $history
 * @var bool $enabled
 * @var bool $started
 */
use ManageHost\Security\LogReview;

$findings = $review ? (json_decode((string) $review['findings'], true) ?: []) : [];
$totals = $review ? (json_decode((string) $review['totals'], true) ?: []) : [];
$dayLabel = static fn (string $day): string => gmdate('D j M', (int) strtotime($day . ' UTC'));
$sevLabel = ['alert' => 'Alert', 'warning' => 'Look at', 'info' => 'Note'];
?>
<section class="hero">
  <div>
    <h2>Log review</h2>
    <p class="muted">Every line your servers log is read here on the control server. Each morning the day before is compared with the week before it and emailed to you. Nothing is sent anywhere else.</p>
  </div>
</section>

<?php if (!$enabled): ?>
  <section class="card pad"><p class="muted">The log review is turned off (<code>logs.review</code>, or <code>logs.ship</code> is off).</p></section>
<?php elseif ($review === null): ?>
  <section class="card pad">
    <p><strong><?= $started ? 'Reading the logs.' : 'Waiting for the first logs.' ?></strong></p>
    <p class="muted">The first review covers a whole day, so it arrives the morning after tomorrow at the latest. For the first <?= LogReview::LEARN_DAYS ?> days it learns what's normal: new things are noted but not flagged.</p>
  </section>
<?php else: ?>
<div class="lr-cols">
  <section class="card lr-main">
    <header class="lr-head">
      <div>
        <h3><?= e($dayLabel((string) $review['day'])) ?></h3>
        <p class="muted small"><?= number_format((int) $review['line_count']) ?> log lines from <?= count($totals['servers'] ?? []) ?> server<?= count($totals['servers'] ?? []) === 1 ? '' : 's' ?> · reviewed <?= e(time_ago((string) $review['created_at'])) ?><?= $review['emailed_at'] ? ' · emailed' : '' ?></p>
      </div>
      <?php if ($review['verdict'] === 'clear'): ?>
        <span class="all-clear"><?= icon('check', 14) ?> Nothing unusual</span>
      <?php else: ?>
        <span class="badge badge-warning"><?= (int) $review['attention'] ?> to look at</span>
      <?php endif; ?>
    </header>

    <?php if (!empty($totals['learning'])): ?>
      <p class="lr-learning small">Still learning what's normal on your servers. New sign-ins, commands and errors are recorded, but not flagged until the first <?= LogReview::LEARN_DAYS ?> days are up.</p>
    <?php endif; ?>

    <?php if ($findings !== []): ?>
      <ul class="lr-findings">
        <?php foreach ($findings as $f): ?>
          <li class="lr-<?= e($f['severity']) ?>">
            <span class="lr-sev"><?= e($sevLabel[$f['severity']] ?? $f['severity']) ?></span>
            <strong><?= e($f['title']) ?></strong>
            <?php if ($f['detail'] !== ''): ?><p class="muted small"><?= e($f['detail']) ?></p><?php endif; ?>
            <?php if (($f['sample'] ?? '') !== ''): ?><details><summary class="small muted">Example line</summary><pre class="lr-sample"><?= e($f['sample']) ?></pre></details><?php endif; ?>
          </li>
        <?php endforeach; ?>
      </ul>
    <?php endif; ?>

    <?php if (($totals['logins'] ?? []) !== []): ?>
      <h4 class="lr-h">SSH sign-ins</h4>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>Server</th><th>Who, from where</th><th class="num">Times</th></tr></thead>
          <tbody>
          <?php foreach ($totals['logins'] as $l): ?>
            <tr><td><?= e($l['server']) ?></td><td class="mono small"><?= e($l['who']) ?></td><td class="num"><?= (int) $l['n'] ?></td></tr>
          <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>

    <h4 class="lr-h">What was in the logs</h4>
    <div class="lr-counts">
      <?php foreach (LogReview::RULE_LABELS as $rule => $label): if (in_array($rule, ['lines', 'http.req'], true)) { continue; } ?>
        <div><b><?= number_format((int) ($totals['rules'][$rule] ?? 0)) ?></b><span><?= e($label) ?></span></div>
      <?php endforeach; ?>
      <?php $ctx = $totals['context'] ?? []; ?>
      <?php if (isset($ctx['security_events'])): ?><a href="/security/events"><b><?= number_format((int) $ctx['security_events']) ?></b><span>Security events</span></a><?php endif; ?>
      <?php if (isset($ctx['alerts'])): ?><a href="/alerts"><b><?= number_format((int) $ctx['alerts']) ?></b><span>Alerts opened</span></a><?php endif; ?>
      <?php if (isset($ctx['waf_blocked'])): ?><a href="/firewall"><b><?= number_format((int) $ctx['waf_blocked']) ?></b><span>Requests the WAF blocked</span></a><?php endif; ?>
    </div>

    <div class="lr-ack">
      <?php if ($review['reviewed_at']): ?>
        <p><?= icon('check', 14) ?> Reviewed by <strong><?= e($review['reviewer'] ?? 'a removed user') ?></strong>, <?= e(time_ago((string) $review['reviewed_at'])) ?>.</p>
        <?php if ($review['note']): ?><p class="muted small"><?= nl2br(e($review['note'])) ?></p><?php endif; ?>
      <?php else: ?>
        <form method="post" action="/security/logs/<?= (int) $review['id'] ?>/reviewed"><?= csrf_field() ?>
          <label class="small muted" for="lr-note">Mark it reviewed, with what you found or did (kept as evidence of the daily review)</label>
          <textarea id="lr-note" name="note" rows="2" maxlength="2000" placeholder="<?= $findings === [] ? 'Optional' : 'e.g. New SSH address was Sam on the train; nginx errors fixed by clearing disk' ?>"></textarea>
          <button class="btn btn-primary"><?= icon('check', 16) ?> Mark reviewed</button>
        </form>
      <?php endif; ?>
    </div>
  </section>

  <aside class="card lr-history">
    <h4 class="lr-h">Last 30 days</h4>
    <ul>
      <?php foreach ($history as $h): ?>
        <li class="<?= (int) $h['id'] === (int) $review['id'] ? 'on' : '' ?>">
          <a href="/security/logs/<?= (int) $h['id'] ?>">
            <span class="dot <?= $h['verdict'] === 'clear' ? 'dot-good' : 'dot-warn' ?>"></span>
            <span><?= e($dayLabel((string) $h['day'])) ?></span>
            <small class="muted"><?= $h['verdict'] === 'clear' ? 'Clear' : (int) $h['attention'] . ' to look at' ?></small>
            <?php if ($h['reviewed_at']): ?><span class="lr-tick" title="Reviewed"><?= icon('check', 13) ?></span><?php endif; ?>
          </a>
        </li>
      <?php endforeach; ?>
    </ul>
    <p class="muted small">Run one by hand: <code>mh logs review --day=YYYY-MM-DD</code></p>
  </aside>
</div>
<?php endif; ?>
