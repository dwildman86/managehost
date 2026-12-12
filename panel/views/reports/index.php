<?php /** @var array $reports @var bool $emails */ use ManageHost\Reports\ValueReport; ?>
<section class="hero">
  <div>
    <h2>Monthly reports</h2>
    <p class="muted">What the platform did for your sites each month: attacks stopped, requests served, backups taken and updates installed. Written so you can forward it to your own clients. A new one arrives on the 1st of each month.</p>
  </div>
</section>

<section class="card flush">
  <?php if ($reports === []): ?>
    <p class="pad muted">Your first report arrives on the 1st of next month.</p>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Month</th><th>Made</th><th></th></tr></thead>
    <tbody><?php foreach ($reports as $r): ?>
      <tr><td><a class="link" href="/reports/<?= e($r['period']) ?>"><?= e(ValueReport::label($r['period'])) ?></a></td><td class="small muted"><?= e($r['created_at']) ?> UTC<?= $r['emailed_at'] ? ' · emailed' : '' ?></td><td class="right"><a class="btn" href="/reports/<?= e($r['period']) ?>">Open</a></td></tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>

<section class="card mt">
  <form method="post" action="/reports/emails">
    <?= csrf_field() ?>
    <input type="hidden" name="report_emails" value="0">
    <label class="check"><input type="checkbox" name="report_emails" value="1"<?= $emails ? ' checked' : '' ?>> <span>Email me the report on the 1st of each month</span></label>
    <div class="actions"><button class="btn">Save</button></div>
  </form>
</section>
