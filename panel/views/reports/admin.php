<?php /** @var array $customers @var array $months */ use ManageHost\Reports\ValueReport; ?>
<section class="hero">
  <div>
    <h2>Monthly reports</h2>
    <p class="muted">Each customer gets last month's report by email on the 1st, written so they can forward it to their own clients. Make one for any month here to look at it first or send it again.</p>
  </div>
</section>

<section class="card flush">
  <?php if ($customers === []): ?><p class="pad muted">No customers yet.</p><?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Customer</th><th class="right">Sites</th><th>Latest report</th><th>Make a report</th></tr></thead>
    <tbody><?php foreach ($customers as $c): ?>
      <tr>
        <td><a class="link" href="/customers/<?= (int) $c['id'] ?>"><?= e($c['name']) ?></a><small class="muted block"><?= e($c['email']) ?></small></td>
        <td class="right"><?= (int) $c['sites'] ?></td>
        <td class="small"><?php if ($c['period']): ?><a class="link" href="/reports/<?= e($c['period']) ?>?account=<?= (int) $c['id'] ?>"><?= e(ValueReport::label($c['period'])) ?></a>
          <small class="block muted"><?= $c['emailed_at'] ? 'emailed ' . e($c['emailed_at']) . ' UTC' : e($c['email_error'] ?: 'not emailed') ?></small><?php else: ?><span class="muted">none yet</span><?php endif; ?></td>
        <td>
          <form method="post" action="/reports/make" class="inline-form">
            <?= csrf_field() ?><input type="hidden" name="account" value="<?= (int) $c['id'] ?>">
            <select name="period" aria-label="Month"><?php foreach ($months as $m): ?><option value="<?= e($m) ?>"><?= e(ValueReport::label($m)) ?></option><?php endforeach; ?></select>
            <button class="btn" name="send" value="0">Make</button>
            <button class="btn" name="send" value="1" data-confirm="Make this report and email it to <?= e($c['name']) ?> now?">Make and email</button>
          </form>
        </td>
      </tr>
    <?php endforeach; ?></tbody>
  </table></div>
  <?php endif; ?>
</section>
<p class="hint">The current month's report counts up to now. Traffic and firewall figures go back to 30 days before this feature was installed; Cloudflare edge figures to when edge analytics started.</p>
