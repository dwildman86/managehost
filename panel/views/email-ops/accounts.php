<?php
/** @var list<array> $accounts @var string $q @var string $filter @var array $links */
$filters = ['' => 'All', 'new' => 'New this week', 'paying' => 'Paying', 'suspended' => 'Suspended', 'webhook_failing' => 'Webhook failing', 'resellers' => 'Resellers'];
?>
<?= \ManageHost\Core\View::capture('email-ops/_nav', ['here' => '/admin/email/accounts']) ?>
<form method="get" action="/admin/email/accounts" class="toolbar">
  <input name="q" value="<?= e($q) ?>" placeholder="Name, email, domain or account id" style="min-width:280px">
  <select name="filter"><?php foreach ($filters as $k => $label): ?><option value="<?= $k ?>" <?= $k === $filter ? 'selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select>
  <button class="btn btn-sm">Search</button>
</form>
<section class="card flush">
  <?php if (!$accounts): ?>
    <div class="empty small"><p>No accounts match.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Account</th><th>Customer</th><th>Domains</th><th>Emails this period</th><th>Last sign-in</th><th>Made</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($accounts as $a): $link = $links[$a['id']] ?? null; ?>
      <tr>
        <td><a class="link" href="/admin/email/accounts/<?= e($a['id']) ?>"><strong><?= e($a['name']) ?></strong></a><small class="muted block"><?= e((string) $a['owner']) ?></small></td>
        <td><?= $link ? '<a class="link" href="/customers/' . (int) $link['id'] . '">' . e((string) ($link['company'] ?: $link['name'])) . '</a>' : '<span class="muted">—</span>' ?></td>
        <td><?= (int) $a['domains'] ?></td>
        <td><?= number_format((int) ($a['emails_this_period'] ?? 0)) ?></td>
        <td class="small muted"><?= !empty($a['last_login']) ? e(date('j M Y', strtotime((string) $a['last_login']))) : 'Never' ?></td>
        <td class="small muted"><?= e(date('j M Y', strtotime((string) $a['created_at']))) ?></td>
        <td><?= !empty($a['suspended']) ? status_badge('suspended', 'Suspended') : '' ?><?= !empty($a['sub_account_of']) ? ' ' . status_badge('off', 'Sub-account') : '' ?><?= !empty($a['reseller']) ? ' ' . status_badge('off', 'Reseller') : '' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php if (count($accounts) >= 100): ?><p class="pad-x small muted" style="padding-top:12px">Showing the newest 100. Search to find others.</p><?php endif; ?>
  <?php endif; ?>
</section>
