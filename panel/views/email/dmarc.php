<?php
/** @var array $report @var ?array $customer @var bool $admin @var string $label @var list<array> $customers @var ?string $account */
$ctx = compact('customer', 'account', 'admin', 'label', 'customers');
?>
<?= \ManageHost\Core\View::capture('email/_nav', ['here' => '/email/dmarc', 'ctx' => $ctx]) ?>
<section class="card flush">
  <header class="card-head pad"><h3><?= icon('shield') ?> DMARC reports</h3></header>
  <p class="pad-x small muted">Mailbox providers report every day on mail that claims to be from your domains: whether it passed SPF and DKIM. A low pass rate means something sends as you that isn't set up, or someone is pretending to be you. Last 30 days.</p>
  <?php if (empty($report['domains'])): ?>
    <div class="empty small"><p>No domains yet.</p></div>
  <?php else: ?>
  <div class="table-wrap"><table class="table">
    <thead><tr><th>Domain</th><th>Reports</th><th>Messages</th><th>Passed</th><th>Failed</th><th>Last report</th></tr></thead>
    <tbody>
    <?php foreach ($report['domains'] as $d): $s = $d['last_30_days'] ?? []; $rate = $s['pass_rate'] ?? null; ?>
      <tr>
        <td><a class="link" href="/email/domains/<?= e($d['domain_id']) ?>"><?= e($d['domain']) ?></a></td>
        <td><?= (int) ($s['reports'] ?? 0) ?></td>
        <td><?= number_format((int) ($s['messages'] ?? 0)) ?></td>
        <td><?= number_format((int) ($s['passed'] ?? 0)) ?><?= $rate !== null ? ' <small class="muted">(' . round((float) $rate, 1) . '%)</small>' : '' ?></td>
        <td><?= (int) ($s['failed'] ?? 0) > 0 ? status_badge('suspended', number_format((int) $s['failed'])) : '0' ?></td>
        <td class="small muted"><?= !empty($d['last_report_at']) ? e(date('j M Y', strtotime((string) $d['last_report_at']))) : 'None yet' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
  <?php endif; ?>
</section>
