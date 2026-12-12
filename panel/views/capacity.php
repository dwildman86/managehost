<?php /** @var array $servers @var array $growth @var int $warnDays */
use ManageHost\Core\Chart;
$days = static fn (?int $d): string => $d === null ? '–' : ($d === 0 ? 'now' : ($d > 365 ? 'over a year' : "about {$d} days"));
$tone = static fn (?int $d) => $d === null ? '' : ($d <= 7 ? 'error' : ($d <= $warnDays ? 'degraded' : 'active'));
$mb = static fn (float $v): string => $v >= 1024 ? number_format($v / 1024, 1) . ' GB' : number_format($v) . ' MB';
?>
<section class="hero">
  <div>
    <h2>Capacity</h2>
    <p class="muted">How full each server is getting, from a straight line through the last <?= \ManageHost\Reports\Capacity::DAYS ?> days. Memory and CPU are each day's busiest hour. You're alerted when something is on course to reach its level within <?= $warnDays ?> days; lines that don't fit the figures well aren't forecast.</p>
  </div>
</section>

<?php if ($servers === []): ?>
  <section class="card"><p class="muted">No servers yet.</p></section>
<?php endif; ?>

<?php foreach ($servers as $s): ?>
  <?php $d = $s['disk']; $m = $s['mem']; $c = $s['cpu']; ?>
  <section class="card">
    <header class="card-head"><h3><?= icon('server') ?> <a class="link" href="/servers/<?= (int) $s['id'] ?>"><?= e($s['name']) ?></a></h3>
      <?php $soonest = min(array_filter([$d['days'], $m['days'], $c['days']], static fn ($v) => $v !== null) ?: [null]); ?>
      <?= $soonest === null ? status_badge('active', 'No limit in sight') : status_badge($tone($soonest), 'A limit in ' . $days($soonest)) ?></header>
    <div class="table-wrap"><table class="table">
      <thead><tr><th></th><th>Now</th><th>Growing</th><th>Reaches its level</th><th>Full</th></tr></thead>
      <tbody>
        <tr><td><strong>Disk</strong> <span class="muted small"><?= (int) $d['level'] ?>%</span></td>
          <td><?= $d['now'] !== null ? number_format((float) $d['now'], 1) . ' GB' . ($d['capacity'] ? ' of ' . number_format((float) $d['capacity']) . ' GB (' . round($d['now'] / $d['capacity'] * 100) . '%)' : '') : '<span class="muted">–</span>' ?></td>
          <td><?= $d['trend'] !== null ? sprintf('%+.1f GB a week', $d['trend']['slope'] * 7) : '<span class="muted">Needs a week of figures</span>' ?></td>
          <td><?= $d['days'] !== null ? status_badge($tone($d['days']), $days($d['days'])) : '–' ?></td>
          <td><?= $days($d['full']) ?></td></tr>
        <tr><td><strong>Memory</strong> <span class="muted small"><?= (int) $m['level'] ?>%</span></td>
          <td><?= $m['now'] !== null ? $mb((float) $m['now']) . ($m['capacity'] ? ' of ' . $mb((float) $m['capacity']) : '') : '<span class="muted">–</span>' ?></td>
          <td><?= $m['trend'] !== null ? sprintf('%+d MB a week', (int) round($m['trend']['slope'] * 7)) : '<span class="muted">Needs a week of figures</span>' ?></td>
          <td><?= $m['days'] !== null ? status_badge($tone($m['days']), $days($m['days'])) : '–' ?></td><td></td></tr>
        <tr><td><strong>CPU</strong> <span class="muted small"><?= (int) $c['level'] ?>%</span></td>
          <td><?= $c['now'] !== null ? number_format((float) $c['now'], 1) . '%' : '<span class="muted">–</span>' ?></td>
          <td><?= $c['trend'] !== null ? sprintf('%+.1f points a week', $c['trend']['slope'] * 7) : '<span class="muted">Needs a week of figures</span>' ?></td>
          <td><?= $c['days'] !== null ? status_badge($tone($c['days']), $days($c['days'])) : '–' ?></td><td></td></tr>
      </tbody>
    </table></div>
    <?php if (count($d['points']) >= 2): ?>
      <?= Chart::line(array_column($d['points'], 0), [['name' => 'Disk used', 'values' => array_column($d['points'], 1)]], ['title' => "Disk used on {$s['name']}", 'unit' => ' GB', 'decimals' => 1, 'step' => 86400]) ?>
    <?php endif; ?>
  </section>
<?php endforeach; ?>

<div class="grid-2">
  <?php foreach (['sites' => ['Sites growing fastest', 'Files, on their server'], 'databases' => ['Databases growing fastest', 'Tables and indexes']] as $key => [$title, $sub]): ?>
  <section class="card">
    <header class="card-head"><h3><?= icon($key === 'sites' ? 'globe' : 'database') ?> <?= e($title) ?></h3><span class="muted small"><?= e($sub) ?></span></header>
    <?php if ($growth[$key] === []): ?>
      <p class="muted">Figures appear after the first day.</p>
    <?php else: ?>
      <div class="table-wrap"><table class="table">
        <thead><tr><th><?= $key === 'sites' ? 'Site' : 'Database' ?></th><th>Size</th><th>A month</th></tr></thead>
        <tbody>
        <?php foreach ($growth[$key] as $g): ?>
          <tr><td><?= $key === 'sites' ? '<a class="link" href="/sites/' . (int) $g['id'] . '">' . e($g['name']) . '</a>' : e($g['name']) ?></td>
            <td class="nowrap"><?= e($mb((float) $g['now_mb'])) ?></td>
            <td class="nowrap"><?= $g['per_month_mb'] !== null ? e(($g['per_month_mb'] >= 0 ? '+' : '−') . $mb(abs((float) $g['per_month_mb']))) : '<span class="muted">' . e(($g['change_mb'] >= 0 ? '+' : '−') . $mb(abs((float) $g['change_mb']))) . ' so far</span>' ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php endif; ?>
  </section>
  <?php endforeach; ?>
</div>
