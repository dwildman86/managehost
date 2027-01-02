<?php /** @var array $snapshot */ ?>
<script type="application/json" id="noc-initial"><?= json_encode($snapshot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?></script>
<script type="application/json" id="noc-columns"><?= json_encode(\ManageHost\Reports\Noc::COLUMNS, JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
<div class="hud noc" data-noc data-feed="/hud/noc/data" data-level="<?= e($snapshot['status']['level']) ?>">
  <header class="hud-top">
    <a class="hud-brand" href="/" title="Back to the panel"><?= icon('zap', 20) ?><span><?= e(config('app.name', 'ManageHost')) ?></span><small>Network operations</small></a>
    <?= \ManageHost\Core\View::capture('partials/hud-tabs', ['current' => 'noc']) ?>
    <div class="hud-status" role="status" aria-live="polite">
      <span class="hud-status-dot"></span><strong data-noc-headline><?= e($snapshot['status']['headline']) ?></strong>
    </div>
    <div class="hud-clocks">
      <div><span class="hud-clock" data-noc-clock>--:--</span><small>UTC</small></div>
    </div>
  </header>

  <main class="noc-grid">
    <section class="hud-panel noc-incidents">
      <header><h2>Incident queue</h2><span class="hud-counts" data-noc="incident-counts"></span></header>
      <p class="noc-hint">Take an alert when you start on it: everyone sees who has it, and its repeat reminders stop. Response targets: critical 15 minutes, warning 4 hours, info a day.</p>
      <ol class="noc-queue" data-noc="incidents"></ol>
    </section>

    <section class="hud-panel noc-matrix-panel">
      <header><h2>Service matrix</h2><a class="hud-more" href="/servers">Servers</a></header>
      <div class="noc-matrix-wrap"><table class="noc-matrix" data-noc="matrix"></table></div>
    </section>

    <section class="hud-panel noc-network">
      <header><h2>Network traffic, 1 hour</h2><span class="noc-legend"><span class="noc-key-in">In</span><span class="noc-key-out">Out</span></span></header>
      <div class="noc-net-top">
        <div class="hud-kpis noc-net-kpis" data-noc="net-kpis"></div>
        <svg class="hud-chart noc-net-chart" data-noc="net-chart" viewBox="0 0 600 120" preserveAspectRatio="none" role="img" aria-label="Traffic in and out across every server, last hour"></svg>
      </div>
      <table class="noc-net" data-noc="net-servers"></table>
    </section>

    <section class="hud-panel noc-edges">
      <header><h2>Edge network, 5 min</h2><a class="hud-more" href="/edge">Edge</a></header>
      <ol class="hud-list" data-noc="edges"></ol>
    </section>

    <section class="hud-panel noc-email">
      <header><h2>Email</h2><a class="hud-more" href="/admin/email">Email ops</a></header>
      <ol class="hud-list" data-noc="email"></ol>
    </section>

    <section class="hud-panel noc-timeline">
      <header><h2>Timeline, 6 hours</h2></header>
      <ol class="noc-feed" data-noc="timeline"></ol>
    </section>
  </main>

  <footer class="hud-foot">
    <span data-noc="updated" class="hud-updated">Live</span>
    <span class="hud-foot-right">
      <span>v<?= e(MH_VERSION) ?></span>
      <a class="hud-btn" href="/alerts">All alerts</a>
      <a class="hud-btn" href="/">Back to panel</a>
    </span>
  </footer>
</div>
