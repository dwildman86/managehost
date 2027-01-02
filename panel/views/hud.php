<?php /** @var array $snapshot */
use ManageHost\Security\ThreatMap;
?>
<script type="application/json" id="hud-initial"><?= json_encode($snapshot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?></script>
<div class="hud" data-hud data-feed="/hud/data" data-level="<?= e($snapshot['status']['level']) ?>">
  <header class="hud-top">
    <a class="hud-brand" href="/" title="Back to the panel"><?= icon('zap', 20) ?><span><?= e(config('app.name', 'ManageHost')) ?></span><small>Heads-up display</small></a>
    <?= \ManageHost\Core\View::capture('partials/hud-tabs', ['current' => 'overview']) ?>
    <div class="hud-status" data-hud-status role="status" aria-live="polite">
      <span class="hud-status-dot"></span><strong data-hud-headline><?= e($snapshot['status']['headline']) ?></strong>
    </div>
    <div class="hud-clocks">
      <div><span class="hud-clock" data-hud-clock="local">--:--</span><small data-hud-zone>Local</small></div>
      <div><span class="hud-clock hud-clock-utc" data-hud-clock="utc">--:--</span><small>UTC</small></div>
    </div>
  </header>

  <main class="hud-grid">
    <div class="hud-col">
      <section class="hud-panel hud-alerts">
        <header><h2>Open alerts</h2><span class="hud-counts" data-hud="alert-counts"></span></header>
        <ol class="hud-list" data-hud="alerts"></ol>
      </section>
      <section class="hud-panel hud-attack" data-hud-attack-panel>
        <header><h2>Under Attack mode</h2></header>
        <ol class="hud-list" data-hud="attack"></ol>
      </section>
      <section class="hud-panel">
        <header><h2>Work</h2><a class="hud-more" href="/jobs">Activity</a></header>
        <div class="hud-kpis hud-kpis-3" data-hud="work"></div>
        <ol class="hud-list hud-list-tight" data-hud="deploys"></ol>
      </section>
      <section class="hud-panel">
        <header><h2>Protection, 24h</h2><a class="hud-more" href="/security/map">Threat map</a></header>
        <div class="hud-kpis hud-kpis-3" data-hud="security"></div>
      </section>
    </div>

    <div class="hud-col hud-centre">
      <section class="hud-panel hud-map">
        <header><h2>Attacks, live</h2>
          <ul class="tm-legend hud-legend" aria-label="Colours">
            <?php foreach (ThreatMap::TYPES as $type => $label): ?><li><span class="tm-swatch tm-<?= e($type) ?>"></span><?= e($label) ?></li><?php endforeach; ?>
          </ul>
        </header>
        <div class="tm hud-tm" data-threat-map data-mode="admin" data-feed="/security/map/feed" data-assets="/assets/map/">
          <div class="tm-stage" data-tm-stage>
            <p class="tm-status tm-status-failed">The map couldn't be loaded.</p>
            <p class="tm-status tm-status-offline">Reconnecting…</p>
          </div>
        </div>
      </section>
      <section class="hud-panel hud-traffic">
        <header><h2>Traffic, last hour</h2><span class="hud-sub" data-hud="sites"></span></header>
        <div class="hud-kpis hud-kpis-4" data-hud="traffic"></div>
        <svg class="hud-chart" data-hud="chart" viewBox="0 0 600 120" preserveAspectRatio="none" role="img" aria-label="Requests and server errors per minute, last hour"></svg>
        <ol class="hud-list hud-list-tight" data-hud="struggling"></ol>
      </section>
    </div>

    <div class="hud-col">
      <section class="hud-panel hud-servers">
        <header><h2>Servers</h2><a class="hud-more" href="/servers">Servers</a></header>
        <div class="hud-tiles" data-hud="servers"></div>
      </section>
      <section class="hud-panel" data-hud-clusters-panel>
        <header><h2>Database HA</h2></header>
        <ol class="hud-list hud-list-tight" data-hud="clusters"></ol>
      </section>
      <section class="hud-panel">
        <header><h2>Backups and watch</h2></header>
        <ul class="hud-checks" data-hud="checks"></ul>
      </section>
    </div>
  </main>

  <footer class="hud-foot">
    <span data-hud="updated" class="hud-updated">Live</span>
    <span class="hud-foot-right">
      <span data-hud="version">v<?= e(MH_VERSION) ?></span>
      <button type="button" class="hud-btn" data-hud-fullscreen>Full screen</button>
      <a class="hud-btn" href="/">Back to panel</a>
    </span>
  </footer>
</div>
