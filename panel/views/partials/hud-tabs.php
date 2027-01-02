<?php /** @var string $current overview or noc */ ?>
<nav class="hud-tabs" aria-label="Screens">
  <a href="/hud" class="hud-tab<?= $current === 'overview' ? ' is-current' : '' ?>"<?= $current === 'overview' ? ' aria-current="page"' : '' ?>>Overview</a>
  <a href="/hud/noc" class="hud-tab<?= $current === 'noc' ? ' is-current' : '' ?>"<?= $current === 'noc' ? ' aria-current="page"' : '' ?>>NOC</a>
  <button type="button" class="hud-tab hud-rotate" data-hud-rotate aria-pressed="false" title="Switch between the screens every minute, for a wall screen">Rotate</button>
</nav>
