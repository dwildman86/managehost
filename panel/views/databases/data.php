<?php /** @var array $database @var ?array $site @var ?string $server @var bool $viewOnly @var array $saved @var array $exports @var int $maxRows @var int $timeout @var array $user */
$admin = ($user['role'] ?? '') === 'admin';
$boot = [
    'id' => (int) $database['id'],
    'name' => (string) $database['name'],
    'viewOnly' => $viewOnly,
    'maxRows' => $maxRows,
    'timeout' => $timeout,
    'saved' => array_map(static fn ($q) => ['id' => (int) $q['id'], 'name' => $q['name'], 'query' => $q['query'], 'user' => $q['user_name']], $saved),
    'exports' => $exports,
];
?>
<section class="hero">
  <div>
    <h2><?= icon('database') ?> <span class="mono"><?= e($database['name']) ?></span></h2>
    <p class="muted">
      <?php if ($site): ?>Used by <a class="link" href="/sites/<?= (int) $site['id'] ?>"><?= e($site['domain']) ?></a> · <?php endif; ?>
      <?= $server ? 'on ' . e($server) . ' · ' : '' ?>
      <?php if ($viewOnly): ?>View-only logins see tables and structure, not the data in them.<?php else: ?>Browse and edit rows, see each table's structure, run queries and export. Changes ask you to confirm it's you first, and are kept in the audit log.<?php endif; ?>
    </p>
  </div>
  <div class="site-actions">
    <?php if ($admin && $database['status'] === 'active'): ?><a class="btn" href="/databases/<?= (int) $database['id'] ?>/import"><?= icon('upload') ?> Import</a><?php endif; ?>
    <a class="btn" href="/databases"><?= icon('database') ?> All databases</a>
  </div>
</section>

<?php if ($database['status'] !== 'active'): ?>
  <div class="alert alert-warning">This database isn't ready yet (<?= e((string) $database['status']) ?>).</div>
<?php else: ?>
<div class="data-app" data-data-app>
  <script type="application/json" data-data-boot><?= json_encode($boot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?></script>

  <nav class="site-tabs" aria-label="Data sections" data-data-tabs>
    <?php if (!$viewOnly): ?><a href="#browse" data-tab="browse"><?= icon('list', 16) ?> Browse</a><?php endif; ?>
    <a href="#structure" data-tab="structure"><?= icon('layers', 16) ?> Structure</a>
    <?php if (!$viewOnly): ?>
      <a href="#query" data-tab="query"><?= icon('terminal', 16) ?> Query</a>
      <a href="#exports" data-tab="exports"><?= icon('download', 16) ?> Exports</a>
      <a href="#history" data-tab="history"><?= icon('activity', 16) ?> History</a>
    <?php endif; ?>
  </nav>

  <div class="data-layout">
    <aside class="card flush data-tables" data-tables-panel>
      <div class="pad-sm">
        <input type="search" placeholder="Find a table" aria-label="Find a table" data-table-filter>
      </div>
      <div class="data-table-list" data-table-list><p class="muted small pad-sm">Loading tables…</p></div>
      <p class="hint pad-sm" data-tables-total></p>
    </aside>

    <div class="data-main">
      <div class="alert alert-error small" data-data-error hidden></div>
      <div class="alert alert-info small" data-data-note hidden></div>

      <?php if (!$viewOnly): ?>
      <section class="card flush" data-panel="browse" hidden>
        <div class="data-toolbar">
          <h3 class="data-title" data-browse-title>Choose a table</h3>
          <div class="data-actions">
            <input type="search" placeholder="Search text columns" aria-label="Search this table" data-browse-search>
            <button class="btn btn-sm" type="button" data-add-filter><?= icon('plus', 14) ?> Filter</button>
            <button class="btn btn-sm" type="button" data-add-row><?= icon('plus', 14) ?> Add row</button>
            <button class="btn btn-sm" type="button" data-export-table="sql"><?= icon('download', 14) ?> .sql.gz</button>
            <button class="btn btn-sm" type="button" data-export-table="csv"><?= icon('download', 14) ?> CSV</button>
          </div>
        </div>
        <div class="data-filters" data-filters hidden></div>
        <div class="table-wrap data-grid-wrap"><table class="table data-grid" data-browse-grid></table></div>
        <div class="data-pager">
          <span class="small muted" data-browse-count></span>
          <div class="data-actions">
            <label class="small muted">Rows <select data-browse-per><option>25</option><option selected>50</option><option>100</option><option>250</option></select></label>
            <button class="btn btn-sm" type="button" data-page="prev" aria-label="Previous page">‹</button>
            <span class="small" data-browse-page></span>
            <button class="btn btn-sm" type="button" data-page="next" aria-label="Next page">›</button>
          </div>
        </div>
      </section>
      <?php endif; ?>

      <section class="card" data-panel="structure" hidden>
        <div class="data-toolbar flush-x">
          <h3 class="data-title" data-structure-title>Choose a table</h3>
        </div>
        <div data-structure-body><p class="muted">Choose a table on the left to see its columns, indexes and links to other tables.</p></div>
      </section>

      <?php if (!$viewOnly): ?>
      <section class="card" data-panel="query" hidden>
        <div class="sql-editor" data-sql-editor>
          <pre aria-hidden="true"><code data-sql-highlight></code></pre>
          <textarea spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="SQL" placeholder="SELECT * FROM … WHERE … LIMIT 100" data-sql-input></textarea>
        </div>
        <div class="space-between data-query-actions">
          <div class="data-actions">
            <button class="btn btn-primary" type="button" data-run><?= icon('play', 15) ?> Run</button>
            <button class="btn" type="button" data-explain>Explain</button>
            <button class="btn" type="button" data-save-query><?= icon('plus', 15) ?> Save</button>
            <button class="btn" type="button" data-export-query><?= icon('download', 15) ?> Export CSV</button>
          </div>
          <span class="hint">Ctrl/⌘ + Enter runs it. One statement at a time; reads stop after <?= (int) $timeout ?> s and show up to <?= number_format($maxRows) ?> rows.</span>
        </div>
        <p class="hint" data-write-hint hidden><?= icon('lock', 14) ?> This statement changes the database. You'll be asked to confirm it's you, and it goes in the audit log. Restore to a moment can undo it.</p>
        <div data-saved-queries class="data-saved"></div>
        <div data-query-result></div>
      </section>

      <section class="card" data-panel="exports" hidden>
        <header class="card-head"><h3><?= icon('download') ?> Exports</h3></header>
        <p class="muted small">Exports are made on the database's server and can be downloaded for <?= (int) \ManageHost\Data\Exports::hours() ?> hours. Each export and each download is recorded in the audit log.</p>
        <div class="data-actions">
          <button class="btn btn-primary" type="button" data-export-db><?= icon('download', 15) ?> Export the whole database (.sql.gz)</button>
        </div>
        <p class="hint">For one table, use the .sql.gz or CSV buttons while browsing it. For the result of a query, use Export CSV on the Query tab.</p>
        <div class="table-wrap"><table class="table" data-export-list></table></div>
      </section>

      <section class="card flush" data-panel="history" hidden>
        <header class="card-head pad"><h3><?= icon('activity') ?> History</h3></header>
        <p class="muted small pad-x">Who browsed, queried or changed this database through the panel, newest first. Changes are also in the audit log.</p>
        <div class="table-wrap"><table class="table" data-history-list></table></div>
      </section>
      <?php endif; ?>
    </div>
  </div>

  <?php if (!$viewOnly): ?>
  <dialog class="data-dialog" data-row-dialog>
    <form method="dialog" class="stack" data-row-form>
      <header class="space-between"><h3 data-row-title>Edit row</h3><button class="icon-btn" value="cancel" aria-label="Close">✕</button></header>
      <div class="data-row-fields" data-row-fields></div>
      <div class="alert alert-error small" data-row-error hidden></div>
      <footer class="space-between">
        <button class="btn btn-danger" type="button" data-row-delete><?= icon('trash', 15) ?> Delete row</button>
        <div class="data-actions">
          <button class="btn" value="cancel">Cancel</button>
          <button class="btn btn-primary" type="button" data-row-save>Save</button>
        </div>
      </footer>
    </form>
  </dialog>
  <?php endif; ?>
</div>
<?php endif; ?>
