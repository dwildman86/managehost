// ManageHost: the Data tab (tables, rows, structure, queries, exports). Vanilla JS, CSP-safe:
// every value from the database goes into the page as text, never as HTML.
(() => {
  'use strict';
  const app = document.querySelector('[data-data-app]');
  if (!app) return;
  const $ = (sel, root = app) => root.querySelector(sel);
  const $$ = (sel, root = app) => [...root.querySelectorAll(sel)];
  const boot = JSON.parse($('[data-data-boot]').textContent || '{}');
  const base = `/databases/${boot.id}`;
  const csrf = () => { const m = document.querySelector('meta[name="csrf-token"]'); return m ? m.content : ''; };
  const STASH = `mh-data-${boot.id}`;

  /** Build an element: h('td', { class: 'x', onclick: fn }, 'text', child). Strings become text nodes. */
  const h = (tag, attrs = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  };
  const human = (n) => {
    if (n === null || n === undefined) return '';
    for (const [u, s] of [['GB', 1024 ** 3], ['MB', 1024 ** 2], ['KB', 1024]]) if (n >= s) return `${(n / s).toFixed(1).replace(/\.0$/, '')} ${u}`;
    return `${n} B`;
  };
  const num = (n) => (n === null || n === undefined ? '' : Number(n).toLocaleString());

  const errorBox = $('[data-data-error]');
  const noteBox = $('[data-data-note]');
  const showError = (msg) => { errorBox.textContent = msg; errorBox.hidden = !msg; if (msg) errorBox.scrollIntoView({ block: 'nearest' }); };
  const showNote = (msg) => { noteBox.textContent = msg; noteBox.hidden = !msg; };

  const handle = async (res) => {
    const data = await res.json().catch(() => ({ error: res.status === 401 || res.redirected ? 'Your session ended: sign in again.' : `Request failed (${res.status})` }));
    if (res.status === 403 && data.confirm) {
      stash();
      location.href = data.confirm;
      throw new Error(data.error || 'Confirm it\'s you first.');
    }
    if (!res.ok || data.error) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  };
  const get = async (path, params = {}) => {
    const url = new URL(base + path, location.origin);
    Object.entries(params).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, typeof v === 'object' ? JSON.stringify(v) : v); });
    return handle(await fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' }));
  };
  const post = async (path, params = {}, absolute = false) => {
    const body = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => { if (v !== undefined) body.append(k, v !== null && typeof v === 'object' ? JSON.stringify(v) : (v === null ? 'null' : String(v))); });
    return handle(await fetch(absolute ? path : base + path, { method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json', 'X-CSRF-Token': csrf() }, body }));
  };
  const busy = (btn, on) => { if (btn) { btn.disabled = on; btn.classList.toggle('is-busy', on); } };

  // ---------------------------------------------------------------- state & tabs
  const state = { tab: '', table: '', tables: [], browse: { page: 1, per: 50, sort: '', dir: 'asc', search: '', filters: [] }, rows: null };
  const tabs = $$('[data-tab]');
  const panels = $$('[data-panel]');
  const allowed = tabs.map((t) => t.dataset.tab);
  const show = (tab) => {
    if (!allowed.includes(tab)) tab = allowed[0];
    state.tab = tab;
    tabs.forEach((t) => { if (t.dataset.tab === tab) t.setAttribute('aria-current', 'page'); else t.removeAttribute('aria-current'); });
    panels.forEach((p) => { p.hidden = p.dataset.panel !== tab; });
    $('[data-tables-panel]').hidden = !['browse', 'structure'].includes(tab);
    $('.data-layout').style.gridTemplateColumns = ['browse', 'structure'].includes(tab) ? '' : '1fr';
    showError('');
    if (tab === 'history') loadHistory();
    if (tab === 'exports') renderExports();
    if (tab === 'browse' && state.table && !state.rows) loadRows();
    if (tab === 'structure' && state.table) loadStructure();
    if (tab === 'query') $('[data-sql-input]').focus();
  };
  tabs.forEach((t) => t.addEventListener('click', (e) => { e.preventDefault(); history.replaceState(null, '', `#${t.dataset.tab}`); show(t.dataset.tab); }));

  // ---------------------------------------------------------------- tables
  const list = $('[data-table-list]');
  const renderTables = () => {
    const q = ($('[data-table-filter]').value || '').toLowerCase();
    list.replaceChildren(...state.tables.filter((t) => t.name.toLowerCase().includes(q)).map((t) => h('button', {
      type: 'button', 'aria-current': t.name === state.table ? 'true' : 'false', title: t.comment || t.name,
      onclick: () => pick(t.name),
    }, h('span', {}, t.name), h('span', { class: 'muted' }, t.view ? 'view' : (t.rows !== null ? `~${num(t.rows)}` : '')))));
    if (!list.children.length) list.append(h('p', { class: 'muted small pad-sm' }, state.tables.length ? 'No table matches.' : 'This database has no tables yet.'));
  };
  $('[data-table-filter]').addEventListener('input', renderTables);
  const loadTables = async () => {
    try {
      const data = await get('/data/tables');
      state.tables = data.tables || [];
      $('[data-tables-total]').textContent = `${state.tables.length} table${state.tables.length === 1 ? '' : 's'} · ${human(data.bytes)}`;
      renderTables();
    } catch (err) {
      list.replaceChildren(h('p', { class: 'small pad-sm text-danger' }, err.message));
    }
  };
  const pick = (name) => {
    state.table = name;
    state.rows = null;
    state.browse = { page: 1, per: state.browse.per, sort: '', dir: 'asc', search: '', filters: [] };
    const search = $('[data-browse-search]');
    if (search) search.value = '';
    renderFilters();
    renderTables();
    if (state.tab === 'browse') loadRows();
    if (state.tab === 'structure') loadStructure();
  };

  // ---------------------------------------------------------------- browse
  const cellText = (v, col) => {
    if (v === null) return h('span', { class: 'data-null' }, 'NULL');
    if (typeof v === 'object') {
      if ('bin' in v) return h('span', { class: 'data-null' }, `(binary, ${human(v.bin)})`);
      if ('cut' in v) return `${v.text.slice(0, 200)}… (${human(v.cut)})`;
    }
    const s = String(v);
    if (col && col.sensitive && s !== '') {
      const hidden = h('span', { class: 'data-hidden', title: 'Hidden: click to show', onclick: (e) => { e.stopPropagation(); hidden.replaceWith(s.length > 200 ? `${s.slice(0, 200)}…` : s); } }, '••••••');
      return hidden;
    }
    return s.length > 200 ? `${s.slice(0, 200)}…` : s;
  };
  const grid = (table, columns, rows, opts = {}) => {
    const head = h('tr', {}, columns.map((c) => {
      const th = h('th', { scope: 'col', title: c.type ? `${c.type}${c.nullable ? ', can be NULL' : ''}` : '' }, c.name, c.primary ? h('span', { class: 'data-key', title: 'Primary key' }, '🔑') : null);
      if (opts.sortable) {
        if (state.browse.sort === c.name) th.setAttribute('aria-sort', state.browse.dir === 'desc' ? 'descending' : 'ascending');
        th.addEventListener('click', () => {
          state.browse.dir = state.browse.sort === c.name && state.browse.dir === 'asc' ? 'desc' : 'asc';
          state.browse.sort = c.name;
          state.browse.page = 1;
          loadRows();
        });
      }
      return th;
    }));
    const body = h('tbody', {}, rows.map((r) => {
      const tr = h('tr', {}, r.map((v, i) => h('td', {}, cellText(v, columns[i]))));
      if (opts.onrow) tr.addEventListener('click', () => opts.onrow(r));
      return tr;
    }));
    table.replaceChildren(h('thead', {}, head), body);
    table.classList.toggle('static', !opts.onrow);
    if (!rows.length) body.append(h('tr', {}, h('td', { colspan: Math.max(1, columns.length), class: 'muted' }, opts.empty || 'No rows.')));
  };

  const loadRows = async () => {
    if (!state.table) return;
    $('[data-browse-title]').textContent = state.table;
    const count = $('[data-browse-count]');
    count.textContent = 'Loading…';
    try {
      const b = state.browse;
      const data = await get('/data/rows', { table: state.table, page: b.page, per: b.per, sort: b.sort, dir: b.dir, search: b.search, filters: b.filters.length ? b.filters : '' });
      state.rows = data;
      const editable = !data.table.view && data.key.length > 0;
      grid($('[data-browse-grid]'), data.columns, data.rows, { sortable: true, onrow: editable ? (r) => openRow(r) : null, empty: b.search || b.filters.length ? 'No rows match.' : 'This table is empty.' });
      const pages = Math.max(1, Math.ceil(data.total / data.per));
      const from = data.total ? (data.page - 1) * data.per + 1 : 0;
      count.textContent = (data.rows.length ? `${num(from)}–${num(from + data.rows.length - 1)} of ` : 'None of ') + `${data.approx ? 'about ' : ''}${num(data.total)} rows`
        + (data.table.view ? ' · a view: read only' : (!data.key.length ? ' · no primary key: rows can be changed with a query, not here' : ''));
      $('[data-browse-page]').textContent = `Page ${num(data.page)} of ${data.approx ? '~' : ''}${num(pages)}`;
      $('[data-page="prev"]').disabled = data.page <= 1;
      $('[data-page="next"]').disabled = data.page >= pages && !data.approx;
      $('[data-add-row]').disabled = !!data.table.view;
      showError('');
    } catch (err) {
      count.textContent = '';
      showError(err.message);
    }
  };
  if ($('[data-panel="browse"]')) {
    $$('[data-page]').forEach((b) => b.addEventListener('click', () => { state.browse.page += b.dataset.page === 'next' ? 1 : -1; state.browse.page = Math.max(1, state.browse.page); loadRows(); }));
    $('[data-browse-per]').addEventListener('change', (e) => { state.browse.per = Number(e.target.value); state.browse.page = 1; loadRows(); });
    let searchTimer;
    $('[data-browse-search]').addEventListener('input', (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => { state.browse.search = e.target.value.trim(); state.browse.page = 1; loadRows(); }, 400);
    });
    $('[data-add-filter]').addEventListener('click', () => {
      if (!state.rows) return;
      state.browse.filters.push({ column: state.rows.columns[0].name, op: 'contains', value: '' });
      renderFilters();
    });
    $('[data-add-row]').addEventListener('click', () => openRow(null));
    $$('[data-export-table]').forEach((b) => b.addEventListener('click', () => state.table && startExport({ scope: 'table', table: state.table, format: b.dataset.exportTable }, b)));
  }
  const OPS = [['contains', 'contains'], ['=', '='], ['!=', '≠'], ['<', '<'], ['>', '>'], ['<=', '≤'], ['>=', '≥'], ['starts', 'starts with'], ['ends', 'ends with'], ['not_contains', 'doesn\'t contain'], ['null', 'is NULL'], ['not_null', 'is not NULL']];
  const renderFilters = () => {
    const box = $('[data-filters]');
    if (!box) return;
    const cols = state.rows ? state.rows.columns : [];
    box.hidden = !state.browse.filters.length;
    let timer;
    const apply = () => { clearTimeout(timer); timer = setTimeout(() => { state.browse.page = 1; loadRows(); }, 350); };
    box.replaceChildren(...state.browse.filters.map((f, i) => {
      const col = h('select', { 'aria-label': 'Column', onchange: (e) => { f.column = e.target.value; apply(); } }, cols.map((c) => h('option', { value: c.name, selected: c.name === f.column }, c.name)));
      const value = h('input', { type: 'text', value: f.value, placeholder: 'value', 'aria-label': 'Value', oninput: (e) => { f.value = e.target.value; apply(); } });
      value.hidden = f.op === 'null' || f.op === 'not_null';
      const op = h('select', { 'aria-label': 'Condition', onchange: (e) => { f.op = e.target.value; value.hidden = f.op === 'null' || f.op === 'not_null'; apply(); } }, OPS.map(([v, l]) => h('option', { value: v, selected: v === f.op }, l)));
      const remove = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Remove filter', onclick: () => { state.browse.filters.splice(i, 1); renderFilters(); state.browse.page = 1; loadRows(); } }, '✕');
      return h('div', { class: 'data-filter' }, col, op, value, remove);
    }));
  };

  // ---------------------------------------------------------------- one row
  const dialog = $('[data-row-dialog]');
  let editing = null;
  const openRow = (row) => {
    if (!state.rows || !dialog) return;
    const { columns, key } = state.rows;
    editing = { row, inputs: {} };
    $('[data-row-title]').textContent = row ? `${state.table}: ${key.map((k) => `${k} = ${row[columns.findIndex((c) => c.name === k)]}`).join(', ')}` : `New row in ${state.table}`;
    $('[data-row-error]').hidden = true;
    $('[data-row-delete]').hidden = !row;
    $('[data-row-fields]').replaceChildren(...columns.map((c, i) => {
      const v = row ? row[i] : undefined;
      const fixed = c.generated || (v !== null && typeof v === 'object');
      const why = c.generated ? 'generated' : (v && v.bin !== undefined ? 'binary: edit with a query' : (v && v.cut !== undefined ? 'too long to edit here' : ''));
      let input;
      if (c.options && c.data_type === 'enum') {
        input = h('select', {}, h('option', { value: '' }, ''), c.options.map((o) => h('option', { value: o, selected: v === o }, o)));
      } else if (c.text && !['char', 'enum', 'set'].includes(c.data_type) && (c.max_length === null || c.max_length > 255)) {
        input = h('textarea', { rows: 3 });
        input.value = typeof v === 'string' ? v : '';
      } else {
        input = h('input', { type: 'text' });
        input.value = typeof v === 'string' ? v : (v && v.cut !== undefined ? v.text : '');
      }
      if (!row && c.auto) input.placeholder = 'Leave empty: filled in automatically';
      else if (!row && c.default !== null) input.placeholder = `Default: ${c.default}`;
      if (fixed) input.disabled = true;
      const nul = c.nullable && !fixed ? h('input', { type: 'checkbox', checked: row ? v === null : false }) : null;
      if (nul) {
        input.disabled = nul.checked;
        nul.addEventListener('change', () => { input.disabled = nul.checked; editing.inputs[c.name].touched = true; });
      }
      input.addEventListener('input', () => { editing.inputs[c.name].touched = true; });
      input.addEventListener('change', () => { editing.inputs[c.name].touched = true; });
      editing.inputs[c.name] = { input, nul, col: c, fixed, original: v, touched: false };
      return h('label', { class: 'field' },
        h('span', {}, c.name, h('small', {}, `${c.type}${c.primary ? ' · primary key' : ''}${c.auto ? ' · auto' : ''}${c.nullable ? '' : ' · required'}${why ? ` · ${why}` : ''}`)),
        input,
        nul ? h('label', { class: 'check' }, nul, h('span', {}, 'NULL')) : null,
        c.comment ? h('small', { class: 'hint' }, c.comment) : null);
    }));
    if (typeof dialog.showModal === 'function') dialog.showModal(); else dialog.setAttribute('open', '');
  };
  const keyOf = (row) => {
    const { columns, key } = state.rows;
    const out = {};
    key.forEach((k) => { out[k] = row[columns.findIndex((c) => c.name === k)]; });
    return out;
  };
  if (dialog) {
    $('[data-row-save]').addEventListener('click', async (e) => {
      const values = {};
      Object.entries(editing.inputs).forEach(([name, f]) => {
        if (f.fixed || !f.touched) return;
        const isNull = !!(f.nul && f.nul.checked);
        if (editing.row && !isNull && f.original === f.input.value) return;
        if (editing.row && isNull && f.original === null) return;
        values[name] = { null: isNull, value: isNull ? null : f.input.value };
      });
      if (!Object.keys(values).length) { $('[data-row-error]').textContent = 'Nothing has changed.'; $('[data-row-error]').hidden = false; return; }
      busy(e.currentTarget, true);
      try {
        const res = await post('/data/row', { table: state.table, key: editing.row ? keyOf(editing.row) : null, values });
        dialog.close();
        showNote(editing.row ? `Saved (${res.affected} row${res.affected === 1 ? '' : 's'} changed).` : 'Row added.');
        loadRows();
      } catch (err) {
        $('[data-row-error]').textContent = err.message;
        $('[data-row-error]').hidden = false;
      } finally { busy(e.currentTarget, false); }
    });
    $('[data-row-delete]').addEventListener('click', async (e) => {
      if (!editing.row || !confirm(`Delete this row from ${state.table}? Restore to a moment can bring it back.`)) return;
      busy(e.currentTarget, true);
      try {
        await post('/data/row/delete', { table: state.table, key: keyOf(editing.row) });
        dialog.close();
        showNote('Row deleted.');
        loadRows();
      } catch (err) {
        $('[data-row-error]').textContent = err.message;
        $('[data-row-error]').hidden = false;
      } finally { busy(e.currentTarget, false); }
    });
  }

  // ---------------------------------------------------------------- structure
  const smallTable = (headers, rows) => h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
    h('thead', {}, h('tr', {}, headers.map((t) => h('th', {}, t)))),
    h('tbody', {}, rows.length ? rows.map((r) => h('tr', {}, r.map((c) => h('td', {}, c)))) : h('tr', {}, h('td', { colspan: headers.length, class: 'muted' }, 'None.')))));
  const loadStructure = async () => {
    if (!state.table) return;
    $('[data-structure-title]').textContent = state.table;
    const body = $('[data-structure-body]');
    body.replaceChildren(h('p', { class: 'muted' }, 'Loading…'));
    try {
      const s = await get('/data/structure', { table: state.table });
      const t = s.table;
      const kv = h('dl', { class: 'kv' },
        h('dt', {}, 'Type'), h('dd', {}, t.view ? 'View' : `Table (${t.engine || '—'})`),
        t.view ? null : [h('dt', {}, 'Rows'), h('dd', {}, `about ${num(t.rows)}`)],
        t.view ? null : [h('dt', {}, 'Size'), h('dd', {}, `${human(t.data_bytes)} data + ${human(t.index_bytes)} indexes`)],
        t.auto_increment ? [h('dt', {}, 'Next id'), h('dd', {}, num(t.auto_increment))] : null,
        t.collation ? [h('dt', {}, 'Collation'), h('dd', {}, t.collation)] : null,
        t.comment ? [h('dt', {}, 'Comment'), h('dd', {}, t.comment)] : null);
      const create = s.create ? h('pre', { class: 'log-pre' }, s.create) : null;
      body.replaceChildren(h('div', { class: 'data-structure' },
        kv,
        h('h4', {}, 'Columns'),
        smallTable(['Name', 'Type', 'NULL', 'Default', 'Key', 'Extra', 'Comment'], s.columns.map((c) => [h('span', { class: 'mono' }, c.name), h('span', { class: 'mono' }, c.type), c.nullable ? 'yes' : 'no', c.default === null ? h('span', { class: 'data-null' }, c.nullable ? 'NULL' : '—') : c.default, c.key, c.extra, c.comment])),
        h('h4', {}, 'Indexes'),
        smallTable(['Name', 'Columns', 'Unique', 'Type', 'Distinct values'], s.indexes.map((i) => [h('span', { class: 'mono' }, i.name), h('span', { class: 'mono' }, i.columns.join(', ')), i.unique ? 'yes' : 'no', i.type, num(i.cardinality)])),
        h('h4', {}, 'Links to other tables'),
        smallTable(['Name', 'Columns', 'Refers to', 'On update', 'On delete'], s.foreign.map((f) => [h('span', { class: 'mono' }, f.name), h('span', { class: 'mono' }, f.columns.join(', ')), h('span', { class: 'mono' }, `${f.table} (${f.references.join(', ')})`), f.on_update, f.on_delete])),
        h('h4', {}, 'Linked from'),
        smallTable(['Table', 'Column', 'Refers to'], s.referenced_by.map((r) => [h('a', { href: '#', class: 'link mono', onclick: (e) => { e.preventDefault(); pick(r.table); } }, r.table), h('span', { class: 'mono' }, r.column), h('span', { class: 'mono' }, r.references)])),
        create ? [h('h4', {}, 'Definition'), create] : null));
    } catch (err) {
      body.replaceChildren(h('p', { class: 'text-danger' }, err.message));
    }
  };

  // ---------------------------------------------------------------- query
  const input = $('[data-sql-input]');
  const KW = new Set('SELECT FROM WHERE AND OR NOT NULL IS IN LIKE BETWEEN JOIN LEFT RIGHT INNER OUTER CROSS ON USING AS GROUP BY ORDER HAVING LIMIT OFFSET DISTINCT UNION ALL INSERT INTO VALUES UPDATE SET DELETE CREATE TABLE ALTER DROP INDEX PRIMARY KEY FOREIGN REFERENCES UNIQUE DEFAULT AUTO_INCREMENT TRUNCATE SHOW DESCRIBE DESC ASC EXPLAIN ANALYZE WITH CASE WHEN THEN ELSE END EXISTS ADD COLUMN MODIFY CHANGE RENAME TO IF REPLACE IGNORE DUPLICATE COUNT SUM AVG MIN MAX COALESCE IFNULL NOW INTERVAL TRUE FALSE VIEW DATABASE TABLES COLUMNS PROCESSLIST STATUS VARIABLES FOR'.split(' '));
  const highlight = () => {
    if (!input) return;
    const out = $('[data-sql-highlight]');
    const src = input.value;
    const parts = [];
    const re = /(--[^\n]*|#[^\n]*|\/\*[\s\S]*?(?:\*\/|$))|('(?:[^'\\]|\\.|'')*'?|"(?:[^"\\]|\\.|"")*"?)|(`[^`]*`?)|(\b\d+(?:\.\d+)?\b)|([A-Za-z_][A-Za-z0-9_]*)/g;
    let last = 0;
    let m;
    while ((m = re.exec(src)) !== null) {
      if (m.index > last) parts.push(document.createTextNode(src.slice(last, m.index)));
      const cls = m[1] ? 'sql-com' : m[2] ? 'sql-str' : m[3] ? 'sql-id' : m[4] ? 'sql-num' : (KW.has(m[5].toUpperCase()) ? 'sql-kw' : null);
      parts.push(cls ? h('span', { class: cls }, m[0]) : document.createTextNode(m[0]));
      last = m.index + m[0].length;
    }
    parts.push(document.createTextNode(src.slice(last) + '\n'));
    out.replaceChildren(...parts);
    const writes = !/^\s*(\(|--[^\n]*\n|#[^\n]*\n|\/\*[\s\S]*?\*\/|\s)*(SELECT|SHOW|DESCRIBE|DESC|EXPLAIN|WITH|TABLE|VALUES|CHECKSUM|HELP)\b/i.test(src) && src.trim() !== '';
    $('[data-write-hint]').hidden = !writes;
  };
  const isWrite = () => !$('[data-write-hint]').hidden;
  const result = $('[data-query-result]');
  const runQuery = async (sql, btn) => {
    sql = sql.trim();
    if (!sql) return;
    if (isWrite() && !sql.toUpperCase().startsWith('EXPLAIN') && !confirm(`Run this on ${boot.name}? It changes the database.`)) return;
    busy(btn, true);
    result.replaceChildren(h('p', { class: 'muted' }, 'Running…'));
    showError('');
    try {
      const r = await post('/data/query', { sql });
      const out = h('div', { class: 'data-result' });
      if (r.columns && r.columns.length) {
        const table = h('table', { class: 'table data-grid' });
        grid(table, r.columns.map((c) => ({ name: c.name, sensitive: false })), r.rows, { empty: 'No rows.' });
        out.append(h('p', { class: 'small muted' }, `${num(r.rows.length)} row${r.rows.length === 1 ? '' : 's'}${r.more ? ` (stopped at ${num(r.rows.length)}: use Export CSV for all of them)` : ''} · ${r.ms} ms`), h('div', { class: 'table-wrap data-grid-wrap' }, table));
      } else {
        out.append(h('div', { class: 'alert alert-success small' }, `Done${r.affected !== null && r.affected !== undefined ? `: ${num(r.affected)} row${r.affected === 1 ? '' : 's'} affected` : ''}${r.insert_id ? ` · new id ${r.insert_id}` : ''}${r.warnings ? ` · ${r.warnings} warning(s)` : ''} · ${r.ms} ms`));
        if (r.write) { state.rows = null; loadTables(); }
      }
      result.replaceChildren(out);
    } catch (err) {
      result.replaceChildren(h('div', { class: 'alert alert-error small' }, err.message));
    } finally { busy(btn, false); }
  };
  const renderSaved = () => {
    const box = $('[data-saved-queries]');
    if (!box) return;
    box.replaceChildren(...(boot.saved || []).map((q) => h('span', { class: 'chip', title: q.query, onclick: () => { input.value = q.query; highlight(); input.focus(); } },
      q.name,
      h('button', { type: 'button', 'aria-label': `Remove ${q.name}`, onclick: async (e) => {
        e.stopPropagation();
        if (!confirm(`Remove the saved query "${q.name}"?`)) return;
        try { await post(`/data/saved/${q.id}/delete`); boot.saved = boot.saved.filter((x) => x.id !== q.id); renderSaved(); } catch (err) { showError(err.message); }
      } }, '✕'))));
    if (boot.saved && boot.saved.length) box.prepend(h('span', { class: 'small muted' }, 'Saved:'));
  };
  if (input) {
    input.addEventListener('input', highlight);
    input.addEventListener('scroll', () => { $('[data-sql-editor] pre').scrollTop = input.scrollTop; });
    input.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runQuery(input.value, $('[data-run]')); }
      if (e.key === 'Tab' && !e.shiftKey) {
        e.preventDefault();
        const s = input.selectionStart;
        input.setRangeText('  ', s, input.selectionEnd, 'end');
        highlight();
      }
    });
    $('[data-run]').addEventListener('click', (e) => runQuery(input.value, e.currentTarget));
    $('[data-explain]').addEventListener('click', (e) => {
      const sql = input.value.trim().replace(/;\s*$/, '');
      if (sql) runQuery(/^\s*explain\b/i.test(sql) ? sql : `EXPLAIN ${sql}`, e.currentTarget);
    });
    $('[data-save-query]').addEventListener('click', async () => {
      const sql = input.value.trim();
      if (!sql) return;
      const name = prompt('Name this query', '');
      if (!name) return;
      try {
        const q = await post('/data/saved', { name, sql });
        boot.saved = [...(boot.saved || []).filter((x) => x.name !== q.name), { id: q.id, name: q.name, query: q.query }].sort((a, b) => a.name.localeCompare(b.name));
        renderSaved();
      } catch (err) { showError(err.message); }
    });
    $('[data-export-query]').addEventListener('click', (e) => {
      const sql = input.value.trim();
      if (sql) startExport({ scope: 'query', sql, format: 'csv' }, e.currentTarget);
    });
    renderSaved();
  }

  // ---------------------------------------------------------------- exports
  let exportTimer = null;
  const renderExports = () => {
    const table = $('[data-export-list]');
    if (!table) return;
    const rows = boot.exports || [];
    const label = { queued: 'Waiting', running: 'Being made', ready: 'Ready', failed: 'Failed', expired: 'Expired' };
    table.replaceChildren(
      h('thead', {}, h('tr', {}, ['File', 'Size', 'Status', 'Made by', 'When', ''].map((t) => h('th', {}, t)))),
      h('tbody', {}, rows.length ? rows.map((x) => h('tr', {},
        h('td', { class: 'mono small' }, x.filename),
        h('td', { class: 'small nowrap' }, x.size !== null ? human(x.size) : '', x.rows !== null ? h('div', { class: 'muted' }, `${num(x.rows)} rows`) : null),
        h('td', { class: 'small' }, h('span', { class: `badge badge-${x.status === 'ready' ? 'success' : x.status === 'failed' ? 'danger' : x.status === 'expired' ? 'neutral' : 'info'}` }, label[x.status] || x.status), x.error ? h('div', { class: 'muted' }, x.error) : null),
        h('td', { class: 'small' }, x.user || ''),
        h('td', { class: 'small nowrap' }, (x.at || '').slice(0, 16), x.status === 'ready' && x.expires ? h('div', { class: 'muted' }, `until ${x.expires.slice(0, 16)}`) : null),
        h('td', { class: 'right' }, x.url ? h('a', { class: 'btn btn-sm', href: x.url }, 'Download') : ''))) : h('tr', {}, h('td', { colspan: 6, class: 'muted' }, 'No exports yet.'))));
    clearTimeout(exportTimer);
    if (rows.some((x) => x.status === 'queued' || x.status === 'running')) {
      exportTimer = setTimeout(async () => {
        try { boot.exports = (await get('/exports')).exports; renderExports(); } catch (err) { /* try again next time */ }
      }, 3000);
    }
  };
  const startExport = async (params, btn) => {
    busy(btn, true);
    try {
      const r = await post('/exports', params);
      boot.exports = [r.export, ...(boot.exports || [])];
      history.replaceState(null, '', '#exports');
      show('exports');
      showNote(`Making ${r.export.filename}. It appears here to download when it's ready.`);
    } catch (err) {
      showError(err.message);
    } finally { busy(btn, false); }
  };
  const exportDb = $('[data-export-db]');
  if (exportDb) exportDb.addEventListener('click', (e) => startExport({ scope: 'database', format: 'sql' }, e.currentTarget));

  // ---------------------------------------------------------------- history
  const loadHistory = async () => {
    const table = $('[data-history-list]');
    if (!table) return;
    table.replaceChildren(h('tbody', {}, h('tr', {}, h('td', { class: 'muted' }, 'Loading…'))));
    try {
      const { history: rows } = await get('/data/history');
      table.replaceChildren(
        h('thead', {}, h('tr', {}, ['When', 'Who', 'What', 'Result'].map((t) => h('th', {}, t)))),
        h('tbody', {}, rows.length ? rows.map((r) => h('tr', { class: r.writes ? 'danger-row' : '' },
          h('td', { class: 'small nowrap' }, r.at.slice(0, 19)),
          h('td', { class: 'small' }, r.user || '—'),
          h('td', { class: 'small mono truncate', title: r.summary || '' }, (r.summary || r.kind).slice(0, 300)),
          h('td', { class: 'small' }, r.status === 'done'
            ? `${r.rows !== null ? `${num(r.rows)} rows` : ''}${r.affected !== null ? `${num(r.affected)} changed` : ''}${r.ms !== null ? ` · ${r.ms} ms` : ''}`
            : h('span', { class: r.status === 'failed' ? 'text-danger' : 'muted' }, r.status === 'failed' ? (r.error || 'failed') : r.status)))) : h('tr', {}, h('td', { colspan: 4, class: 'muted' }, 'Nothing yet.'))));
    } catch (err) {
      table.replaceChildren(h('tbody', {}, h('tr', {}, h('td', { class: 'text-danger' }, err.message))));
    }
  };

  // ---------------------------------------------------------------- confirm it's you: carry on afterwards
  function stash() {
    try { sessionStorage.setItem(STASH, JSON.stringify({ tab: state.tab, table: state.table, sql: input ? input.value : '' })); } catch (e) { /* storage blocked */ }
  }
  const restore = () => {
    try {
      const s = JSON.parse(sessionStorage.getItem(STASH) || 'null');
      sessionStorage.removeItem(STASH);
      return s;
    } catch (e) { return null; }
  };

  // ---------------------------------------------------------------- start
  const back = restore();
  if (back && input && back.sql) { input.value = back.sql; }
  highlight();
  loadTables().then(() => {
    if (back && back.table && state.tables.some((t) => t.name === back.table)) pick(back.table);
  });
  show((back && back.tab) || location.hash.slice(1) || allowed[0]);
  if (back) showNote('Confirmed. Now run it, or save the change, again.');
})();
