// ManageHost panel behaviour. Vanilla JS, loaded with `defer`, CSP-safe (no inline handlers).
(() => {
  'use strict';
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  // Theme: remember an explicit choice; otherwise follow the OS.
  const root = document.documentElement;
  try { const t = localStorage.getItem('mh-theme'); if (t) root.dataset.theme = t; } catch (e) { /* storage blocked */ }
  document.addEventListener('DOMContentLoaded', () => {
    $$('[data-theme-toggle]').forEach((btn) => btn.addEventListener('click', () => {
      const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
      root.dataset.theme = dark ? 'light' : 'dark';
      try { localStorage.setItem('mh-theme', root.dataset.theme); } catch (e) { /* ignore */ }
    }));

    // Mobile sidebar.
    const sidebar = $('#sidebar');
    $$('[data-toggle-sidebar]').forEach((b) => b.addEventListener('click', () => sidebar && sidebar.classList.toggle('open')));
    document.addEventListener('click', (e) => {
      if (sidebar && sidebar.classList.contains('open') && !sidebar.contains(e.target) && !e.target.closest('[data-toggle-sidebar]')) sidebar.classList.remove('open');
    });

    // Confirm dialogs for destructive forms.
    $$('form[data-confirm]').forEach((f) => f.addEventListener('submit', (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

    // Prevent double submits.
    $$('form').forEach((f) => f.addEventListener('submit', (e) => {
      if (e.defaultPrevented) return;
      setTimeout(() => $$('button', f).forEach((b) => { b.disabled = true; }), 0);
    }));

    // Click-to-copy.
    $$('[data-copy]').forEach((el) => el.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(el.dataset.copy);
        el.classList.add('copied');
        setTimeout(() => el.classList.remove('copied'), 1200);
      } catch (e) { /* clipboard unavailable */ }
    }));

    // Meter widths (set from JS so the CSP can forbid inline styles).
    $$('[data-width]').forEach((el) => {
      const w = Math.max(0, Math.min(100, Number(el.dataset.width) || 0));
      requestAnimationFrame(() => { el.style.width = w + '%'; });
      if (w >= 85) el.classList.add('high');
    });

    // Clickable table rows.
    $$('tr[data-href]').forEach((tr) => tr.addEventListener('click', (e) => {
      if (!e.target.closest('a, button, input, form, summary')) location.href = tr.dataset.href;
    }));

    // Table filter.
    $$('[data-filter]').forEach((input) => {
      const table = $(input.dataset.filter);
      if (!table) return;
      input.addEventListener('input', () => {
        const q = input.value.trim().toLowerCase();
        $$('tbody tr', table).forEach((tr) => { tr.hidden = q !== '' && !tr.textContent.toLowerCase().includes(q); });
      });
    });

    // Close other open menus.
    document.addEventListener('click', (e) => {
      $$('details.menu[open]').forEach((d) => { if (!d.contains(e.target)) d.removeAttribute('open'); });
    });

    // DNS record form: adapt fields to the record type.
    const form = $('[data-record-form]');
    if (form) {
      const type = $('[data-record-type]', form);
      const content = $('[data-record-content]', form);
      const placeholders = { A: 'IPv4 address', AAAA: 'IPv6 address', CNAME: 'target.example.com', MX: 'mail.example.com', TXT: 'v=spf1 include:_spf.example.com ~all', SRV: '10 5 5060 sip.example.com', CAA: '0 issue "letsencrypt.org"', NS: 'ns1.example.com' };
      const sync = () => {
        $$('[data-only]', form).forEach((el) => { el.hidden = !el.dataset.only.split(' ').includes(type.value); });
        content.placeholder = placeholders[type.value] || '';
      };
      type.addEventListener('change', sync);
      sync();
    }

    // Live job log.
    const log = $('[data-job-log]');
    if (log && log.dataset.jobLive === '1') {
      const id = log.dataset.jobLog;
      const poll = async () => {
        try {
          const res = await fetch(`/jobs/${id}/status`, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
          if (!res.ok) return;
          const data = await res.json();
          if (data.log) { log.textContent = data.log; log.scrollTop = log.scrollHeight; }
          if (data.status === 'queued' || data.status === 'running') setTimeout(poll, 2000);
          else location.reload();
        } catch (e) { setTimeout(poll, 5000); }
      };
      setTimeout(poll, 1500);
    }

    // Auto-refresh pages with in-progress work.
    const auto = $('[data-autorefresh]');
    if (auto) setTimeout(() => location.reload(), Number(auto.dataset.autorefresh) || 5000);
  });
})();
