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

    // Zone security: show the controls for the chosen profile (website / API).
    const secForm = $('[data-security-form]');
    if (secForm) {
      const syncProfile = () => {
        const checked = secForm.querySelector('input[name="profile"]:checked');
        const profile = checked ? checked.value : 'website';
        $$('[data-profile]', secForm).forEach((el) => { el.hidden = el.dataset.profile !== profile; });
        $$('option[data-challenges]', secForm).forEach((o) => { o.disabled = profile === 'api'; });
      };
      const apiLimit = secForm.querySelector('input[name="api_rate_limit"]');
      if (apiLimit) apiLimit.addEventListener('change', () => { secForm.dataset.apiTouched = '1'; });
      $$('input[name="profile"]', secForm).forEach((r) => r.addEventListener('change', () => {
        // Moving a zone to the API profile: start with the API rate limit on.
        if (r.value === 'api' && r.checked && apiLimit && !secForm.dataset.apiTouched) apiLimit.checked = true;
        syncProfile();
      }));
      syncProfile();
    }

    // Passkeys (WebAuthn).
    const supportsPasskeys = !!(window.PublicKeyCredential && navigator.credentials);
    $$('[data-passkey-only]').forEach((el) => { el.hidden = !supportsPasskeys; });
    if (!supportsPasskeys) {
      $$('[data-passkey-register-form]').forEach((el) => { el.hidden = true; });
      $$('[data-passkey-unsupported]').forEach((el) => { el.hidden = false; });
    }
    const toBuf = (s) => {
      const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
      return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)).buffer;
    };
    const toB64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const csrf = () => { const m = $('meta[name="csrf-token"]'); return m ? m.content : ''; };
    const postJson = async (url, body) => {
      const res = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': csrf() }, body: JSON.stringify(body || {}) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
      return data;
    };
    const showError = (btn, err) => {
      const target = btn.dataset.passkeyError && $(btn.dataset.passkeyError);
      const msg = err && err.name === 'NotAllowedError' ? 'The passkey request was cancelled or timed out.'
        : err && err.name === 'InvalidStateError' ? 'This passkey is already registered on this device.'
        : (err && err.message) || 'Something went wrong.';
      if (target) { target.textContent = msg; target.hidden = false; }
    };
    $$('[data-passkey-login]').forEach((btn) => btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const opts = await postJson('/webauthn/login/options');
        opts.challenge = toBuf(opts.challenge);
        opts.allowCredentials = (opts.allowCredentials || []).map((c) => ({ ...c, id: toBuf(c.id) }));
        const cred = await navigator.credentials.get({ publicKey: opts });
        const r = cred.response;
        const result = await postJson('/webauthn/login', { credential: { id: cred.id, rawId: toB64u(cred.rawId), type: cred.type, response: {
          clientDataJSON: toB64u(r.clientDataJSON), authenticatorData: toB64u(r.authenticatorData), signature: toB64u(r.signature),
          userHandle: r.userHandle ? toB64u(r.userHandle) : null } } });
        location.href = result.redirect || '/';
      } catch (err) { showError(btn, err); btn.disabled = false; }
    }));
    $$('[data-passkey-register]').forEach((btn) => btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const opts = await postJson('/account/passkeys/options');
        opts.challenge = toBuf(opts.challenge);
        opts.user.id = toBuf(opts.user.id);
        opts.excludeCredentials = (opts.excludeCredentials || []).map((c) => ({ ...c, id: toBuf(c.id) }));
        const cred = await navigator.credentials.create({ publicKey: opts });
        const nameInput = $('#passkey-name');
        const result = await postJson('/account/passkeys', { name: nameInput ? nameInput.value : '', credential: { id: cred.id, rawId: toB64u(cred.rawId), type: cred.type, response: {
          clientDataJSON: toB64u(cred.response.clientDataJSON), attestationObject: toB64u(cred.response.attestationObject) } } });
        location.href = result.redirect || '/account';
      } catch (err) { showError(btn, err); btn.disabled = false; }
    }));

    // Chart crosshair: one tooltip listing every series at the nearest point.
    document.querySelectorAll('figure.chart[data-chart]').forEach((fig) => {
      const d = JSON.parse(fig.dataset.chart);
      const svg = fig.querySelector('svg');
      const hit = fig.querySelector('.chart-hit');
      const cross = fig.querySelector('.chart-cross');
      const tip = fig.querySelector('.chart-tip');
      if (!svg || !hit || !d.t.length) return;
      const fmtNum = (v) => v === null || v === undefined ? '—' : Number(v).toLocaleString(undefined, { maximumFractionDigits: v < 10 ? Math.max(d.dec, 1) : 0 }) + d.unit;
      const fmtTime = (t) => { const dt = new Date(t * 1000); return dt.toLocaleString('en-GB', Object.assign({ timeZone: 'UTC', hour: '2-digit', minute: '2-digit' }, d.fmt === 'day' ? { day: 'numeric', month: 'short' } : {})) + ' UTC'; };
      const show = (clientX) => {
        const r = svg.getBoundingClientRect();
        const x = (clientX - r.left) * (d.w / r.width);
        const n = d.t.length - 1;
        const i = Math.max(0, Math.min(n, Math.round((x - d.x0) / (d.x1 - d.x0) * n)));
        const sx = d.x0 + (d.x1 - d.x0) * (n ? i / n : 0);
        cross.setAttribute('x1', sx); cross.setAttribute('x2', sx); cross.removeAttribute('hidden');
        tip.replaceChildren();
        const head = document.createElement('div'); head.className = 'tip-time'; head.textContent = fmtTime(d.t[i]); tip.appendChild(head);
        d.s.forEach((s, si) => {
          const row = document.createElement('div'); row.className = 'tip-row';
          const key = document.createElement('span'); key.className = 'chart-key series-' + (si + 1);
          const val = document.createElement('strong'); val.textContent = fmtNum(s.v[i]);
          row.append(key, val);
          if (d.s.length > 1) { const name = document.createElement('span'); name.textContent = s.n; row.appendChild(name); }
          tip.appendChild(row);
        });
        tip.hidden = false;
        const px = sx * (r.width / d.w);
        const left = Math.min(Math.max(px + 12, 0), r.width - tip.offsetWidth);
        tip.style.left = (px + 12 + tip.offsetWidth > r.width ? px - tip.offsetWidth - 12 : left) + 'px';
      };
      const hide = () => { tip.hidden = true; cross.setAttribute('hidden', ''); };
      hit.addEventListener('pointermove', (e) => show(e.clientX));
      hit.addEventListener('pointerdown', (e) => show(e.clientX));
      hit.addEventListener('pointerleave', hide);
    });

    // Auto-refresh pages with in-progress work.
    const auto = $('[data-autorefresh]');
    if (auto) setTimeout(() => location.reload(), Number(auto.dataset.autorefresh) || 5000);
  });
})();
