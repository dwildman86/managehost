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

    // Site tabs on a phone scroll sideways: bring the current one into view.
    const tab = $('.site-tabs a[aria-current="page"]');
    if (tab && tab.parentElement.scrollWidth > tab.parentElement.clientWidth) {
      tab.parentElement.scrollLeft = tab.offsetLeft - (tab.parentElement.clientWidth - tab.offsetWidth) / 2;
    }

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
        if (el.hasAttribute('data-copy-label')) {
          const label = el.dataset.label || el.textContent;
          el.dataset.label = label;
          el.textContent = 'Copied';
          setTimeout(() => { el.textContent = label; }, 1500);
        }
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
      if (res.status === 403 && data.confirm) { location.href = data.confirm; throw new Error(data.error); }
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
    // Biometrics: a passkey on this device signs in with Face ID, Touch ID, a fingerprint or Windows Hello.
    const store = {
      get: (k) => { try { return localStorage.getItem(k); } catch (e) { return null; } },
      set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked */ } },
      del: (k) => { try { localStorage.removeItem(k); } catch (e) { /* storage blocked */ } },
    };
    const bioName = (() => {
      const ua = navigator.userAgent;
      if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'Face ID or Touch ID';
      if (/Macintosh/.test(ua)) return 'Touch ID';
      if (/Android/.test(ua)) return 'your fingerprint or face';
      if (/Windows/.test(ua)) return 'Windows Hello';
      return 'a passkey';
    })();
    const platformAuth = supportsPasskeys && PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable
      ? PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(() => false) : Promise.resolve(false);
    const hasDevicePasskey = () => store.get('mh-passkey') === '1';
    platformAuth.then((ok) => {
      if (!ok) return;
      $$('[data-biometric-label]').forEach((el) => {
        el.textContent = el.closest('[data-biometric-unlock]') ? `Unlock with ${bioName}` : el.closest('[data-biometric-nudge]') ? bioName : `Sign in with ${bioName}`;
      });
      const nudge = $('[data-biometric-nudge]');
      if (nudge && !hasDevicePasskey() && store.get('mh-passkey-nudge') !== 'dismissed') nudge.hidden = false;
    });
    $$('[data-dismiss-nudge]').forEach((b) => b.addEventListener('click', () => {
      store.set('mh-passkey-nudge', 'dismissed');
      b.closest('[data-biometric-nudge]').hidden = true;
    }));
    // On the sign-in page of a device that has signed in with a passkey before, lead with the biometric unlock.
    const unlock = $('[data-biometric-unlock]');
    const pwLogin = $('[data-password-login]');
    if (unlock && pwLogin && supportsPasskeys && hasDevicePasskey()) { unlock.hidden = false; pwLogin.hidden = true; }
    $$('[data-show-password]').forEach((b) => b.addEventListener('click', () => {
      if (unlock) unlock.hidden = true;
      if (pwLogin) { pwLogin.hidden = false; const email = pwLogin.querySelector('input[name="email"]'); if (email) email.focus(); }
    }));

    let conditional = null; // the pending autofill request, if any
    const passkeyLogin = async (mediation, base = '/webauthn/login') => {
      const opts = await postJson(`${base}/options`);
      opts.challenge = toBuf(opts.challenge);
      opts.allowCredentials = (opts.allowCredentials || []).map((c) => ({ ...c, id: toBuf(c.id) }));
      const req = { publicKey: opts };
      if (mediation) { conditional = new AbortController(); req.mediation = 'conditional'; req.signal = conditional.signal; }
      const cred = await navigator.credentials.get(req);
      const r = cred.response;
      try {
        const result = await postJson(base, { credential: { id: cred.id, rawId: toB64u(cred.rawId), type: cred.type, response: {
          clientDataJSON: toB64u(r.clientDataJSON), authenticatorData: toB64u(r.authenticatorData), signature: toB64u(r.signature),
          userHandle: r.userHandle ? toB64u(r.userHandle) : null } } });
        store.set('mh-passkey', '1');
        location.href = result.redirect || '/';
      } catch (err) {
        if (/not registered/i.test(err.message)) store.del('mh-passkey');
        throw err;
      }
    };
    $$('[data-passkey-login]').forEach((btn) => btn.addEventListener('click', async () => {
      btn.disabled = true;
      if (conditional) { conditional.abort(); conditional = null; }
      try { await passkeyLogin(false, btn.dataset.passkeyLogin || '/webauthn/login'); } catch (err) { showError(btn, err); btn.disabled = false; }
    }));
    // Passkey autofill: offered in the email field's suggestions on the sign-in page.
    const emailField = $('input[autocomplete~="webauthn"]');
    if (emailField && supportsPasskeys && PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable().then((ok) => {
        if (ok) passkeyLogin(true).catch(() => { /* dismissed, aborted or not available */ });
      }).catch(() => {});
    }

    // Installable app: register the service worker (static files and the offline page only).
    if ('serviceWorker' in navigator && window.isSecureContext) {
      navigator.serviceWorker.register('/sw.js').catch(() => { /* not fatal */ });
    }
    const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
    const installBtn = $('[data-install-app]');
    if (standalone) {
      $$('[data-install-installed]').forEach((el) => { el.hidden = false; });
      $$('[data-install-steps]').forEach((el) => { el.hidden = true; });
    }
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      if (!installBtn) return;
      installBtn.hidden = false;
      installBtn.onclick = async () => { installBtn.hidden = true; e.prompt(); await e.userChoice.catch(() => null); };
    });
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
        store.set('mh-passkey', '1');
        location.href = result.redirect || '/account';
      } catch (err) { showError(btn, err); btn.disabled = false; }
    }));

    // Print buttons (reports): the browser's print dialog also saves PDFs.
    document.querySelectorAll('[data-print]').forEach((b) => b.addEventListener('click', () => window.print()));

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

    // SQL import: upload in pieces (resumable), then follow the import.
    const imp = $('[data-sql-import]');
    if (imp) {
      const token = () => { const m = $('meta[name="csrf-token"]'); return m ? m.content : ''; };
      const ui = {
        form: $('[data-import-form]', imp), resume: $('[data-import-resume]', imp), note: $('[data-import-resume-note]', imp),
        box: $('[data-import-progress]', imp), stage: $('[data-import-stage]', imp), figures: $('[data-import-figures]', imp),
        bar: $('[data-import-bar]', imp), hint: $('[data-import-hint]', imp), error: $('[data-import-error]', imp),
      };
      const size = (n) => { const u = ['bytes', 'KB', 'MB', 'GB']; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + ' ' + u[i]; };
      const show = (stage, done, total, extra) => {
        ui.box.hidden = false;
        ui.stage.textContent = stage;
        ui.figures.textContent = total ? `${size(done)} of ${size(total)} (${Math.floor(done / total * 100)}%)${extra || ''}` : (extra || '');
        ui.bar.style.width = total ? `${Math.min(100, done / total * 100)}%` : '100%';
      };
      // The error sits in the progress box: show it even when the upload never got going, and let the form be sent again.
      const fail = (msg) => {
        ui.box.hidden = false; ui.stage.textContent = 'Not imported'; ui.figures.textContent = ''; ui.bar.style.width = '0';
        ui.error.textContent = msg; ui.error.hidden = false; ui.hint.hidden = true;
        [ui.form, ui.resume].forEach((f) => { if (f) $$('button', f).forEach((btn) => { btn.disabled = false; }); });
      };
      const form = async (url, data) => {
        const body = new URLSearchParams(data); body.append('_csrf', token());
        const res = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json' }, body });
        const json = await res.json().catch(() => ({}));
        // Imports need a recent sign-in check: confirm, then come back here and choose the file again.
        if (res.status === 403 && json.confirm) { location.href = json.confirm; throw new Error('Confirm it\'s you, then choose the file again.'); }
        if (!res.ok) throw new Error(json.error || `Request failed (${res.status})`);
        return json;
      };
      const upload = async (id, file, from) => {
        let offset = from;
        const started = Date.now();
        let warned = false;
        const leave = (e) => { e.preventDefault(); e.returnValue = ''; };
        window.addEventListener('beforeunload', leave);
        try {
          while (offset < file.size) {
            const piece = file.slice(offset, offset + Number(imp.dataset.chunk || 4194304));
            let res = null;
            for (let attempt = 1; ; attempt++) {
              try {
                res = await fetch(`/imports/${id}/chunk?offset=${offset}`, { method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': token() }, body: piece });
                if (res.ok || res.status < 500) break;
              } catch (e) { /* network hiccup: retry below */ }
              if (attempt >= 8) throw new Error('The connection keeps dropping. Reload the page and choose the same file to carry on.');
              if (!warned) { ui.hint.textContent = 'Connection interrupted, retrying…'; warned = true; }
              await new Promise((r) => setTimeout(r, Math.min(30000, 1000 * 2 ** attempt)));
            }
            const json = await res.json().catch(() => ({}));
            if (res.status === 403 && json.confirm) { location.href = json.confirm; throw new Error('Confirm it\'s you, then choose the same file to carry on.'); }
            if (!res.ok) throw new Error(json.error || `Upload failed (${res.status})`);
            offset = json.received;
            const secs = (Date.now() - started) / 1000;
            const rate = (offset - from) / Math.max(1, secs);
            const left = rate > 0 ? Math.round((file.size - offset) / rate) : 0;
            show('Uploading', offset, file.size, left > 5 ? ` · about ${left > 90 ? Math.round(left / 60) + ' min' : left + ' s'} left` : '');
          }
        } finally {
          window.removeEventListener('beforeunload', leave);
        }
        show('Starting the import', file.size, file.size);
        ui.hint.textContent = 'Uploaded. The import now runs on the database server: you can leave this page.';
        await form(`/imports/${id}/complete`, {});
        watch(id);
      };
      const watch = async (id) => {
        const labels = { queued: 'Waiting to start', downloading: 'Copying to the database server', importing: 'Importing', done: 'Imported', failed: 'Import failed', cancelled: 'Cancelled' };
        for (;;) {
          const res = await fetch(`/imports/${id}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
          const s = await res.json().catch(() => ({}));
          if (s.status === 'importing') show(labels.importing, s.processed, s.size, s.statements ? ` · ${s.statements.toLocaleString()} statements` : '');
          else show(labels[s.status] || s.status, s.status === 'done' ? s.size : 0, s.status === 'done' ? s.size : 0, s.status === 'done' ? ` · ${s.statements.toLocaleString()} statements` : '');
          if (['done', 'failed', 'cancelled'].includes(s.status)) {
            if (s.status === 'failed') fail(s.error || 'The import failed; see its log.');
            else ui.hint.textContent = s.status === 'done' ? 'Done.' : '';
            setTimeout(() => location.reload(), s.status === 'done' ? 2500 : 6000);
            return;
          }
          await new Promise((r) => setTimeout(r, 3000));
        }
      };
      if (ui.form) ui.form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const file = ui.form.file.files[0];
        if (!file) return;
        if (!/\.(sql|sql\.gz|gz)$/i.test(file.name)) { fail(`${file.name} isn't a .sql or .sql.gz file.`); ui.error.hidden = false; ui.box.hidden = false; return; }
        if (ui.form.drop_existing.checked && !confirm('Drop everything in this database before importing?')) return;
        ui.form.hidden = true; ui.error.hidden = true;
        try {
          const start = await form(imp.dataset.start, { filename: file.name, size: file.size, drop_existing: ui.form.drop_existing.checked ? '1' : '' });
          imp.dataset.chunk = start.chunk;
          await upload(start.id, file, start.received);
        } catch (err) { fail(err.message); ui.form.hidden = false; }
      });
      if (ui.resume) ui.resume.addEventListener('submit', async (e) => {
        e.preventDefault();
        const file = ui.resume.file.files[0];
        if (!file) return;
        if (file.name !== imp.dataset.resumeName || String(file.size) !== imp.dataset.resumeSize) { fail('That isn\'t the same file (name and size must match).'); ui.error.hidden = false; ui.box.hidden = false; return; }
        ui.resume.hidden = true; if (ui.note) ui.note.hidden = true; ui.error.hidden = true;
        try {
          const id = imp.dataset.resume;
          const s = await (await fetch(`/imports/${id}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin' })).json();
          await upload(id, file, s.received);
        } catch (err) { fail(err.message); }
      });
      if (imp.dataset.watch) watch(imp.dataset.watch);
    }

    // Firewall tester: example requests fill in the form.
    const wafTest = $('[data-waf-test]');
    if (wafTest) {
      wafTest.querySelectorAll('[data-waf-example]').forEach((chip) => chip.addEventListener('click', () => {
        const ex = JSON.parse(chip.dataset.wafExample);
        wafTest.elements.test_method.value = ex.method;
        wafTest.elements.test_path.value = ex.path;
        wafTest.elements.test_type.value = ex.type;
        wafTest.elements.test_body.value = ex.body;
        wafTest.elements.test_path.focus();
      }));
    }

    // Auto-refresh pages with in-progress work, except while a one-time password is
    // on screen: it would be gone after the reload. Bring it into view instead.
    const auto = $('[data-autorefresh]');
    const secret = $('.secret-card');
    const refresh = () => { if (auto) setTimeout(() => location.reload(), Number(auto.dataset.autorefresh) || 5000); };
    if (secret) {
      secret.scrollIntoView({ block: 'center' });
      secret.focus({ preventScroll: true });
      const done = $('[data-secret-done]', secret);
      if (done) done.addEventListener('click', () => { secret.remove(); if (auto) location.reload(); });
    } else {
      refresh();
    }
  });
})();
