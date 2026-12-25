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

    // Mobile sidebar: a drawer that opens and closes on a spring, can be dragged
    // closed 1:1 from wherever it's grabbed, and carries the finger's speed on release.
    const sidebar = $('#sidebar');
    const still = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
    const drawer = sidebar && (() => {
      let x = -1, v = 0, target = -1, raf = 0, last = 0; // x: 0 = open, -1 = closed (fraction of width)
      const w = () => sidebar.offsetWidth || 280;
      const paint = () => {
        sidebar.style.transform = x <= -1 ? '' : `translateX(${(x * 100).toFixed(3)}%)`;
        sidebar.classList.toggle('open', x > -1 || target === 0);
        document.body.classList.toggle('drawer-open', target === 0);
        document.body.style.setProperty('--drawer', String(1 + Math.max(-1, Math.min(0, x))));
      };
      // Critically damped spring (no bounce), response 0.35s; starts from the current position and speed.
      const step = (t) => {
        const dt = Math.min(0.032, (t - last) / 1000 || 0.016); last = t;
        const k = Math.pow(2 * Math.PI / 0.35, 2), c = 2 * Math.sqrt(k);
        v += (-k * (x - target) - c * v) * dt; x += v * dt;
        if (Math.abs(x - target) < 0.001 && Math.abs(v) < 0.01) { x = target; v = 0; raf = 0; paint(); return; }
        paint(); raf = requestAnimationFrame(step);
      };
      const go = (to, velocity) => {
        target = to; if (velocity !== undefined) v = velocity;
        if (still()) { x = to; v = 0; paint(); return; }
        if (!raf) { last = performance.now(); raf = requestAnimationFrame(step); }
      };
      // Drag to close: 1:1 with the finger, resistance past fully open, momentum projected on release.
      let drag = null;
      sidebar.addEventListener('pointerdown', (e) => {
        if (e.pointerType === 'mouse' || target !== 0 || innerWidth > 820) return;
        drag = { x0: e.clientX, y0: e.clientY, start: x, on: false, hist: [[e.timeStamp, e.clientX]] };
      });
      sidebar.addEventListener('pointermove', (e) => {
        if (!drag) return;
        const dx = e.clientX - drag.x0;
        if (!drag.on) {
          if (Math.abs(e.clientY - drag.y0) > 10) { drag = null; return; } // a scroll, not a drag
          if (Math.abs(dx) < 10) return;
          drag.on = true; sidebar.setPointerCapture(e.pointerId); cancelAnimationFrame(raf); raf = 0; v = 0;
        }
        let nx = drag.start + dx / w();
        if (nx > 0) nx = (nx * 0.55) / (1 + 0.55 * nx); // rubber band
        x = Math.max(-1, nx); paint();
        drag.hist.push([e.timeStamp, e.clientX]); if (drag.hist.length > 5) drag.hist.shift();
      });
      const release = (e) => {
        if (!drag) return;
        const d = drag; drag = null;
        if (!d.on) return;
        const [t0, x0] = d.hist[0], [t1, x1] = d.hist[d.hist.length - 1];
        const pxs = t1 > t0 ? ((x1 - x0) / (t1 - t0)) * 1000 : 0; // px/s
        const projected = x + ((pxs / 1000) * 0.998 / (1 - 0.998)) / w();
        go(projected < -0.5 ? -1 : 0, pxs / w());
      };
      sidebar.addEventListener('pointerup', release);
      sidebar.addEventListener('pointercancel', release);
      return { open: () => go(0), close: () => go(-1), toggle: () => go(target === 0 ? -1 : 0), isOpen: () => target === 0 };
    })();
    $$('[data-toggle-sidebar]').forEach((b) => b.addEventListener('click', () => drawer && drawer.toggle()));
    document.addEventListener('click', (e) => {
      if (drawer && drawer.isOpen() && !sidebar.contains(e.target) && !e.target.closest('[data-toggle-sidebar]')) drawer.close();
    });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && drawer && drawer.isOpen()) drawer.close(); });

    // ⌘K / Ctrl+K (or "/"): jump to any page by typing part of its name.
    const palette = $('[data-palette]');
    if (palette && typeof palette.showModal === 'function') {
      const input = $('[data-palette-input]', palette);
      const items = $$('[data-palette-item]', palette);
      const empty = $('[data-palette-empty]', palette);
      const mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
      $$('[data-palette-key]').forEach((k) => { k.textContent = mac ? '⌘K' : 'Ctrl K'; });
      let sel = 0;
      const shown = () => items.filter((a) => !a.parentElement.hidden);
      const mark = () => shown().forEach((a, i) => a.classList.toggle('sel', i === sel));
      const filter = () => {
        const q = input.value.trim().toLowerCase();
        items.forEach((a) => { a.parentElement.hidden = q !== '' && !a.textContent.toLowerCase().includes(q); });
        empty.hidden = shown().length > 0; sel = 0; mark();
      };
      const open = () => { if (drawer) drawer.close(); input.value = ''; filter(); palette.showModal(); input.focus(); };
      $$('[data-palette-open]').forEach((b) => b.addEventListener('click', open));
      document.addEventListener('keydown', (e) => {
        const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || '') || document.activeElement?.isContentEditable;
        if (((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing && !palette.open)) {
          e.preventDefault(); palette.open ? palette.close() : open();
        }
      });
      input.addEventListener('input', filter);
      input.addEventListener('keydown', (e) => {
        const list = shown();
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); sel = (sel + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % Math.max(1, list.length); mark(); list[sel]?.scrollIntoView({ block: 'nearest' }); }
        if (e.key === 'Enter' && list[sel]) { e.preventDefault(); location.href = list[sel].href; }
      });
      palette.addEventListener('click', (e) => { if (e.target === palette) palette.close(); });
    }

    // Site tabs on a phone scroll sideways: bring the current one into view.
    const tab = $('.site-tabs a[aria-current="page"]');
    if (tab && tab.parentElement.scrollWidth > tab.parentElement.clientWidth) {
      tab.parentElement.scrollLeft = tab.offsetLeft - (tab.parentElement.clientWidth - tab.offsetWidth) / 2;
    }

    // Confirmation sheet for anything marked data-confirm (on the form or on the button pressed).
    // Phones: a sheet from the bottom that follows the finger and can be flicked away.
    // Wider screens: a card in the middle. Either way the page behind is dimmed and inert.
    const sheet = (() => {
      if (typeof HTMLDialogElement !== 'function') return null;
      const d = document.createElement('dialog');
      d.className = 'sheet';
      d.setAttribute('aria-labelledby', 'sheet-title');
      d.innerHTML = '<div class="sheet-panel" role="document"><div class="sheet-grab" aria-hidden="true"></div>'
        + '<h2 id="sheet-title" class="sheet-title"></h2><p class="sheet-detail"></p><div class="sheet-body"></div>'
        + '<label class="sheet-type" hidden><span>Type <b></b> to confirm</span><input autocomplete="off" autocapitalize="off" spellcheck="false"></label>'
        + '<div class="sheet-actions"><button type="button" class="btn sheet-ok"></button><button type="button" class="btn sheet-cancel">Cancel</button></div></div>';
      document.body.appendChild(d);
      const panel = $('.sheet-panel', d), ok = $('.sheet-ok', d), cancel = $('.sheet-cancel', d);
      const type = $('.sheet-type', d), typeInput = $('input', type);
      const phone = () => innerWidth <= 820;
      let y = 1, v = 0, target = 1, raf = 0, last = 0, done = null, want = '';
      const paint = () => {
        const p = Math.max(0, Math.min(1, 1 - y));
        d.style.setProperty('--sheet', p.toFixed(3));
        panel.style.transform = phone() ? `translateY(${(Math.max(y, -0.2) * 100).toFixed(2)}%)` : '';
      };
      const settle = () => { if (target === 1 && d.open) { d.close(); panel.style.transform = ''; } };
      const step = (t) => { // critically damped spring, response 0.3s, from the current place and speed
        const dt = Math.min(0.032, (t - last) / 1000 || 0.016); last = t;
        const k = Math.pow(2 * Math.PI / 0.3, 2), c = 2 * Math.sqrt(k);
        v += (-k * (y - target) - c * v) * dt; y += v * dt;
        if (Math.abs(y - target) < 0.001 && Math.abs(v) < 0.01) { y = target; v = 0; raf = 0; paint(); settle(); return; }
        paint(); raf = requestAnimationFrame(step);
      };
      const go = (to, velocity) => {
        target = to; if (velocity !== undefined) v = velocity;
        if (still() || !phone()) { y = to; v = 0; cancelAnimationFrame(raf); raf = 0; paint(); settle(); return; }
        if (!raf) { last = performance.now(); raf = requestAnimationFrame(step); }
      };
      const finish = (yes) => {
        if (!done) return;
        const cb = done; done = null;
        go(1);
        cb(yes);
      };
      const check = () => { ok.disabled = want !== '' && typeInput.value.trim() !== want; };
      typeInput.addEventListener('input', check);
      typeInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); if (!ok.disabled) finish(true); } });
      ok.addEventListener('click', () => finish(true));
      cancel.addEventListener('click', () => finish(false));
      d.addEventListener('cancel', (e) => { e.preventDefault(); finish(false); }); // Escape
      d.addEventListener('click', (e) => { if (e.target === d) finish(false); }); // the dimmed page

      // Drag down to dismiss: 1:1, resistance upwards, a flick projected to decide.
      let drag = null;
      panel.addEventListener('pointerdown', (e) => {
        if (!phone() || e.target.closest('button, input, a, label, select, textarea')) return;
        drag = { y0: e.clientY, x0: e.clientX, start: y, on: false, hist: [[e.timeStamp, e.clientY]] };
      });
      panel.addEventListener('pointermove', (e) => {
        if (!drag) return;
        const dy = e.clientY - drag.y0;
        if (!drag.on) {
          if (Math.abs(e.clientX - drag.x0) > 10 && Math.abs(dy) < 10) { drag = null; return; }
          if (Math.abs(dy) < 10) return;
          drag.on = true; panel.setPointerCapture(e.pointerId); cancelAnimationFrame(raf); raf = 0; v = 0;
        }
        const h = panel.offsetHeight || 1;
        let ny = drag.start + dy / h;
        if (ny < 0) ny = -((-ny * 0.55) / (1 + 0.55 * -ny) * 0.4); // rubber band
        y = ny; paint();
        drag.hist.push([e.timeStamp, e.clientY]); if (drag.hist.length > 5) drag.hist.shift();
      });
      const release = () => {
        if (!drag) return;
        const g = drag; drag = null;
        if (!g.on) return;
        const h = panel.offsetHeight || 1;
        const [t0, y0] = g.hist[0], [t1, y1] = g.hist[g.hist.length - 1];
        const pxs = t1 > t0 ? ((y1 - y0) / (t1 - t0)) * 1000 : 0;
        const projected = y + ((pxs / 1000) * 0.998 / (1 - 0.998)) / h;
        if (projected > 0.5) { v = pxs / h; finish(false); } else go(0, pxs / h);
      };
      panel.addEventListener('pointerup', release);
      panel.addEventListener('pointercancel', release);

      return (o) => new Promise((resolve) => {
        if (done) { resolve(false); return; }
        $('.sheet-title', d).textContent = o.title;
        const detail = $('.sheet-detail', d);
        detail.textContent = o.detail || ''; detail.hidden = !o.detail;
        const body = $('.sheet-body', d);
        body.replaceChildren(); body.hidden = !o.body;
        if (o.body) body.appendChild(o.body);
        want = o.type || '';
        type.hidden = !want; typeInput.value = ''; $('b', type).textContent = want;
        ok.className = 'btn sheet-ok ' + (o.tone === 'danger' ? 'btn-danger' : 'btn-primary');
        ok.replaceChildren();
        if (o.icon) ok.appendChild(o.icon);
        ok.append(o.action || 'Confirm');
        check();
        done = resolve;
        cancelAnimationFrame(raf); raf = 0;
        if (!d.open) d.showModal();
        y = 1; v = 0; paint(); go(0);
        (want ? typeInput : (o.tone === 'danger' ? cancel : ok)).focus({ preventScroll: true });
      });
    })();
    window.mhConfirm = (o) => (sheet ? sheet(o) : Promise.resolve(window.confirm([o.title, o.detail].filter(Boolean).join('\n\n'))));

    // What a data-confirm asks: "Question? Explanation." becomes a heading and a line under it.
    const confirmFor = (form, btn) => {
      const src = btn && btn.dataset.confirm !== undefined ? btn : form;
      const text = (src.dataset.confirm || '').trim();
      const m = text.match(/^([^?]+\?)\s+([\s\S]+)$/) || text.match(/^(.+?[.!])\s+([\s\S]+)$/);
      const label = (btn ? btn.textContent : '').replace(/\s+/g, ' ').replace(/…$/, '').trim();
      const tone = src.dataset.confirmTone || (btn && /(^|\s)(btn-danger|danger)(\s|$)/.test(btn.className) ? 'danger' : 'primary');
      const tpl = $('template[data-confirm-body]', form);
      const svg = btn && $('svg', btn);
      return {
        title: m ? m[1] : text, detail: m ? m[2] : '',
        action: src.dataset.confirmAction || label || 'Confirm',
        tone,
        type: src.dataset.confirmType || '',
        icon: svg ? svg.cloneNode(true) : null,
        body: tpl ? tpl.content.cloneNode(true) : null,
      };
    };
    // Forms whose typed confirmation moves into the sheet hide their own box (it stays for no-JavaScript use).
    $$('[data-confirm-type]').forEach((el) => {
      const form = el.closest('form') || el;
      $$('[data-confirm-inline]', form).forEach((i) => { i.hidden = true; i.required = false; });
    });
    document.addEventListener('submit', (e) => {
      const form = e.target;
      if (!(form instanceof HTMLFormElement) || form.dataset.confirmed === '1') return;
      const btn = e.submitter && e.submitter.form === form ? e.submitter : null;
      if (!(btn && btn.dataset.confirm !== undefined) && form.dataset.confirm === undefined) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      const o = confirmFor(form, btn);
      window.mhConfirm(o).then((yes) => {
        if (!yes) return;
        if (o.type) {
          const name = (btn && btn.dataset.confirmField) || form.dataset.confirmField || 'confirm';
          const field = form.querySelector(`[name="${name}"]`);
          if (field) field.value = o.type;
        }
        form.dataset.confirmed = '1';
        try { form.requestSubmit(btn || undefined); } finally { delete form.dataset.confirmed; }
      });
    }, true);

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

    // Dashboard figures count up once, quickly (not with reduced motion).
    if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
      $$('[data-count]').forEach((el) => {
        const end = Number(el.dataset.count) || 0;
        if (end < 10) return;
        const fmt = new Intl.NumberFormat('en-GB');
        const t0 = performance.now();
        const step = (t) => {
          const p = Math.min(1, (t - t0) / 900);
          el.textContent = fmt.format(Math.round(end * (1 - Math.pow(1 - p, 3))));
          if (p < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
      });
    }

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

    // Alert notifications on this device (administrators). Web Push needs the service worker;
    // on iPhone and iPad it only works in the app added to the Home Screen.
    const pushKey = document.body.dataset.pushSync || '';
    const pushSupported = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window && window.isSecureContext;
    const keyBytes = (b64) => { const s = atob((b64 + '='.repeat((4 - b64.length % 4) % 4)).replace(/-/g, '+').replace(/_/g, '/')); return Uint8Array.from(s, (c) => c.charCodeAt(0)); };
    // Forms that save on change (no inline handlers: the panel's CSP forbids them).
    $$('select[data-autosubmit]').forEach((el) => el.addEventListener('change', () => (el.form.requestSubmit ? el.form.requestSubmit() : el.form.submit())));
    const swReady = () => Promise.race([navigator.serviceWorker.ready, new Promise((_, no) => setTimeout(() => no(new Error('The app\'s service worker didn\'t start. Reload the page and try again.')), 8000))]);
    const pushSub = async () => (await swReady()).pushManager.getSubscription();
    const sha256 = async (text) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))).map((b) => b.toString(16).padStart(2, '0')).join('');
    // Keep the panel's copy current when the browser renews a subscription (at most daily).
    if (pushKey && pushSupported && Notification.permission === 'granted') {
      const last = Number(localStorage.getItem('mh-push-sync') || 0);
      if (Date.now() - last > 86400000) {
        pushSub().then((sub) => {
          if (!sub) return;
          localStorage.setItem('mh-push-sync', String(Date.now()));
          return postJson('/account/notifications/subscribe', { ...sub.toJSON(), sync: true });
        }).catch(() => {});
      }
    }
    const pushCard = $('[data-push-card]');
    if (pushCard && pushCard.dataset.pushKey) {
      const q = (sel) => pushCard.querySelector(sel);
      const status = q('[data-push-status]');
      const on = q('[data-push-on]');
      const off = q('[data-push-off]');
      const err = q('[data-push-error]');
      const level = q('[data-push-level]');
      const show = (el, yes) => { if (el) el.hidden = !yes; };
      const fail = (e) => { err.textContent = e && e.message ? e.message : String(e); show(err, true); on.disabled = false; off.disabled = false; };
      const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
      const refresh = async () => {
        show(err, false);
        if (!pushSupported) {
          status.textContent = ios && !standalone ? 'Not available in the browser on this device.' : 'This browser can\'t show notifications from the panel.';
          show(q('[data-push-ios]'), ios && !standalone);
          show(level.closest('label'), false);
          return;
        }
        if (Notification.permission === 'denied') {
          status.textContent = 'Blocked on this device.';
          show(q('[data-push-blocked]'), true);
          show(level.closest('label'), false);
          return;
        }
        const sub = await pushSub().catch(() => null);
        if (sub) {
          const hash = await sha256(sub.endpoint);
          const row = pushCard.querySelector(`[data-push-endpoint="${hash}"]`);
          if (row) { show(row.querySelector('[data-push-this]'), true); }
          status.textContent = row ? 'On for this device.' : 'On in this browser, but not saved for your account yet.';
          show(on, !row); show(off, !!row); show(level.closest('label'), !row);
        } else {
          status.textContent = 'Off for this device.';
          show(on, true); show(off, false); show(level.closest('label'), true);
        }
      };
      on.addEventListener('click', async () => {
        on.disabled = true;
        try {
          // Must follow the tap directly: Safari only asks inside a user gesture.
          const perm = await Notification.requestPermission();
          if (perm !== 'granted') { await refresh(); on.disabled = false; return; }
          const reg = await swReady();
          let sub = await reg.pushManager.getSubscription();
          if (sub && sub.options && sub.options.applicationServerKey) {
            const have = new Uint8Array(sub.options.applicationServerKey);
            const want = keyBytes(pushCard.dataset.pushKey);
            if (have.length !== want.length || have.some((b, i) => b !== want[i])) { await sub.unsubscribe(); sub = null; }
          }
          sub = sub || await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(pushCard.dataset.pushKey) });
          await postJson('/account/notifications/subscribe', { ...sub.toJSON(), level: level.value });
          localStorage.setItem('mh-push-sync', String(Date.now()));
          location.assign('/account?notifications=on#notifications');
        } catch (e) { fail(e); }
      });
      off.addEventListener('click', async () => {
        off.disabled = true;
        try {
          const sub = await pushSub();
          if (sub) {
            await postJson('/account/notifications/unsubscribe', { endpoint: sub.endpoint });
            await sub.unsubscribe();
          }
          location.reload();
        } catch (e) { fail(e); }
      });
      refresh().catch(fail);
    }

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
        if (ui.form.drop_existing.checked && !(await window.mhConfirm({ title: 'Drop everything in this database before importing?', detail: 'Every table in it is removed first, then the file is imported.', action: 'Drop and import', tone: 'danger' }))) return;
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

    // GhostParse release upload (API email servers): in pieces under the panel's request limit.
    const rel = $('[data-release-upload]');
    if (rel) {
      const csrf = () => { const m = $('meta[name="csrf-token"]'); return m ? m.content : ''; };
      const bar = $('[data-release-bar]', rel), note = $('[data-release-note]', rel), btn = $('button', rel);
      const say = (t, bad) => { note.hidden = false; note.textContent = t; note.classList.toggle('error', !!bad); };
      const post = async (url, body, type) => {
        const res = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json', 'X-CSRF-Token': csrf(), ...(type ? { 'Content-Type': type } : {}) }, body });
        const json = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(json.error || `The panel answered ${res.status}`);
        return json;
      };
      rel.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const file = rel.elements.file.files[0];
        if (!file) return;
        btn.disabled = true; bar.hidden = false;
        try {
          const f = new FormData();
          f.append('name', file.name); f.append('size', String(file.size)); f.append('sha256', rel.elements.sha256.value.trim());
          const start = await post('/email-releases', f);
          const size = start.chunk || Number(rel.dataset.chunk);
          let offset = 0, tries = 0;
          while (offset < file.size) {
            try {
              const r = await post(`/email-releases/${start.id}/chunk?offset=${offset}`, file.slice(offset, offset + size), 'application/octet-stream');
              offset = r.received; tries = 0;
            } catch (e) {
              if (++tries > 4) throw e;
              await new Promise((ok) => setTimeout(ok, 1500 * tries));
            }
            $('span', bar).style.width = `${Math.round(offset / file.size * 100)}%`;
            say(`Uploading… ${Math.round(offset / file.size * 100)}%`);
          }
          say('Checking the package…');
          await post(`/email-releases/${start.id}/complete`, new FormData());
          say('Uploaded and checked.');
          location.reload();
        } catch (e) {
          say(e.message, true); btn.disabled = false;
        }
      });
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
