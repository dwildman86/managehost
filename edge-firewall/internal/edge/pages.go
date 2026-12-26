package edge

import (
	"html/template"
	"net/http"
	"strconv"
)

// The pages visitors see when the edge answers for the site: plain, with no
// outside resources, and without saying which rule fired (that's in the log).

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>{{.Title}}</title>
<style>
:root{color-scheme:light dark;--bg:#f5f6f4;--card:#fff;--text:#12161a;--muted:#5f6873;--accent:#2c7a1f}
@media (prefers-color-scheme:dark){:root{--bg:#0a0c0f;--card:#111419;--text:#eef1f4;--muted:#8b939e;--accent:#9fe870}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:34rem;margin:1.5rem;padding:2rem 2.2rem;background:var(--card);border-radius:16px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
h1{font-size:1.45rem;line-height:1.2;letter-spacing:-.01em;margin:0 0 .6rem}
p{margin:.5rem 0;color:var(--muted)}.ref{font:13px ui-monospace,Menlo,monospace;margin-top:1.4rem}
.bar{height:4px;border-radius:2px;background:color-mix(in srgb,var(--accent) 20%,transparent);overflow:hidden;margin-top:1.2rem}
.bar span{display:block;height:100%;width:0;background:var(--accent);transition:width .3s}
footer{margin-top:1.4rem;font-size:13px;color:var(--muted)}
</style>
{{if .Puzzle}}<script src="/.wfw/challenge.js" defer></script>{{end}}
</head><body><main{{if .Puzzle}} data-wfw-seed="{{.Puzzle.Seed}}" data-wfw-t="{{.Puzzle.Time}}" data-wfw-d="{{.Puzzle.Difficulty}}" data-wfw-return="{{.Return}}"{{end}}>
<h1>{{.Title}}</h1>
<p>{{.Body}}</p>
{{if .Puzzle}}<div class="bar" aria-hidden="true"><span data-wfw-bar></span></div>
<noscript><p>This check needs JavaScript. Turn it on and reload the page.</p></noscript>{{end}}
<p class="ref">Reference: {{.ID}}</p>
<footer>Protected by WILDYE firewall</footer>
</main></body></html>`))

type page struct {
	Title, Body, ID, Return string
	Puzzle                  any
}

func writePage(w http.ResponseWriter, status int, p page) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		h.Set("Retry-After", strconv.Itoa(30))
	}
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, p)
}

var pages = map[int]page{
	http.StatusForbidden:             {Title: "Access denied", Body: "This request was blocked because it looked like an attack. If you think that's a mistake, contact the site's owner and give them the reference below."},
	http.StatusTooManyRequests:       {Title: "Slow down", Body: "Too many requests have come from your connection in a short time. Wait a minute and try again."},
	http.StatusMisdirectedRequest:    {Title: "Site not found", Body: "This address isn't served here."},
	http.StatusBadGateway:            {Title: "The site isn't answering", Body: "Its servers can't be reached right now. Try again in a few minutes."},
	http.StatusGatewayTimeout:        {Title: "The site is taking too long", Body: "Its servers didn't answer in time. Try again in a few minutes."},
	http.StatusRequestEntityTooLarge: {Title: "Too large", Body: "What you sent is larger than this site accepts."},
}

// challengeJS works the Under Attack puzzle: find a nonce whose SHA-256 with
// the seed starts with enough zero bits, then post it back.
const challengeJS = `(function () {
  'use strict';
  var m = document.querySelector('[data-wfw-seed]');
  if (!m || !window.crypto || !crypto.subtle) return;
  var seed = m.getAttribute('data-wfw-seed'), t = m.getAttribute('data-wfw-t');
  var need = parseInt(m.getAttribute('data-wfw-d'), 10), back = m.getAttribute('data-wfw-return') || '/';
  var bar = document.querySelector('[data-wfw-bar]'), enc = new TextEncoder(), n = 0, expect = Math.pow(2, need);
  function zeros(buf) {
    var b = new Uint8Array(buf), z = 0;
    for (var i = 0; i < b.length; i++) {
      if (b[i] === 0) { z += 8; continue; }
      return z + Math.clz32(b[i]) - 24;
    }
    return z;
  }
  function batch() {
    var jobs = [];
    for (var i = 0; i < 256; i++) jobs.push(crypto.subtle.digest('SHA-256', enc.encode(seed + (n + i))));
    return Promise.all(jobs).then(function (hs) {
      for (var i = 0; i < hs.length; i++) if (zeros(hs[i]) >= need) return String(n + i);
      n += hs.length;
      if (bar) bar.style.width = Math.min(95, 100 * n / expect) + '%';
      return batch();
    });
  }
  batch().then(function (nonce) {
    if (bar) bar.style.width = '100%';
    var f = document.createElement('form');
    f.method = 'POST';
    f.action = '/.wfw/verify';
    [['seed', seed], ['t', t], ['nonce', nonce], ['return', back]].forEach(function (p) {
      var i = document.createElement('input');
      i.type = 'hidden'; i.name = p[0]; i.value = p[1];
      f.appendChild(i);
    });
    document.body.appendChild(f);
    f.submit();
  });
})();
`
