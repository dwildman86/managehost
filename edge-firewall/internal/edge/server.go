package edge

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/dwildman86/wildye-firewall/internal/config"
	"github.com/dwildman86/wildye-firewall/internal/firewall"
)

// Version is set at build time.
var Version = "dev"

// Server is one edge node.
type Server struct {
	Engine *firewall.Engine
	Events *Events
	Pools  Pools
	Log    *log.Logger

	cfg   atomic.Pointer[config.Config]
	certs atomic.Pointer[map[string]*tls.Certificate]
	// Hosts of sites with their own certificate that it doesn't cover (a site's
	// extra domains): the edge gets theirs from Let's Encrypt, like any other.
	acmeHosts atomic.Pointer[map[string]bool]
	acme      *autocert.Manager
	proxy     *httputil.ReverseProxy
	// Perf: origin response times and statuses since the last report.
	Perf    Perf
	trusted atomic.Pointer[[]netip.Prefix]
	// Now is the clock (tests move it).
	Now func() time.Time
	// PeerClient fetches ACME challenge answers from the other edge nodes.
	PeerClient *http.Client
	loaded     atomic.Int64
}

type ctxKey struct{}

type reqInfo struct {
	site   *config.Site
	ip     netip.Addr
	id     string
	robots bool // robots.txt, to have the AI rules put in front
	start  time.Time
}

// New makes a server from a checked config and the key shared by all edge nodes.
func New(cfg *config.Config, secret []byte, events io.Writer) (*Server, error) {
	s := &Server{
		Engine:     firewall.NewEngine(secret),
		Events:     NewEvents(events),
		Log:        log.New(os.Stderr, "wfw: ", log.LstdFlags),
		Now:        time.Now,
		PeerClient: &http.Client{Timeout: 3 * time.Second},
	}
	s.Engine.OnBan = func(ip netip.Addr, b firewall.BanEntry) {
		s.Events.Add(Event{At: s.Now(), Node: s.Config().Node, IP: ip.String(), Verdict: "ban", Rule: b.Reason, Until: b.Until, Reason: "repeated blocks"})
	}
	if !cfg.ACME.Disabled {
		s.acme = &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Cache:  autocert.DirCache(filepath.Join(cfg.StateDir, "acme")),
			Email:  cfg.ACME.Email,
			HostPolicy: func(_ context.Context, host string) error {
				if s.Config().HasHost(host) || (*s.acmeHosts.Load())[config.NormalHost(host)] {
					return nil
				}
				return fmt.Errorf("wfw: %s isn't a site on this edge", host)
			},
		}
		if cfg.ACME.Directory != "" {
			s.acme.Client = &acme.Client{DirectoryURL: cfg.ACME.Directory}
		}
	}
	s.proxy = &httputil.ReverseProxy{
		Rewrite:        s.rewrite,
		Transport:      roundTripper(s.roundTrip),
		ModifyResponse: s.modifyResponse,
		ErrorHandler:   s.originError,
		ErrorLog:       log.New(io.Discard, "", 0),
		FlushInterval:  -1, // stream as it comes (server-sent events, long downloads)
	}
	if err := s.Apply(cfg); err != nil {
		return nil, err
	}
	if err := s.Engine.Geo.LoadDir(s.GeoDir()); err != nil {
		s.Log.Printf("geo data: %v", err)
	}
	return s, nil
}

// GeoDir is where the country, network and Tor files are kept.
func (s *Server) GeoDir() string { return filepath.Join(s.Config().StateDir, "geo") }

// Config is the config in force.
func (s *Server) Config() *config.Config { return s.cfg.Load() }

// Apply switches to a new config. If any part of it can't be used, nothing
// changes and the old config stays in force.
func (s *Server) Apply(cfg *config.Config) error {
	certs := map[string]*tls.Certificate{}
	acmeHosts := map[string]bool{}
	for _, site := range cfg.Sites {
		if !site.OwnCert() {
			continue
		}
		var c tls.Certificate
		var err error
		if site.CertPEM != "" {
			c, err = tls.X509KeyPair([]byte(site.CertPEM), []byte(site.KeyPEM))
		} else {
			c, err = tls.LoadX509KeyPair(site.CertFile, site.KeyFile)
		}
		if err != nil {
			return fmt.Errorf("site %d certificate: %w", site.ID, err)
		}
		leaf := c.Leaf
		if leaf == nil && len(c.Certificate) > 0 {
			leaf, _ = x509.ParseCertificate(c.Certificate[0])
		}
		for _, h := range site.Hosts {
			if strings.HasPrefix(h, "*.") || leaf == nil || leaf.VerifyHostname(h) == nil {
				certs[h] = &c
			} else {
				acmeHosts[config.NormalHost(h)] = true
			}
		}
	}
	var trusted []netip.Prefix
	for _, p := range cfg.TrustedProxies {
		pf, err := config.ParsePrefix(p)
		if err != nil {
			return err
		}
		trusted = append(trusted, pf)
	}
	if err := s.Pools.Load(cfg); err != nil {
		return err
	}
	if err := s.Engine.Load(cfg); err != nil {
		return err
	}
	s.certs.Store(&certs)
	s.acmeHosts.Store(&acmeHosts)
	s.trusted.Store(&trusted)
	s.cfg.Store(cfg)
	s.loaded.Store(s.Now().Unix())
	return nil
}

// ------------------------------------------------------------------ TLS

// TLSConfig is TLS 1.2 and 1.3 only, with post-quantum key exchange
// (X25519MLKEM768) preferred for every browser that offers it.
func (s *Server) TLSConfig() *tls.Config {
	protos := []string{"h2", "http/1.1"}
	if s.acme != nil {
		protos = append(protos, acme.ALPNProto)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		CipherSuites: []uint16{ // TLS 1.2 only; 1.3's are fixed
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos:     protos,
		GetCertificate: s.getCertificate,
	}
}

func (s *Server) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := config.NormalHost(hello.ServerName)
	if c := (*s.certs.Load())[host]; c != nil {
		return c, nil
	}
	if site := s.Config().SiteFor(host); site != nil && site.OwnCert() && !(*s.acmeHosts.Load())[host] {
		// A name under one of the site's wildcards: the certificate that covers it.
		for _, h := range site.Hosts {
			if c := (*s.certs.Load())[h]; c != nil && (c.Leaf == nil || c.Leaf.VerifyHostname(host) == nil) {
				return c, nil
			}
		}
	}
	if s.acme != nil {
		return s.acme.GetCertificate(hello)
	}
	return nil, fmt.Errorf("no certificate for %q", host)
}

// ------------------------------------------------------------------ requests

func requestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// clientIP is the connection's address, or, from a trusted proxy, the last
// address in X-Forwarded-For that isn't one of ours.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.IPv4Unspecified()
	}
	ip := ap.Addr().Unmap()
	trusted := *s.trusted.Load()
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !isTrusted(ip) {
		return ip
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if a = a.Unmap(); !isTrusted(a) {
			return a
		}
	}
	return ip
}

// ServeHTTP is the HTTPS side: every request a visitor makes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Events.Requests.Add(1)
	now := s.Now()
	cfg := s.Config()
	info := &reqInfo{ip: s.clientIP(r), id: requestID()}
	if strings.HasPrefix(r.URL.Path, firewall.MazePrefix) {
		d := s.Engine.MazeHit(r, info.ip, now)
		info.site = d.Site
		if d.Site == nil {
			writePage(w, http.StatusMisdirectedRequest, pages[http.StatusMisdirectedRequest])
			return
		}
		s.record(r, info, d, now)
		writeMaze(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/.wfw/") {
		s.serveOwn(w, r, info, now)
		return
	}
	d := s.Engine.Decide(r, info.ip, now)
	info.site = d.Site
	site := int64(0)
	if d.Site != nil {
		site = d.Site.ID
	}
	if d.Verdict != firewall.Pass {
		s.record(r, info, d, now)
		if d.Verdict == firewall.Challenged {
			s.challenge(w, r, info, now)
			return
		}
		if d.Verdict == firewall.Maze {
			writeMaze(w, r)
			return
		}
		p := pages[d.Status]
		p.ID = info.id
		writePage(w, d.Status, p)
		return
	}
	s.Events.Count("pass", site)
	if d.Logged {
		s.record(r, info, firewall.Decision{Verdict: "logged", Rule: d.Rule, Reason: d.Reason, Score: d.Score}, now)
	}
	limit := cfg.Limits.MaxBodyBytes
	if d.Site.MaxBodyBytes > 0 {
		limit = d.Site.MaxBodyBytes
	}
	if r.ContentLength > limit {
		p := pages[http.StatusRequestEntityTooLarge]
		p.ID = info.id
		writePage(w, http.StatusRequestEntityTooLarge, p)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	info.robots = d.Site.RobotsAI && r.URL.Path == "/robots.txt" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
	info.start = time.Now()
	s.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, info)))
}

func (s *Server) record(r *http.Request, info *reqInfo, d firewall.Decision, now time.Time) {
	site := int64(0)
	if d.Site != nil {
		site = d.Site.ID
	} else if info.site != nil {
		site = info.site.ID
	}
	uri := r.URL.RequestURI()
	if len(uri) > 300 {
		uri = uri[:300] + "…"
	}
	ua := r.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	s.Events.Add(Event{At: now, Node: s.Config().Node, Site: site, IP: info.ip.String(), Verdict: d.Verdict, Rule: d.Rule, Reason: d.Reason, Score: d.Score,
		Method: r.Method, Host: config.NormalHost(r.Host), URI: uri, UA: ua, ID: info.id})
}

// challenge shows the Under Attack check.
func (s *Server) challenge(w http.ResponseWriter, r *http.Request, info *reqInfo, now time.Time) {
	back := "/"
	if r.Method == http.MethodGet {
		back = r.URL.RequestURI()
	}
	writePage(w, http.StatusServiceUnavailable, page{
		Title:  "Checking your browser",
		Body:   "This site is protecting itself from a flood of traffic. This takes a second or two, then the page opens by itself.",
		ID:     info.id,
		Return: back,
		Puzzle: s.Engine.Checks().NewPuzzle(info.site.ID, info.ip, now),
	})
}

// serveOwn answers the edge's own paths: the challenge script and its answers.
func (s *Server) serveOwn(w http.ResponseWriter, r *http.Request, info *reqInfo, now time.Time) {
	switch r.URL.Path {
	case "/.wfw/challenge.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		io.WriteString(w, challengeJS)
	case "/.wfw/verify":
		cfg := s.Config()
		site := cfg.SiteFor(r.Host)
		if _, banned := s.Engine.Bans.Banned(info.ip, now); banned || site == nil || r.Method != http.MethodPost {
			writePage(w, http.StatusForbidden, page{Title: pages[403].Title, Body: pages[403].Body, ID: info.id})
			return
		}
		if !s.Engine.Limiter.Allow("verify|"+info.ip.String(), config.Rate{PerSecond: 1, Burst: 10}, now) {
			writePage(w, http.StatusTooManyRequests, page{Title: pages[429].Title, Body: pages[429].Body, ID: info.id})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		_ = r.ParseForm()
		t, _ := strconv.ParseInt(r.PostForm.Get("t"), 10, 64)
		back := r.PostForm.Get("return")
		if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.HasPrefix(back, "/\\") || strings.ContainsAny(back, "\r\n") {
			back = "/"
		}
		if s.Engine.Checks().Solved(site.ID, info.ip, r.PostForm.Get("seed"), t, r.PostForm.Get("nonce"), now) {
			v, exp := s.Engine.Checks().Cookie(site.ID, info.ip, now)
			http.SetCookie(w, &http.Cookie{Name: firewall.CookieName, Value: v, Path: "/", Expires: exp, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			s.Events.Count("challenge_passed", site.ID)
		} else {
			s.Events.Count("challenge_failed", site.ID)
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, back, http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}

// ------------------------------------------------------------------ proxying

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (s *Server) roundTrip(r *http.Request) (*http.Response, error) {
	info, _ := r.Context().Value(ctxKey{}).(*reqInfo)
	if info == nil || info.site == nil {
		return nil, errors.New("no site")
	}
	pool := s.Pools.For(info.site.ID)
	if pool == nil {
		return nil, errors.New("no origins")
	}
	return pool.RoundTrip(r)
}

// rewrite passes on the visitor's request: the Host they asked for, who they
// are, and the key that tells the origin it came through the edge. Any
// X-Forwarded-* the visitor sent is dropped by ReverseProxy before this runs.
func (s *Server) rewrite(pr *httputil.ProxyRequest) {
	info := pr.In.Context().Value(ctxKey{}).(*reqInfo)
	pr.Out.URL.Scheme = "https"
	pr.Out.URL.Host = pr.In.Host
	pr.Out.Host = pr.In.Host
	h := pr.Out.Header
	h.Set("X-Forwarded-For", info.ip.String())
	h.Set("X-Real-IP", info.ip.String())
	// Servers set up for Cloudflare read the visitor's address from this one
	// (nginx real_ip, trusting the edge's address); always ours, never the visitor's.
	h.Set("CF-Connecting-IP", info.ip.String())
	h.Set("X-Forwarded-Proto", "https")
	h.Set("X-Forwarded-Host", pr.In.Host)
	h.Set("X-WFW-Request-Id", info.id)
	h.Del("X-WFW-Key")
	if info.robots {
		h.Del("Accept-Encoding") // so robots.txt comes back as plain text to add to
	}
	if k := s.Config().OriginKey; k != "" {
		h.Set("X-WFW-Key", k)
	}
	// The pass cookie is the edge's business, not the site's.
	if cs := pr.In.Cookies(); len(cs) > 0 {
		h.Del("Cookie")
		var keep []string
		for _, c := range cs {
			if c.Name != firewall.CookieName {
				keep = append(keep, c.Name+"="+c.Value)
			}
		}
		if len(keep) > 0 {
			h.Set("Cookie", strings.Join(keep, "; "))
		}
	}
}

func (s *Server) modifyResponse(resp *http.Response) error {
	info, _ := resp.Request.Context().Value(ctxKey{}).(*reqInfo)
	h := resp.Header
	h.Set("Server", "WILDYE")
	if info != nil && !info.start.IsZero() {
		s.Perf.Observe(time.Since(info.start), resp.StatusCode)
	}
	if info != nil {
		h.Set("X-WFW-Request-Id", info.id)
		if info.site != nil && info.site.HSTS && h.Get("Strict-Transport-Security") == "" {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if info.robots {
			return addRobotsAI(resp)
		}
	}
	return nil
}

// addRobotsAI puts the AI rules in front of the site's robots.txt, or serves
// them alone when the site has none.
func addRobotsAI(resp *http.Response) error {
	own := ""
	switch {
	case resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Encoding") == "":
		b, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		resp.Body.Close()
		if err != nil {
			return err
		}
		own = string(b)
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		resp.Body.Close()
		resp.StatusCode, resp.Status = http.StatusOK, "200 OK"
	default:
		return nil // a redirect, an error or something we can't read: leave it
	}
	body := robotsAI() + own
	if resp.Request.Method == http.MethodHead {
		resp.Body = io.NopCloser(strings.NewReader(""))
	} else {
		resp.Body = io.NopCloser(strings.NewReader(body))
	}
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp.Header.Del("ETag")
	return nil
}

func (s *Server) originError(w http.ResponseWriter, r *http.Request, err error) {
	info, _ := r.Context().Value(ctxKey{}).(*reqInfo)
	s.Perf.Error()
	id, site := "", int64(0)
	if info != nil {
		id = info.id
		if info.site != nil {
			site = info.site.ID
		}
	}
	status := http.StatusBadGateway
	var tooBig *http.MaxBytesError
	var ne net.Error
	switch {
	case errors.As(err, &tooBig):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, context.Canceled):
		return // the visitor went away
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		status = http.StatusGatewayTimeout
	}
	s.Events.Count("origin_error", site)
	p := pages[status]
	p.ID = id
	writePage(w, status, p)
}

// ------------------------------------------------------------------ port 80

// HTTPHandler answers port 80: Let's Encrypt's checks (asking the other edge
// nodes for answers this one doesn't have), and a redirect to HTTPS for the
// rest.
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			s.acmeChallenge(w, r)
			return
		}
		ip := s.clientIP(r)
		if _, banned := s.Engine.Bans.Banned(ip, s.Now()); banned {
			writePage(w, http.StatusForbidden, page{Title: pages[403].Title, Body: pages[403].Body, ID: requestID()})
			return
		}
		if s.Config().SiteFor(r.Host) == nil {
			writePage(w, http.StatusMisdirectedRequest, page{Title: pages[421].Title, Body: pages[421].Body, ID: requestID()})
			return
		}
		http.Redirect(w, r, "https://"+config.NormalHost(r.Host)+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}

const peerHeader = "X-WFW-Peer"

func (s *Server) acmeChallenge(w http.ResponseWriter, r *http.Request) {
	if s.acme != nil {
		rec := httptest.NewRecorder()
		s.acme.HTTPHandler(http.NotFoundHandler()).ServeHTTP(rec, r)
		if rec.Code == http.StatusOK {
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(http.StatusOK)
			w.Write(rec.Body.Bytes())
			return
		}
	}
	// Not ours: Let's Encrypt may be checking a certificate another edge
	// node asked for, since the name points at all of them.
	if r.Header.Get(peerHeader) == "" {
		for _, peer := range s.Config().Peers {
			req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+peer+r.URL.Path, nil)
			if err != nil {
				continue
			}
			req.Host = r.Host
			req.Header.Set(peerHeader, "1")
			resp, err := s.PeerClient.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				w.Header().Set("Content-Type", "text/plain")
				w.Write(body)
				return
			}
		}
	}
	http.NotFound(w, r)
}

// ------------------------------------------------------------------ admin

// AdminHandler is for the node's own machine: health, counters, recent
// events, bans and each site's state. It listens on localhost only.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(v)
	}
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"ok": true, "node": s.Config().Node, "version": Version, "sites": len(s.Config().Sites), "config_loaded": time.Unix(s.loaded.Load(), 0).UTC()})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.Events.Prometheus(w, s.Config().Node)
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 || n > 500 {
			n = 100
		}
		js(w, s.Events.Recent(n))
	})
	mux.HandleFunc("/bans", func(w http.ResponseWriter, r *http.Request) { js(w, s.Engine.Bans.List(s.Now())) })
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) { js(w, s.Status()) })
	return mux
}

// SiteStatus is one site's state on this node.
type SiteStatus struct {
	ID          int64           `json:"id"`
	Hosts       []string        `json:"hosts"`
	Mode        string          `json:"mode"`
	UnderAttack string          `json:"under_attack,omitempty"` // manual or auto
	Origins     map[string]bool `json:"origins"`
}

func (s *Server) Status() []SiteStatus {
	cfg := s.Config()
	pools := s.Pools.All()
	out := make([]SiteStatus, 0, len(cfg.Sites))
	for i := range cfg.Sites {
		site := &cfg.Sites[i]
		st := SiteStatus{ID: site.ID, Hosts: site.Hosts, Mode: site.Mode}
		if on, how := s.Engine.UnderAttack(site); on {
			st.UnderAttack = how
		}
		if p := pools[site.ID]; p != nil {
			st.Origins = p.Health()
		}
		out = append(out, st)
	}
	return out
}

// ------------------------------------------------------------------ running

// Tick does the once-a-second work: floods on and off.
func (s *Server) Tick(now time.Time) {
	cfg := s.Config()
	on, off := s.Engine.Flood.Check(cfg.Sites, now)
	for _, id := range on {
		s.Events.Add(Event{At: now, Node: cfg.Node, Site: id, Verdict: "attack_on", Reason: "flood: Under Attack mode switched on"})
	}
	for _, id := range off {
		s.Events.Add(Event{At: now, Node: cfg.Node, Site: id, Verdict: "attack_off", Reason: "flood over"})
	}
}

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	cfg := s.Config()
	lim := cfg.Limits
	tlsLn, err := net.Listen("tcp", cfg.ListenHTTPS)
	if err != nil {
		return err
	}
	httpLn, err := net.Listen("tcp", cfg.ListenHTTP)
	if err != nil {
		return err
	}
	adminLn, err := net.Listen("tcp", cfg.ListenAdmin)
	if err != nil {
		return err
	}
	mk := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: time.Duration(lim.HeaderTimeoutS) * time.Second,
			IdleTimeout:       time.Duration(lim.IdleTimeoutS) * time.Second,
			MaxHeaderBytes:    lim.MaxHeaderBytes,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
	}
	main, plain, admin := mk(s), mk(s.HTTPHandler()), mk(s.AdminHandler())
	main.TLSConfig = s.TLSConfig()
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	serve := func(f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
	}
	serve(func() error { return main.ServeTLS(PerIPLimit(tlsLn, lim.ConnsPerIP), "", "") })
	serve(func() error { return plain.Serve(PerIPLimit(httpLn, lim.ConnsPerIP)) })
	serve(func() error { return admin.Serve(adminLn) })
	s.Log.Printf("edge %s %s serving %d sites on %s and %s", cfg.Node, Version, len(cfg.Sites), cfg.ListenHTTPS, cfg.ListenHTTP)

	second := time.NewTicker(time.Second)
	defer second.Stop()
	tick := 0
	for {
		select {
		case <-ctx.Done():
			shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for _, srv := range []*http.Server{main, plain, admin} {
				srv.Shutdown(shut)
			}
			wg.Wait()
			return nil
		case err := <-errs:
			return err
		case now := <-second.C:
			tick++
			s.Tick(now)
			if tick%10 == 0 {
				for _, p := range s.Pools.All() {
					go p.Check(ctx)
				}
			}
			if tick%60 == 0 {
				s.Engine.Limiter.Prune(now, 10*time.Minute)
				s.Engine.Bans.Prune(now)
			}
		}
	}
}

// LoadSecret reads the key every edge node shares, or makes one for a node
// on its own (ManageHost gives every node the same one).
func LoadSecret(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		k := strings.TrimSpace(string(b))
		if len(k) < 32 {
			return nil, fmt.Errorf("%s: the key must be at least 32 characters", path)
		}
		return []byte(k), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	key := hex.EncodeToString(k)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		return nil, err
	}
	return []byte(key), nil
}
