package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dwildman86/wildye-firewall/internal/config"
	"github.com/dwildman86/wildye-firewall/internal/firewall"
)

// certFor makes a self-signed certificate for the test domains and writes it out.
func certFor(t *testing.T, dir string, hosts ...string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	c, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(c)
	return
}

type rig struct {
	t      *testing.T
	srv    *Server
	edge   *httptest.Server
	origin *httptest.Server
	seen   chan *http.Request
	client *http.Client
	pool   *x509.CertPool
	dir    string
}

func newRig(t *testing.T, siteExtra string, origins ...string) *rig {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile, pool := certFor(t, dir, "shop.test", "www.shop.test")
	r := &rig{t: t, seen: make(chan *http.Request, 10), pool: pool, dir: dir}

	// The site's own server: HTTPS with the same certificate, and it says what it received.
	r.origin = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(strings.NewReader(string(body)))
		r.seen <- req
		w.Header().Set("X-Origin", "yes")
		fmt.Fprintf(w, "hello from the origin: %s %s %s", req.Method, req.URL.Path, body)
	}))
	cert, _ := tls.LoadX509KeyPair(certFile, keyFile)
	r.origin.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	r.origin.StartTLS()
	t.Cleanup(r.origin.Close)
	if len(origins) == 0 {
		origins = []string{r.origin.Listener.Addr().String()}
	}
	for i, o := range origins {
		if o == "ORIGIN" {
			origins[i] = r.origin.Listener.Addr().String()
		}
	}
	list, _ := json.Marshal(origins)
	cfg, err := config.Parse([]byte(fmt.Sprintf(`{
	  "node": "edge-test-1", "state_dir": %q, "origin_key": "origin-key-123",
	  "acme": {"disabled": true},
	  "autoban": {"strikes": 50},
	  "sites": [{"id": 7, "hosts": ["shop.test", "www.shop.test"], "origins": %s,
	    "origin_ca_file": %q, "cert_file": %q, "key_file": %q, "hsts": true,
	    "managed": {"enabled": true}%s}]
	}`, dir, list, certFile, certFile, keyFile, siteExtra)))
	if err != nil {
		t.Fatal(err)
	}
	r.srv, err = New(cfg, []byte("0123456789abcdef0123456789abcdef"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	r.srv.Engine.Challenge.Difficulty = 8
	r.edge = httptest.NewUnstartedServer(r.srv)
	r.edge.TLS = r.srv.TLSConfig()
	r.edge.StartTLS()
	t.Cleanup(r.edge.Close)
	r.client = r.clientWith(&tls.Config{RootCAs: pool, ServerName: "shop.test"})
	return r
}

func (r *rig) clientWith(tc *tls.Config) *http.Client {
	addr := r.edge.Listener.Addr().String()
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tc,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
}

func (r *rig) get(path string, h ...string) (*http.Response, string) {
	req, _ := http.NewRequest("GET", "https://shop.test"+path, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 test browser")
	for i := 0; i+1 < len(h); i += 2 {
		req.Header.Set(h[i], h[i+1])
	}
	return r.do(req)
}

func (r *rig) do(req *http.Request) (*http.Response, string) {
	r.t.Helper()
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestPostQuantumTLS(t *testing.T) {
	r := newRig(t, "")
	// A client that offers nothing but the post-quantum hybrid still connects.
	pq := r.clientWith(&tls.Config{RootCAs: r.pool, ServerName: "shop.test", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	resp, err := pq.Get("https://shop.test/")
	if err != nil {
		t.Fatalf("post-quantum only client: %v", err)
	}
	resp.Body.Close()
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version %x", resp.TLS.Version)
	}
	<-r.seen
	// Old TLS is refused.
	old := r.clientWith(&tls.Config{RootCAs: r.pool, ServerName: "shop.test", MaxVersion: tls.VersionTLS11})
	if _, err := old.Get("https://shop.test/"); err == nil {
		t.Fatal("TLS 1.1 accepted")
	}
	// A name the edge doesn't serve gets no certificate.
	other := r.clientWith(&tls.Config{RootCAs: r.pool, ServerName: "other.test"})
	if _, err := other.Get("https://other.test/"); err == nil {
		t.Fatal("served an unknown name")
	}
}

func TestProxiesToTheOriginWithTheVisitorsDetails(t *testing.T) {
	r := newRig(t, "")
	req, _ := http.NewRequest("POST", "https://www.shop.test/basket/add?item=4", strings.NewReader("qty=2"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 test browser")
	req.Header.Set("X-Forwarded-For", "6.6.6.6") // a visitor can't claim to be someone else
	req.Header.Set("CF-Connecting-IP", "6.6.6.6")
	req.Header.Set("X-WFW-Key", "guessed") // or pretend to be the edge
	req.AddCookie(&http.Cookie{Name: "session", Value: "abc"})
	req.AddCookie(&http.Cookie{Name: firewall.CookieName, Value: "x"})
	resp, body := r.do(req)
	if resp.StatusCode != 200 || body != "hello from the origin: POST /basket/add qty=2" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	got := <-r.seen
	if got.Host != "www.shop.test" {
		t.Errorf("Host %q", got.Host)
	}
	if got.Header.Get("X-Forwarded-For") != "127.0.0.1" || got.Header.Get("X-Real-IP") != "127.0.0.1" || got.Header.Get("CF-Connecting-IP") != "127.0.0.1" {
		t.Errorf("forwarded for %q / %q", got.Header.Get("X-Forwarded-For"), got.Header.Get("X-Real-IP"))
	}
	if got.Header.Get("X-WFW-Key") != "origin-key-123" || got.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("key %q proto %q", got.Header.Get("X-WFW-Key"), got.Header.Get("X-Forwarded-Proto"))
	}
	if c := got.Header.Get("Cookie"); c != "session=abc" {
		t.Errorf("cookies to origin: %q", c)
	}
	if resp.Header.Get("Server") != "WILDYE" || resp.Header.Get("Strict-Transport-Security") == "" || resp.Header.Get("X-Origin") != "yes" {
		t.Errorf("response headers: %v", resp.Header)
	}
	if got.Header.Get("X-WFW-Request-Id") == "" || got.Header.Get("X-WFW-Request-Id") != resp.Header.Get("X-WFW-Request-Id") {
		t.Error("request id")
	}
}

func TestBlocksAndRecords(t *testing.T) {
	r := newRig(t, "")
	resp, body := r.get("/.git/config")
	if resp.StatusCode != 403 || !strings.Contains(body, "Access denied") || strings.Contains(body, "WFW-SENSITIVE") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	select {
	case <-r.seen:
		t.Fatal("blocked request reached the origin")
	default:
	}
	ev := r.srv.Events.Recent(1)
	if len(ev) != 1 || ev[0].Verdict != "block" || ev[0].Rule != "WFW-SENSITIVE" || ev[0].Site != 7 || ev[0].URI != "/.git/config" || ev[0].Node != "edge-test-1" {
		t.Fatalf("event %+v", ev)
	}
	if !strings.Contains(body, ev[0].ID) {
		t.Error("the page's reference isn't the event's")
	}
	if n := r.srv.Events.Counts()["7|block"]; n != 1 {
		t.Errorf("count %d", n)
	}
}

func TestUnderAttackChallengeInABrowser(t *testing.T) {
	r := newRig(t, `, "mode": "under_attack"`)
	resp, body := r.get("/products?page=2")
	if resp.StatusCode != 503 || !strings.Contains(body, "Checking your browser") {
		t.Fatalf("%d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Error("challenge page without a CSP")
	}
	attr := func(name string) string {
		m := regexp.MustCompile(name + `="([^"]*)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no %s in page", name)
		}
		return m[1]
	}
	seed, ts, back := attr("data-wfw-seed"), attr("data-wfw-t"), attr("data-wfw-return")
	d, _ := strconv.Atoi(attr("data-wfw-d"))
	if back != "/products?page=2" {
		t.Errorf("return %q", back)
	}
	js, _ := r.get("/.wfw/challenge.js")
	if js.StatusCode != 200 || js.Header.Get("Content-Type") != "text/javascript; charset=utf-8" {
		t.Fatal("challenge script")
	}
	nonce := 0
	for ; firewall.LeadingZeroBits(sha256.Sum256([]byte(seed+strconv.Itoa(nonce)))) < d; nonce++ {
	}
	post := func(nonce, back string) *http.Response {
		form := url.Values{"seed": {seed}, "t": {ts}, "nonce": {nonce}, "return": {back}}
		req, _ := http.NewRequest("POST", "https://shop.test/.wfw/verify", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, _ := r.do(req)
		return resp
	}
	// A wrong answer gets no pass; an open redirect isn't followed.
	if resp := post("wrong-answer", "//evil.test/"); len(resp.Cookies()) != 0 || resp.Header.Get("Location") != "/" {
		t.Fatalf("wrong answer: %v %s", resp.Cookies(), resp.Header.Get("Location"))
	}
	resp = post(strconv.Itoa(nonce), back)
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/products?page=2" || len(resp.Cookies()) != 1 {
		t.Fatalf("verify: %d %s %v", resp.StatusCode, resp.Header.Get("Location"), resp.Cookies())
	}
	c := resp.Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.Name != firewall.CookieName {
		t.Fatalf("cookie %+v", c)
	}
	resp, body = r.get("/products?page=2", "Cookie", c.Name+"="+c.Value)
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "hello from the origin") {
		t.Fatalf("after passing: %d", resp.StatusCode)
	}
}

func TestOriginFailover(t *testing.T) {
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	r := newRig(t, "", deadAddr, "ORIGIN")
	for i := 0; i < 4; i++ {
		if resp, _ := r.get("/"); resp.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
		<-r.seen
	}
	if r.srv.Pools.For(7).Health()[deadAddr] {
		t.Error("dead origin still marked up")
	}
	// With nothing left, visitors get a clear page.
	r2 := newRig(t, "", deadAddr)
	resp, body := r2.get("/")
	if resp.StatusCode != 502 || !strings.Contains(body, "answering") {
		t.Fatalf("%d", resp.StatusCode)
	}
}

func TestBodyLimit(t *testing.T) {
	r := newRig(t, `, "max_body_bytes": 1000`)
	req, _ := http.NewRequest("POST", "https://shop.test/upload", strings.NewReader(strings.Repeat("a", 5000)))
	req.Header.Set("Content-Type", "application/octet-stream")
	if resp, _ := r.do(req); resp.StatusCode != 413 {
		t.Fatalf("%d", resp.StatusCode)
	}
}

func TestPort80RedirectsAndSharesACMEAnswers(t *testing.T) {
	r := newRig(t, "")
	h := r.srv.HTTPHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://shop.test/a?b=1", nil))
	if rec.Code != 308 || rec.Header().Get("Location") != "https://shop.test/a?b=1" {
		t.Fatalf("redirect %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://elsewhere.test/", nil))
	if rec.Code != 421 {
		t.Fatalf("unknown host %d", rec.Code)
	}
	// Another node holds the answer to Let's Encrypt's check.
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get(peerHeader) != "1" || req.Host != "shop.test" || req.URL.Path != "/.well-known/acme-challenge/tok" {
			http.NotFound(w, req)
			return
		}
		io.WriteString(w, "tok.thumbprint")
	}))
	defer peer.Close()
	cfg := *r.srv.Config()
	cfg.Peers = []string{strings.TrimPrefix(peer.URL, "http://")}
	r.srv.cfg.Store(&cfg)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://shop.test/.well-known/acme-challenge/tok", nil))
	if rec.Code != 200 || rec.Body.String() != "tok.thumbprint" {
		t.Fatalf("peer answer: %d %q", rec.Code, rec.Body.String())
	}
	// A request from a peer is never passed on again (no loops).
	rec = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://shop.test/.well-known/acme-challenge/tok", nil)
	req.Header.Set(peerHeader, "1")
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("peer loop: %d", rec.Code)
	}
}

func TestAdminPages(t *testing.T) {
	r := newRig(t, "")
	r.get("/.env")
	h := r.srv.AdminHandler()
	for path, want := range map[string]string{"/health": `"node": "edge-test-1"`, "/metrics": `wfw_verdicts_total{node="edge-test-1",site="7",verdict="block"} 1`, "/events": "WFW-SENSITIVE", "/status": `"under_attack"`} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if path == "/status" {
			if strings.Contains(rec.Body.String(), want) {
				t.Errorf("/status: site shown under attack")
			}
			continue
		}
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: no %q in %s", path, want, rec.Body.String())
		}
	}
}

func TestBadConfigKeepsTheOldOne(t *testing.T) {
	r := newRig(t, "")
	before := r.srv.Config()
	bad := *before
	bad.Sites = append([]config.Site(nil), before.Sites...)
	bad.Sites[0].CertFile = filepath.Join(r.dir, "missing.pem")
	if err := r.srv.Apply(&bad); err == nil {
		t.Fatal("applied a config whose certificate is missing")
	}
	if r.srv.Config() != before {
		t.Fatal("config changed")
	}
	if resp, _ := r.get("/"); resp.StatusCode != 200 {
		t.Fatal("stopped serving")
	}
}

func TestConnectionsPerAddress(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	lim := PerIPLimit(ln, 2)
	defer lim.Close()
	accepted := make(chan net.Conn, 5)
	go func() {
		for {
			c, err := lim.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var conns []net.Conn
	for i := 0; i < 3; i++ {
		c, _ := net.Dial("tcp", ln.Addr().String())
		conns = append(conns, c)
	}
	a, b := <-accepted, <-accepted
	// The third is closed by the edge: reading it ends at once.
	conns[2].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conns[2].Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("third connection: %v", err)
	}
	// Closing one makes room.
	a.Close()
	time.Sleep(50 * time.Millisecond)
	c4, _ := net.Dial("tcp", ln.Addr().String())
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("no room after a close")
	}
	b.Close()
	c4.Close()
	for _, c := range conns {
		c.Close()
	}
}

func TestPassWorksOnEveryEdgeWithTheSharedKey(t *testing.T) {
	a := newRig(t, `, "mode": "under_attack"`)
	b := newRig(t, `, "mode": "under_attack"`)
	for _, r := range []*rig{a, b} {
		cfg := *r.srv.Config()
		cfg.ChallengeSecret = strings.Repeat("ab", 32)
		if err := r.srv.Apply(&cfg); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	ip := netip.MustParseAddr("127.0.0.1")
	v, _ := a.srv.Engine.Checks().Cookie(7, ip, now)
	if !b.srv.Engine.Checks().Passed(7, ip, v, now) {
		t.Fatal("a pass from one edge isn't accepted by another")
	}
	resp, body := b.get("/", "Cookie", firewall.CookieName+"="+v)
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "hello from the origin") {
		t.Fatalf("other edge: %d", resp.StatusCode)
	}
}

func TestWildcardCertificateFromTheConfig(t *testing.T) {
	r := newRig(t, "")
	certFile, keyFile, pool := certFor(t, t.TempDir(), "desk.test", "*.desk.test")
	certPEM, _ := os.ReadFile(certFile)
	keyPEM, _ := os.ReadFile(keyFile)
	cfg := *r.srv.Config()
	cfg.Sites = append(append([]config.Site(nil), cfg.Sites...), config.Site{ID: 8, Hosts: []string{"desk.test", "*.desk.test"}, Origins: cfg.Sites[0].Origins,
		OriginServerName: "shop.test", OriginCAFile: cfg.Sites[0].OriginCAFile, Mode: config.ModeNormal, CertPEM: string(certPEM), KeyPEM: string(keyPEM)})
	b, _ := json.Marshal(cfg)
	parsed, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.srv.Apply(parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.HasHost("acme.desk.test") {
		t.Error("the edge would ask Let's Encrypt for a name its wildcard covers")
	}
	for _, host := range []string{"desk.test", "acme.desk.test", "other.desk.test"} {
		c, err := r.srv.getCertificate(&tls.ClientHelloInfo{ServerName: host})
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool}); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	if _, err := r.srv.getCertificate(&tls.ClientHelloInfo{ServerName: "a.b.desk.test"}); err == nil {
		t.Error("a wildcard covers one level only")
	}
	half := *parsed
	half.Sites = append([]config.Site(nil), parsed.Sites...)
	half.Sites[1].KeyPEM = ""
	b, _ = json.Marshal(half)
	if _, err := config.Parse(b); err == nil {
		t.Error("cert_pem without key_pem accepted")
	}
}

func TestOriginTimesAreMeasured(t *testing.T) {
	r := newRig(t, "")
	for i := 0; i < 3; i++ {
		if resp, _ := r.get("/"); resp.StatusCode != 200 {
			t.Fatal("not served")
		}
	}
	p := r.srv.Perf.Take()
	if p.Responses != 3 || p.Status["2xx"] != 3 || p.P95Ms < 0 || p.P95Ms < p.P50Ms { // a local origin can answer in under 0.1ms
		t.Fatalf("%+v", p)
	}
	if again := r.srv.Perf.Take(); again.Responses != 0 {
		t.Fatal("not started again")
	}
}

func TestOriginCAFromTheConfig(t *testing.T) {
	r := newRig(t, "")
	caPEM, _ := os.ReadFile(r.srv.Config().Sites[0].OriginCAFile)
	apply := func(pem string) {
		cfg := *r.srv.Config()
		cfg.Sites = append([]config.Site(nil), cfg.Sites...)
		cfg.Sites[0].OriginCAFile = ""
		cfg.Sites[0].OriginCAPEM = pem
		b, _ := json.Marshal(cfg)
		parsed, err := config.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.srv.Apply(parsed); err != nil {
			t.Fatal(err)
		}
	}
	apply(string(caPEM))
	resp, body := r.get("/")
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "hello from the origin") {
		t.Fatalf("origin CA sent in the config isn't trusted: %d %s", resp.StatusCode, body)
	}
	other, _, _ := certFor(t, t.TempDir(), "elsewhere.test")
	otherPEM, _ := os.ReadFile(other)
	apply(string(otherPEM))
	if resp, _ := r.get("/"); resp.StatusCode < 500 {
		t.Fatalf("an origin certificate from another CA was accepted: %d", resp.StatusCode)
	}
}

// nginx answers 421 when a request for www.shop.test arrives on a connection
// opened for shop.test and they're separate servers: each name gets its own.
func TestOriginConnectionsNameTheHostAsked(t *testing.T) {
	r := newRig(t, "")
	var mu sync.Mutex
	var sni []string
	r.origin.Config.ConnState = nil
	r.origin.TLS.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		sni = append(sni, h.ServerName)
		mu.Unlock()
		return nil, nil
	}
	for _, host := range []string{"shop.test", "www.shop.test", "shop.test", "www.shop.test"} {
		req, _ := http.NewRequest("GET", "https://"+host+"/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 test browser")
		resp, _ := r.do(req)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", host, resp.StatusCode)
		}
		if got := (<-r.seen).Host; got != host {
			t.Fatalf("origin got Host %q for %s", got, host)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(sni, ",") != "shop.test,www.shop.test" {
		t.Fatalf("connections named %v: one each, reused", sni)
	}
}

// A site's extra domain that its own certificate doesn't cover: the edge never
// serves the wrong certificate for it, and may ask Let's Encrypt for its own.
func TestExtraHostsGetTheirOwnCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, _ := certFor(t, dir, "shop.test", "www.shop.test")
	cfg, err := config.Parse([]byte(fmt.Sprintf(`{
	  "node": "edge-test-1", "state_dir": %q, "origin_key": "origin-key-123",
	  "acme": {"email": "ops@example.test", "directory": "http://127.0.0.1:1/directory"},
	  "sites": [{"id": 7, "hosts": ["shop.test", "www.shop.test", "shop-old.test"], "origins": ["127.0.0.1:1"],
	    "cert_file": %q, "key_file": %q}]
	}`, dir, certFile, keyFile)))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, []byte("0123456789abcdef0123456789abcdef"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	c, err := srv.getCertificate(&tls.ClientHelloInfo{ServerName: "www.shop.test"})
	if err != nil || c.Leaf.VerifyHostname("www.shop.test") != nil {
		t.Fatalf("the site's own certificate for its own name: %v", err)
	}
	for host, want := range map[string]bool{"shop-old.test": true, "shop.test": false, "elsewhere.test": false} {
		if got := srv.acme.HostPolicy(context.Background(), host) == nil; got != want {
			t.Fatalf("Let's Encrypt for %s: %v, want %v", host, got, want)
		}
	}
	// Without Let's Encrypt (a test edge), no certificate rather than one for another name.
	cfg.ACME.Disabled = true
	srv2, err := New(cfg, []byte("0123456789abcdef0123456789abcdef"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := srv2.getCertificate(&tls.ClientHelloInfo{ServerName: "shop-old.test"}); err == nil {
		t.Fatalf("served %v for shop-old.test", c.Leaf.DNSNames)
	}
}
