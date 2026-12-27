package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dwildman86/wildye-firewall/internal/config"
	"github.com/dwildman86/wildye-firewall/internal/edge"
)

var key = []byte("node-key-0123456789abcdef0123456789")

// fakePanel plays ManageHost: it checks each request's signature, serves a
// signed config, and keeps the reports.
type fakePanel struct {
	mu      sync.Mutex
	config  string
	badSig  bool
	reports []Report
	refused int
	fail    bool
	data    map[string][]byte
	served  int
	build   []byte
	builds  int
}

func (p *fakePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	t, _ := strconv.ParseInt(r.Header.Get("X-WFW-Time"), 10, 64)
	if r.Header.Get("X-WFW-Node") != "edge-1" || !Verify(key, r.Method, r.URL.EscapedPath(), t, body, r.Header.Get("X-WFW-Signature"), time.Now()) {
		p.refused++
		http.Error(w, "bad signature", 401)
		return
	}
	if p.fail {
		http.Error(w, "down", 503)
		return
	}
	switch r.URL.Path {
	case "/edge/v1/config":
		etag := fmt.Sprintf(`"%x"`, len(p.config))
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(304)
			return
		}
		now := time.Now().Unix()
		sig := Sign(key, "200", "/config", now, []byte(p.config))
		if p.badSig {
			sig = strings.Repeat("0", 64)
		}
		w.Header().Set("X-WFW-Time", strconv.FormatInt(now, 10))
		w.Header().Set("X-WFW-Signature", sig)
		w.Header().Set("ETag", etag)
		io.WriteString(w, p.config)
	case "/edge/v1/data/country", "/edge/v1/data/tor":
		name := strings.TrimPrefix(r.URL.Path, "/edge/v1/data/")
		p.served++
		now := time.Now().Unix()
		w.Header().Set("X-WFW-Time", strconv.FormatInt(now, 10))
		w.Header().Set("X-WFW-Signature", Sign(key, "200", "/data/"+name, now, p.data[name]))
		w.Write(p.data[name])
	case "/edge/v1/build":
		p.builds++
		now := time.Now().Unix()
		w.Header().Set("X-WFW-Time", strconv.FormatInt(now, 10))
		w.Header().Set("X-WFW-Signature", Sign(key, "200", "/build", now, p.build))
		w.Write(p.build)
	case "/edge/v1/report":
		var rep Report
		json.Unmarshal(body, &rep)
		p.reports = append(p.reports, rep)
	}
}

func cfgJSON(url string, hosts ...string) string {
	sites := []string{}
	for i, h := range hosts {
		sites = append(sites, fmt.Sprintf(`{"id": %d, "hosts": [%q], "origins": ["127.0.0.1:9"]}`, i+1, h))
	}
	return fmt.Sprintf(`{"node": "edge-1", "acme": {"disabled": true}, "control": {"url": %q}, "sites": [%s]}`, url, strings.Join(sites, ","))
}

func setup(t *testing.T) (*fakePanel, *Client, string) {
	p := &fakePanel{}
	ts := httptest.NewServer(p)
	t.Cleanup(ts.Close)
	url := strings.Replace(ts.URL, "http://127.0.0.1", "http://127.0.0.1", 1) + "/edge/v1"
	cfg, err := config.Parse([]byte(cfgJSON(url, "first.test")))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := edge.New(cfg, []byte("0123456789abcdef0123456789abcdef"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	p.config = cfgJSON(url, "first.test", "second.test")
	return p, New(srv, key, path), url
}

func TestPullsSignedConfigAndSavesIt(t *testing.T) {
	p, c, _ := setup(t)
	changed, err := c.Pull(context.Background())
	if err != nil || !changed {
		t.Fatalf("pull: %v %v", changed, err)
	}
	if c.Server.Config().SiteFor("second.test") == nil {
		t.Fatal("new site not in force")
	}
	saved, _ := os.ReadFile(c.CfgPath)
	if string(saved) != p.config {
		t.Fatal("config not saved for restarts")
	}
	if st, _ := os.Stat(c.CfgPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("saved with mode %v", st.Mode())
	}
	// Unchanged: nothing to do.
	if changed, err := c.Pull(context.Background()); err != nil || changed {
		t.Fatalf("second pull: %v %v", changed, err)
	}
}

func TestRefusesUnsignedBadOrForeignConfig(t *testing.T) {
	p, c, url := setup(t)
	before := c.Server.Config()
	p.badSig = true
	if _, err := c.Pull(context.Background()); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("bad signature: %v", err)
	}
	p.badSig = false
	p.config = `{"node": "edge-1", "sites": [{"id": 1, "hosts": ["bad host"], "origins": ["x:1"]}]}`
	if _, err := c.Pull(context.Background()); err == nil {
		t.Fatal("invalid config accepted")
	}
	p.config = strings.Replace(cfgJSON(url, "x.test"), `"edge-1"`, `"edge-2"`, 1)
	if _, err := c.Pull(context.Background()); err == nil || !strings.Contains(err.Error(), "edge-2") {
		t.Fatalf("another node's config: %v", err)
	}
	if c.Server.Config() != before {
		t.Fatal("the running config changed")
	}
	// A request signed with the wrong key is refused by ManageHost.
	c.Key = []byte("some-other-key-0123456789abcdef0123")
	if _, err := c.Pull(context.Background()); err == nil || p.refused != 1 {
		t.Fatalf("wrong key: %v, refused %d", err, p.refused)
	}
}

func TestReportsEventsAndKeepsThemWhenManageHostIsAway(t *testing.T) {
	p, c, _ := setup(t)
	c.Server.Events.Add(edge.Event{At: time.Now(), Node: "edge-1", Site: 1, IP: "192.0.2.1", Verdict: "block", Rule: "WFW-SENSITIVE"})
	p.fail = true
	if err := c.Push(context.Background()); err == nil {
		t.Fatal("push to a down panel succeeded")
	}
	p.fail = false
	if err := c.Push(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(p.reports) != 1 || len(p.reports[0].Events) != 1 || p.reports[0].Events[0].Rule != "WFW-SENSITIVE" {
		t.Fatalf("reports %+v", p.reports)
	}
	if len(p.reports[0].Sites) != 1 || p.reports[0].Node != "edge-1" || p.reports[0].Counts["block"] != 1 {
		t.Fatalf("report %+v", p.reports[0])
	}
	// Sent once only.
	c.Push(context.Background())
	if len(p.reports[1].Events) != 0 {
		t.Fatal("events sent twice")
	}
}

func TestSignatures(t *testing.T) {
	now := time.Now()
	sig := Sign(key, "GET", "/edge/v1/config", now.Unix(), nil)
	if !Verify(key, "GET", "/edge/v1/config", now.Unix(), nil, sig, now) {
		t.Fatal("own signature")
	}
	if Verify(key, "GET", "/edge/v1/report", now.Unix(), nil, sig, now) || Verify(key, "POST", "/edge/v1/config", now.Unix(), nil, sig, now) {
		t.Fatal("signature reused for another request")
	}
	if Verify(key, "GET", "/edge/v1/config", now.Unix(), nil, sig, now.Add(6*time.Minute)) {
		t.Fatal("old signature accepted")
	}
}
