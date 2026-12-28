// Package control is the edge's link to ManageHost. The edge asks for its
// config and reports what it has blocked; ManageHost never connects in, so
// the edge has no admin port open to the internet. Every request is signed
// with the node's key, and so is every config that comes back.
package control

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dwildman86/wildye-firewall/internal/config"
	"github.com/dwildman86/wildye-firewall/internal/edge"
	"github.com/dwildman86/wildye-firewall/internal/geo"
	"github.com/dwildman86/wildye-firewall/internal/update"
)

// Sign is the signature over a message: method, path, unix time and the
// body's SHA-256, each on its own line.
func Sign(key []byte, method, path string, t int64, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s\n%s\n%d\n%s", method, path, t, hex.EncodeToString(sum[:]))
	return hex.EncodeToString(m.Sum(nil))
}

// MaxSkew is how far apart the clocks may be.
const MaxSkew = 5 * time.Minute

// Verify checks a signature and that it's recent.
func Verify(key []byte, method, path string, t int64, body []byte, sig string, now time.Time) bool {
	if d := now.Sub(time.Unix(t, 0)); d > MaxSkew || d < -MaxSkew {
		return false
	}
	return hmac.Equal([]byte(Sign(key, method, path, t, body)), []byte(sig))
}

// Client talks to ManageHost for one edge node.
type Client struct {
	Server   *edge.Server
	Key      []byte
	CfgPath  string // where the last good config is kept, for restarts while ManageHost is away
	HTTP     *http.Client
	Now      func() time.Time
	etag     string
	have     map[string]string // data file → the SHA-256 in use
	LastSync time.Time
	LastErr  error
	Sys      SystemReader
	// Where update requests are staged for the root unit, and where it leaves results.
	StageDir, UpdateStateDir string
	staged                   string // the request ID staged last
}

func New(s *edge.Server, key []byte, cfgPath string) *Client {
	return &Client{Server: s, Key: key, CfgPath: cfgPath, HTTP: &http.Client{Timeout: 20 * time.Second}, Now: time.Now, StageDir: update.StageDir, UpdateStateDir: update.StateDir}
}

// LoadKey reads the node's control key.
func LoadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := strings.TrimSpace(string(b))
	if len(k) < 32 {
		return nil, fmt.Errorf("%s: the key must be at least 32 characters", path)
	}
	return []byte(k), nil
}

func (c *Client) do(ctx context.Context, method, rel string, body []byte) (*http.Response, []byte, error) {
	etag := ""
	if rel == "/config" {
		etag = c.etag
	}
	return c.request(ctx, method, rel, body, etag)
}

func (c *Client) request(ctx context.Context, method, rel string, body []byte, etag string) (*http.Response, []byte, error) {
	cfg := c.Server.Config()
	u, err := url.Parse(strings.TrimRight(cfg.Control.URL, "/") + rel)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	t := c.Now().Unix()
	req.Header.Set("X-WFW-Node", cfg.Node)
	req.Header.Set("X-WFW-Time", strconv.FormatInt(t, 10))
	req.Header.Set("X-WFW-Signature", Sign(c.Key, method, u.EscapedPath(), t, body))
	req.Header.Set("User-Agent", "wildye-firewall/"+edge.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodGet && etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return resp, b, err
}

// Pull asks for the config. A new one is checked, signed by ManageHost,
// saved and switched to; anything wrong with it leaves the old one running.
func (c *Client) Pull(ctx context.Context) (bool, error) {
	resp, body, err := c.do(ctx, http.MethodGet, "/config", nil)
	if err != nil {
		return false, err
	}
	switch resp.StatusCode {
	case http.StatusNotModified:
		return false, nil
	case http.StatusOK:
	default:
		return false, fmt.Errorf("config: ManageHost answered %d", resp.StatusCode)
	}
	t, _ := strconv.ParseInt(resp.Header.Get("X-WFW-Time"), 10, 64)
	if !Verify(c.Key, "200", "/config", t, body, resp.Header.Get("X-WFW-Signature"), c.Now()) {
		return false, errors.New("config: the signature doesn't match; ignored")
	}
	cfg, err := config.Parse(body)
	if err != nil {
		return false, err
	}
	if cfg.Node != c.Server.Config().Node {
		return false, fmt.Errorf("config is for node %q, this is %q", cfg.Node, c.Server.Config().Node)
	}
	if err := c.Server.Apply(cfg); err != nil {
		return false, err
	}
	if c.CfgPath != "" {
		if err := writeAtomic(c.CfgPath, body); err != nil {
			return true, fmt.Errorf("config applied but not saved: %w", err)
		}
	}
	c.etag = resp.Header.Get("ETag")
	return true, nil
}

// dataFiles maps the names ManageHost uses to the files kept on the edge.
var dataFiles = map[string]string{"country": geo.CountryFile, "asn": geo.ASNFile, "tor": geo.TorFile}

// SyncData fetches the geo files the config lists that this edge doesn't
// have yet, checks each against the SHA-256 the signed config gave, and
// switches to it. A file that fails a check is left for the next round.
func (c *Client) SyncData(ctx context.Context) error {
	cfg := c.Server.Config()
	if c.have == nil {
		c.have = map[string]string{}
	}
	db := c.Server.Engine.Geo
	set := map[string]func([]byte) error{"country": db.SetCountry, "asn": db.SetASN, "tor": db.SetTor}
	var errs []error
	for name, want := range cfg.Data {
		file, ok := dataFiles[name]
		if !ok || c.have[name] == want {
			continue
		}
		path := filepath.Join(c.Server.GeoDir(), file)
		if b, err := os.ReadFile(path); err == nil && sha(b) == want {
			if err := set[name](b); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				continue
			}
			c.have[name] = want
			continue
		}
		resp, body, err := c.request(ctx, http.MethodGet, "/data/"+name, nil, "")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Errorf("%s: ManageHost answered %d", name, resp.StatusCode))
			continue
		}
		t, _ := strconv.ParseInt(resp.Header.Get("X-WFW-Time"), 10, 64)
		if !Verify(c.Key, "200", "/data/"+name, t, body, resp.Header.Get("X-WFW-Signature"), c.Now()) || sha(body) != want {
			errs = append(errs, fmt.Errorf("%s: the signature or checksum doesn't match; ignored", name))
			continue
		}
		if err := set[name](body); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err == nil {
			if err := writeAtomic(path, body); err != nil {
				errs = append(errs, fmt.Errorf("%s: in use but not saved: %w", name, err))
			}
		}
		c.have[name] = want
		c.Server.Log.Printf("control: new %s data", name)
	}
	return errors.Join(errs...)
}

// SyncUpdate stages ManageHost's update request for the root unit: the build
// package (checked against the signed config's SHA-256) and the request. Each
// request is staged once; one already handled is left alone.
func (c *Client) SyncUpdate(ctx context.Context) error {
	u := c.Server.Config().Update
	if u == nil || u.ID == "" || u.ID == c.staged {
		return nil
	}
	if r := update.ReadResult(c.UpdateStateDir); r != nil && r.ID == u.ID {
		c.staged = u.ID
		return nil
	}
	req := update.Request{ID: u.ID, Reboot: u.Reboot}
	var pkg []byte
	if u.Version != "" && u.Version != edge.Version {
		resp, body, err := c.request(ctx, http.MethodGet, "/build", nil, "")
		if err != nil {
			return fmt.Errorf("build: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("build: ManageHost answered %d", resp.StatusCode)
		}
		t, _ := strconv.ParseInt(resp.Header.Get("X-WFW-Time"), 10, 64)
		if !Verify(c.Key, "200", "/build", t, body, resp.Header.Get("X-WFW-Signature"), c.Now()) || !strings.EqualFold(sha(body), u.SHA256) {
			return errors.New("build: the signature or checksum doesn't match; ignored")
		}
		req.Version, req.SHA256, req.SignedAt, req.Signature, pkg = u.Version, u.SHA256, u.SignedAt, u.Signature, body
	} else if !u.Reboot {
		c.staged = u.ID // already on that build, nothing to restart
		return nil
	}
	if err := update.Stage(c.StageDir, req, pkg); err != nil {
		return err
	}
	c.staged = u.ID
	c.Server.Log.Printf("control: update %s staged (build %q, restart %v)", u.ID, req.Version, req.Reboot)
	return nil
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Report is what the edge sends: new events, bans in force, counters and
// each site's state.
type Report struct {
	Node    string            `json:"node"`
	Version string            `json:"version"`
	At      time.Time         `json:"at"`
	Events  []edge.Event      `json:"events"`
	Counts  map[string]uint64 `json:"counts"`
	Sites   []edge.SiteStatus `json:"sites"`
	// Geo says which of the country, network and Tor data are loaded.
	Geo map[string]bool `json:"geo"`
	// Features this build understands, so ManageHost only sends what it can load.
	Features []string `json:"features"`
	// Perf: origin response times since the last report. System: the server's health and pending updates.
	Perf   *edge.PerfReport `json:"perf,omitempty"`
	System *System          `json:"system,omitempty"`
	// Update: what happened to the last update request.
	Update *update.Result `json:"update,omitempty"`
}

// Features: config fields older builds would refuse (they reject unknown fields).
var Features = []string{"cert_pem", "system", "origin_ca_pem", "self_update", "host_acme"}

// Push sends a report. Events that couldn't be sent go back on the queue.
func (c *Client) Push(ctx context.Context) error {
	ev := c.Server.Events.Take(2000)
	rep := Report{Node: c.Server.Config().Node, Version: edge.Version, At: c.Now().UTC(), Events: ev, Counts: c.Server.Events.Counts(), Sites: c.Server.Status(), Geo: c.Server.Engine.Geo.Loaded(), Features: Features}
	perf, sys := c.Server.Perf.Take(), c.Sys.Read()
	rep.Perf, rep.System = &perf, &sys
	rep.Update = update.ReadResult(c.UpdateStateDir)
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	resp, _, err := c.do(ctx, http.MethodPost, "/report", body)
	if err == nil && resp.StatusCode/100 != 2 {
		err = fmt.Errorf("report: ManageHost answered %d", resp.StatusCode)
	}
	if err != nil {
		c.Server.Events.Requeue(ev)
	}
	return err
}

// Run pulls and pushes every interval until ctx ends.
func (c *Client) Run(ctx context.Context) {
	for {
		changed, err := c.Pull(ctx)
		if derr := c.SyncData(ctx); derr != nil {
			c.Server.Log.Printf("control: data: %v", derr)
		}
		if uerr := c.SyncUpdate(ctx); uerr != nil {
			c.Server.Log.Printf("control: update: %v", uerr)
		}
		if err == nil {
			err = c.Push(ctx)
		}
		c.LastErr = err
		if err != nil {
			c.Server.Log.Printf("control: %v", err)
		} else {
			c.LastSync = c.Now()
		}
		if changed {
			c.Server.Log.Printf("control: new config with %d sites", len(c.Server.Config().Sites))
		}
		every := time.Duration(c.Server.Config().Control.IntervalSeconds) * time.Second
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
