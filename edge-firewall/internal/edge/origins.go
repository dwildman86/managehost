package edge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dwildman86/wildye-firewall/internal/config"
)

// Pool is one site's servers: requests go round them in turn, skipping any
// that has just failed. A server that can't be reached is left out for 15
// seconds and checked again in the background.
type Pool struct {
	scheme    string
	addrs     []string
	down      []atomic.Int64 // unix nanos until which the origin is skipped
	next      atomic.Uint32
	transport *http.Transport
	key       string // what the pool was built from, to reuse it across reloads

	// HTTPS origins: one transport per name visitors ask for, each connecting
	// with that name (SNI). nginx refuses a request for www.example.com on a
	// connection opened for example.com (421) when they're separate servers.
	mu     sync.Mutex
	byHost map[string]*http.Transport
}

// maxHostTransports bounds the per-name transports (a wildcard site has a name per organisation).
const maxHostTransports = 256

const downFor = 15 * time.Second

func poolKey(s config.Site) string {
	ca := ""
	if s.OriginCAPEM != "" {
		sum := sha256.Sum256([]byte(s.OriginCAPEM))
		ca = hex.EncodeToString(sum[:8])
	}
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s", strings.Join(s.Origins, ","), s.OriginScheme, s.OriginServerName, s.OriginCAFile, ca, strings.Join(s.Hosts, ","))
}

func newPool(s config.Site, timeout time.Duration) (*Pool, error) {
	p := &Pool{scheme: s.OriginScheme, addrs: append([]string(nil), s.Origins...), down: make([]atomic.Int64, len(s.Origins)), key: poolKey(s)}
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
	}
	if s.OriginScheme == "https" {
		// Origins hold an ordinary certificate for the site's own name, so
		// that's the name checked, whichever address is dialled.
		name := s.OriginServerName
		if name == "" {
			name = strings.TrimPrefix(s.Hosts[0], "*.")
		}
		tc := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
		if s.OriginCAFile != "" || s.OriginCAPEM != "" {
			pem := []byte(s.OriginCAPEM)
			if s.OriginCAFile != "" {
				var err error
				if pem, err = os.ReadFile(s.OriginCAFile); err != nil {
					return nil, err
				}
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("site %d: no certificates in its origin CA", s.ID)
			}
			tc.RootCAs = pool
		}
		t.TLSClientConfig = tc
	}
	p.transport = t
	return p, nil
}

// pick chooses the next origin that isn't resting, or the least recently
// failed one if they all are.
func (p *Pool) pick(skip int) int {
	now := time.Now().UnixNano()
	n := len(p.addrs)
	start := int(p.next.Add(1)) % n
	best, bestUntil := -1, int64(1<<62)
	for k := 0; k < n; k++ {
		i := (start + k) % n
		if i == skip {
			continue
		}
		until := p.down[i].Load()
		if until <= now {
			return i
		}
		if until < bestUntil {
			best, bestUntil = i, until
		}
	}
	if best < 0 {
		return start
	}
	return best
}

// RoundTrip sends a request to an origin. If the origin can't even be
// connected to, nothing was sent, so it is tried once more on another.
func (p *Pool) RoundTrip(r *http.Request) (*http.Response, error) {
	i := p.pick(-1)
	resp, err := p.try(r, i)
	// The transport closes a request's body when it fails, so only a request
	// without one can be sent again.
	retry := r.Body == nil || r.Body == http.NoBody
	if err != nil && isDialError(err) && retry && len(p.addrs) > 1 && r.Context().Err() == nil {
		p.markDown(i)
		resp, err = p.try(r, p.pick(i))
	}
	if err != nil && isDialError(err) {
		p.markDown(i)
	}
	return resp, err
}

func (p *Pool) try(r *http.Request, i int) (*http.Response, error) {
	r.URL.Scheme = p.scheme
	r.URL.Host = p.addrs[i]
	return p.transportFor(r.Host).RoundTrip(r)
}

// transportFor is the transport that connects to the origins with this name.
func (p *Pool) transportFor(host string) *http.Transport {
	tc := p.transport.TLSClientConfig
	host = config.NormalHost(host)
	if tc == nil || host == "" || host == tc.ServerName || net.ParseIP(host) != nil {
		return p.transport
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.byHost[host]; t != nil {
		return t
	}
	if p.byHost == nil || len(p.byHost) >= maxHostTransports {
		for _, t := range p.byHost {
			t.CloseIdleConnections()
		}
		p.byHost = map[string]*http.Transport{}
	}
	t := p.transport.Clone()
	t.TLSClientConfig.ServerName = host
	// The certificate is checked as before, for the site's main name, or for this one.
	fallback, roots := tc.ServerName, tc.RootCAs
	t.TLSClientConfig.InsecureSkipVerify = true
	t.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		return verifyOrigin(cs, roots, host, fallback)
	}
	p.byHost[host] = t
	return t
}

// verifyOrigin checks the origin's certificate chain, for any of the names given.
func verifyOrigin(cs tls.ConnectionState, roots *x509.CertPool, names ...string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the origin sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	var err error
	for _, name := range names {
		if name == "" {
			continue
		}
		if _, err = cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name}); err == nil {
			return nil
		}
	}
	return err
}

// closeIdle closes every transport's idle connections (the pool is no longer used).
func (p *Pool) closeIdle() {
	p.transport.CloseIdleConnections()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, t := range p.byHost {
		t.CloseIdleConnections()
	}
}

func (p *Pool) markDown(i int) { p.down[i].Store(time.Now().Add(downFor).UnixNano()) }

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// Check connects to each origin and marks the ones that refuse.
func (p *Pool) Check(ctx context.Context) {
	for i, a := range p.addrs {
		c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", a)
		if err != nil {
			p.markDown(i)
			continue
		}
		c.Close()
		p.down[i].Store(0)
	}
}

// Health is each origin's state, for the admin page.
func (p *Pool) Health() map[string]bool {
	now := time.Now().UnixNano()
	out := map[string]bool{}
	for i, a := range p.addrs {
		out[a] = p.down[i].Load() <= now
	}
	return out
}

// Pools is every site's pool, rebuilt on reload but reusing unchanged ones
// (and their warm connections).
type Pools struct {
	mu     sync.RWMutex
	bySite map[int64]*Pool
}

func (ps *Pools) Load(cfg *config.Config) error {
	ps.mu.RLock()
	old := ps.bySite
	ps.mu.RUnlock()
	next := map[int64]*Pool{}
	timeout := time.Duration(cfg.Limits.OriginTimeoutS) * time.Second
	for _, s := range cfg.Sites {
		if p, ok := old[s.ID]; ok && p.key == poolKey(s) {
			next[s.ID] = p
			continue
		}
		p, err := newPool(s, timeout)
		if err != nil {
			return err
		}
		next[s.ID] = p
	}
	ps.mu.Lock()
	ps.bySite = next
	ps.mu.Unlock()
	for id, p := range old {
		if next[id] != p {
			p.closeIdle()
		}
	}
	return nil
}

func (ps *Pools) For(site int64) *Pool {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.bySite[site]
}

func (ps *Pools) All() map[int64]*Pool {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	out := make(map[int64]*Pool, len(ps.bySite))
	for k, v := range ps.bySite {
		out[k] = v
	}
	return out
}
