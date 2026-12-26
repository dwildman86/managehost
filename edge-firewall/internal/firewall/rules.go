// Package firewall decides what happens to each request: allowed, blocked,
// challenged or slowed down. It knows nothing about sockets or proxying.
package firewall

import (
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dwildman86/wildye-firewall/internal/config"
	"github.com/dwildman86/wildye-firewall/internal/geo"
)

// Rule is a config.Rule made ready to match.
type Rule struct {
	config.Rule
	ips     []netip.Prefix
	hosts   map[string]bool
	methods map[string]bool
	path    *regexp.Regexp
	query   *regexp.Regexp
	ua      *regexp.Regexp
	headers map[string]*regexp.Regexp
	exact   map[string]bool
	country map[string]bool
	notCC   map[string]bool
	asn     map[uint32]bool
	lower   struct{ path, suffix, query, uri, ua []string }
	missing []string
}

// Facts is what rules know about one request. Where it comes from (country,
// network, verified bot) is looked up only when a rule asks.
type Facts struct {
	Req   *http.Request
	IP    netip.Addr
	Now   time.Time
	Geo   *geo.DB
	Bots  *Bots
	Lists map[string][]netip.Prefix

	lowered              bool
	path, query, uri, ua string
	cc, bot              *string
	asn                  *uint32
}

func (f *Facts) lowerAll() {
	if f.lowered {
		return
	}
	f.lowered = true
	f.path = strings.ToLower(f.Req.URL.Path)
	f.query = strings.ToLower(f.Req.URL.RawQuery)
	f.ua = strings.ToLower(f.Req.UserAgent())
	raw := f.Req.URL.RequestURI()
	if d, err := url.QueryUnescape(raw); err == nil {
		raw = d
	} else if d, err := url.PathUnescape(raw); err == nil {
		raw = d
	}
	f.uri = strings.ToLower(raw)
}

// Country of the address ("T1" for Tor, "" unknown).
func (f *Facts) Country() string {
	if f.cc == nil {
		cc := ""
		if f.Geo != nil {
			cc = f.Geo.Country(f.IP)
		}
		f.cc = &cc
	}
	return *f.cc
}

// ASN of the address (0 unknown).
func (f *Facts) ASN() uint32 {
	if f.asn == nil {
		var n uint32
		if f.Geo != nil {
			n = f.Geo.ASN(f.IP)
		}
		f.asn = &n
	}
	return *f.asn
}

// VerifiedBot is the search engine the request checks out as, or "".
func (f *Facts) VerifiedBot() string {
	if f.bot == nil {
		b := f.Bots.Verified(f.Req.UserAgent(), f.IP, f.Now)
		f.bot = &b
	}
	return *f.bot
}

// Compile prepares a rule. The config was checked already, so errors here are bugs.
func Compile(r config.Rule) (*Rule, error) {
	c := &Rule{Rule: r, headers: map[string]*regexp.Regexp{}}
	for _, p := range r.IP {
		pf, err := config.ParsePrefix(p)
		if err != nil {
			return nil, err
		}
		c.ips = append(c.ips, pf)
	}
	if len(r.Host) > 0 {
		c.hosts = map[string]bool{}
		for _, h := range r.Host {
			c.hosts[config.NormalHost(h)] = true
		}
	}
	if len(r.Method) > 0 {
		c.methods = map[string]bool{}
		for _, m := range r.Method {
			c.methods[strings.ToUpper(m)] = true
		}
	}
	var err error
	compile := func(s string) *regexp.Regexp {
		if s == "" || err != nil {
			return nil
		}
		var re *regexp.Regexp
		re, err = regexp.Compile(s)
		return re
	}
	c.path, c.query, c.ua = compile(r.PathRegex), compile(r.QueryRegex), compile(r.UserAgent)
	set := func(list []string) map[string]bool {
		if len(list) == 0 {
			return nil
		}
		m := map[string]bool{}
		for _, v := range list {
			m[v] = true
		}
		return m
	}
	c.exact, c.country, c.notCC = set(r.Path), set(r.Country), set(r.NotCountry)
	if len(r.ASN) > 0 {
		c.asn = map[uint32]bool{}
		for _, n := range r.ASN {
			c.asn[n] = true
		}
	}
	low := func(list []string) []string {
		out := make([]string, 0, len(list))
		for _, v := range list {
			if v != "" {
				out = append(out, strings.ToLower(v))
			}
		}
		return out
	}
	c.lower.path, c.lower.suffix, c.lower.query, c.lower.uri, c.lower.ua = low(r.PathContains), low(r.PathSuffix), low(r.QueryContains), low(r.URIContains), low(r.UAContains)
	for _, h := range r.HeaderMissing {
		c.missing = append(c.missing, http.CanonicalHeaderKey(h))
	}
	for name, re := range r.Header {
		c.headers[http.CanonicalHeaderKey(name)] = compile(re)
	}
	return c, err
}

// Matches says whether every condition the rule sets holds for the request.
func (r *Rule) Matches(f *Facts) bool {
	return r.all(f) != r.Negate
}

func anyContains(s string, list []string, fn func(string, string) bool) bool {
	for _, v := range list {
		if fn(s, v) {
			return true
		}
	}
	return false
}

func (r *Rule) all(f *Facts) bool {
	req, ip := f.Req, f.IP
	if len(r.ips) > 0 && !inAny(ip, r.ips) {
		return false
	}
	if r.hosts != nil && !r.hosts[config.NormalHost(req.Host)] {
		return false
	}
	if r.methods != nil && !r.methods[req.Method] {
		return false
	}
	if len(r.PathPrefix) > 0 {
		ok := false
		for _, p := range r.PathPrefix {
			if strings.HasPrefix(req.URL.Path, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if r.path != nil && !r.path.MatchString(req.URL.Path) {
		return false
	}
	if r.query != nil && !r.query.MatchString(req.URL.RawQuery) {
		return false
	}
	if r.ua != nil && !r.ua.MatchString(req.UserAgent()) {
		return false
	}
	for name, re := range r.headers {
		if !re.MatchString(req.Header.Get(name)) {
			return false
		}
	}
	if r.exact != nil && !r.exact[req.URL.Path] {
		return false
	}
	if len(r.lower.path)+len(r.lower.suffix)+len(r.lower.query)+len(r.lower.uri)+len(r.lower.ua) > 0 {
		f.lowerAll()
		if len(r.lower.path) > 0 && !anyContains(f.path, r.lower.path, strings.Contains) {
			return false
		}
		if len(r.lower.suffix) > 0 && !anyContains(f.path, r.lower.suffix, strings.HasSuffix) {
			return false
		}
		if len(r.lower.query) > 0 && !anyContains(f.query, r.lower.query, strings.Contains) {
			return false
		}
		if len(r.lower.uri) > 0 && !anyContains(f.uri, r.lower.uri, strings.Contains) {
			return false
		}
		if len(r.lower.ua) > 0 && !anyContains(f.ua, r.lower.ua, strings.Contains) {
			return false
		}
	}
	if len(r.missing) > 0 {
		gone := false
		for _, h := range r.missing {
			if _, ok := req.Header[h]; !ok {
				gone = true
				break
			}
		}
		if !gone {
			return false
		}
	}
	if len(r.List) > 0 {
		in := false
		for _, l := range r.List {
			if inAny(ip, f.Lists[l]) {
				in = true
				break
			}
		}
		if !in {
			return false
		}
	}
	if r.country != nil && !r.country[f.Country()] {
		return false
	}
	if r.notCC != nil {
		// Unknown addresses aren't "outside" the allowed countries: the edge can't tell.
		if cc := f.Country(); cc == "" || r.notCC[cc] {
			return false
		}
	}
	if r.asn != nil && !r.asn[f.ASN()] {
		return false
	}
	// Last: it may need two DNS lookups.
	if r.NotVerifiedBot && f.VerifiedBot() != "" {
		return false
	}
	return true
}

func inAny(ip netip.Addr, set []netip.Prefix) bool {
	for _, p := range set {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
