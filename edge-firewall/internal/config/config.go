// Package config is the edge's settings: what it listens on, which sites it
// fronts, and the rules for each. ManageHost writes it; the edge only reads it.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Config is the whole of an edge node's settings.
type Config struct {
	Node        string `json:"node"`
	ListenHTTP  string `json:"listen_http"`
	ListenHTTPS string `json:"listen_https"`
	ListenAdmin string `json:"listen_admin"`
	StateDir    string `json:"state_dir"`
	// SecretFile holds the key shared by every edge node: it signs challenge
	// cookies, so a visitor who passed on one node passes on all of them.
	SecretFile string `json:"secret_file"`
	// ChallengeSecret, when ManageHost sends one, takes the place of the
	// file's key, so every edge it runs shares it.
	ChallengeSecret string `json:"challenge_secret"`
	// OriginKey is sent to origins as X-WFW-Key, so they can tell the edge apart from anyone else.
	OriginKey string `json:"origin_key"`

	ACME    ACME     `json:"acme"`
	Peers   []string `json:"peers"`
	Control Control  `json:"control"`

	// TrustedProxies may set X-Forwarded-For (for a load balancer in front of the edge).
	TrustedProxies []string `json:"trusted_proxies"`
	// Allow lists addresses never blocked, rate limited or challenged (monitoring, offices).
	Allow  []string `json:"allow"`
	Bans   []Ban    `json:"bans"`
	Limits Limits   `json:"limits"`
	// Rate is the limit per address across every site on this edge.
	Rate    Rate    `json:"rate"`
	Autoban Autoban `json:"autoban"`

	Sites []Site `json:"sites"`

	// Update, when ManageHost sends one, asks this edge to install a new build
	// and/or restart the server (see internal/update). It's only sent to an edge
	// out of DNS, and only to builds that report the "self_update" feature.
	Update *Update `json:"update,omitempty"`

	// Lists are named sets of addresses rules can refer to ("list"), such as
	// addresses with a recent history of attacks.
	Lists map[string][]string `json:"lists"`
	// Data names the geo files ManageHost has for the edge (country, asn,
	// tor) and the SHA-256 of each: the edge fetches the ones it lacks.
	Data map[string]string `json:"data"`

	// Worked out by Load: not in the file.
	hostIndex map[string]int
}

type ACME struct {
	Email     string `json:"email"`
	Directory string `json:"directory"` // empty: Let's Encrypt
	Disabled  bool   `json:"disabled"`  // certificates only from cert_file / key_file
}

type Control struct {
	URL             string `json:"url"` // e.g. https://panel.example.com/edge/v1
	IntervalSeconds int    `json:"interval_seconds"`
	// KeyFile holds this node's key for signing what it sends to ManageHost
	// and checking what comes back. Not the same as SecretFile.
	KeyFile string `json:"key_file"`
}

type Ban struct {
	CIDR   string    `json:"cidr"`
	Until  time.Time `json:"until"` // zero: until removed
	Reason string    `json:"reason"`
}

type Limits struct {
	MaxHeaderBytes int   `json:"max_header_bytes"`
	MaxBodyBytes   int64 `json:"max_body_bytes"`
	ConnsPerIP     int   `json:"conns_per_ip"`
	HeaderTimeoutS int   `json:"header_timeout_seconds"`
	IdleTimeoutS   int   `json:"idle_timeout_seconds"`
	OriginTimeoutS int   `json:"origin_timeout_seconds"`
}

type Rate struct {
	PerSecond float64 `json:"requests_per_second"`
	Burst     int     `json:"burst"`
}

// Autoban turns repeated blocks into a ban, doubling each time an address comes back.
type Autoban struct {
	Strikes         int `json:"strikes"`
	WindowSeconds   int `json:"window_seconds"`
	FirstBanMinutes int `json:"first_ban_minutes"`
	MaxBanHours     int `json:"max_ban_hours"`
}

const (
	ModeNormal  = "normal"
	ModeAttack  = "under_attack"
	ModeMonitor = "monitor" // rules are logged, nothing is blocked
	ModeOff     = "off"     // proxied with no firewall at all
)

type Site struct {
	ID      int64    `json:"id"`
	Hosts   []string `json:"hosts"`
	Origins []string `json:"origins"`
	// OriginScheme is https (default) or http (only over a private network).
	OriginScheme     string `json:"origin_scheme"`
	OriginServerName string `json:"origin_server_name"`
	OriginCAFile     string `json:"origin_ca_file"`
	// OriginCAPEM: the CA the origins' certificates come from, sent by ManageHost
	// (sites whose DNS the customer keeps). Trusted for this site only.
	OriginCAPEM string `json:"origin_ca_pem"`

	Mode    string     `json:"mode"`
	Managed Managed    `json:"managed"`
	Rate    Rate       `json:"rate"`
	Attack  AutoAttack `json:"attack_auto"`
	Rules   []Rule     `json:"rules"`
	// ChallengeSkip: path prefixes never challenged in Under Attack mode (APIs, webhooks).
	ChallengeSkip []string `json:"challenge_skip"`
	HSTS          bool     `json:"hsts"`
	// RobotsAI adds "no AI crawling" rules to the site's robots.txt.
	RobotsAI     bool  `json:"robots_ai"`
	MaxBodyBytes int64 `json:"max_body_bytes"`

	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	// CertPEM and KeyPEM: the site's certificate sent by ManageHost (a wildcard, say, which
	// the edge can't get itself). Instead of cert_file/key_file.
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

// OwnCert says whether the site brings its own certificate (the edge doesn't get one for it).
func (s *Site) OwnCert() bool { return s.CertFile != "" || s.CertPEM != "" }

type Managed struct {
	Enabled   bool     `json:"enabled"`
	Paranoia  int      `json:"paranoia"`  // 1–3
	Threshold int      `json:"threshold"` // anomaly score that blocks
	Exclude   []string `json:"exclude"`   // rule ids switched off for this site
}

// AutoAttack switches a site into Under Attack mode by itself when it is flooded.
type AutoAttack struct {
	RPS         float64 `json:"rps"` // 0: never
	Seconds     int     `json:"seconds"`
	HoldMinutes int     `json:"hold_minutes"`
}

// Rule: every field that is set must match (lists match any of their entries).
type Rule struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Action      string `json:"action"` // allow, block, challenge, log, rate, maze
	Rate        Rate   `json:"rate"`   // for action rate

	IP         []string          `json:"ip"`
	Host       []string          `json:"host"`
	Method     []string          `json:"method"`
	PathPrefix []string          `json:"path_prefix"`
	PathRegex  string            `json:"path_regex"`
	QueryRegex string            `json:"query_regex"`
	UserAgent  string            `json:"user_agent_regex"`
	Header     map[string]string `json:"header"` // name → regex
	Negate     bool              `json:"negate"`

	// Plain matches, without regular expressions. Text is compared lower-cased.
	Path          []string `json:"path"`           // the path is exactly one of these
	PathContains  []string `json:"path_contains"`  // the path contains one of these
	PathSuffix    []string `json:"path_suffix"`    // the path ends with one of these
	QueryContains []string `json:"query_contains"` // the query string contains one
	URIContains   []string `json:"uri_contains"`   // the URL-decoded path and query contain one
	UAContains    []string `json:"ua_contains"`    // the user agent contains one
	// HeaderMissing: the request lacks one of these headers.
	HeaderMissing []string `json:"header_missing"`
	// Where the request comes from: country (two letters, T1 for Tor), or
	// not from one of NotCountry, or from one of these networks.
	Country    []string `json:"country"`
	NotCountry []string `json:"not_country"`
	ASN        []uint32 `json:"asn"`
	// List: the address is in one of the config's named lists.
	List []string `json:"list"`
	// NotVerifiedBot: never matches a search engine whose address checks out.
	NotVerifiedBot bool `json:"not_verified_bot"`
}

var Actions = map[string]bool{"allow": true, "block": true, "challenge": true, "log": true, "rate": true, "maze": true}

var countryRe = regexp.MustCompile(`^[A-Z][A-Z0-9]$`)

// Load reads, fills in defaults and checks a config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse fills in defaults and checks a config.
func Parse(b []byte) (*Config, error) {
	c := &Config{}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.defaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) defaults() {
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	defInt := func(n *int, v int) {
		if *n <= 0 {
			*n = v
		}
	}
	def(&c.ListenHTTP, ":80")
	def(&c.ListenHTTPS, ":443")
	def(&c.ListenAdmin, "127.0.0.1:9180")
	def(&c.StateDir, "/var/lib/wildye-firewall")
	def(&c.SecretFile, filepath.Join(c.StateDir, "secret"))
	defInt(&c.Limits.MaxHeaderBytes, 32<<10)
	if c.Limits.MaxBodyBytes <= 0 {
		c.Limits.MaxBodyBytes = 256 << 20
	}
	defInt(&c.Limits.ConnsPerIP, 256)
	defInt(&c.Limits.HeaderTimeoutS, 10)
	defInt(&c.Limits.IdleTimeoutS, 120)
	defInt(&c.Limits.OriginTimeoutS, 120)
	if c.Rate.PerSecond <= 0 {
		c.Rate.PerSecond = 100
	}
	defInt(&c.Rate.Burst, 400)
	defInt(&c.Autoban.Strikes, 20)
	defInt(&c.Autoban.WindowSeconds, 300)
	defInt(&c.Autoban.FirstBanMinutes, 15)
	defInt(&c.Autoban.MaxBanHours, 24*7)
	defInt(&c.Control.IntervalSeconds, 30)
	def(&c.Control.KeyFile, "/etc/wildye-firewall/control.key")
	for i := range c.Sites {
		s := &c.Sites[i]
		def(&s.Mode, ModeNormal)
		def(&s.OriginScheme, "https")
		if s.Managed.Paranoia <= 0 {
			s.Managed.Paranoia = 1
		}
		defInt(&s.Managed.Threshold, 5)
		defInt(&s.Attack.Seconds, 20)
		defInt(&s.Attack.HoldMinutes, 15)
		for j := range s.Hosts {
			s.Hosts[j] = NormalHost(s.Hosts[j])
		}
		for j := range s.Rules {
			if s.Rules[j].ID == "" {
				s.Rules[j].ID = fmt.Sprintf("site%d-rule%d", s.ID, j+1)
			}
		}
	}
}

// NormalHost lower-cases a host and drops its port and trailing dot.
func NormalHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}

var hostRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)

// Validate checks everything Parse can't: a bad config is refused whole, so a
// running edge keeps its last good one.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.ChallengeSecret != "" && len(c.ChallengeSecret) < 32 {
		bad("challenge_secret: at least 32 characters")
	}
	for _, p := range append(append([]string{}, c.Allow...), c.TrustedProxies...) {
		if _, err := ParsePrefix(p); err != nil {
			bad("address %q: %v", p, err)
		}
	}
	for name, l := range c.Lists {
		for _, p := range l {
			if _, err := ParsePrefix(p); err != nil {
				bad("list %s: address %q: %v", name, p, err)
			}
		}
	}
	for name, sum := range c.Data {
		if !dataNames[name] || len(sum) != 64 {
			bad("data %q: unknown, or not a SHA-256", name)
		}
	}
	for _, b := range c.Bans {
		if _, err := ParsePrefix(b.CIDR); err != nil {
			bad("ban %q: %v", b.CIDR, err)
		}
	}
	if c.Control.URL != "" && !strings.HasPrefix(c.Control.URL, "https://") && !strings.HasPrefix(c.Control.URL, "http://127.0.0.1") {
		bad("control url must be https")
	}
	c.hostIndex = map[string]int{}
	ids := map[int64]bool{}
	for i, s := range c.Sites {
		where := fmt.Sprintf("site %d", s.ID)
		if s.ID <= 0 || ids[s.ID] {
			bad("%s: needs a unique id above 0", where)
		}
		ids[s.ID] = true
		if len(s.Hosts) == 0 {
			bad("%s: no hosts", where)
		}
		for _, h := range s.Hosts {
			if !hostRe.MatchString(h) {
				bad("%s: host %q isn't a domain name", where, h)
			} else if j, dup := c.hostIndex[h]; dup {
				bad("%s: host %s is also site %d's", where, h, c.Sites[j].ID)
			} else {
				c.hostIndex[h] = i
			}
		}
		if len(s.Origins) == 0 {
			bad("%s: no origins", where)
		}
		for _, o := range s.Origins {
			if _, _, err := net.SplitHostPort(o); err != nil {
				bad("%s: origin %q must be host:port", where, o)
			}
		}
		if s.OriginScheme != "https" && s.OriginScheme != "http" {
			bad("%s: origin_scheme must be https or http", where)
		}
		switch s.Mode {
		case ModeNormal, ModeAttack, ModeMonitor, ModeOff:
		default:
			bad("%s: mode %q", where, s.Mode)
		}
		if s.Managed.Paranoia > 3 {
			bad("%s: paranoia is 1 to 3", where)
		}
		if (s.CertFile == "") != (s.KeyFile == "") {
			bad("%s: cert_file and key_file go together", where)
		}
		if (s.CertPEM == "") != (s.KeyPEM == "") {
			bad("%s: cert_pem and key_pem go together", where)
		}
		if s.CertFile != "" && s.CertPEM != "" {
			bad("%s: cert_file or cert_pem, not both", where)
		}
		ruleIDs := map[string]bool{}
		for _, r := range s.Rules {
			if ruleIDs[r.ID] {
				bad("%s: rule id %s used twice", where, r.ID)
			}
			ruleIDs[r.ID] = true
			if err := r.Check(); err != nil {
				bad("%s: rule %s: %v", where, r.ID, err)
			}
			for _, l := range r.List {
				if _, ok := c.Lists[l]; !ok {
					bad("%s: rule %s: no list named %q", where, r.ID, l)
				}
			}
		}
	}
	return errors.Join(errs...)
}

// dataNames are the files ManageHost may send.
var dataNames = map[string]bool{"country": true, "asn": true, "tor": true}

// Check says whether a rule can be compiled.
func (r Rule) Check() error {
	if !Actions[r.Action] {
		return fmt.Errorf("action %q isn't one of allow, block, challenge, log, rate, maze", r.Action)
	}
	if r.Action == "rate" && (r.Rate.PerSecond <= 0 || r.Rate.Burst <= 0) {
		return errors.New("a rate rule needs requests_per_second and burst")
	}
	for _, p := range r.IP {
		if _, err := ParsePrefix(p); err != nil {
			return fmt.Errorf("ip %q: %v", p, err)
		}
	}
	for _, re := range append([]string{r.PathRegex, r.QueryRegex, r.UserAgent}, mapValues(r.Header)...) {
		if re == "" {
			continue
		}
		if len(re) > 1000 {
			return errors.New("regex longer than 1000 characters")
		}
		if _, err := regexp.Compile(re); err != nil {
			return err
		}
	}
	for _, c := range append(append([]string{}, r.Country...), r.NotCountry...) {
		if !countryRe.MatchString(c) {
			return fmt.Errorf("country %q: two capital letters", c)
		}
	}
	if len(r.IP)+len(r.Host)+len(r.Method)+len(r.PathPrefix)+len(r.Header)+len(r.Path)+len(r.PathContains)+len(r.PathSuffix)+
		len(r.QueryContains)+len(r.URIContains)+len(r.UAContains)+len(r.HeaderMissing)+len(r.Country)+len(r.NotCountry)+len(r.ASN)+len(r.List) == 0 &&
		r.PathRegex+r.QueryRegex+r.UserAgent == "" {
		return errors.New("matches nothing: give it at least one condition")
	}
	return nil
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// ParsePrefix takes an address or a CIDR range.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// SiteFor finds the site a host belongs to, including through a *.wildcard host.
func (c *Config) SiteFor(host string) *Site {
	host = NormalHost(host)
	if i, ok := c.hostIndex[host]; ok {
		return &c.Sites[i]
	}
	if dot := strings.IndexByte(host, '.'); dot > 0 {
		if i, ok := c.hostIndex["*"+host[dot:]]; ok {
			return &c.Sites[i]
		}
	}
	return nil
}

// HasHost says whether the edge may get a certificate for a host.
func (c *Config) HasHost(host string) bool {
	s := c.SiteFor(host)
	return s != nil && !s.OwnCert()
}

// Update is a request from ManageHost. Version, SHA256, SignedAt and Signature
// describe a build package signed with ManageHost's update key; Reboot asks for a
// restart after it (or on its own when Version is empty). ID tells requests apart.
type Update struct {
	ID        string `json:"id"`
	Version   string `json:"version,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	SignedAt  int64  `json:"signed_at,omitempty"`
	Signature string `json:"signature,omitempty"`
	Reboot    bool   `json:"reboot,omitempty"`
}
