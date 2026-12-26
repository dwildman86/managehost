package firewall

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dwildman86/wildye-firewall/internal/config"
	"github.com/dwildman86/wildye-firewall/internal/geo"
)

// Verdicts.
const (
	Pass       = "pass"
	Block      = "block"
	Banned     = "banned"
	RateLimit  = "rate_limited"
	Challenged = "challenge"
	Unknown    = "unknown_host"
	Maze       = "maze"
)

// MazePrefix is where the decoy pages for AI crawlers live. Nothing real
// links there, and robots.txt says to keep out, so whoever follows the
// links is a crawler ignoring the rules.
const MazePrefix = "/.wfw/maze/"

// Decision is what to do with one request, and why.
type Decision struct {
	Verdict string
	Status  int
	Rule    string // the rule or signature that decided it
	Reason  string
	Score   int
	Matches []Match
	Site    *config.Site
	// Logged: allowed, but worth recording (log rules, monitor mode).
	Logged bool
}

// Engine holds the compiled config and the state that outlives a reload:
// rate buckets, bans, strikes and floods.
type Engine struct {
	set       atomic.Pointer[ruleset]
	Limiter   *Limiter
	Bans      *Bans
	Flood     *Flood
	Challenge Challenge
	// Geo and Bots answer where a request comes from (nil: rules that ask never match).
	Geo  *geo.DB
	Bots *Bots
	// OnBan is told about every ban this edge hands out.
	OnBan func(ip netip.Addr, e BanEntry)
}

type ruleset struct {
	cfg   *config.Config
	allow []netip.Prefix
	lists map[string][]netip.Prefix
	sites map[int64]*siteRules
}

type siteRules struct {
	rules   []*Rule
	exclude map[string]bool
}

func NewEngine(secret []byte) *Engine {
	return &Engine{
		Limiter:   NewLimiter(),
		Bans:      NewBans(),
		Flood:     NewFlood(),
		Geo:       &geo.DB{},
		Bots:      NewBots(),
		Challenge: Challenge{Secret: secret, Difficulty: 16, Pass: time.Hour, Window: 10 * time.Minute},
	}
}

// Load swaps in a new config. It has been validated, so compiling can't fail
// unless there's a bug; if it does, the old rules stay.
func (e *Engine) Load(cfg *config.Config) error {
	rs := &ruleset{cfg: cfg, sites: map[int64]*siteRules{}, lists: map[string][]netip.Prefix{}}
	for name, l := range cfg.Lists {
		for _, a := range l {
			p, err := config.ParsePrefix(a)
			if err != nil {
				return err
			}
			rs.lists[name] = append(rs.lists[name], p)
		}
	}
	for _, a := range cfg.Allow {
		p, err := config.ParsePrefix(a)
		if err != nil {
			return err
		}
		rs.allow = append(rs.allow, p)
	}
	for _, s := range cfg.Sites {
		sr := &siteRules{exclude: map[string]bool{}}
		for _, r := range s.Rules {
			c, err := Compile(r)
			if err != nil {
				return fmt.Errorf("site %d rule %s: %w", s.ID, r.ID, err)
			}
			sr.rules = append(sr.rules, c)
		}
		for _, id := range s.Managed.Exclude {
			sr.exclude[id] = true
		}
		rs.sites[s.ID] = sr
	}
	e.Bans.Load(cfg.Bans)
	e.set.Store(rs)
	return nil
}

// Config is the config in force.
// Checks is the Under Attack check, signed with the key ManageHost shares
// between every edge (challenge_secret) when the config has one, so a pass
// from one edge works on the others.
func (e *Engine) Checks() Challenge {
	c := e.Challenge
	if cfg := e.Config(); cfg != nil && len(cfg.ChallengeSecret) >= 32 {
		c.Secret = []byte(cfg.ChallengeSecret)
	}
	return c
}

func (e *Engine) Config() *config.Config {
	if rs := e.set.Load(); rs != nil {
		return rs.cfg
	}
	return nil
}

// UnderAttack says whether a site is in Under Attack mode, set by hand or by a flood.
func (e *Engine) UnderAttack(s *config.Site) (bool, string) {
	if s.Mode == config.ModeAttack {
		return true, "manual"
	}
	if _, on := e.Flood.Since(s.ID); on {
		return true, "auto"
	}
	return false, ""
}

// Decide runs a request through, in order: allowlist, bans, the site, the
// per-address rate limit, the site's own rules, Under Attack mode, the
// managed set, and the site's rate limit.
func (e *Engine) Decide(r *http.Request, ip netip.Addr, now time.Time) Decision {
	rs := e.set.Load()
	cfg := rs.cfg
	site := cfg.SiteFor(r.Host)
	if site == nil {
		return Decision{Verdict: Unknown, Status: http.StatusMisdirectedRequest, Reason: "this address isn't served here"}
	}
	e.Flood.Hit(site.ID, now)
	d := Decision{Verdict: Pass, Site: site}
	if inAny(ip, rs.allow) || site.Mode == config.ModeOff {
		return d
	}
	monitor := site.Mode == config.ModeMonitor
	if b, ok := e.Bans.Banned(ip, now); ok {
		return Decision{Verdict: Banned, Status: http.StatusForbidden, Rule: "ban", Reason: b.Reason, Site: site}
	}
	if !e.Limiter.Allow("ip|"+ip.String(), cfg.Rate, now) {
		return e.strike(Decision{Verdict: RateLimit, Status: http.StatusTooManyRequests, Rule: "rate:edge", Reason: "too many requests from this address", Site: site}, ip, cfg, now)
	}

	// The site's own rules, first match wins (log rules record and carry on).
	sr := rs.sites[site.ID]
	facts := &Facts{Req: r, IP: ip, Now: now, Geo: e.Geo, Bots: e.Bots, Lists: rs.lists}
	for _, rule := range sr.rules {
		if !rule.Matches(facts) {
			continue
		}
		switch rule.Action {
		case "allow":
			d.Rule = rule.ID
			return d
		case "log":
			d.Logged, d.Rule, d.Reason = true, rule.ID, rule.Description
			continue
		case "rate":
			if !e.Limiter.Allow("rule|"+rule.ID+"|"+ip.String(), rule.Rate, now) {
				return e.enforce(Decision{Verdict: RateLimit, Status: http.StatusTooManyRequests, Rule: rule.ID, Reason: rule.Description, Site: site}, ip, cfg, now, monitor)
			}
			continue
		case "challenge":
			if !e.passed(r, site, ip, now) {
				return e.enforce(Decision{Verdict: Challenged, Status: http.StatusServiceUnavailable, Rule: rule.ID, Reason: rule.Description, Site: site}, ip, cfg, now, monitor)
			}
			continue
		case "maze":
			return e.enforce(Decision{Verdict: Maze, Status: http.StatusOK, Rule: rule.ID, Reason: rule.Description, Site: site}, ip, cfg, now, monitor)
		case "block":
			return e.enforce(e.strike(Decision{Verdict: Block, Status: http.StatusForbidden, Rule: rule.ID, Reason: rule.Description, Site: site}, ip, cfg, now), ip, cfg, now, monitor)
		}
	}

	if on, _ := e.UnderAttack(site); on && !skipChallenge(site, r.URL.Path) && !e.passed(r, site, ip, now) {
		return e.enforce(Decision{Verdict: Challenged, Status: http.StatusServiceUnavailable, Rule: "under_attack", Reason: "Under Attack mode", Site: site}, ip, cfg, now, monitor)
	}

	if site.Managed.Enabled {
		score, hits := Inspect(r).Score(site.Managed.Paranoia, sr.exclude)
		if score >= site.Managed.Threshold {
			names := make([]string, len(hits))
			for i, h := range hits {
				names[i] = h.Name
			}
			blocked := Decision{Verdict: Block, Status: http.StatusForbidden, Rule: hits[0].ID, Reason: strings.Join(names, "; "), Score: score, Matches: hits, Site: site}
			if monitor {
				return e.enforce(blocked, ip, cfg, now, true)
			}
			return e.strike(blocked, ip, cfg, now)
		}
		if score > 0 {
			d.Score, d.Matches = score, hits
		}
	}

	if !e.Limiter.Allow(fmt.Sprintf("site|%d|%s", site.ID, ip), site.Rate, now) {
		return e.enforce(e.strike(Decision{Verdict: RateLimit, Status: http.StatusTooManyRequests, Rule: "rate:site", Reason: "too many requests to this site", Site: site}, ip, cfg, now), ip, cfg, now, monitor)
	}
	return d
}

// MazeHit is a request for one of the maze's pages: a strike towards a ban
// (outside monitor mode), and another decoy page.
func (e *Engine) MazeHit(r *http.Request, ip netip.Addr, now time.Time) Decision {
	rs := e.set.Load()
	site := rs.cfg.SiteFor(r.Host)
	d := Decision{Verdict: Maze, Status: http.StatusOK, Rule: "maze", Reason: "followed the decoy pages for AI crawlers", Site: site}
	if site == nil || inAny(ip, rs.allow) || site.Mode == config.ModeOff {
		return d
	}
	return e.strike(d, ip, rs.cfg, now)
}

// enforce lets a decision through as "logged" in monitor mode.
func (e *Engine) enforce(d Decision, _ netip.Addr, _ *config.Config, _ time.Time, monitor bool) Decision {
	if !monitor {
		return d
	}
	d.Logged = true
	d.Reason = "monitor: would have " + d.Verdict + ": " + d.Reason
	d.Verdict, d.Status = Pass, 0
	return d
}

// strike counts a block towards a ban.
func (e *Engine) strike(d Decision, ip netip.Addr, cfg *config.Config, now time.Time) Decision {
	if d.Site != nil && d.Site.Mode == config.ModeMonitor {
		return d
	}
	if ban, ok := e.Bans.Strike(ip, d.Rule, cfg.Autoban, now); ok && e.OnBan != nil {
		e.OnBan(ip, ban)
	}
	return d
}

func (e *Engine) passed(r *http.Request, site *config.Site, ip netip.Addr, now time.Time) bool {
	c, err := r.Cookie(CookieName)
	return err == nil && e.Checks().Passed(site.ID, ip, c.Value, now)
}

func skipChallenge(site *config.Site, path string) bool {
	if strings.HasPrefix(path, "/.well-known/") {
		return true
	}
	for _, p := range site.ChallengeSkip {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}
