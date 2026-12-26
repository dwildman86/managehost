package firewall

import (
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/dwildman86/wildye-firewall/internal/config"
)

// ---------------------------------------------------------------- rate limits

// Limiter is a token bucket per key (an address, or an address on a site).
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	max     int
}

type bucket struct {
	tokens float64
	last   time.Time
}

func NewLimiter() *Limiter { return &Limiter{buckets: map[string]*bucket{}, max: 1 << 20} }

// Allow takes one token from key's bucket, refilled at rate a second up to burst.
func (l *Limiter) Allow(key string, rate config.Rate, now time.Time) bool {
	if rate.PerSecond <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= l.max {
			l.prune(now, 0)
		}
		b = &bucket{tokens: float64(rate.Burst), last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * rate.PerSecond
	if b.tokens > float64(rate.Burst) {
		b.tokens = float64(rate.Burst)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Prune forgets buckets untouched for idle (they'd be full again anyway).
func (l *Limiter) Prune(now time.Time, idle time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prune(now, idle)
}

func (l *Limiter) prune(now time.Time, idle time.Duration) {
	for k, b := range l.buckets {
		if now.Sub(b.last) >= idle {
			delete(l.buckets, k)
		}
	}
}

// ---------------------------------------------------------------- bans

// BanEntry is one ban, from the config or earned here.
type BanEntry struct {
	CIDR   string    `json:"cidr"`
	Until  time.Time `json:"until,omitzero"`
	Reason string    `json:"reason"`
	Source string    `json:"source"` // config or autoban
}

// Bans holds the config's bans and the ones this edge hands out itself.
// Repeat offenders are banned for twice as long each time.
type Bans struct {
	mu      sync.RWMutex
	exact   map[netip.Addr]BanEntry
	ranges  []rangeBan
	auto    map[netip.Addr]BanEntry
	strikes map[netip.Addr][]time.Time
	history map[netip.Addr]offence
}

type rangeBan struct {
	p netip.Prefix
	e BanEntry
}

type offence struct {
	count int
	last  time.Time
}

func NewBans() *Bans {
	return &Bans{exact: map[netip.Addr]BanEntry{}, auto: map[netip.Addr]BanEntry{}, strikes: map[netip.Addr][]time.Time{}, history: map[netip.Addr]offence{}}
}

// Load replaces the config's bans; bans earned here are kept.
func (b *Bans) Load(list []config.Ban) {
	exact := map[netip.Addr]BanEntry{}
	var ranges []rangeBan
	for _, c := range list {
		p, err := config.ParsePrefix(c.CIDR)
		if err != nil {
			continue
		}
		e := BanEntry{CIDR: p.String(), Until: c.Until, Reason: c.Reason, Source: "config"}
		if p.IsSingleIP() {
			exact[p.Addr()] = e
		} else {
			ranges = append(ranges, rangeBan{p, e})
		}
	}
	b.mu.Lock()
	b.exact, b.ranges = exact, ranges
	b.mu.Unlock()
}

// Banned says whether an address is banned now, and why.
func (b *Bans) Banned(ip netip.Addr, now time.Time) (BanEntry, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	live := func(e BanEntry) bool { return e.Until.IsZero() || now.Before(e.Until) }
	if e, ok := b.auto[ip]; ok && live(e) {
		return e, true
	}
	if e, ok := b.exact[ip]; ok && live(e) {
		return e, true
	}
	for _, r := range b.ranges {
		if r.p.Contains(ip) && live(r.e) {
			return r.e, true
		}
	}
	return BanEntry{}, false
}

// Strike records a blocked request. Enough of them inside the window bans the
// address; it returns the new ban if this strike caused one.
func (b *Bans) Strike(ip netip.Addr, rule string, cfg config.Autoban, now time.Time) (BanEntry, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	window := time.Duration(cfg.WindowSeconds) * time.Second
	kept := b.strikes[ip][:0]
	for _, t := range b.strikes[ip] {
		if now.Sub(t) < window {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	if len(kept) < cfg.Strikes {
		b.strikes[ip] = kept
		return BanEntry{}, false
	}
	delete(b.strikes, ip)
	o := b.history[ip]
	if now.Sub(o.last) > 7*24*time.Hour {
		o.count = 0
	}
	length := time.Duration(cfg.FirstBanMinutes) * time.Minute << o.count
	if max := time.Duration(cfg.MaxBanHours) * time.Hour; length > max || length <= 0 {
		length = max
	}
	o.count++
	o.last = now
	b.history[ip] = o
	e := BanEntry{CIDR: netip.PrefixFrom(ip, ip.BitLen()).String(), Until: now.Add(length), Reason: rule, Source: "autoban"}
	b.auto[ip] = e
	return e, true
}

// List is every ban in force, for the admin page and ManageHost.
func (b *Bans) List(now time.Time) []BanEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []BanEntry
	for _, e := range b.auto {
		if e.Until.IsZero() || now.Before(e.Until) {
			out = append(out, e)
		}
	}
	for _, e := range b.exact {
		out = append(out, e)
	}
	for _, r := range b.ranges {
		out = append(out, r.e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out
}

// Prune drops expired bans and old strikes.
func (b *Bans) Prune(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ip, e := range b.auto {
		if !e.Until.IsZero() && now.After(e.Until) {
			delete(b.auto, ip)
		}
	}
	for ip, s := range b.strikes {
		if len(s) == 0 || now.Sub(s[len(s)-1]) > time.Hour {
			delete(b.strikes, ip)
		}
	}
	for ip, o := range b.history {
		if now.Sub(o.last) > 7*24*time.Hour {
			delete(b.history, ip)
		}
	}
}

// ---------------------------------------------------------------- floods

// Flood watches each site's request rate and switches on Under Attack mode
// while it is flooded, holding it for a while after the flood stops.
type Flood struct {
	mu    sync.Mutex
	sites map[int64]*floodState
}

type floodState struct {
	counts [120]int // per second
	at     [120]int64
	since  time.Time // when attack mode switched on; zero if off
	until  time.Time
}

func NewFlood() *Flood { return &Flood{sites: map[int64]*floodState{}} }

// Hit counts one request for a site.
func (f *Flood) Hit(site int64, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sites[site]
	if s == nil {
		s = &floodState{}
		f.sites[site] = s
	}
	sec := now.Unix()
	i := sec % int64(len(s.counts))
	if s.at[i] != sec {
		s.at[i], s.counts[i] = sec, 0
	}
	s.counts[i]++
}

// Check decides each site's state from the last cfg.Seconds whole seconds.
// It returns the sites that switched on and off.
func (f *Flood) Check(sites []config.Site, now time.Time) (on, off []int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, site := range sites {
		a := site.Attack
		s := f.sites[site.ID]
		if s == nil || a.RPS <= 0 {
			continue
		}
		secs := a.Seconds
		if secs > len(s.counts)-1 {
			secs = len(s.counts) - 1
		}
		total := 0
		for k := 1; k <= secs; k++ {
			sec := now.Unix() - int64(k)
			i := sec % int64(len(s.counts))
			if s.at[i] == sec {
				total += s.counts[i]
			}
		}
		flooded := float64(total)/float64(secs) >= a.RPS
		hold := time.Duration(a.HoldMinutes) * time.Minute
		switch {
		case flooded && s.since.IsZero():
			s.since, s.until = now, now.Add(hold)
			on = append(on, site.ID)
		case flooded:
			s.until = now.Add(hold)
		case !s.since.IsZero() && now.After(s.until):
			s.since, s.until = time.Time{}, time.Time{}
			off = append(off, site.ID)
		}
	}
	return on, off
}

// Since says when the site went into Under Attack mode by itself, if it did.
func (f *Flood) Since(site int64) (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.sites[site]; s != nil && !s.since.IsZero() {
		return s.since, true
	}
	return time.Time{}, false
}
