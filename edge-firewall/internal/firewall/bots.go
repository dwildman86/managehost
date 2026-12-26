package firewall

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Bot is a search engine that can be checked by its address: the address's
// name must end in one of Domains, and that name must lead back to the address.
type Bot struct {
	Name    string
	Token   string // lower-case text its user agent always contains
	Domains []string
}

// KnownBots are the crawlers we verify, from each one's own documentation.
// DuckDuckBot publishes addresses instead of names, so it can't be checked this way.
var KnownBots = []Bot{
	{"Googlebot", "googlebot", []string{".googlebot.com", ".google.com", ".googleusercontent.com"}},
	{"Google", "google-inspectiontool", []string{".googlebot.com", ".google.com"}},
	{"Bingbot", "bingbot", []string{".search.msn.com"}},
	{"Applebot", "applebot", []string{".applebot.apple.com"}},
	{"YandexBot", "yandex", []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{"Baiduspider", "baiduspider", []string{".baidu.com", ".baidu.jp"}},
	{"Yahoo Slurp", "slurp", []string{".crawl.yahoo.net"}},
}

// Resolver is what Bots needs from DNS (net.Resolver, or a fake in tests).
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Bots checks whether a request that says it is a search engine really is.
// Answers are kept for six hours; at most 32 lookups run at once, and a
// request that would need a 33rd is treated as not verified.
type Bots struct {
	DNS     Resolver
	Timeout time.Duration
	mu      sync.Mutex
	cache   map[netip.Addr]botAnswer
	slots   chan struct{}
}

type botAnswer struct {
	name  string
	until time.Time
}

func NewBots() *Bots {
	return &Bots{DNS: net.DefaultResolver, Timeout: 2 * time.Second, cache: map[netip.Addr]botAnswer{}, slots: make(chan struct{}, 32)}
}

// Claimed is the bot a user agent says it is, or nil.
func Claimed(ua string) *Bot {
	ua = strings.ToLower(ua)
	for i := range KnownBots {
		if strings.Contains(ua, KnownBots[i].Token) {
			return &KnownBots[i]
		}
	}
	return nil
}

// Verified is the name of the search engine a request comes from, or "" when
// it doesn't claim to be one or its address doesn't check out.
func (b *Bots) Verified(ua string, ip netip.Addr, now time.Time) string {
	bot := Claimed(ua)
	if bot == nil || b == nil {
		return ""
	}
	ip = ip.Unmap()
	b.mu.Lock()
	a, ok := b.cache[ip]
	b.mu.Unlock()
	if ok && now.Before(a.until) {
		if a.name == bot.Name {
			return a.name
		}
		return ""
	}
	select {
	case b.slots <- struct{}{}:
	default:
		return ""
	}
	name := b.check(bot, ip)
	<-b.slots
	b.mu.Lock()
	if len(b.cache) > 200000 {
		b.cache = map[netip.Addr]botAnswer{}
	}
	b.cache[ip] = botAnswer{name: name, until: now.Add(6 * time.Hour)}
	b.mu.Unlock()
	return name
}

func (b *Bots) check(bot *Bot, ip netip.Addr) string {
	ctx, cancel := context.WithTimeout(context.Background(), b.Timeout)
	defer cancel()
	names, err := b.DNS.LookupAddr(ctx, ip.String())
	if err != nil {
		return ""
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		ok := false
		for _, d := range bot.Domains {
			if strings.HasSuffix(n, d) {
				ok = true
				break
			}
		}
		if !ok {
			continue
		}
		addrs, err := b.DNS.LookupIPAddr(ctx, n)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if x, ok := netip.AddrFromSlice(a.IP); ok && x.Unmap() == ip {
				return bot.Name
			}
		}
	}
	return ""
}
