package firewall

import (
	"net/http"
	"strconv"

	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"github.com/dwildman86/wildye-firewall/internal/config"
	"net"
	"net/netip"
	"testing"
)

// geoFile makes a small country (width 2) or network (width 4) file: IPv4 range starts only.
func geoFile(magic string, width int, starts []string, vals []uint32) []byte {
	var b bytes.Buffer
	b.WriteString(magic)
	binary.Write(&b, binary.BigEndian, uint32(len(starts)))
	binary.Write(&b, binary.BigEndian, uint32(0))
	for i, s := range starts {
		a := netip.MustParseAddr(s).As4()
		b.Write(a[:])
		if width == 2 {
			binary.Write(&b, binary.BigEndian, uint16(vals[i]))
		} else {
			binary.Write(&b, binary.BigEndian, vals[i])
		}
	}
	return b.Bytes()
}

func code(s string) uint32 { return uint32(s[0])<<8 | uint32(s[1]) }

type fakeDNS struct {
	ptr     map[string][]string
	a       map[string][]string
	lookups int
}

func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.lookups++
	if n, ok := f.ptr[addr]; ok {
		return n, nil
	}
	return nil, errors.New("no name")
}

func (f *fakeDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, a := range f.a[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(a)})
	}
	if out == nil {
		return nil, errors.New("no address")
	}
	return out, nil
}

var (
	ukVisitor = netip.MustParseAddr("81.2.69.160")
	cnVisitor = netip.MustParseAddr("36.110.1.1")
	vpnUser   = netip.MustParseAddr("45.83.1.1")
	torExit   = netip.MustParseAddr("185.220.101.4")
	googleIP  = netip.MustParseAddr("66.249.66.1")
	unknownIP = netip.MustParseAddr("100.64.0.1") // shared address space: no country
)

func whereEngine(t *testing.T, rules string, lists string) (*Engine, *fakeDNS) {
	t.Helper()
	if lists == "" {
		lists = "{}"
	}
	cfg, err := configWithLists(rules, lists)
	if err != nil {
		t.Fatal(err)
	}
	e := engine(t, cfg)
	if err := e.Geo.SetCountry(geoFile("MHGEO2", 2,
		[]string{"36.0.0.0", "45.83.0.0", "66.249.64.0", "81.2.69.0", "81.2.70.0", "185.220.0.0"},
		[]uint32{code("CN"), code("NL"), code("US"), code("GB"), code("ZZ"), code("DE")})); err != nil {
		t.Fatal(err)
	}
	if err := e.Geo.SetASN(geoFile("MHASN1", 4, []string{"36.0.0.0", "45.83.0.0", "45.84.0.0", "81.2.69.0"}, []uint32{4134, 9009, 0, 20712})); err != nil {
		t.Fatal(err)
	}
	if err := e.Geo.SetTor([]byte("185.220.101.4\n")); err != nil {
		t.Fatal(err)
	}
	dns := &fakeDNS{
		ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}, "36.110.1.1": {"fake.googlebot.com.evil.example."}},
		a:   map[string][]string{"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
	}
	e.Bots.DNS = dns
	return e, dns
}

func TestCountriesNetworksAndTor(t *testing.T) {
	e, _ := whereEngine(t, `[
	  {"id": "geo_block", "action": "block", "country": ["CN"]},
	  {"id": "only", "action": "block", "not_country": ["GB", "US"], "not_verified_bot": true},
	  {"id": "vpn", "action": "challenge", "asn": [9009]},
	  {"id": "tor", "action": "block", "country": ["T1"]}
	]`, "")
	for _, c := range []struct {
		ip           netip.Addr
		verdict, why string
	}{
		{ukVisitor, Pass, ""},
		{cnVisitor, Block, "geo_block"},
		{torExit, Block, "only"}, // Tor isn't GB or US either: the first rule that matches wins
		{vpnUser, Block, "only"},
		{unknownIP, Pass, ""}, // unknown addresses aren't treated as outside the allowed countries
	} {
		d := e.Decide(req("GET", "https://shop.test/", ""), c.ip, now)
		if d.Verdict != c.verdict || (c.why != "" && d.Rule != c.why) {
			t.Errorf("%s: %s %s, want %s %s", c.ip, d.Verdict, d.Rule, c.verdict, c.why)
		}
	}

	e2, _ := whereEngine(t, `[{"id": "vpn", "action": "challenge", "asn": [9009]}, {"id": "tor", "action": "block", "country": ["T1"]}]`, "")
	if d := e2.Decide(req("GET", "https://shop.test/", ""), vpnUser, now); d.Verdict != Challenged || d.Rule != "vpn" {
		t.Fatalf("network: %+v", d)
	}
	if d := e2.Decide(req("GET", "https://shop.test/", ""), torExit, now); d.Verdict != Block || d.Rule != "tor" {
		t.Fatalf("tor: %+v", d)
	}
}

func TestVerifiedSearchEngines(t *testing.T) {
	e, dns := whereEngine(t, `[
	  {"id": "fake_bots", "action": "block", "ua_contains": ["Googlebot", "bingbot"], "not_verified_bot": true},
	  {"id": "only", "action": "block", "not_country": ["GB"], "not_verified_bot": true}
	]`, "")
	bot := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	if d := e.Decide(req("GET", "https://shop.test/", "", "User-Agent", bot), googleIP, now); d.Verdict != Pass {
		t.Fatalf("the real Googlebot gets through both rules: %+v", d)
	}
	if d := e.Decide(req("GET", "https://shop.test/", "", "User-Agent", bot), cnVisitor, now); d.Verdict != Block || d.Rule != "fake_bots" {
		t.Fatalf("a fake one is blocked: %+v", d)
	}
	n := dns.lookups
	e.Decide(req("GET", "https://shop.test/x", "", "User-Agent", bot), googleIP, now)
	e.Decide(req("GET", "https://shop.test/", ""), cnVisitor, now) // doesn't claim to be a bot: no lookup
	if dns.lookups != n {
		t.Fatalf("answers are kept, and only claimed bots are looked up: %d lookups", dns.lookups-n)
	}
}

func TestPlainMatchesAndMissingHeaders(t *testing.T) {
	e, _ := whereEngine(t, `[
	  {"id": "webhook", "action": "allow", "method": ["POST"], "path": ["/webhook.php"]},
	  {"id": "probes", "action": "block", "path_contains": ["/.env", "/.git/"]},
	  {"id": "dumps", "action": "block", "path_suffix": [".sql", ".bak"]},
	  {"id": "joomla", "action": "block", "query_contains": ["option=com_"]},
	  {"id": "payloads", "action": "block", "uri_contains": ["union select", "${jndi:"]},
	  {"id": "scanners", "action": "block", "ua_contains": ["ARTEX", "nuclei"]},
	  {"id": "fake_browser", "action": "challenge", "ua_contains": ["chrome/"], "header_missing": ["Sec-Fetch-Mode"]},
	  {"id": "bad_list", "action": "challenge", "list": ["reputation"]}
	]`, `{"reputation": ["192.0.2.0/28"]}`)
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
	for _, c := range []struct {
		r    func() *httpReq
		want string
	}{
		{func() *httpReq { return req("GET", "https://shop.test/app/.ENV", "") }, "probes"},
		{func() *httpReq { return req("GET", "https://shop.test/backup.SQL", "") }, "dumps"},
		{func() *httpReq { return req("GET", "https://shop.test/index.php?option=com_users", "") }, "joomla"},
		{func() *httpReq { return req("GET", "https://shop.test/p?id=1%20UNION%20SELECT%20pass", "") }, "payloads"},
		{func() *httpReq { return req("GET", "https://shop.test/", "", "User-Agent", "artex-agent/1.0") }, "scanners"},
		{func() *httpReq { return req("GET", "https://shop.test/", "", "User-Agent", chrome) }, "fake_browser"},
		{func() *httpReq {
			return req("GET", "https://shop.test/", "", "User-Agent", chrome, "Sec-Fetch-Mode", "navigate")
		}, "bad_list"},
		{func() *httpReq { return req("POST", "https://shop.test/webhook.php", "a=1", "User-Agent", "artex") }, "webhook"},
	} {
		// A new address each time (all in the reputation list), so strikes don't add up to a ban.
		d := e.Decide(c.r(), netip.MustParseAddr("192.0.2."+strconv.Itoa(len(c.want))), now)
		if d.Rule != c.want {
			t.Errorf("%s %s: rule %q (%s), want %q", c.r().Method, c.r().URL, d.Rule, d.Verdict, c.want)
		}
	}
	if d := e.Decide(req("GET", "https://shop.test/", "", "User-Agent", chrome, "Sec-Fetch-Mode", "navigate"), ukVisitor, now); d.Verdict != Pass {
		t.Fatalf("a real Chrome, not on the list: %+v", d)
	}
}

func TestMaze(t *testing.T) {
	e, _ := whereEngine(t, `[{"id": "ai", "action": "maze", "ua_contains": ["gptbot"]}]`, "")
	d := e.Decide(req("GET", "https://shop.test/pricing", "", "User-Agent", "Mozilla/5.0 GPTBot/1.2"), ukVisitor, now)
	if d.Verdict != Maze || d.Status != 200 {
		t.Fatalf("AI crawlers get the maze: %+v", d)
	}
	for i := 0; i < 3; i++ {
		e.MazeHit(req("GET", "https://shop.test"+MazePrefix+"abc", ""), cnVisitor, now)
	}
	if d := e.Decide(req("GET", "https://shop.test/", ""), cnVisitor, now); d.Verdict != Banned {
		t.Fatalf("following the maze's links leads to a ban (3 strikes in this config): %+v", d)
	}
}

func TestArtexInTheManagedSet(t *testing.T) {
	e := engine(t, testConfig(t, ""))
	for _, ua := range []string{"ARTEX/2.0 (autonomous red team)", "Norma/1.0", "hexstrike-ai"} {
		if d := e.Decide(req("GET", "https://shop.test/", "", "User-Agent", ua), ukVisitor, now); d.Verdict != Block {
			t.Errorf("%s: %+v", ua, d)
		}
	}
}

type httpReq = http.Request

func configWithLists(rules, lists string) (*config.Config, error) {
	return config.Parse([]byte(`{
	  "rate": {"requests_per_second": 1000, "burst": 1000},
	  "autoban": {"strikes": 3, "window_seconds": 60, "first_ban_minutes": 10},
	  "lists": ` + lists + `,
	  "sites": [{"id": 1, "hosts": ["shop.test"], "origins": ["10.0.0.5:443"], "managed": {"enabled": true},
	    "rate": {"requests_per_second": 1000, "burst": 1000}, "rules": ` + rules + `}]
	}`))
}
