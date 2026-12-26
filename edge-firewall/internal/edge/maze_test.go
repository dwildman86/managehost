package edge

import (
	"strings"
	"testing"

	"github.com/dwildman86/wildye-firewall/internal/firewall"
)

func TestAICrawlersGetTheMaze(t *testing.T) {
	r := newRig(t, `, "rules": [{"id": "ai", "action": "maze", "ua_contains": ["GPTBot"]}]`)
	resp, body := r.get("/pricing", "User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2)")
	if resp.StatusCode != 200 || !strings.Contains(body, `href="`+firewall.MazePrefix) || resp.Header.Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	select {
	case <-r.seen:
		t.Fatal("the crawler reached the site")
	default:
	}
	link := body[strings.Index(body, firewall.MazePrefix):]
	link = link[:strings.IndexByte(link, '"')]
	_, again := r.get(link)
	_, same := r.get(link)
	if again != same || !strings.Contains(again, "<ul>") {
		t.Fatal("a maze page is the same every time it's asked for")
	}
	ev := r.srv.Events.Recent(3)
	if len(ev) != 3 || ev[0].Verdict != "maze" || ev[0].Rule != "maze" || ev[2].Rule != "ai" {
		t.Fatalf("recorded: %+v", ev)
	}
}

func TestRobotsTxtGetsTheAIRules(t *testing.T) {
	r := newRig(t, `, "robots_ai": true`)
	resp, body := r.get("/robots.txt", "Accept-Encoding", "gzip")
	<-r.seen
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "# Added by the WILDYE firewall") || !strings.Contains(body, "User-agent: GPTBot") ||
		!strings.Contains(body, "Disallow: "+firewall.MazePrefix) || !strings.HasSuffix(body, "hello from the origin: GET /robots.txt ") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if resp.ContentLength != int64(len(body)) {
		t.Errorf("length %d for %d bytes", resp.ContentLength, len(body))
	}
	if _, other := r.get("/about"); strings.Contains(other, "WILDYE firewall") {
		t.Error("only robots.txt is changed")
	}
}
