package edge

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/dwildman86/wildye-firewall/internal/firewall"
)

// The maze: plain pages of filler with links to more of the same, served to
// AI crawlers instead of the site. Each page is made from its own address, so
// the same link always shows the same page. Search engines are told not to
// index them, and robots.txt tells every crawler to keep out.

var mazeWords = strings.Fields(`account archive analysis annual approach board budget campaign
capacity catalogue chapter client committee community context contract council coverage
customer data delivery department design detail development digital district document
draft edition engineering estate evidence exhibition factory feature finance framework
guidance harbour heritage history housing index industry inquiry insight inventory journal
landscape ledger library licence logistics maintenance manual market measure method minutes
network notice operation outline overview panel partner pattern planning policy portfolio
practice procedure process programme project property proposal quarter record region
register report research resource review schedule schema section sector service settlement
source specification standard statement strategy structure study summary supplier survey
system table technique timeline transport trial update valuation venture version volume`)

type mazeRand struct {
	state [32]byte
	n     int
}

func newMazeRand(seed string) *mazeRand {
	return &mazeRand{state: sha256.Sum256([]byte("wfw-maze|" + seed))}
}

func (m *mazeRand) next(max int) int {
	if m.n+4 > len(m.state) {
		m.state = sha256.Sum256(m.state[:])
		m.n = 0
	}
	v := binary.BigEndian.Uint32(m.state[m.n:])
	m.n += 4
	return int(v % uint32(max))
}

func (m *mazeRand) words(n int) string {
	w := make([]string, n)
	for i := range w {
		w[i] = mazeWords[m.next(len(mazeWords))]
	}
	return strings.Join(w, " ")
}

func (m *mazeRand) id() string {
	b := make([]byte, 8)
	for i := range b {
		b[i] = byte(m.next(256))
	}
	return hex.EncodeToString(b)
}

// writeMaze answers with a decoy page.
func writeMaze(w http.ResponseWriter, r *http.Request) {
	rnd := newMazeRand(r.Host + r.URL.Path)
	title := strings.Title(rnd.words(3 + rnd.next(3))) //nolint:staticcheck // plain ASCII words
	var b strings.Builder
	fmt.Fprintf(&b, "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex, nofollow\"><title>%s</title></head><body>\n<h1>%s</h1>\n", html.EscapeString(title), html.EscapeString(title))
	for p := 3 + rnd.next(4); p > 0; p-- {
		s := rnd.words(25 + rnd.next(40))
		fmt.Fprintf(&b, "<p>%s.</p>\n", html.EscapeString(strings.ToUpper(s[:1])+s[1:]))
	}
	b.WriteString("<ul>\n")
	for l := 4 + rnd.next(5); l > 0; l-- {
		fmt.Fprintf(&b, "<li><a href=\"%s%s\">%s</a></li>\n", firewall.MazePrefix, rnd.id(), html.EscapeString(strings.Title(rnd.words(2+rnd.next(3))))) //nolint:staticcheck
	}
	b.WriteString("</ul>\n</body></html>\n")
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

// AIAgents are crawlers for AI training, AI search and assistants that say
// who they are. A site with robots_ai asks them, in robots.txt, to stay away.
var AIAgents = []string{
	"GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-User", "Claude-SearchBot", "anthropic-ai",
	"PerplexityBot", "Perplexity-User", "CCBot", "Bytespider", "Amazonbot", "meta-externalagent",
	"meta-externalfetcher", "Google-Extended", "Google-CloudVertexBot", "Applebot-Extended", "cohere-ai",
	"Diffbot", "YouBot", "DuckAssistBot", "MistralAI-User", "AI2Bot", "Timpibot", "omgili", "img2dataset",
}

// robotsAI is what goes before a site's own robots.txt.
func robotsAI() string {
	var b strings.Builder
	b.WriteString("# Added by the WILDYE firewall: no AI training, and no AI answers from this site.\n")
	b.WriteString("# The site's own rules follow.\n")
	for _, a := range AIAgents {
		b.WriteString("User-agent: " + a + "\n")
	}
	b.WriteString("Disallow: /\n\n")
	b.WriteString("User-agent: *\nContent-Signal: search=yes, ai-train=no, ai-input=no\nDisallow: " + firewall.MazePrefix + "\n\n")
	return b.String()
}
