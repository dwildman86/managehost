// Package edge is the server: it takes visitors' connections, asks the
// firewall what to do with each request, and passes the good ones to the
// site's servers.
package edge

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one thing worth recording: a block, a challenge, a ban.
// ManageHost collects them for its firewall pages and the threat map.
type Event struct {
	At      time.Time `json:"at"`
	Node    string    `json:"node"`
	Site    int64     `json:"site_id,omitempty"`
	IP      string    `json:"ip"`
	Verdict string    `json:"verdict"` // block, rate_limited, challenge, banned, ban, logged, attack_on, attack_off
	Rule    string    `json:"rule,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	Score   int       `json:"score,omitempty"`
	Method  string    `json:"method,omitempty"`
	Host    string    `json:"host,omitempty"`
	URI     string    `json:"uri,omitempty"`
	UA      string    `json:"ua,omitempty"`
	ID      string    `json:"request_id,omitempty"`
	Until   time.Time `json:"until,omitzero"`
}

// Events keeps the latest events for the admin page, a queue for ManageHost,
// and counters. Logging is capped so a flood can't fill the disk.
type Events struct {
	mu     sync.Mutex
	recent []Event
	next   int
	queue  []Event
	maxQ   int
	out    io.Writer

	logSecond int64
	logCount  int
	logLimit  int

	Requests atomic.Uint64
	counts   sync.Map // "verdict" or "site|verdict" → *atomic.Uint64
}

func NewEvents(out io.Writer) *Events {
	return &Events{recent: make([]Event, 0, 500), maxQ: 20000, out: out, logLimit: 50}
}

// Add records an event.
func (ev *Events) Add(e Event) {
	ev.count(e.Verdict, e.Site)
	ev.mu.Lock()
	defer ev.mu.Unlock()
	if len(ev.recent) < cap(ev.recent) {
		ev.recent = append(ev.recent, e)
	} else {
		ev.recent[ev.next] = e
		ev.next = (ev.next + 1) % cap(ev.recent)
	}
	if len(ev.queue) >= ev.maxQ {
		ev.queue = ev.queue[len(ev.queue)-ev.maxQ+1:]
	}
	ev.queue = append(ev.queue, e)
	if ev.out != nil {
		sec := e.At.Unix()
		if sec != ev.logSecond {
			ev.logSecond, ev.logCount = sec, 0
		}
		if ev.logCount++; ev.logCount <= ev.logLimit {
			b, _ := json.Marshal(e)
			fmt.Fprintf(ev.out, "%s\n", b)
		}
	}
}

func (ev *Events) count(verdict string, site int64) {
	for _, k := range []string{verdict, fmt.Sprintf("%d|%s", site, verdict)} {
		c, _ := ev.counts.LoadOrStore(k, new(atomic.Uint64))
		c.(*atomic.Uint64).Add(1)
	}
}

// Count tallies a verdict without keeping an event (passed requests).
func (ev *Events) Count(verdict string, site int64) { ev.count(verdict, site) }

// Recent is the latest events, newest first.
func (ev *Events) Recent(n int) []Event {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	out := make([]Event, 0, len(ev.recent))
	for i := 0; i < len(ev.recent); i++ {
		out = append(out, ev.recent[(ev.next+len(ev.recent)-1-i)%len(ev.recent)])
	}
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Take empties the queue for sending; Requeue puts back what couldn't be sent.
func (ev *Events) Take(max int) []Event {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	if len(ev.queue) < max {
		max = len(ev.queue)
	}
	out := append([]Event(nil), ev.queue[:max]...)
	ev.queue = ev.queue[max:]
	return out
}

func (ev *Events) Requeue(batch []Event) {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	ev.queue = append(batch, ev.queue...)
	if len(ev.queue) > ev.maxQ {
		ev.queue = ev.queue[len(ev.queue)-ev.maxQ:]
	}
}

// Counts is every counter, for /metrics and ManageHost.
func (ev *Events) Counts() map[string]uint64 {
	out := map[string]uint64{"requests": ev.Requests.Load()}
	ev.counts.Range(func(k, v any) bool {
		out[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	return out
}

// Prometheus writes the counters in Prometheus' text format.
func (ev *Events) Prometheus(w io.Writer, node string) {
	counts := ev.Counts()
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(w, "# TYPE wfw_requests_total counter\nwfw_requests_total{node=%q} %d\n", node, counts["requests"])
	fmt.Fprintln(w, "# TYPE wfw_verdicts_total counter")
	for _, k := range keys {
		if k == "requests" {
			continue
		}
		site, verdict, bySite := strings.Cut(k, "|")
		if bySite {
			fmt.Fprintf(w, "wfw_verdicts_total{node=%q,site=%q,verdict=%q} %d\n", node, site, verdict, counts[k])
		}
	}
}
