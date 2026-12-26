package edge

import (
	"sort"
	"sync"
	"time"
)

// Perf measures how quickly origins answer through the edge, between two reports.
type Perf struct {
	mu      sync.Mutex
	samples []float64 // milliseconds to the origin's first byte, capped
	status  map[string]uint64
	errors  uint64
}

const perfCap = 20000

func (p *Perf) Observe(d time.Duration, status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.status == nil {
		p.status = map[string]uint64{}
	}
	if len(p.samples) < perfCap {
		p.samples = append(p.samples, float64(d.Microseconds())/1000)
	}
	class := "5xx"
	switch {
	case status < 300:
		class = "2xx"
	case status < 400:
		class = "3xx"
	case status < 500:
		class = "4xx"
	}
	p.status[class]++
}

func (p *Perf) Error() {
	p.mu.Lock()
	p.errors++
	p.mu.Unlock()
}

// PerfReport is what was measured since the last report.
type PerfReport struct {
	Responses    uint64            `json:"responses"`
	P50Ms        float64           `json:"p50_ms"`
	P95Ms        float64           `json:"p95_ms"`
	P99Ms        float64           `json:"p99_ms"`
	Status       map[string]uint64 `json:"status"`
	OriginErrors uint64            `json:"origin_errors"`
}

// Take returns the measurements and starts again (a report that isn't delivered loses its share).
func (p *Perf) Take() PerfReport {
	p.mu.Lock()
	samples, status, errs := p.samples, p.status, p.errors
	p.samples, p.status, p.errors = nil, nil, 0
	p.mu.Unlock()
	out := PerfReport{Status: status, OriginErrors: errs}
	for _, n := range status {
		out.Responses += n
	}
	if len(samples) > 0 {
		sort.Float64s(samples)
		at := func(q float64) float64 {
			v := samples[int(q*float64(len(samples)-1))]
			return float64(int(v*10)) / 10
		}
		out.P50Ms, out.P95Ms, out.P99Ms = at(0.5), at(0.95), at(0.99)
	}
	if out.Status == nil {
		out.Status = map[string]uint64{}
	}
	return out
}
