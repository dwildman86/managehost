package firewall

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Challenge is the Under Attack check: the browser works a small puzzle
// (a SHA-256 hash with enough leading zero bits) before it gets through. A
// person waits a second; a flood of requests has to pay for every one.
// Passing gives a cookie, signed with the key every edge node shares, tied to
// the site and to the visitor's network (/24 or /64), so it works on every node.
type Challenge struct {
	Secret     []byte
	Difficulty int           // leading zero bits; 16 is about 65,000 hashes
	Pass       time.Duration // how long a pass lasts
	Window     time.Duration // how long a puzzle may take to solve
}

const CookieName = "wfw_pass"

// netKey is the visitor's network: a pass survives a phone changing address
// within its provider's range.
func netKey(ip netip.Addr) string {
	ip = ip.Unmap()
	n := 24
	if ip.Is6() {
		n = 64
	}
	p, _ := ip.Prefix(n)
	return p.String()
}

func (c Challenge) mac(parts ...string) string {
	m := hmac.New(sha256.New, c.Secret)
	m.Write([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(m.Sum(nil))
}

// Puzzle is what the challenge page gets.
type Puzzle struct {
	Seed       string `json:"seed"`
	Time       int64  `json:"t"`
	Difficulty int    `json:"d"`
}

// NewPuzzle makes a puzzle for a visitor on a site.
func (c Challenge) NewPuzzle(site int64, ip netip.Addr, now time.Time) Puzzle {
	t := now.Unix()
	return Puzzle{Seed: c.mac("puzzle", strconv.FormatInt(site, 10), netKey(ip), strconv.FormatInt(t, 10))[:32], Time: t, Difficulty: c.Difficulty}
}

// Solved checks an answer: the puzzle must be this edge's, for this site and
// network, recent, and the hash of seed and nonce must start with enough zero bits.
func (c Challenge) Solved(site int64, ip netip.Addr, seed string, t int64, nonce string, now time.Time) bool {
	if len(nonce) == 0 || len(nonce) > 32 {
		return false
	}
	at := time.Unix(t, 0)
	if now.Before(at.Add(-time.Minute)) || now.After(at.Add(c.Window)) {
		return false
	}
	want := c.mac("puzzle", strconv.FormatInt(site, 10), netKey(ip), strconv.FormatInt(t, 10))[:32]
	if !hmac.Equal([]byte(want), []byte(seed)) {
		return false
	}
	return LeadingZeroBits(sha256.Sum256([]byte(seed+nonce))) >= c.Difficulty
}

// LeadingZeroBits counts the zero bits at the start of a hash.
func LeadingZeroBits(h [32]byte) int {
	n := 0
	for _, b := range h {
		if b == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(b)
	}
	return n
}

// Cookie is the pass for a visitor who solved the puzzle.
func (c Challenge) Cookie(site int64, ip netip.Addr, now time.Time) (string, time.Time) {
	exp := now.Add(c.Pass)
	e := strconv.FormatInt(exp.Unix(), 10)
	return fmt.Sprintf("%s.%s", e, c.mac("pass", strconv.FormatInt(site, 10), netKey(ip), e)), exp
}

// Passed checks a pass cookie.
func (c Challenge) Passed(site int64, ip netip.Addr, cookie string, now time.Time) bool {
	e, sig, ok := strings.Cut(cookie, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(e, 10, 64)
	if err != nil || now.Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(c.mac("pass", strconv.FormatInt(site, 10), netKey(ip), e)))
}
