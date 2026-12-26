package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestFetchesGeoDataTheConfigNames(t *testing.T) {
	p, c, _ := setup(t)
	state := t.TempDir()
	country := append([]byte("MHGEO2\x00\x00\x00\x01\x00\x00\x00\x00"), 81, 2, 69, 0, 'G', 'B')
	tor := []byte("185.220.101.4\n")
	p.data = map[string][]byte{"country": country, "tor": tor}
	p.config = strings.Replace(p.config, `"node": "edge-1",`, `"node": "edge-1", "state_dir": "`+state+`", "data": {"country": "`+sum(country)+`", "tor": "`+strings.Repeat("0", 64)+`"},`, 1)
	if _, err := c.Pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	err := c.SyncData(context.Background())
	if err == nil || !strings.Contains(err.Error(), "tor: the signature or checksum doesn't match") {
		t.Fatalf("a file that doesn't match the signed checksum is refused: %v", err)
	}
	geo := c.Server.Engine.Geo
	if geo.Country(netip.MustParseAddr("81.2.69.160")) != "GB" || geo.IsTor(netip.MustParseAddr("185.220.101.4")) {
		t.Fatal("country in force, tor not")
	}
	if b, _ := os.ReadFile(filepath.Join(state, "geo", "country.bin")); string(b) != string(country) {
		t.Fatal("kept for restarts")
	}
	served := p.served
	c.SyncData(context.Background())
	if p.served != served+1 {
		t.Fatalf("only what's missing is fetched again: %d", p.served-served)
	}
	// A restart finds the file on disk and doesn't fetch it.
	c2 := New(c.Server, key, c.CfgPath)
	c2.SyncData(context.Background())
	if p.served != served+2 {
		t.Fatalf("on restart: %d fetches", p.served-served)
	}
}
