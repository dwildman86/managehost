package geo

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// Build makes a file in ManageHost's format, for tests.
func Build(magic string, width int, v4 map[string]uint32, v6 map[string]uint32) []byte {
	var b bytes.Buffer
	b.WriteString(magic)
	binary.Write(&b, binary.BigEndian, uint32(len(v4)))
	binary.Write(&b, binary.BigEndian, uint32(len(v6)))
	put := func(v uint32) {
		if width == 2 {
			binary.Write(&b, binary.BigEndian, uint16(v))
		} else {
			binary.Write(&b, binary.BigEndian, v)
		}
	}
	for _, k := range sorted(v4) {
		a := netip.MustParseAddr(k).As4()
		b.Write(a[:])
		put(v4[k])
	}
	for _, k := range sorted(v6) {
		a := netip.MustParseAddr(k).As16()
		b.Write(a[:8])
		put(v6[k])
	}
	return b.Bytes()
}

func sorted(m map[string]uint32) []string {
	var out []netip.Addr
	for k := range m {
		out = append(out, netip.MustParseAddr(k))
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].Less(out[i]) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	s := make([]string, len(out))
	for i, a := range out {
		s[i] = a.String()
	}
	return s
}

func cc(s string) uint32 { return uint32(s[0])<<8 | uint32(s[1]) }

func TestLookups(t *testing.T) {
	db := &DB{}
	if db.Country(netip.MustParseAddr("81.2.69.1")) != "" || db.ASN(netip.MustParseAddr("81.2.69.1")) != 0 {
		t.Fatal("nothing loaded: unknown")
	}
	country := Build("MHGEO2", 2, map[string]uint32{"1.0.0.0": cc("AU"), "81.2.69.0": cc("GB"), "81.2.70.0": cc("ZZ"), "185.220.0.0": cc("DE")},
		map[string]uint32{"2a00::": cc("GB"), "2a01::": cc("FR")})
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write(country)
	z.Close()
	if err := db.SetCountry(gz.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := db.SetASN(Build("MHASN1", 4, map[string]uint32{"1.0.0.0": 13335, "81.2.69.0": 20712, "81.2.70.0": 0}, nil)); err != nil {
		t.Fatal(err)
	}
	if err := db.SetTor([]byte("# exits\n185.220.101.4\n")); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"81.2.69.160": "GB", "81.2.70.1": "", "1.1.1.1": "AU", "0.1.2.3": "", "10.0.0.1": "",
		"2a00:1450::1": "GB", "2a01:4f8::1": "FR", "::ffff:81.2.69.160": "GB", "185.220.101.4": Tor, "185.220.101.5": "DE"} {
		if got := db.Country(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	if db.ASN(netip.MustParseAddr("81.2.69.160")) != 20712 || db.ASN(netip.MustParseAddr("81.2.70.9")) != 0 || !db.IsTor(netip.MustParseAddr("185.220.101.4")) {
		t.Fatal("asn or tor")
	}
	if db.SetCountry([]byte("MHGEO2 junk")) == nil || db.SetASN(country) == nil {
		t.Fatal("damaged or wrong files are refused")
	}
	if db.Country(netip.MustParseAddr("81.2.69.160")) != "GB" {
		t.Fatal("a refused file leaves the old data in place")
	}

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, CountryFile), country, 0o600)
	fresh := &DB{}
	if err := fresh.LoadDir(dir); err != nil || fresh.Country(netip.MustParseAddr("81.2.69.160")) != "GB" || fresh.Loaded()["asn"] {
		t.Fatalf("load dir: %v %v", err, fresh.Loaded())
	}
}
