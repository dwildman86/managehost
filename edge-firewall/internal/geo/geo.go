// Package geo answers which country and network (AS number) an address is
// in, and whether it is a Tor exit. ManageHost sends the data: its compact
// forms of DB-IP's free databases ("IP Geolocation by DB-IP", CC BY 4.0) and
// the Tor Project's exit list. Lookups are a binary search in memory.
package geo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
)

// Files the edge keeps in its state directory, as ManageHost names them.
const (
	CountryFile = "country.bin"
	ASNFile     = "asn.bin"
	TorFile     = "tor.txt"
)

// Tor is the country code rules use for Tor exits (as Cloudflare does).
const Tor = "T1"

// table is one database: sorted range starts and the value of each range.
type table struct {
	v4     []uint32
	v4val  []uint32
	v6     []uint64
	v6val  []uint32
	isCode bool // values are two-letter codes packed into a uint32
}

// DB is the data in force; Load swaps in new data without stopping lookups.
type DB struct {
	country atomic.Pointer[table]
	asn     atomic.Pointer[table]
	tor     atomic.Pointer[map[netip.Addr]struct{}]
}

// Country is the two-letter code of an address, "T1" for a Tor exit, "" when unknown.
func (d *DB) Country(ip netip.Addr) string {
	ip = ip.Unmap()
	if t := d.tor.Load(); t != nil {
		if _, ok := (*t)[ip]; ok {
			return Tor
		}
	}
	t := d.country.Load()
	if t == nil {
		return ""
	}
	v := t.lookup(ip)
	if v == 0 {
		return ""
	}
	cc := string([]byte{byte(v >> 8), byte(v)})
	if cc == "ZZ" || cc < "AA" || cc > "ZZ" {
		return ""
	}
	return cc
}

// ASN is the network an address belongs to, 0 when unknown.
func (d *DB) ASN(ip netip.Addr) uint32 {
	t := d.asn.Load()
	if t == nil {
		return 0
	}
	return t.lookup(ip.Unmap())
}

// IsTor says whether the address is a Tor exit.
func (d *DB) IsTor(ip netip.Addr) bool {
	t := d.tor.Load()
	if t == nil {
		return false
	}
	_, ok := (*t)[ip.Unmap()]
	return ok
}

// Loaded says which of the three are in memory.
func (d *DB) Loaded() map[string]bool {
	return map[string]bool{"country": d.country.Load() != nil, "asn": d.asn.Load() != nil, "tor": d.tor.Load() != nil}
}

func (t *table) lookup(ip netip.Addr) uint32 {
	if !ip.IsValid() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return 0
	}
	if ip.Is4() {
		b := ip.As4()
		k := binary.BigEndian.Uint32(b[:])
		i := sort.Search(len(t.v4), func(i int) bool { return t.v4[i] > k }) - 1
		if i < 0 {
			return 0
		}
		return t.v4val[i]
	}
	b := ip.As16()
	k := binary.BigEndian.Uint64(b[:8])
	i := sort.Search(len(t.v6), func(i int) bool { return t.v6[i] > k }) - 1
	if i < 0 {
		return 0
	}
	return t.v6val[i]
}

// LoadDir reads whichever of the files are in dir. A file that is missing
// leaves that part as it was; a file that is damaged is an error and leaves
// it as it was too.
func (d *DB) LoadDir(dir string) error {
	var errs []error
	if b, err := os.ReadFile(filepath.Join(dir, CountryFile)); err == nil {
		errs = append(errs, d.SetCountry(b))
	}
	if b, err := os.ReadFile(filepath.Join(dir, ASNFile)); err == nil {
		errs = append(errs, d.SetASN(b))
	}
	if b, err := os.ReadFile(filepath.Join(dir, TorFile)); err == nil {
		errs = append(errs, d.SetTor(b))
	}
	return errors.Join(errs...)
}

// SetCountry takes ManageHost's country file (MHGEO2), gzipped or not.
func (d *DB) SetCountry(b []byte) error {
	t, err := parse(b, "MHGEO2", 2)
	if err != nil {
		return err
	}
	t.isCode = true
	d.country.Store(t)
	return nil
}

// SetASN takes ManageHost's network file (MHASN1), gzipped or not.
func (d *DB) SetASN(b []byte) error {
	t, err := parse(b, "MHASN1", 4)
	if err != nil {
		return err
	}
	d.asn.Store(t)
	return nil
}

// SetTor takes one address per line (comments with #).
func (d *DB) SetTor(b []byte) error {
	b, err := gunzip(b)
	if err != nil {
		return err
	}
	set := map[netip.Addr]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		a, err := netip.ParseAddr(line)
		if err != nil {
			continue
		}
		set[a.Unmap()] = struct{}{}
	}
	if len(set) == 0 {
		return errors.New("tor list: no addresses")
	}
	d.tor.Store(&set)
	return nil
}

func gunzip(b []byte) ([]byte, error) {
	if len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		return b, nil
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer z.Close()
	return io.ReadAll(io.LimitReader(z, 256<<20))
}

// parse reads "MAGIC", uint32 v4 count, uint32 v6 count, then v4 records
// (uint32 start + value) and v6 records (uint64 start of the /64 + value),
// big-endian, sorted. Values are width bytes: 2 for a country, 4 for an AS.
func parse(b []byte, magic string, width int) (*table, error) {
	b, err := gunzip(b)
	if err != nil {
		return nil, err
	}
	head := len(magic) + 8
	if len(b) < head || string(b[:len(magic)]) != magic {
		return nil, errors.New("not a " + magic + " file")
	}
	n4 := int(binary.BigEndian.Uint32(b[len(magic):]))
	n6 := int(binary.BigEndian.Uint32(b[len(magic)+4:]))
	s4, s6 := 4+width, 8+width
	if len(b) != head+n4*s4+n6*s6 || n4 == 0 {
		return nil, errors.New(magic + ": the file is the wrong size")
	}
	val := func(p []byte) uint32 {
		if width == 2 {
			return uint32(binary.BigEndian.Uint16(p))
		}
		return binary.BigEndian.Uint32(p)
	}
	t := &table{v4: make([]uint32, n4), v4val: make([]uint32, n4), v6: make([]uint64, n6), v6val: make([]uint32, n6)}
	p := b[head:]
	for i := 0; i < n4; i++ {
		r := p[i*s4:]
		t.v4[i], t.v4val[i] = binary.BigEndian.Uint32(r), val(r[4:])
		if i > 0 && t.v4[i] <= t.v4[i-1] {
			return nil, errors.New(magic + ": IPv4 ranges out of order")
		}
	}
	p = p[n4*s4:]
	for i := 0; i < n6; i++ {
		r := p[i*s6:]
		t.v6[i], t.v6val[i] = binary.BigEndian.Uint64(r), val(r[8:])
		if i > 0 && t.v6[i] <= t.v6[i-1] {
			return nil, errors.New(magic + ": IPv6 ranges out of order")
		}
	}
	return t, nil
}
