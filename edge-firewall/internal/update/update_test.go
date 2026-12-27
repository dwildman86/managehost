package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pkgOf(t *testing.T, files map[string]string, extra ...*tar.Header) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	for _, h := range extra {
		tw.WriteHeader(h)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func signed(t *testing.T, priv ed25519.PrivateKey, version string, pkg []byte, at int64) Request {
	s := sha256.Sum256(pkg)
	sum := hex.EncodeToString(s[:])
	return Request{ID: "u-" + version, Version: version, SHA256: sum, SignedAt: at, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, Message(version, sum, at)))}
}

func TestVerifyNeedsTheUpdateKeyAndTheChecksum(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pkg := []byte("the package")
	if err := Verify(pub, signed(t, priv, "v2", pkg, 10), pkg); err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, signed(t, other, "v2", pkg, 10), pkg); err == nil {
		t.Fatal("another key is refused")
	}
	if err := Verify(pub, signed(t, priv, "v2", pkg, 10), []byte("changed")); err == nil {
		t.Fatal("a changed package is refused")
	}
	r := signed(t, priv, "v2", pkg, 10)
	r.Version = "v3"
	if err := Verify(pub, r, pkg); err == nil {
		t.Fatal("the version is signed too")
	}
	r = signed(t, priv, "v2", pkg, 10)
	r.SignedAt = 11
	if err := Verify(pub, r, pkg); err == nil {
		t.Fatal("so is the time")
	}
}

func TestExtractStaysInsideAndRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	if err := Extract(pkgOf(t, map[string]string{"dist/wfw-linux-amd64": "bin", "deploy/install.sh": "sh"}), dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "deploy/install.sh")); string(b) != "sh" {
		t.Fatal("unpacked")
	}
	if err := Extract(pkgOf(t, map[string]string{"../escape": "x"}), t.TempDir()); err == nil {
		t.Fatal("a path outside is refused")
	}
	if err := Extract(pkgOf(t, nil, &tar.Header{Name: "dist/wfw-linux-amd64", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}), t.TempDir()); err == nil {
		t.Fatal("links are refused")
	}
}

type fakeSys struct {
	calls    []string
	version  string
	inactive bool
}

func (f *fakeSys) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch {
	case strings.HasSuffix(name, "wfw-linux-amd64"):
		return f.version, nil
	case name == "systemctl" && len(args) > 0 && args[0] == "is-active" && f.inactive:
		return "", errors.New("inactive")
	}
	return "", nil
}

func (f *fakeSys) did(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func applier(t *testing.T, pub ed25519.PublicKey) (*Applier, *fakeSys) {
	stage, state := t.TempDir(), t.TempDir()
	keyFile := filepath.Join(t.TempDir(), "update.pub")
	os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
	f := &fakeSys{}
	return &Applier{StageDir: stage, StateDir: state, PubKeyFile: keyFile, Binary: "/usr/local/bin/wfw", Service: "wildye-firewall",
		Run: f.run, Settle: 3 * time.Second, Now: time.Now, Sleep: func(time.Duration) {}}, f
}

func stage(t *testing.T, a *Applier, req Request, pkg []byte) {
	if err := Stage(a.StageDir, req, pkg); err != nil {
		t.Fatal(err)
	}
}

func TestAppliesASignedBuildOnceAndRefusesOlderOnes(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a, f := applier(t, pub)
	pkg := pkgOf(t, map[string]string{"dist/wfw-linux-amd64": "bin", "deploy/install.sh": "sh"})
	f.version = "v2"
	stage(t, a, signed(t, priv, "v2", pkg, 200), pkg)
	res, err := a.Apply()
	if err != nil || res == nil || !res.OK {
		t.Fatalf("applied: %+v %v", res, err)
	}
	if !f.did("cp -p /usr/local/bin/wfw /usr/local/bin/wfw.prev") || !f.did("sh ") || !f.did("systemctl restart wildye-firewall") {
		t.Fatalf("kept the old program, ran install.sh, restarted: %v", f.calls)
	}
	if r := ReadResult(a.StateDir); r == nil || !r.OK || r.Version != "v2" {
		t.Fatalf("result kept for the reports: %+v", r)
	}
	// The same request again (the edge stages it after its restart): nothing happens.
	n := len(f.calls)
	if res, _ := a.Apply(); res != nil || len(f.calls) != n {
		t.Fatal("handled once")
	}
	// An older signed build is refused.
	old := signed(t, priv, "v1", pkg, 100)
	f.version = "v1"
	stage(t, a, old, pkg)
	if res, _ := a.Apply(); res == nil || res.OK || !strings.Contains(res.Error, "older") {
		t.Fatalf("older refused: %+v", res)
	}
}

func TestRefusesUnsignedAndWrongPrograms(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	a, f := applier(t, pub)
	pkg := pkgOf(t, map[string]string{"dist/wfw-linux-amd64": "bin", "deploy/install.sh": "sh"})
	stage(t, a, signed(t, other, "v2", pkg, 1), pkg)
	if res, _ := a.Apply(); res == nil || res.OK || f.did("sh ") {
		t.Fatalf("not ManageHost's key: refused before anything runs: %+v %v", res, f.calls)
	}
	f.version = "something else"
	r := signed(t, priv, "v3", pkg, 2)
	stage(t, a, r, pkg)
	if res, _ := a.Apply(); res == nil || res.OK || !strings.Contains(res.Error, "says it's") || f.did("sh ") {
		t.Fatalf("a program that isn't the version signed: %+v", res)
	}
}

func TestPutsThePreviousBuildBackWhenTheNewOneStops(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a, f := applier(t, pub)
	pkg := pkgOf(t, map[string]string{"dist/wfw-linux-amd64": "bin", "deploy/install.sh": "sh"})
	f.version, f.inactive = "v2", true
	r := signed(t, priv, "v2", pkg, 5)
	r.Reboot = true
	stage(t, a, r, pkg)
	res, _ := a.Apply()
	if res == nil || res.OK || !strings.Contains(res.Error, "previous one is back") {
		t.Fatalf("failed: %+v", res)
	}
	if !f.did("install -m 0755 /usr/local/bin/wfw.prev") || !f.did("mv /usr/local/bin/wfw.new /usr/local/bin/wfw") {
		t.Fatalf("previous program back: %v", f.calls)
	}
	if f.did("systemctl --no-block reboot") || res.Reboot {
		t.Fatal("no restart after a failed install")
	}
	var st state
	b, _ := os.ReadFile(filepath.Join(a.StateDir, "state.json"))
	json.Unmarshal(b, &st)
	if st.Version != "" {
		t.Fatal("the failed build isn't recorded as installed")
	}
}

func TestRestartsTheServerWhenAsked(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	a, f := applier(t, pub)
	stage(t, a, Request{ID: "r1", Reboot: true}, nil)
	res, _ := a.Apply()
	if res == nil || !res.OK || !f.did("systemctl --no-block reboot") {
		t.Fatalf("restarted: %+v %v", res, f.calls)
	}
	if res, _ := a.Apply(); res != nil {
		t.Fatal("once: no restart loop after it comes back")
	}
	// A new request soon after doesn't restart it again; one an hour later does.
	f.calls = nil
	stage(t, a, Request{ID: "r2", Reboot: true}, nil)
	res, _ = a.Apply()
	if res == nil || res.OK || res.Reboot || f.did("systemctl --no-block reboot") || !strings.Contains(res.Error, "won't restart again") {
		t.Fatalf("restarted again within the hour: %+v %v", res, f.calls)
	}
	later := time.Now().Add(MinReboot + time.Minute)
	a.Now = func() time.Time { return later }
	stage(t, a, Request{ID: "r3", Reboot: true}, nil)
	if res, _ := a.Apply(); res == nil || !res.OK || !f.did("systemctl --no-block reboot") {
		t.Fatalf("restarts once the hour has passed: %+v", res)
	}
}

func TestRefusesALinkInPlaceOfTheRequest(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	a, _ := applier(t, pub)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	os.WriteFile(target, []byte(`{"id":"x","reboot":true}`), 0o644)
	os.Symlink(target, filepath.Join(a.StageDir, RequestFile))
	if _, err := a.Apply(); err == nil {
		t.Fatal("a link is refused")
	}
}
