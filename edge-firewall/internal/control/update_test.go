package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dwildman86/wildye-firewall/internal/update"
)

func TestStagesASignedUpdateOnceForTheRootUnit(t *testing.T) {
	p, c, _ := setup(t)
	c.StageDir, c.UpdateStateDir = t.TempDir(), t.TempDir()
	p.build = []byte("package bytes")
	req := `"update": {"id": "u1", "version": "newbuild", "sha256": "` + sum(p.build) + `", "signed_at": 1700000000, "signature": "c2ln"},`
	p.config = strings.Replace(p.config, `"node": "edge-1",`, `"node": "edge-1", `+req, 1)
	if _, err := c.Pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncUpdate(context.Background()); err != nil {
		t.Fatal(err)
	}
	pkg, _ := os.ReadFile(filepath.Join(c.StageDir, update.PackageFile))
	if string(pkg) != "package bytes" {
		t.Fatalf("package staged: %q", pkg)
	}
	var staged update.Request
	b, _ := os.ReadFile(filepath.Join(c.StageDir, update.RequestFile))
	json.Unmarshal(b, &staged)
	if staged.ID != "u1" || staged.Version != "newbuild" || staged.Signature != "c2ln" || staged.SignedAt != 1700000000 {
		t.Fatalf("request staged: %+v", staged)
	}
	c.SyncUpdate(context.Background())
	if p.builds != 1 {
		t.Fatalf("staged once: %d downloads", p.builds)
	}

	// After a restart, a request the root unit already handled isn't staged again.
	os.WriteFile(filepath.Join(c.UpdateStateDir, update.ResultFile), []byte(`{"id":"u1","ok":true}`), 0o644)
	c2 := New(c.Server, key, c.CfgPath)
	c2.StageDir, c2.UpdateStateDir = c.StageDir, c.UpdateStateDir
	os.Remove(filepath.Join(c.StageDir, update.RequestFile))
	c2.SyncUpdate(context.Background())
	if _, err := os.Stat(filepath.Join(c.StageDir, update.RequestFile)); err == nil || p.builds != 1 {
		t.Fatal("handled already: nothing staged")
	}
}

func TestRefusesABuildThatDoesntMatchTheSignedConfig(t *testing.T) {
	p, c, _ := setup(t)
	c.StageDir, c.UpdateStateDir = t.TempDir(), t.TempDir()
	p.build = []byte("something else")
	p.config = strings.Replace(p.config, `"node": "edge-1",`, `"node": "edge-1", "update": {"id": "u2", "version": "newbuild", "sha256": "`+strings.Repeat("a", 64)+`", "signed_at": 1, "signature": "x"},`, 1)
	c.Pull(context.Background())
	if err := c.SyncUpdate(context.Background()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("refused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(c.StageDir, update.RequestFile)); err == nil {
		t.Fatal("nothing staged")
	}
}

func TestStagesARestartOnItsOwn(t *testing.T) {
	p, c, _ := setup(t)
	c.StageDir, c.UpdateStateDir = t.TempDir(), t.TempDir()
	p.config = strings.Replace(p.config, `"node": "edge-1",`, `"node": "edge-1", "update": {"id": "r1", "reboot": true},`, 1)
	c.Pull(context.Background())
	if err := c.SyncUpdate(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(c.StageDir, update.RequestFile))
	if !strings.Contains(string(b), `"reboot":true`) || p.builds != 0 {
		t.Fatalf("restart staged without a download: %s", b)
	}
}

func TestReportsTheLastUpdateResult(t *testing.T) {
	p, c, _ := setup(t)
	c.StageDir, c.UpdateStateDir = t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(c.UpdateStateDir, update.ResultFile), []byte(`{"id":"u9","version":"v2","ok":false,"error":"boom"}`), 0o644)
	if err := c.Push(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := p.reports[len(p.reports)-1]
	if r.Update == nil || r.Update.ID != "u9" || r.Update.Error != "boom" {
		t.Fatalf("result reported: %+v", r.Update)
	}
	found := false
	for _, f := range r.Features {
		found = found || f == "self_update"
	}
	if !found {
		t.Fatal("self_update feature reported")
	}
}
