package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Applier is the root half: "wfw apply-update". Its fields point at the real
// system; tests swap them.
type Applier struct {
	StageDir   string
	StateDir   string
	PubKeyFile string
	Binary     string // the installed program, /usr/local/bin/wfw
	Service    string // wildye-firewall
	// Run runs a command and returns its combined output.
	Run func(name string, args ...string) (string, error)
	// Settle is how long the new build must stay up.
	Settle time.Duration
	Now    func() time.Time
	Sleep  func(time.Duration)
}

// NewApplier returns an Applier for this server.
func NewApplier() *Applier {
	return &Applier{
		StageDir: StageDir, StateDir: StateDir, PubKeyFile: PubKeyFile,
		Binary: "/usr/local/bin/wfw", Service: "wildye-firewall",
		Run: func(name string, args ...string) (string, error) {
			out, err := exec.Command(name, args...).CombinedOutput()
			return strings.TrimSpace(string(out)), err
		},
		Settle: 15 * time.Second, Now: time.Now, Sleep: time.Sleep,
	}
}

type state struct {
	Done     []string `json:"done"`      // request IDs already handled, newest last
	SignedAt int64    `json:"signed_at"` // of the build installed, so older ones are refused
	Version  string   `json:"version"`
	// RebootAt is when this unit last restarted the server: it won't again within MinReboot.
	RebootAt int64 `json:"reboot_at,omitempty"`
}

// MinReboot is the least time between two restarts this unit asks for, so a
// request that keeps coming back can't keep the server restarting.
const MinReboot = time.Hour

func (a *Applier) loadState() state {
	var s state
	if b, err := os.ReadFile(filepath.Join(a.StateDir, "state.json")); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func (a *Applier) saveState(s state) error {
	if len(s.Done) > 20 {
		s.Done = s.Done[len(s.Done)-20:]
	}
	b, _ := json.Marshal(s)
	return writeFile(filepath.Join(a.StateDir, "state.json"), b, 0o644)
}

// Apply handles the waiting request, if it's new. It returns the result it
// recorded, or nil when there was nothing to do.
func (a *Applier) Apply() (*Result, error) {
	if err := os.MkdirAll(a.StateDir, 0o755); err != nil {
		return nil, err
	}
	b, err := readNoFollow(filepath.Join(a.StageDir, RequestFile), maxRequest)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var req Request
	if err := json.Unmarshal(b, &req); err != nil || req.ID == "" || len(req.ID) > 64 {
		return nil, errors.New("the update request can't be read")
	}
	st := a.loadState()
	for _, id := range st.Done {
		if id == req.ID {
			return nil, nil // handled already (the edge writes it again after a restart)
		}
	}
	st.Done = append(st.Done, req.ID)
	res := &Result{ID: req.ID, Version: req.Version, Reboot: req.Reboot, At: a.Now().UTC()}
	if req.Version != "" {
		if signedAt, err := a.install(req, st.SignedAt); err != nil {
			res.Error = err.Error()
		} else {
			st.SignedAt, st.Version = signedAt, req.Version
		}
	}
	if res.Error == "" && req.Reboot && st.RebootAt > 0 && a.Now().Unix()-st.RebootAt < int64(MinReboot/time.Second) {
		res.Error = fmt.Sprintf("it restarted %s ago; it won't restart again within %s", a.Now().Sub(time.Unix(st.RebootAt, 0)).Round(time.Minute), MinReboot)
	}
	res.OK = res.Error == ""
	if !res.OK {
		res.Reboot = false // a failed install doesn't go on to restart the server
	}
	if res.Reboot {
		st.RebootAt = a.Now().Unix()
	}
	if err := a.saveState(st); err != nil {
		return res, err
	}
	rb, _ := json.Marshal(res)
	if err := writeFile(filepath.Join(a.StateDir, ResultFile), rb, 0o644); err != nil {
		return res, err
	}
	if res.Reboot {
		_, _ = a.Run("systemctl", "--no-block", "reboot")
	}
	return res, nil
}

// install checks, unpacks and installs a package, then makes sure it stays up.
func (a *Applier) install(req Request, installedSignedAt int64) (int64, error) {
	keyBytes, err := os.ReadFile(a.PubKeyFile)
	if err != nil {
		return 0, fmt.Errorf("no update key on this server (%s)", a.PubKeyFile)
	}
	pub, err := ParsePubKey(keyBytes)
	if err != nil {
		return 0, err
	}
	pkg, err := readNoFollow(filepath.Join(a.StageDir, PackageFile), MaxPackage)
	if err != nil {
		return 0, fmt.Errorf("the package: %w", err)
	}
	if err := Verify(pub, req, pkg); err != nil {
		return 0, err
	}
	if req.SignedAt < installedSignedAt {
		return 0, errors.New("the package is older than the build installed")
	}
	tmp, err := os.MkdirTemp(a.StateDir, "pkg-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o700); err != nil {
		return 0, err
	}
	if err := Extract(pkg, tmp); err != nil {
		return 0, err
	}
	bin := filepath.Join(tmp, "dist", "wfw-linux-amd64")
	if out, err := a.Run(bin, "version"); err != nil || strings.TrimSpace(out) != req.Version {
		return 0, fmt.Errorf("the new program says it's %q, not %s", out, req.Version)
	}
	prev := a.Binary + ".prev"
	if _, err := a.Run("cp", "-p", a.Binary, prev); err != nil {
		return 0, errors.New("couldn't keep a copy of the program in use")
	}
	if out, err := a.Run("sh", filepath.Join(tmp, "deploy", "install.sh"), bin); err != nil {
		a.rollBack(prev)
		return 0, fmt.Errorf("install.sh failed: %s", lastLine(out))
	}
	// install.sh restarts the service. The new build must answer to systemd and stay up.
	if _, err := a.Run("systemctl", "restart", a.Service); err != nil {
		a.rollBack(prev)
		return 0, errors.New("the new build didn't start; the previous one is back")
	}
	for waited := time.Duration(0); waited < a.Settle; waited += time.Second {
		a.Sleep(time.Second)
		if _, err := a.Run("systemctl", "is-active", "--quiet", a.Service); err != nil {
			a.rollBack(prev)
			return 0, errors.New("the new build stopped after starting; the previous one is back")
		}
	}
	return req.SignedAt, nil
}

func (a *Applier) rollBack(prev string) {
	_, _ = a.Run("install", "-m", "0755", prev, a.Binary+".new")
	_, _ = a.Run("mv", a.Binary+".new", a.Binary)
	_, _ = a.Run("systemctl", "restart", a.Service)
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
