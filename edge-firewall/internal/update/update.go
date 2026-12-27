// Package update installs a new wildye-firewall build on a running edge, in
// place, without rebuilding the server.
//
// Two halves, because the edge itself runs unprivileged:
//
//   - The edge (user wfw) sees an update request in its signed config. It
//     downloads the build package from ManageHost, checks it against the
//     config's SHA-256, and writes the package and the request into StageDir.
//   - A root-only systemd unit (wildye-firewall-update.path) notices the
//     request and runs "wfw apply-update". That checks the package against
//     ManageHost's update key (Ed25519, PubKeyFile, root-owned), installs it
//     with the package's own deploy/install.sh, and makes sure the new build
//     stays up. If it doesn't, the previous program goes back. It can also
//     restart the server, for kernel updates.
//
// The root half trusts nothing the edge wrote except as input to those checks:
// a compromised edge process can't install anything ManageHost didn't sign, and
// can't go back to an older signed build. Results go to StateDir, which only
// root can write and the edge reads for its reports.
package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	StageDir   = "/var/lib/wildye-firewall/update"
	StateDir   = "/var/lib/wildye-firewall-update"
	PubKeyFile = "/etc/wildye-firewall-update.pub"

	RequestFile = "request.json"
	PackageFile = "package.tar.gz"
	ResultFile  = "result.json"

	MaxPackage = 64 << 20
	maxRequest = 64 << 10
)

// Request is what the edge asks root to do, copied from ManageHost's signed config.
type Request struct {
	ID        string `json:"id"`
	Version   string `json:"version,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	SignedAt  int64  `json:"signed_at,omitempty"`
	Signature string `json:"signature,omitempty"`
	Reboot    bool   `json:"reboot,omitempty"`
}

// Result is what happened to the last request. The edge sends it in its reports.
type Result struct {
	ID      string    `json:"id"`
	Version string    `json:"version,omitempty"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	Reboot  bool      `json:"reboot,omitempty"`
	At      time.Time `json:"at"`
}

// Message is what ManageHost signs for a build package.
func Message(version, sum string, signedAt int64) []byte {
	return []byte(fmt.Sprintf("wildye-firewall-update\n%s\n%s\n%d", version, strings.ToLower(sum), signedAt))
}

// ParsePubKey reads the update key: base64 of the 32-byte Ed25519 public key.
func ParsePubKey(b []byte) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("the update key isn't a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

var versionOK = func(v string) bool {
	if v == "" || len(v) > 40 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' || r == '+') {
			return false
		}
	}
	return true
}

// Verify checks a package against a request and the update key.
func Verify(pub ed25519.PublicKey, req Request, pkg []byte) error {
	if !versionOK(req.Version) {
		return errors.New("the request names no valid version")
	}
	sum := sha256.Sum256(pkg)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), req.SHA256) {
		return errors.New("the package doesn't match its checksum")
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || !ed25519.Verify(pub, Message(req.Version, req.SHA256, req.SignedAt), sig) {
		return errors.New("the package isn't signed with ManageHost's update key")
	}
	return nil
}

// Extract unpacks a package into dir: regular files and directories only, all inside dir.
func Extract(pkg []byte, dir string) error {
	zr, err := gzip.NewReader(bytes.NewReader(pkg))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(h.Name)
		if name == "." {
			continue
		}
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("the package has a path outside it: %s", h.Name)
		}
		dest := filepath.Join(dir, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			total += h.Size
			if total > 4*MaxPackage {
				return errors.New("the package unpacks too large")
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(h.Mode)&0o755)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, io.LimitReader(tr, h.Size))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("the package has something other than files and folders: %s", h.Name)
		}
	}
}

// readNoFollow reads a file the edge wrote, refusing links and anything over max.
func readNoFollow(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s isn't a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return b, nil
}

// ReadResult reads the last result, for the edge's reports. Nil when there's none.
func ReadResult(stateDir string) *Result {
	b, err := os.ReadFile(filepath.Join(stateDir, ResultFile))
	if err != nil {
		return nil
	}
	var r Result
	if json.Unmarshal(b, &r) != nil || r.ID == "" {
		return nil
	}
	return &r
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Stage is the edge's half: it puts the package (if any) and then the request
// where the root unit looks. Writing the request is what sets the unit off.
func Stage(dir string, req Request, pkg []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if pkg != nil {
		if err := writeFile(filepath.Join(dir, PackageFile), pkg, 0o600); err != nil {
			return err
		}
	} else {
		_ = os.Remove(filepath.Join(dir, PackageFile))
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, RequestFile), b, 0o600)
}
