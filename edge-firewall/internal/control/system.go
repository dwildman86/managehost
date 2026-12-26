package control

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// System is the edge server's own health and pending updates, for ManageHost's server page.
type System struct {
	CPUs           int     `json:"cpus"`
	CPUPercent     float64 `json:"cpu_percent"`
	Load1          float64 `json:"load1"`
	Load5          float64 `json:"load5"`
	Load15         float64 `json:"load15"`
	MemTotal       uint64  `json:"mem_total"`
	MemAvailable   uint64  `json:"mem_available"`
	DiskTotal      uint64  `json:"disk_total"`
	DiskFree       uint64  `json:"disk_free"`
	UptimeSeconds  uint64  `json:"uptime_seconds"`
	RxBytes        uint64  `json:"rx_bytes"`
	TxBytes        uint64  `json:"tx_bytes"`
	Goroutines     int     `json:"goroutines"`
	OS             string  `json:"os"`
	Kernel         string  `json:"kernel"`
	RebootRequired bool    `json:"reboot_required"`
	// Updates: packages apt would upgrade, and how many of those are security fixes. -1 until checked.
	Updates         int       `json:"updates"`
	SecurityUpdates int       `json:"security_updates"`
	UpdatePackages  []string  `json:"update_packages,omitempty"`
	UpdatesChecked  time.Time `json:"updates_checked,omitempty"`
}

// SystemReader samples /proc; CPU use is measured between two samples.
type SystemReader struct {
	Root string // "" for the real /; tests point it at a fake tree

	mu       sync.Mutex
	lastIdle uint64
	lastAll  uint64
	upd      struct {
		at       time.Time
		n, sec   int
		packages []string
	}
	checking bool
}

func (sr *SystemReader) path(p string) string { return sr.Root + p }

func (sr *SystemReader) Read() System {
	s := System{CPUs: runtime.NumCPU(), Goroutines: runtime.NumGoroutine(), Updates: -1, SecurityUpdates: -1}
	if b, err := os.ReadFile(sr.path("/proc/loadavg")); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			s.Load1, _ = strconv.ParseFloat(f[0], 64)
			s.Load5, _ = strconv.ParseFloat(f[1], 64)
			s.Load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	if b, err := os.ReadFile(sr.path("/proc/meminfo")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			n, _ := strconv.ParseUint(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				s.MemTotal = n * 1024
			case "MemAvailable:":
				s.MemAvailable = n * 1024
			}
		}
	}
	if b, err := os.ReadFile(sr.path("/proc/stat")); err == nil {
		line, _, _ := strings.Cut(string(b), "\n")
		f := strings.Fields(line)
		if len(f) > 5 && f[0] == "cpu" {
			var all, idle uint64
			for i, v := range f[1:] {
				n, _ := strconv.ParseUint(v, 10, 64)
				all += n
				if i == 3 || i == 4 { // idle, iowait
					idle += n
				}
			}
			sr.mu.Lock()
			if sr.lastAll > 0 && all > sr.lastAll {
				s.CPUPercent = float64(int(1000*(1-float64(idle-sr.lastIdle)/float64(all-sr.lastAll)))) / 10
			}
			sr.lastAll, sr.lastIdle = all, idle
			sr.mu.Unlock()
		}
	}
	if b, err := os.ReadFile(sr.path("/proc/uptime")); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			u, _ := strconv.ParseFloat(f[0], 64)
			s.UptimeSeconds = uint64(u)
		}
	}
	if b, err := os.ReadFile(sr.path("/proc/net/dev")); err == nil {
		for _, line := range strings.Split(string(b), "\n")[2:] {
			name, rest, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(name) == "lo" {
				continue
			}
			f := strings.Fields(rest)
			if len(f) >= 9 {
				rx, _ := strconv.ParseUint(f[0], 10, 64)
				tx, _ := strconv.ParseUint(f[8], 10, 64)
				s.RxBytes += rx
				s.TxBytes += tx
			}
		}
	}
	var st syscall.Statfs_t
	if syscall.Statfs(sr.path("/"), &st) == nil {
		s.DiskTotal = st.Blocks * uint64(st.Bsize)
		s.DiskFree = st.Bavail * uint64(st.Bsize)
	}
	if b, err := os.ReadFile(sr.path("/etc/os-release")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				s.OS = strings.Trim(v, `"`)
			}
		}
	}
	if b, err := os.ReadFile(sr.path("/proc/sys/kernel/osrelease")); err == nil {
		s.Kernel = strings.TrimSpace(string(b))
	}
	if _, err := os.Stat(sr.path("/var/run/reboot-required")); err == nil {
		s.RebootRequired = true
	}
	sr.mu.Lock()
	if !sr.upd.at.IsZero() {
		s.Updates, s.SecurityUpdates, s.UpdatePackages, s.UpdatesChecked = sr.upd.n, sr.upd.sec, sr.upd.packages, sr.upd.at
	}
	stale := !sr.checking && time.Since(sr.upd.at) > time.Hour
	if stale {
		sr.checking = true
	}
	sr.mu.Unlock()
	if stale && sr.Root == "" {
		go sr.checkUpdates()
	} else if stale {
		sr.mu.Lock()
		sr.checking = false
		sr.mu.Unlock()
	}
	return s
}

// checkUpdates asks apt what an upgrade would install (a simulation: no root needed, nothing changes).
func (sr *SystemReader) checkUpdates() {
	defer func() {
		sr.mu.Lock()
		sr.checking = false
		sr.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "apt-get", "-s", "-q", "-o", "Debug::NoLocking=1",
		// The service's file system is read-only: keep apt's cache in memory.
		"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "dist-upgrade").Output()
	if err != nil {
		return
	}
	n, sec, pkgs := ParseAptSimulation(out)
	sr.mu.Lock()
	sr.upd.at, sr.upd.n, sr.upd.sec, sr.upd.packages = time.Now().UTC(), n, sec, pkgs
	sr.mu.Unlock()
}

// ParseAptSimulation counts the "Inst" lines of apt-get -s, and those from a -security pocket.
func ParseAptSimulation(out []byte) (n, security int, packages []string) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "Inst" {
			continue
		}
		n++
		if strings.Contains(sc.Text(), "-security") {
			security++
		}
		if len(packages) < 50 {
			packages = append(packages, f[1])
		}
	}
	return
}
