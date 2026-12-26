package control

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSystemReader(t *testing.T) {
	root := t.TempDir()
	w := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(s), 0o644)
	}
	w("/proc/loadavg", "0.50 0.25 0.10 1/100 123\n")
	w("/proc/meminfo", "MemTotal:        2000000 kB\nMemFree:          100000 kB\nMemAvailable:    1500000 kB\n")
	w("/proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 2 3\n")
	w("/proc/uptime", "3600.5 100.0\n")
	w("/proc/net/dev", "Inter-|   Receive\n face |bytes\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n")
	w("/etc/os-release", "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")
	w("/proc/sys/kernel/osrelease", "6.8.0-45-generic\n")
	w("/var/run/reboot-required", "")
	sr := &SystemReader{Root: root}
	s := sr.Read()
	if s.Load1 != 0.5 || s.MemTotal != 2000000*1024 || s.MemAvailable != 1500000*1024 || s.UptimeSeconds != 3600 {
		t.Fatalf("read %+v", s)
	}
	if s.RxBytes != 1000 || s.TxBytes != 2000 || s.OS != "Ubuntu 24.04.1 LTS" || s.Kernel != "6.8.0-45-generic" || !s.RebootRequired || s.Updates != -1 {
		t.Fatalf("read %+v", s)
	}
	w("/proc/stat", "cpu  200 0 200 1000 0 0 0 0 0 0\n") // 200 busy of 400
	if s = sr.Read(); s.CPUPercent != 50 {
		t.Fatalf("cpu %v", s.CPUPercent)
	}
}

func TestParseAptSimulation(t *testing.T) {
	out := []byte(`Reading package lists...
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst tzdata [2024a-3ubuntu1.1] (2025b-0ubuntu0.24.04 Ubuntu:24.04/noble-updates [all])
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates)
`)
	n, sec, pkgs := ParseAptSimulation(out)
	if n != 2 || sec != 1 || len(pkgs) != 2 || pkgs[0] != "libssl3t64" {
		t.Fatalf("%d %d %v", n, sec, pkgs)
	}
}
