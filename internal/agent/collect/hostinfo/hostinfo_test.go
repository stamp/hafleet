package hostinfo

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stamp/hafleet/internal/report"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollect(t *testing.T) {
	root, proc := t.TempDir(), t.TempDir()
	write(t, filepath.Join(root, "etc/hostname"), "ha-familjen\n")
	write(t, filepath.Join(root, "etc/os-release"), `PRETTY_NAME="Ubuntu 24.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION_CODENAME=noble
ID=ubuntu
# comment
`)
	write(t, filepath.Join(proc, "sys/kernel/osrelease"), "6.8.0-88-generic\n")
	write(t, filepath.Join(proc, "uptime"), "864000.42 1234.00\n")

	var r report.Report
	if err := (Collector{Root: root, ProcRoot: proc}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Host.Hostname != "ha-familjen" || r.Host.OS != "Ubuntu 24.04.3 LTS" || r.Host.OSID != "ubuntu" ||
		r.Host.OSVersion != "24.04" || r.Host.Kernel != "6.8.0-88-generic" || r.Host.UptimeSeconds != 864000 {
		t.Fatalf("host = %+v", r.Host)
	}
	if len(r.Components) != 2 || r.Components[0].Extra["codename"] != "noble" {
		t.Fatalf("components = %+v", r.Components)
	}
	if r.Health.DiskFreePct == nil || *r.Health.DiskFreePct <= 0 {
		t.Fatalf("disk free = %v", r.Health.DiskFreePct)
	}
}

func TestCollectPartialFailure(t *testing.T) {
	root, proc := t.TempDir(), t.TempDir()
	write(t, filepath.Join(root, "usr/lib/os-release"), "ID=debian\nVERSION_ID=\"12\"\n")

	var r report.Report
	err := (Collector{Root: root, ProcRoot: proc}).Collect(context.Background(), &r)
	if err == nil {
		t.Fatal("expected error for missing /proc files")
	}
	if r.Host.OSID != "debian" || r.Host.Hostname == "" {
		t.Fatalf("partial data lost: %+v", r.Host)
	}
}
