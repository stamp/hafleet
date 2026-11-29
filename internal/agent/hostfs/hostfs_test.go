package hostfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveAbsoluteSymlinkStaysInRoot(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "run"), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "var"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "run/reboot-required"), []byte("*** System restart required ***\n"), 0o644))
	// /var/run -> /run, as on Ubuntu. Followed naively this would point at
	// the container's own /run.
	must(t, os.Symlink("/run", filepath.Join(root, "var/run")))
	// Relative link and a dangling final component.
	must(t, os.MkdirAll(filepath.Join(root, "usr/lib"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "usr/lib/os-release"), []byte("ID=ubuntu\n"), 0o644))
	must(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	must(t, os.Symlink("../usr/lib/os-release", filepath.Join(root, "etc/os-release")))

	h := New(root)
	b, err := h.ReadFile("/var/run/reboot-required")
	if err != nil || len(b) == 0 {
		t.Fatalf("read via absolute link: %v", err)
	}
	if b, err := h.ReadFile("etc/os-release"); err != nil || string(b) != "ID=ubuntu\n" {
		t.Fatalf("read via relative link: %q %v", b, err)
	}
	if h.Exists("/var/run/missing") {
		t.Fatal("missing file reported as existing")
	}
	// ".." can never climb above the root.
	got, err := h.Resolve("/../../etc/os-release")
	if err != nil || got != filepath.Join(root, "usr/lib/os-release") {
		t.Fatalf("resolve with ..: %q %v", got, err)
	}
}

func TestResolveLoop(t *testing.T) {
	root := t.TempDir()
	must(t, os.Symlink("/b", filepath.Join(root, "a")))
	must(t, os.Symlink("/a", filepath.Join(root, "b")))
	if _, err := New(root).Resolve("/a"); !errors.Is(err, ErrTooManyLinks) {
		t.Fatalf("loop: %v", err)
	}
}

func TestLinkTarget(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0o755))
	must(t, os.Symlink("/dev/null", filepath.Join(root, "etc/systemd/system/apt-daily.timer")))
	got, err := New(root).LinkTarget("/etc/systemd/system/apt-daily.timer")
	if err != nil || got != "/dev/null" {
		t.Fatalf("link target %q %v", got, err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
