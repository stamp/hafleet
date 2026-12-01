package agent

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/report"
)

func TestMarkSecuritySince(t *testing.T) {
	dir := t.TempDir()
	newAgent := func() *Agent { return &Agent{cfg: Config{StateDir: dir}, log: slog.New(slog.DiscardHandler)} }
	rep := func(names ...string) *report.Report {
		return &report.Report{Components: []report.Component{{Type: report.ComponentOSPackageSet, Name: "apt", PendingSecurity: len(names), Details: names}}}
	}
	t0 := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)

	a := newAgent()
	r := rep("openssl")
	a.markSecuritySince(r, t0)
	if got := r.Components[0].Extra["security_since"]; got != "2026-12-01T14:00:00Z" {
		t.Fatalf("since = %q", got)
	}

	// A new package later keeps the oldest time, also after a restart.
	a = newAgent()
	r = rep("openssl", "libc6")
	a.markSecuritySince(r, t0.Add(3*time.Hour))
	if got := r.Components[0].Extra["security_since"]; got != "2026-12-01T14:00:00Z" {
		t.Fatalf("since after restart = %q", got)
	}

	// openssl installed: only libc6 remains, seen at 17:00.
	r = rep("libc6")
	a.markSecuritySince(r, t0.Add(5*time.Hour))
	if got := r.Components[0].Extra["security_since"]; got != "2026-12-01T17:00:00Z" {
		t.Fatalf("since = %q", got)
	}

	// Nothing pending: no field.
	r = rep()
	a.markSecuritySince(r, t0.Add(6*time.Hour))
	if _, ok := r.Components[0].Extra["security_since"]; ok {
		t.Fatal("since without pending updates")
	}
}
