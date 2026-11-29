package backupfiles

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

func TestCollect(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "var/lib/hafleet/backup.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "restic.json"), []byte(`{"name":"restic-volymer","type":"restic","location":"b2:ha","offsite":true,
		"last_success":"2026-11-29T04:30:00+01:00","last_attempt":"2026-11-29T04:30:00+01:00","last_attempt_ok":true}`), 0o644)
	os.WriteFile(filepath.Join(dir, "nas-rsync.ok"), nil, 0o644)
	mtime := time.Date(2026, 11, 28, 2, 0, 0, 0, time.UTC)
	os.Chtimes(filepath.Join(dir, "nas-rsync.ok"), mtime, mtime)
	os.WriteFile(filepath.Join(dir, ".hidden"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{"), 0o644)

	var r report.Report
	err := (Collector{FS: hostfs.New(root)}).Collect(context.Background(), &r)
	if err == nil {
		t.Fatal("expected error for broken.json")
	}
	if len(r.Backups) != 2 {
		t.Fatalf("backups = %+v", r.Backups)
	}
	byName := map[string]report.Backup{}
	for _, b := range r.Backups {
		byName[b.Name] = b
	}
	rs := byName["restic-volymer"]
	if !rs.Offsite || rs.Type != "restic" || rs.LastSuccess.Hour() != 3 || rs.LastAttemptOK == nil || !*rs.LastAttemptOK {
		t.Fatalf("restic = %+v", rs)
	}
	if n := byName["nas-rsync"]; n.LastSuccess == nil || !n.LastSuccess.Equal(mtime) || n.Offsite {
		t.Fatalf("nas-rsync = %+v", n)
	}
}

func TestMissingDir(t *testing.T) {
	var r report.Report
	if err := (Collector{FS: hostfs.New(t.TempDir())}).Collect(context.Background(), &r); err != nil || len(r.Backups) != 0 {
		t.Fatalf("missing dir: %v %v", err, r.Backups)
	}
}
