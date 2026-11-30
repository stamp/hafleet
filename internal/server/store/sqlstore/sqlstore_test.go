//go:build !nosqlite

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/server/store/storetest"
)

func TestSQLStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		s, err := Open(context.Background(), filepath.Join(t.TempDir(), "hafleet.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	})
}

func TestReopenKeepsData(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "hafleet.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateTag(ctx, "familjen", time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tags, err := s.ListTags(ctx)
	if err != nil || len(tags) != 1 {
		t.Fatalf("tags after reopen: %v, %v", tags, err)
	}
}

func TestBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, filepath.Join(dir, "hafleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.CreateTag(ctx, "familjen", time.Now()); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "backup.db")
	if err := s.Backup(ctx, target); err != nil {
		t.Fatal(err)
	}
	b, err := Open(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	tags, _ := b.ListTags(ctx)
	if len(tags) != 1 {
		t.Fatalf("backup has %d tags", len(tags))
	}
	if err := s.Backup(ctx, target); err == nil {
		t.Fatal("backup over existing file should fail")
	}
	if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
		t.Fatal("backup file missing")
	}
}

// TestMigrateFromV1 builds a version 3 database with sites, hosts,
// reports, alerts, settings and a token, and checks that version 4 keeps
// all of it: sites become tags, hosts get names, nothing cascades away.
func TestMigrateFromV1(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open(driverName, DSN(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{schemaV1, schemaV2, schemaV3, `
		INSERT INTO sites VALUES (1, 'Familjen', 1), (2, 'El-mer', 1);
		INSERT INTO hosts (id, site_id, hostname, kind, secret, created_at) VALUES
			('h1', 1, 'ha-familjen', 'linux', x'01', 1), ('h2', 1, 'nas', 'linux', x'02', 1), ('h3', 2, 'homeassistant', 'haos', x'03', 1);
		INSERT INTO reports (host_id, received_at, body) VALUES ('h1', 5, '{}'), ('h3', 6, '{}');
		INSERT INTO alerts (host_id, key, area, level, title, opened_at, updated_at) VALUES ('h3', 'disk', 'health', 2, 'x', 1, 1);
		INSERT INTO site_settings VALUES (2, '{"disk_free_pct":5}', 1);
		INSERT INTO enroll_tokens VALUES (x'aa', 2, 1, 9000000000000000000, NULL);`} {
		if _, err := db.ExecContext(ctx, script); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	defer s.Close()
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != latestVersion {
		t.Fatalf("version = %d, %v", version, err)
	}
	hosts, err := s.ListHosts(ctx)
	if err != nil || len(hosts) != 3 {
		t.Fatalf("hosts = %+v %v", hosts, err)
	}
	names := map[string]string{}
	for _, h := range hosts {
		names[h.ID] = h.Name + "|" + strings.Join(h.Tags, ",")
	}
	if names["h1"] != "Familjen ha-familjen|Familjen" || names["h2"] != "Familjen nas|Familjen" || names["h3"] != "El-mer|El-mer" {
		t.Fatalf("names = %v", names)
	}
	if _, _, err := s.LatestReport(ctx, "h1"); err != nil {
		t.Fatalf("report lost: %v", err)
	}
	if open, _ := s.ListAlerts(ctx, store.AlertFilter{HostID: "h3", OpenOnly: true}); len(open) != 1 {
		t.Fatal("alert lost")
	}
	if b, err := s.TagSettings(ctx, 2); err != nil || string(b) != `{"disk_free_pct":5}` {
		t.Fatalf("settings = %s %v", b, err)
	}
	tok, err := s.GetEnrollToken(ctx, []byte{0xaa})
	if err != nil || strings.Join(tok.Tags, ",") != "El-mer" {
		t.Fatalf("token = %+v %v", tok, err)
	}
	// Foreign keys are back on: deleting a host removes its reports.
	if _, err := s.db.ExecContext(ctx, "DELETE FROM hosts WHERE id = 'h1'"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LatestReport(ctx, "h1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("report of deleted host: %v", err)
	}
}
