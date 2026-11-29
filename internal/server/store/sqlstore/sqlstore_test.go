//go:build !nosqlite

package sqlstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
	if _, err := s.CreateSite(ctx, "familjen", time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sites, err := s.ListSites(ctx)
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites after reopen: %v, %v", sites, err)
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
	if _, err := s.CreateSite(ctx, "familjen", time.Now()); err != nil {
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
	sites, _ := b.ListSites(ctx)
	if len(sites) != 1 {
		t.Fatalf("backup has %d sites", len(sites))
	}
	if err := s.Backup(ctx, target); err == nil {
		t.Fatal("backup over existing file should fail")
	}
	if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
		t.Fatal("backup file missing")
	}
}
