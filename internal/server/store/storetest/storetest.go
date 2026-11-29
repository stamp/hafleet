// Package storetest holds conformance tests that every store.Store
// implementation must pass.
package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/server/store"
)

// Run runs the conformance suite. newStore must return an empty store.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Run("EnrollFlow", func(t *testing.T) { testEnroll(t, newStore(t)) })
	t.Run("Reports", func(t *testing.T) { testReports(t, newStore(t)) })
	t.Run("Revoke", func(t *testing.T) { testRevoke(t, newStore(t)) })
}

var t0 = time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)

func enrolledHost(t *testing.T, s store.Store, id string) store.Host {
	t.Helper()
	ctx := context.Background()
	site, err := s.CreateSite(ctx, "site-"+id, t0)
	if err != nil {
		t.Fatal(err)
	}
	hash := []byte("hash-" + id)
	if err := s.CreateEnrollToken(ctx, site.ID, hash, t0.Add(time.Hour), t0); err != nil {
		t.Fatal(err)
	}
	h, err := s.Enroll(ctx, hash, store.Host{ID: id, Hostname: "h-" + id, Kind: "linux", Secret: []byte("secret")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func testEnroll(t *testing.T, s store.Store) {
	ctx := context.Background()
	site, err := s.CreateSite(ctx, "familjen", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEnrollToken(ctx, 9999, []byte("x"), t0.Add(time.Hour), t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("token for missing site: %v", err)
	}
	if err := s.CreateEnrollToken(ctx, site.ID, []byte("good"), t0.Add(time.Hour), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEnrollToken(ctx, site.ID, []byte("old"), t0.Add(time.Minute), t0); err != nil {
		t.Fatal(err)
	}

	host := store.Host{ID: "h1", Hostname: "ha-familjen", Kind: "linux", AgentVersion: "0.1.0", Secret: []byte("s")}

	if _, err := s.Enroll(ctx, []byte("unknown"), host, t0); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("unknown token: %v", err)
	}
	if _, err := s.Enroll(ctx, []byte("old"), host, t0.Add(2*time.Minute)); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("expired token: %v", err)
	}
	got, err := s.Enroll(ctx, []byte("good"), host, t0)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if got.SiteID != site.ID {
		t.Fatalf("site id = %d, want %d", got.SiteID, site.ID)
	}
	host.ID = "h2"
	if _, err := s.Enroll(ctx, []byte("good"), host, t0); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("reused token: %v", err)
	}

	h, err := s.GetHost(ctx, "h1")
	if err != nil {
		t.Fatal(err)
	}
	if string(h.Secret) != "s" || h.Kind != "linux" || h.Revoked {
		t.Fatalf("stored host = %+v", h)
	}
	if _, err := s.GetHost(ctx, "h2"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("host from reused token exists: %v", err)
	}
	hosts, err := s.ListHosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].SiteName != "familjen" {
		t.Fatalf("list hosts = %+v, %v", hosts, err)
	}
	sites, err := s.ListSites(ctx)
	if err != nil || len(sites) != 1 {
		t.Fatalf("list sites = %+v, %v", sites, err)
	}
}

func testReports(t *testing.T, s store.Store) {
	ctx := context.Background()
	enrolledHost(t, s, "a")
	enrolledHost(t, s, "b")

	if err := s.SaveReport(ctx, "missing", "x", "0", t0, []byte("{}")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("report for missing host: %v", err)
	}
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(i) * 24 * time.Hour)
		if err := s.SaveReport(ctx, "a", "renamed", "0.2.0", at, []byte{byte('0' + i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveReport(ctx, "b", "h-b", "0.1.0", t0, []byte("b")); err != nil {
		t.Fatal(err)
	}

	raw, at, err := s.LatestReport(ctx, "a")
	if err != nil || string(raw) != "2" || !at.Equal(t0.Add(48*time.Hour)) {
		t.Fatalf("latest = %q %v %v", raw, at, err)
	}
	h, _ := s.GetHost(ctx, "a")
	if h.Hostname != "renamed" || h.AgentVersion != "0.2.0" || !h.LastSeen.Equal(t0.Add(48*time.Hour)) {
		t.Fatalf("host not updated: %+v", h)
	}

	// Cutoff after everything: only the latest per host survives.
	n, err := s.PruneReports(ctx, t0.Add(100*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("pruned %d, %v; want 2", n, err)
	}
	if raw, _, _ := s.LatestReport(ctx, "b"); string(raw) != "b" {
		t.Fatalf("latest report of b pruned")
	}
	if _, _, err := s.LatestReport(ctx, "nobody"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("latest for unknown host: %v", err)
	}
}

func testRevoke(t *testing.T, s store.Store) {
	ctx := context.Background()
	enrolledHost(t, s, "r")
	if err := s.RevokeHost(ctx, "r"); err != nil {
		t.Fatal(err)
	}
	h, _ := s.GetHost(ctx, "r")
	if !h.Revoked {
		t.Fatal("host not revoked")
	}
	if err := s.RevokeHost(ctx, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoke unknown: %v", err)
	}
}
