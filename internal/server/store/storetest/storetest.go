// Package storetest holds conformance tests that every store.Store
// implementation must pass.
package storetest

import (
	"context"
	"encoding/hex"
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
	t.Run("Alerts", func(t *testing.T) { testAlerts(t, newStore(t)) })
	t.Run("SettingsAndKV", func(t *testing.T) { testSettingsKV(t, newStore(t)) })
	t.Run("SecretRotation", func(t *testing.T) { testRotation(t, newStore(t)) })
	t.Run("SitesAndTokens", func(t *testing.T) { testSitesTokens(t, newStore(t)) })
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

func testAlerts(t *testing.T, s store.Store) {
	ctx := context.Background()
	enrolledHost(t, s, "a")
	enrolledHost(t, s, "b")

	if _, err := s.SaveAlert(ctx, store.Alert{HostID: "missing", Key: "k", Area: "x", Title: "t", OpenedAt: t0, UpdatedAt: t0}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("alert for missing host: %v", err)
	}
	a1, err := s.SaveAlert(ctx, store.Alert{HostID: "a", Key: "disk", Area: "health", Level: 2, Title: "Low disk", OpenedAt: t0, UpdatedAt: t0})
	if err != nil || a1.ID == 0 {
		t.Fatalf("save: %+v %v", a1, err)
	}
	a2, _ := s.SaveAlert(ctx, store.Alert{HostID: "b", Key: "offline", Area: "online", Level: 3, Title: "Silent", OpenedAt: t0, UpdatedAt: t0})

	snooze := t0.Add(24 * time.Hour)
	a1.Level, a1.NotifiedLevel, a1.NotifiedAt, a1.SnoozedUntil, a1.UpdatedAt = 3, 3, &t0, &snooze, t0.Add(time.Minute)
	if _, err := s.SaveAlert(ctx, a1); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAlert(ctx, a1.ID)
	if err != nil || got.Level != 3 || got.NotifiedLevel != 3 || got.SnoozedUntil == nil || !got.SnoozedUntil.Equal(snooze) || got.ClosedAt != nil {
		t.Fatalf("get = %+v %v", got, err)
	}
	if _, err := s.GetAlert(ctx, 9999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing alert: %v", err)
	}

	open, _ := s.ListAlerts(ctx, store.AlertFilter{})
	if len(open) != 2 || open[0].ID != a2.ID {
		t.Fatalf("open alerts newest first = %+v", open)
	}
	if forA, _ := s.ListAlerts(ctx, store.AlertFilter{HostID: "a"}); len(forA) != 1 {
		t.Fatalf("filter by host = %+v", forA)
	}

	closed := t0.Add(time.Hour)
	a2.ClosedAt = &closed
	if _, err := s.SaveAlert(ctx, a2); err != nil {
		t.Fatal(err)
	}
	if open, _ := s.ListAlerts(ctx, store.AlertFilter{OpenOnly: true}); len(open) != 1 {
		t.Fatalf("open after close = %+v", open)
	}
	if all, _ := s.ListAlerts(ctx, store.AlertFilter{ClosedSince: t0}); len(all) != 2 {
		t.Fatalf("closed since = %+v", all)
	}
	if all, _ := s.ListAlerts(ctx, store.AlertFilter{ClosedSince: t0.Add(2 * time.Hour)}); len(all) != 1 {
		t.Fatalf("closed before cutoff included = %+v", all)
	}
	// A closed alert can be reopened as a new alert with the same key.
	if _, err := s.SaveAlert(ctx, store.Alert{HostID: "b", Key: "offline", Area: "online", Level: 3, Title: "Silent", OpenedAt: closed, UpdatedAt: closed}); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if lim, _ := s.ListAlerts(ctx, store.AlertFilter{Limit: 1}); len(lim) != 1 {
		t.Fatalf("limit = %+v", lim)
	}
}

func testSettingsKV(t *testing.T, s store.Store) {
	ctx := context.Background()
	site, _ := s.CreateSite(ctx, "familjen", t0)
	if b, err := s.SiteSettings(ctx, site.ID); err != nil || len(b) != 0 {
		t.Fatalf("empty settings = %q %v", b, err)
	}
	if err := s.SetSiteSettings(ctx, site.ID, []byte(`{"disk_warn_pct":20}`), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSiteSettings(ctx, site.ID, []byte(`{"disk_warn_pct":25}`), t0); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.SiteSettings(ctx, site.ID); string(b) != `{"disk_warn_pct":25}` {
		t.Fatalf("settings = %s", b)
	}
	if err := s.SetSiteSettings(ctx, 9999, nil, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("settings for missing site: %v", err)
	}
	if _, err := s.SiteSettings(ctx, 9999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get settings for missing site: %v", err)
	}

	if _, err := s.GetKV(ctx, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing kv: %v", err)
	}
	_ = s.SetKV(ctx, "x", []byte("1"), t0)
	_ = s.SetKV(ctx, "x", []byte("2"), t0)
	if v, err := s.GetKV(ctx, "x"); err != nil || string(v) != "2" {
		t.Fatalf("kv = %q %v", v, err)
	}
}

func testRotation(t *testing.T, s store.Store) {
	ctx := context.Background()
	enrolledHost(t, s, "r")
	if err := s.RequestRotation(ctx, "r"); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.GetHost(ctx, "r"); !h.RotateRequested || h.NextSecret != nil {
		t.Fatalf("after request: %+v", h)
	}
	next, err := s.SetNextSecret(ctx, "r", []byte("new"))
	if err != nil || string(next) != "new" {
		t.Fatalf("set next = %q %v", next, err)
	}
	// A retried rotation returns the same pending secret.
	if again, _ := s.SetNextSecret(ctx, "r", []byte("other")); string(again) != "new" {
		t.Fatalf("retry returned %q", again)
	}
	h, _ := s.GetHost(ctx, "r")
	if string(h.Secret) != "secret" || string(h.NextSecret) != "new" {
		t.Fatalf("before promote: %+v", h)
	}
	if err := s.PromoteSecret(ctx, "r", t0); err != nil {
		t.Fatal(err)
	}
	h, _ = s.GetHost(ctx, "r")
	if string(h.Secret) != "new" || h.NextSecret != nil || h.RotateRequested || !h.SecretRotatedAt.Equal(t0) {
		t.Fatalf("after promote: %+v", h)
	}
	if err := s.PromoteSecret(ctx, "r", t0); err != nil {
		t.Fatalf("promote without pending: %v", err)
	}
	for _, err := range []error{s.RequestRotation(ctx, "x"), s.PromoteSecret(ctx, "x", t0)} {
		if !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("missing host: %v", err)
		}
	}
	if _, err := s.SetNextSecret(ctx, "x", nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing host: %v", err)
	}
}

func testSitesTokens(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	a, err := st.CreateSite(ctx, "a", now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := st.CreateSite(ctx, "b", now)
	if _, err := st.CreateSite(ctx, "a", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate site: %v", err)
	}
	if err := st.RenameSite(ctx, a.ID, "b"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rename to taken name: %v", err)
	}
	if err := st.RenameSite(ctx, 999, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rename missing: %v", err)
	}
	if err := st.RenameSite(ctx, a.ID, "Familjen"); err != nil {
		t.Fatal(err)
	}
	sites, _ := st.ListSites(ctx)
	names := map[int64]string{}
	for _, s := range sites {
		names[s.ID] = s.Name
	}
	if names[a.ID] != "Familjen" || names[b.ID] != "b" {
		t.Fatalf("sites = %+v", sites)
	}

	for i, h := range [][]byte{[]byte("t1"), []byte("t2"), []byte("old"), []byte("used")} {
		exp := now.Add(time.Hour)
		if string(h) == "old" {
			exp = now.Add(-time.Minute)
		}
		if err := st.CreateEnrollToken(ctx, a.ID, h, exp, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Enroll(ctx, []byte("used"), store.Host{ID: "h_x", Hostname: "x", Kind: "linux", Secret: []byte("s")}, now); err != nil {
		t.Fatal(err)
	}
	toks, err := st.ListEnrollTokens(ctx, a.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(toks) != 2 || toks[0].ID != hex.EncodeToString([]byte("t2")) || toks[1].ID != hex.EncodeToString([]byte("t1")) || !toks[0].ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("tokens = %+v", toks)
	}
	if other, _ := st.ListEnrollTokens(ctx, b.ID, now); len(other) != 0 {
		t.Fatalf("site b tokens = %+v", other)
	}
	if err := st.DeleteEnrollToken(ctx, b.ID, []byte("t1")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete via wrong site: %v", err)
	}
	if err := st.DeleteEnrollToken(ctx, a.ID, []byte("used")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete used token: %v", err)
	}
	if err := st.DeleteEnrollToken(ctx, a.ID, []byte("t1")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, []byte("t1"), store.Host{ID: "h_y", Hostname: "y", Kind: "linux", Secret: []byte("s")}, now); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("deleted token still enrolls: %v", err)
	}
}
