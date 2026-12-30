// Package storetest holds conformance tests that every store.Store
// implementation must pass.
package storetest

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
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
	t.Run("TagsAndTokens", func(t *testing.T) { testTagsTokens(t, newStore(t)) })
	t.Run("Events", func(t *testing.T) { testEvents(t, newStore(t)) })
	t.Run("UsersAndLogin", func(t *testing.T) { testUsers(t, newStore(t)) })
}

var t0 = time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)

func enrolledHost(t *testing.T, s store.Store, id string) store.Host {
	t.Helper()
	ctx := context.Background()
	hash := []byte("hash-" + id)
	if err := s.CreateEnrollToken(ctx, hash, "name-"+id, []string{"tag-" + id}, t0.Add(time.Hour), t0); err != nil {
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
	if err := s.CreateEnrollToken(ctx, []byte("good"), "Mormor", []string{"Familj", " Kund ", "Familj"}, t0.Add(time.Hour), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEnrollToken(ctx, []byte("old"), "", nil, t0.Add(time.Minute), t0); err != nil {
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
	if got.Name != "Mormor" || strings.Join(got.Tags, ",") != "Familj,Kund" {
		t.Fatalf("enrolled host = %+v", got)
	}
	host.ID = "h2"
	if _, err := s.Enroll(ctx, []byte("good"), host, t0); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("reused token: %v", err)
	}
	tok, err := s.GetEnrollToken(ctx, []byte("good"))
	if err != nil || tok.UsedAt == nil || tok.HostID != "h1" || tok.Name != "Mormor" {
		t.Fatalf("used token = %+v %v", tok, err)
	}

	h, err := s.GetHost(ctx, "h1")
	if err != nil {
		t.Fatal(err)
	}
	if string(h.Secret) != "s" || h.Kind != "linux" || h.Revoked || h.Name != "Mormor" || strings.Join(h.Tags, ",") != "Familj,Kund" {
		t.Fatalf("stored host = %+v", h)
	}
	if _, err := s.GetHost(ctx, "h2"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("host from reused token exists: %v", err)
	}
	hosts, err := s.ListHosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].Name != "Mormor" || len(hosts[0].Tags) != 2 {
		t.Fatalf("list hosts = %+v, %v", hosts, err)
	}
	tags, err := s.ListTags(ctx)
	if err != nil || len(tags) != 2 || tags[0].Name != "Familj" {
		t.Fatalf("list tags = %+v, %v", tags, err)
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
	tag, _ := s.CreateTag(ctx, "familjen", t0)
	if b, err := s.TagSettings(ctx, tag.ID); err != nil || len(b) != 0 {
		t.Fatalf("empty settings = %q %v", b, err)
	}
	if err := s.SetTagSettings(ctx, tag.ID, []byte(`{"disk_warn_pct":20}`), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTagSettings(ctx, tag.ID, []byte(`{"disk_warn_pct":25}`), t0); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.TagSettings(ctx, tag.ID); string(b) != `{"disk_warn_pct":25}` {
		t.Fatalf("settings = %s", b)
	}
	if err := s.SetTagSettings(ctx, 9999, nil, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("settings for missing tag: %v", err)
	}
	if _, err := s.TagSettings(ctx, 9999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get settings for missing tag: %v", err)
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

func testTagsTokens(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := t0
	a, err := st.CreateTag(ctx, "a", now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := st.CreateTag(ctx, "b", now)
	if _, err := st.CreateTag(ctx, "a", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate tag: %v", err)
	}
	if err := st.RenameTag(ctx, a.ID, "b"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rename to taken name: %v", err)
	}
	if err := st.RenameTag(ctx, 999, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rename missing: %v", err)
	}
	if err := st.RenameTag(ctx, a.ID, "Familj"); err != nil {
		t.Fatal(err)
	}

	h := enrolledHost(t, st, "x")
	if err := st.SetHostName(ctx, h.ID, "Stugan"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetHostName(ctx, "nope", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("name missing host: %v", err)
	}
	if err := st.SetHostTags(ctx, h.ID, []string{"Familj", "b", "new"}, now); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetHost(ctx, h.ID)
	if got.Name != "Stugan" || strings.Join(got.Tags, ",") != "Familj,b,new" {
		t.Fatalf("host = %+v", got)
	}
	if err := st.DeleteTag(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteTag(ctx, b.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	got, _ = st.GetHost(ctx, h.ID)
	if strings.Join(got.Tags, ",") != "Familj,new" {
		t.Fatalf("tags after delete = %v", got.Tags)
	}

	for i, hash := range [][]byte{[]byte("t1"), []byte("t2"), []byte("old")} {
		exp := now.Add(time.Hour)
		if string(hash) == "old" {
			exp = now.Add(-time.Minute)
		}
		if err := st.CreateEnrollToken(ctx, hash, "n", []string{"Familj"}, exp, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	toks, err := st.ListEnrollTokens(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	// enrolledHost's token is used: only t1 and t2, newest first.
	if len(toks) != 2 || toks[0].ID != hex.EncodeToString([]byte("t2")) || toks[1].ID != hex.EncodeToString([]byte("t1")) ||
		!toks[0].ExpiresAt.Equal(now.Add(time.Hour)) || strings.Join(toks[0].Tags, ",") != "Familj" {
		t.Fatalf("tokens = %+v", toks)
	}
	if err := st.DeleteEnrollToken(ctx, []byte("hash-x")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete used token: %v", err)
	}
	if err := st.DeleteEnrollToken(ctx, []byte("t1")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, []byte("t1"), store.Host{ID: "h_y", Hostname: "y", Kind: "linux", Secret: []byte("s")}, now); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("deleted token still enrolls: %v", err)
	}
	if _, err := st.GetEnrollToken(ctx, []byte("t1")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted token found: %v", err)
	}
}

func testEvents(t *testing.T, st store.Store) {
	ctx := context.Background()
	h := enrolledHost(t, st, "e")
	ev := []store.Event{
		{HostID: h.ID, At: t0, Kind: store.EventUpdate, Key: "core", Detail: `{"from":"1","to":"2"}`},
		{HostID: h.ID, At: t0.Add(time.Hour), Kind: store.EventBackup, Key: "r2"},
	}
	if err := st.AddEvents(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if err := st.AddEvents(ctx, ev[:1]); err != nil { // repeat is ignored
		t.Fatal(err)
	}
	got, err := st.ListEvents(ctx, h.ID, t0.Add(-time.Hour))
	if err != nil || len(got) != 2 || got[0].Key != "core" || got[0].Detail != `{"from":"1","to":"2"}` || got[1].Detail != "{}" || !got[1].At.Equal(t0.Add(time.Hour)) {
		t.Fatalf("events = %+v %v", got, err)
	}
	if got, _ := st.ListEvents(ctx, h.ID, t0.Add(time.Minute)); len(got) != 1 {
		t.Fatalf("events since = %+v", got)
	}
	if n, err := st.PruneEvents(ctx, t0.Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("prune = %d %v", n, err)
	}
}

func testUsers(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	u, err := st.CreateUser(ctx, "Stamp", []byte("handle-1"), now)
	if err != nil || u.ID == 0 {
		t.Fatalf("create: %+v %v", u, err)
	}
	if _, err := st.CreateUser(ctx, "stamp", []byte("handle-2"), now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("same name, other case: %v", err)
	}
	anna, _ := st.CreateUser(ctx, "Anna", []byte("handle-3"), now)
	users, _ := st.ListUsers(ctx)
	if len(users) != 2 || users[0].Name != "Anna" {
		t.Fatalf("list = %+v", users)
	}
	if got, err := st.GetUserByHandle(ctx, []byte("handle-1")); err != nil || got.ID != u.ID {
		t.Fatalf("by handle: %+v %v", got, err)
	}

	// Passkeys.
	if err := st.AddPasskey(ctx, store.Passkey{ID: "cred-1", UserID: u.ID, Data: []byte(`{"a":1}`), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddPasskey(ctx, store.Passkey{ID: "cred-1", UserID: u.ID, Data: []byte(`{}`), CreatedAt: now}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate passkey: %v", err)
	}
	if err := st.UpdatePasskey(ctx, "cred-1", []byte(`{"a":2}`), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	keys, _ := st.ListPasskeys(ctx, u.ID)
	if len(keys) != 1 || string(keys[0].Data) != `{"a":2}` || keys[0].LastUsed == nil || !keys[0].LastUsed.Equal(now.Add(time.Hour)) {
		t.Fatalf("passkeys = %+v", keys)
	}
	if got, _ := st.GetUser(ctx, u.ID); got.Passkeys != 1 {
		t.Fatalf("passkey count = %d", got.Passkeys)
	}
	if err := st.DeletePasskey(ctx, anna.ID, "cred-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleting someone else's passkey: %v", err)
	}

	// Login links work once and expire.
	if err := st.CreateLoginLink(ctx, []byte("link-1"), u.ID, 0, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if got, err := st.PeekLoginLink(ctx, []byte("link-1"), now); err != nil || got.ID != u.ID {
		t.Fatalf("peek: %+v %v", got, err)
	}
	if _, err := st.PeekLoginLink(ctx, []byte("link-1"), now.Add(2*time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired peek: %v", err)
	}
	if got, err := st.UseLoginLink(ctx, []byte("link-1"), now); err != nil || got.Name != "Stamp" {
		t.Fatalf("use: %+v %v", got, err)
	}
	if _, err := st.UseLoginLink(ctx, []byte("link-1"), now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second use: %v", err)
	}

	// Deleting a user takes passkeys and links along.
	_ = st.CreateLoginLink(ctx, []byte("link-2"), u.ID, anna.ID, now.Add(time.Hour), now)
	if err := st.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if keys, _ := st.ListPasskeys(ctx, u.ID); len(keys) != 0 {
		t.Fatalf("passkeys left: %+v", keys)
	}
	if _, err := st.UseLoginLink(ctx, []byte("link-2"), now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("link of deleted user: %v", err)
	}
	if _, err := st.GetUser(ctx, u.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted user: %v", err)
	}
}
