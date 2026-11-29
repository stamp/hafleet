package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/agent/collect"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server"
	"github.com/stamp/hafleet/internal/server/store/memstore"
)

type fakeCollector struct {
	name string
	fail bool
}

func (f fakeCollector) Name() string { return f.name }

func (f fakeCollector) Collect(_ context.Context, r *report.Report) error {
	if f.fail {
		return errors.New("boom")
	}
	r.Host.Hostname = "ha-familjen"
	r.Components = append(r.Components, report.Component{Type: report.ComponentOS, Name: "ubuntu", Installed: "24.04"})
	return nil
}

// TestEndToEnd runs the real server handler (with the in-memory store)
// and a real agent against it.
func TestEndToEnd(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	srv := httptest.NewServer(server.New(st, server.Config{AdminToken: "x", Interval: 5 * time.Minute}, nil, nil).Handler())
	defer srv.Close()

	site, _ := st.CreateSite(ctx, "familjen", time.Now())
	token, _, err := server.IssueEnrollToken(ctx, st, site.ID, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	newAgent := func(token string) *Agent {
		a, err := New(Config{
			Kind: report.KindLinux, Server: srv.URL + "/", EnrollToken: token, StateDir: dir,
			Collectors: []collect.Collector{fakeCollector{name: "fake"}, fakeCollector{name: "broken", fail: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	interval, err := newAgent(token).RunOnce(ctx)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if interval != 5*time.Minute {
		t.Fatalf("interval = %v", interval)
	}

	info, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}

	// A restarted agent reuses its identity; the token is already spent.
	if _, err := newAgent(token).RunOnce(ctx); err != nil {
		t.Fatalf("second run with saved state: %v", err)
	}

	hosts, _ := st.ListHosts(ctx)
	if len(hosts) != 1 {
		t.Fatalf("hosts = %+v", hosts)
	}
	raw, _, err := st.LatestReport(ctx, hosts[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Host.Hostname != "ha-familjen" || len(r.Errors) != 1 || r.Errors[0].Collector != "broken" {
		t.Fatalf("stored report = %+v", r)
	}

	// Revoked hosts get ErrRevoked.
	if err := st.RevokeHost(ctx, hosts[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := newAgent("").RunOnce(ctx); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked: err = %v", err)
	}
}

func TestEnrollFailures(t *testing.T) {
	srv := httptest.NewServer(server.New(memstore.New(), server.Config{}, nil, nil).Handler())
	defer srv.Close()

	a, _ := New(Config{Kind: report.KindLinux, Server: srv.URL, StateDir: t.TempDir(), Collectors: []collect.Collector{fakeCollector{name: "f"}}})
	if _, err := a.RunOnce(context.Background()); err == nil {
		t.Fatal("expected error without token")
	}
	a, _ = New(Config{Kind: report.KindLinux, Server: srv.URL, EnrollToken: "bad", StateDir: t.TempDir(), Collectors: []collect.Collector{fakeCollector{name: "f"}}})
	if _, err := a.RunOnce(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("bad token: err = %v", err)
	}
}

func TestNewValidates(t *testing.T) {
	for _, cfg := range []Config{
		{Kind: report.KindLinux, StateDir: "x"},
		{Kind: "nope", Server: "https://x", StateDir: "x"},
		{Kind: report.KindLinux, Server: "https://x"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) should fail", cfg)
		}
	}
}

func TestLoadStateMissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	if st, err := LoadState(dir); st != nil || err != nil {
		t.Fatalf("missing state: %v %v", st, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"host_id":"h","secret":"!!"}`), 0o600)
	if _, err := LoadState(dir); err == nil {
		t.Fatal("corrupt state accepted")
	}
}

func TestJitter(t *testing.T) {
	for i := 0; i < 100; i++ {
		if d := jitter(time.Minute); d < 54*time.Second || d > 66*time.Second {
			t.Fatalf("jitter out of range: %v", d)
		}
	}
}
