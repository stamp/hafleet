package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/alerts"
	"github.com/stamp/hafleet/internal/server/notify"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/server/store/memstore"
)

type captured struct {
	mu     sync.Mutex
	events []notify.Event
}

func (*captured) Name() string { return "captured" }
func (c *captured) Send(_ context.Context, e notify.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return nil
}
func (c *captured) all() []notify.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]notify.Event(nil), c.events...)
}

type fleetEnv struct {
	t   *testing.T
	st  *memstore.Store
	s   *Server
	srv *httptest.Server
	cap *captured
	now time.Time
}

func newFleet(t *testing.T) *fleetEnv {
	f := &fleetEnv{t: t, st: memstore.New(), cap: &captured{}, now: time.Date(2026, 11, 30, 5, 0, 0, 0, time.UTC)}
	f.s = New(f.st, Config{AdminToken: adminToken, InsecureCookies: true, Notifier: f.cap,
		Alerts: alerts.Config{PublicURL: "https://hafleet.example"}, DisableRegistry: true}, nil, func() time.Time { return f.now })
	f.srv = httptest.NewServer(f.s.Handler())
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fleetEnv) host(rep report.Report, seen time.Time) store.HostSummary {
	ctx := context.Background()
	_ = f.st.CreateEnrollToken(ctx, []byte("t"), "Familjen", []string{"Familjen"}, f.now.Add(time.Hour), f.now)
	h, _ := f.st.Enroll(ctx, []byte("t"), store.Host{ID: "h_1", Hostname: "ha-familjen", Kind: "linux", Secret: []byte("s")}, f.now)
	// These tests look at one sync at a time; alerts open at once.
	if tags, _ := f.st.ListTags(ctx); len(tags) > 0 {
		_ = f.st.SetTagSettings(ctx, tags[0].ID, []byte(`{"alert_delay":"0s"}`), f.now)
	}
	raw, _ := json.Marshal(rep)
	_ = f.st.SaveReport(ctx, h.ID, "ha-familjen", "0.3.0", seen, raw)
	hosts, _ := f.st.ListHosts(ctx)
	return hosts[0]
}

func (f *fleetEnv) api(method, path, body string) (int, string) {
	req, _ := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, b.String()
}

func lowDisk(pct float64) report.Report {
	return report.Report{Schema: 1, Agent: report.Agent{Kind: "linux"}, Host: report.Host{Hostname: "ha-familjen"},
		Backups: []report.Backup{{Type: "restic", Offsite: true, LastSuccess: ptrTime(time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC))}},
		Health:  report.Health{DiskFreePct: &pct}}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestSyncCreatesAlertsAndNotifies(t *testing.T) {
	f := newFleet(t)
	f.host(lowDisk(3), f.now.Add(-time.Minute))
	f.s.SyncAll(context.Background())

	open, _ := f.st.ListAlerts(context.Background(), store.AlertFilter{OpenOnly: true})
	if len(open) != 1 || open[0].Key != "disk" {
		t.Fatalf("open alerts = %+v", open)
	}
	ev := f.cap.all()
	if len(ev) != 1 || ev[0].Level != "crit" || ev[0].URL != "https://hafleet.example/hosts/h_1" {
		t.Fatalf("events = %+v", ev)
	}

	// Site thresholds: 3% free is fine if the site says so.
	code, body := f.api("PUT", "/api/v1/tags/1/settings", `{"disk_crit_pct":1,"disk_warn_pct":2}`)
	if code != http.StatusOK || !strings.Contains(body, `"disk_crit_pct":1`) {
		t.Fatalf("put settings: %d %s", code, body)
	}
	f.s.SyncAll(context.Background())
	if open, _ := f.st.ListAlerts(context.Background(), store.AlertFilter{OpenOnly: true}); len(open) != 0 {
		t.Fatalf("alert not closed after threshold change: %+v", open)
	}
	if ev := f.cap.all(); len(ev) != 2 || ev[1].Kind != notify.KindResolved {
		t.Fatalf("resolved event missing: %+v", ev)
	}

	code, body = f.api("GET", "/api/v1/tags/1/settings", "")
	if code != http.StatusOK || !strings.Contains(body, `"overrides":{"disk_crit_pct":1`) || !strings.Contains(body, `"defaults"`) {
		t.Fatalf("get settings: %d %s", code, body)
	}
	if code, _ := f.api("PUT", "/api/v1/tags/1/settings", `{"disk_crit_pct":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("bad settings accepted: %d", code)
	}
	if code, _ := f.api("PUT", "/api/v1/tags/99/settings", `{}`); code != http.StatusNotFound {
		t.Fatalf("missing site: %d", code)
	}
}

func TestOfflineDetectedBySync(t *testing.T) {
	f := newFleet(t)
	f.host(lowDisk(50), f.now.Add(-3*time.Hour))
	f.s.SyncAll(context.Background())
	open, _ := f.st.ListAlerts(context.Background(), store.AlertFilter{OpenOnly: true})
	if len(open) != 1 || open[0].Key != "offline" {
		t.Fatalf("open = %+v", open)
	}
}

func TestAlertAPIAndPortal(t *testing.T) {
	f := newFleet(t)
	f.host(lowDisk(10), f.now)
	f.s.SyncAll(context.Background())

	code, body := f.api("GET", "/api/v1/alerts", "")
	var list []store.Alert
	_ = json.Unmarshal([]byte(body), &list)
	if code != http.StatusOK || len(list) != 1 {
		t.Fatalf("list: %d %s", code, body)
	}
	id := list[0].ID
	idStr := strings.TrimSpace(func() string { b, _ := json.Marshal(id); return string(b) }())

	if code, body := f.api("POST", "/api/v1/alerts/"+idStr+"/snooze", `{"duration":"2d"}`); code != http.StatusOK || !strings.Contains(body, "snoozed_until") {
		t.Fatalf("snooze: %d %s", code, body)
	}
	if code, _ := f.api("POST", "/api/v1/alerts/"+idStr+"/snooze", `{"duration":"forever"}`); code != http.StatusBadRequest {
		t.Fatalf("bad snooze: %d", code)
	}
	if code, _ := f.api("POST", "/api/v1/alerts/"+idStr+"/explode", ""); code != http.StatusNotFound {
		t.Fatalf("unknown action: %d", code)
	}
	if code, _ := f.api("POST", "/api/v1/alerts/999/ack", ""); code != http.StatusNotFound {
		t.Fatalf("missing alert: %d", code)
	}

	// Portal: log in, see the alert, acknowledge it with the form.
	c := client(t)
	resp, _ := c.PostForm(f.srv.URL+"/login", url.Values{"token": {adminToken}})
	resp.Body.Close()
	_, page := get(t, c, f.srv.URL+"/alerts?view=list")
	if !strings.Contains(page, "Low disk space") || !strings.Contains(page, "snoozed until") {
		t.Fatalf("alerts page:\n%s", page)
	}
	// The matrix leaves snoozed alerts out unless asked for them.
	if _, page := get(t, c, f.srv.URL+"/alerts?acked=0"); strings.Contains(page, "cell a-warn") {
		t.Fatal("snoozed alert in the matrix")
	}
	if _, page := get(t, c, f.srv.URL+"/alerts?acked=1"); !strings.Contains(page, "cell a-acked") || !strings.Contains(page, "Low disk space") {
		t.Fatalf("acknowledged view:\n%s", page)
	}
	_, hostPage := get(t, c, f.srv.URL+"/hosts/h_1")
	if !strings.Contains(hostPage, "1 acknowledged or snoozed") || !strings.Contains(hostPage, "Unsilence") {
		t.Fatal("host page lacks alert actions")
	}

	resp, err := c.PostForm(f.srv.URL+"/alerts/"+idStr+"/ack", url.Values{"back": {"/hosts/h_1"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Request.URL.Path != "/hosts/h_1" {
		t.Fatalf("redirected to %s", resp.Request.URL.Path)
	}
	a, _ := f.st.GetAlert(context.Background(), id)
	if a.AckedAt == nil {
		t.Fatal("not acknowledged")
	}

	// Cross-origin form posts are rejected.
	req, _ := http.NewRequest("POST", f.srv.URL+"/alerts/"+idStr+"/unack", strings.NewReader(""))
	req.Header.Set("Origin", "https://evil.example")
	for _, ck := range c.Jar.Cookies(req.URL) {
		req.AddCookie(ck)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin post: %d", resp.StatusCode)
	}

	// Open redirects are not allowed.
	resp, _ = c.PostForm(f.srv.URL+"/alerts/"+idStr+"/unack", url.Values{"back": {"//evil.example/x"}})
	resp.Body.Close()
	if resp.Request.URL.Host != strings.TrimPrefix(f.srv.URL, "http://") {
		t.Fatalf("open redirect to %s", resp.Request.URL)
	}
}

func TestNotifyTest(t *testing.T) {
	f := newFleet(t)
	if code, body := f.api("POST", "/api/v1/notify/test", ""); code != http.StatusOK || !strings.Contains(body, "captured") {
		t.Fatalf("notify test: %d %s", code, body)
	}
	if ev := f.cap.all(); len(ev) != 1 || ev[0].Kind != notify.KindTest {
		t.Fatalf("events = %+v", ev)
	}
	plain := New(memstore.New(), Config{AdminToken: adminToken}, nil, nil)
	srv := httptest.NewServer(plain.Handler())
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/notify/test", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("without channels: %d", resp.StatusCode)
	}
}

func TestRefreshJobs(t *testing.T) {
	var regURL string
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stable.json":
			w.Write([]byte(`{"supervisor":"2026.11.2","homeassistant":{"default":"2026.11.3"},"hassos":{"ova":"16.3"}}`))
		case "/v2/koenkk/zigbee2mqtt/manifests/2":
			w.Header().Set("Docker-Content-Digest", "sha256:new")
		default:
			http.NotFound(w, r)
		}
	}))
	defer reg.Close()
	regURL = strings.TrimPrefix(reg.URL, "https://")

	f := newFleet(t)
	f.s.cfg.HTTP = reg.Client()
	f.s.cfg.Registries = []string{regURL}
	f.s.cfg.ReleaseURL = reg.URL + "/stable.json"
	f.s.cfg.GitHubAPI = reg.URL
	rep := lowDisk(50)
	rep.Components = []report.Component{
		{Type: report.ComponentContainer, Name: "z2m", Image: regURL + "/koenkk/zigbee2mqtt:2", Digest: "sha256:old", Extra: map[string]string{"state": "running", "starts_on_boot": "true"}},
		{Type: report.ComponentHACore, Name: "core", Installed: "2026.8.1"},
	}
	h := f.host(rep, f.now)

	ctx := context.Background()
	if err := f.s.RefreshReleases(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RefreshRegistry(ctx); err != nil {
		t.Fatal(err)
	}
	row := f.s.evaluate(ctx, h)
	keys := map[string]bool{}
	for _, c := range row.Status.Checks {
		keys[c.Key] = true
	}
	if !keys["image-updates"] || !keys["ha-core-behind"] || !keys["ha-updates"] {
		t.Fatalf("checks = %+v", row.Status.Checks)
	}
}

// signedPost sends a request signed as host id (secret "s" from host()).
func signedPost(t *testing.T, f *fleetEnv, path, id string, body []byte) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", f.srv.URL+path, bytes.NewReader(body))
	auth.Sign(req, id, []byte("s"), body, f.now)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}
