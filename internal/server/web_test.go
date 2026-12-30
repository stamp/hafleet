package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/status"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/server/store/memstore"
)

func portalEnv(t *testing.T) (*httptest.Server, *memstore.Store, time.Time) {
	now := time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)
	st := memstore.New()
	// The test server is plain HTTP, where the cookie jar drops Secure cookies.
	s := New(st, Config{AdminToken: adminToken, InsecureCookies: true}, nil, func() time.Time { return now })
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, st, now
}

func client(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func get(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func seed(t *testing.T, st *memstore.Store, now time.Time) string {
	ctx := context.Background()
	_ = st.CreateEnrollToken(ctx, []byte("t"), "familjen", []string{"Familj"}, now.Add(time.Hour), now)
	h, err := st.Enroll(ctx, []byte("t"), store.Host{ID: "h_1", Hostname: "ha-familjen", Kind: "linux", Secret: []byte("s")}, now)
	if err != nil {
		t.Fatal(err)
	}
	since := now.Add(-10 * 24 * time.Hour)
	free := 40.0
	rep := report.Report{
		Schema: 1, Agent: report.Agent{Kind: "linux", Version: "0.2.0"}, CollectedAt: now,
		Host: report.Host{Hostname: "ha-familjen", OS: "Ubuntu 24.04.3 LTS", OSID: "ubuntu", OSVersion: "24.04", Kernel: "6.8.0"},
		Components: []report.Component{
			{Type: report.ComponentOSPackageSet, Name: "apt", Pending: 5, PendingSecurity: 1, Details: []string{"openssl"}},
			{Type: report.ComponentContainer, Name: "mosquitto", Image: "eclipse-mosquitto:2", Extra: map[string]string{"state": "running", "starts_on_boot": "false", "restart_policy": "no"}},
		},
		UpdatePolicy:   &report.UpdatePolicy{Installed: true, UnattendedUpgrades: true, TimersEnabled: true, AutoReboot: true, AutoRebootTime: "02:00"},
		RebootRequired: &report.RebootRequired{Required: true, Since: &since},
		Health:         report.Health{DiskFreePct: &free},
	}
	raw, _ := json.Marshal(rep)
	if err := st.SaveReport(ctx, h.ID, "ha-familjen", "0.2.0", now.Add(-5*time.Minute), raw); err != nil {
		t.Fatal(err)
	}
	return h.ID
}

func TestPortalLoginAndPages(t *testing.T) {
	srv, st, now := portalEnv(t)
	hostID := seed(t, st, now)
	c := client(t)

	// Not logged in: redirected to the login page.
	code, body := get(t, c, srv.URL+"/")
	if code != http.StatusOK || !strings.Contains(body, "Admin token") {
		t.Fatalf("expected login page, got %d", code)
	}

	resp, err := c.PostForm(srv.URL+"/login", url.Values{"token": {adminToken}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	code, body = get(t, c, srv.URL+"/")
	if code != http.StatusOK || !strings.Contains(body, "familjen") || !strings.Contains(body, "1 security update") || !strings.Contains(body, "5 packages") {
		t.Fatalf("overview: %d\n%s", code, body)
	}

	code, body = get(t, c, srv.URL+"/hosts/"+hostID)
	for _, want := range []string{"Needs attention", "Containers will not come back after an automatic reboot", "openssl", "on at 02:00", "stays down", "Raw report", "Last 14 days", "Backups"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page missing %q", want)
		}
	}
	if code != http.StatusOK {
		t.Fatalf("host page status %d", code)
	}

	if code, _ := get(t, c, srv.URL+"/hosts/h_missing"); code != http.StatusNotFound {
		t.Fatalf("missing host: %d", code)
	}
	for _, p := range []string{"/versions", "/alerts", "/alerts?view=list", "/settings", "/vulnerabilities", "/hosts/new"} {
		if code, _ := get(t, c, srv.URL+p); code != http.StatusOK {
			t.Errorf("%s: %d", p, code)
		}
	}
	if code, body := get(t, c, srv.URL+"/static/style.css"); code != http.StatusOK || !strings.Contains(body, ".fleet") {
		t.Fatalf("static: %d", code)
	}

	// Logging out clears the session.
	resp, err = c.Post(srv.URL+"/logout", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, body := get(t, c, srv.URL+"/"); !strings.Contains(body, "Admin token") {
		t.Fatal("still logged in after logout")
	}
}

func TestPortalRejectsBadSessions(t *testing.T) {
	srv, _, now := portalEnv(t)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	for _, cookie := range []string{
		"garbage",
		"9999999999.forged",
		"0.9999999999.forged",
		New(memstore.New(), Config{AdminToken: "other-token"}, nil, func() time.Time { return now }).signSession(0, now.Add(time.Hour), "0"),
		New(memstore.New(), Config{AdminToken: adminToken}, nil, func() time.Time { return now }).signSession(0, now.Add(-time.Hour), "0"), // expired
		New(memstore.New(), Config{AdminToken: adminToken}, nil, func() time.Time { return now }).signSession(7, now.Add(time.Hour), "0"),  // no such user
	} {
		req, _ := http.NewRequest("GET", srv.URL+"/", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Errorf("cookie %q: status %d", cookie, resp.StatusCode)
		}
	}

	resp, err := noRedirect.PostForm(srv.URL+"/login", url.Values{"token": {"wrong"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/login?e=1" || len(resp.Cookies()) != 0 {
		t.Fatalf("wrong token: %d %v", resp.StatusCode, resp.Cookies())
	}
}

func TestSessionCookieIsSecureByDefault(t *testing.T) {
	s := New(memstore.New(), Config{AdminToken: adminToken}, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"token": {adminToken}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Handler().ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie = %+v", cookies)
	}
}

func TestPortalEmpty(t *testing.T) {
	srv, _, _ := portalEnv(t)
	c := client(t)
	resp, _ := c.PostForm(srv.URL+"/login", url.Values{"token": {adminToken}})
	resp.Body.Close()
	if _, body := get(t, c, srv.URL+"/"); !strings.Contains(body, "No hosts") {
		t.Fatal("empty state missing")
	}
}

func TestPortalHostActions(t *testing.T) {
	srv, st, now := portalEnv(t)
	hostID := seed(t, st, now)
	c := client(t)
	resp, _ := c.PostForm(srv.URL+"/login", url.Values{"token": {adminToken}})
	resp.Body.Close()

	resp, err := c.PostForm(srv.URL+"/hosts/"+hostID+"/rotate", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if h, _ := st.GetHost(context.Background(), hostID); !h.RotateRequested {
		t.Fatal("rotation not requested")
	}
	_, page := get(t, c, srv.URL+"/hosts/"+hostID)
	if !strings.Contains(page, "rotation requested") || !strings.Contains(page, "Revoke host") {
		t.Fatal("host page lacks agent section")
	}
	resp, _ = c.PostForm(srv.URL+"/hosts/"+hostID+"/revoke", nil)
	resp.Body.Close()
	if h, _ := st.GetHost(context.Background(), hostID); !h.Revoked {
		t.Fatal("not revoked")
	}
	if resp, _ := c.PostForm(srv.URL+"/hosts/h_missing/rotate", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing host: %d", resp.StatusCode)
	}
}

func TestAcknowledgedAlertsDoNotColourHost(t *testing.T) {
	srv, st, now := portalEnv(t)
	hostID := seed(t, st, now)
	c := login(t, srv.URL)
	ctx := context.Background()

	_, page := get(t, c, srv.URL+"/")
	if !strings.Contains(page, `class="tr warn"`) && !strings.Contains(page, `class="tr crit"`) {
		t.Fatalf("seeded host is not flagged:\n%s", page)
	}

	// Acknowledge every warning the host has.
	raw, received, _ := st.LatestReport(ctx, hostID)
	var rep report.Report
	_ = json.Unmarshal(raw, &rep)
	acked := now.Add(-time.Minute)
	for _, chk := range status.Evaluate(&rep, received, now).Checks {
		if chk.Level < status.Warn {
			continue
		}
		if _, err := st.SaveAlert(ctx, store.Alert{HostID: hostID, Key: chk.Key, Area: string(chk.Area), Level: int(chk.Level),
			Title: chk.Title, OpenedAt: now.Add(-time.Hour), UpdatedAt: now, AckedAt: &acked}); err != nil {
			t.Fatal(err)
		}
	}

	_, page = get(t, c, srv.URL+"/")
	if strings.Contains(page, `class="tr warn"`) || strings.Contains(page, `class="tr crit"`) {
		t.Fatalf("acknowledged host still flagged:\n%s", page)
	}
	_, page = get(t, c, srv.URL+"/hosts/"+hostID)
	if !strings.Contains(page, "acknowledged or snoozed") || !strings.Contains(page, "Unsilence") {
		t.Fatalf("host page without acknowledged section:\n%s", page)
	}
}

func login(t *testing.T, base string) *http.Client {
	t.Helper()
	c := client(t)
	resp, err := c.PostForm(base+"/login", url.Values{"token": {adminToken}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return c
}
