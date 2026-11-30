package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/api"
	"github.com/stamp/hafleet/internal/auth"
	"github.com/stamp/hafleet/internal/report"
	"github.com/stamp/hafleet/internal/server/store"
	"github.com/stamp/hafleet/internal/server/store/memstore"
)

const adminToken = "admin-secret"

type env struct {
	t   *testing.T
	srv *httptest.Server
	now time.Time
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, now: time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)}
	s := New(memstore.New(), Config{AdminToken: adminToken}, nil, func() time.Time { return e.now })
	e.srv = httptest.NewServer(s.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(method, path string, body any, hdr map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	var buf []byte
	if body != nil {
		var err error
		if buf, err = json.Marshal(body); err != nil {
			e.t.Fatal(err)
		}
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(buf))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return resp, out.Bytes()
}

func (e *env) admin(method, path string, body any) (*http.Response, []byte) {
	return e.do(method, path, body, map[string]string{"Authorization": "Bearer " + adminToken})
}

func (e *env) signed(method, path, hostID string, secret []byte, body []byte) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(body))
	auth.Sign(req, hostID, secret, body, e.now)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func mustStatus(t *testing.T, resp *http.Response, body []byte, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("%s %s: status %d, want %d: %s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, want, body)
	}
}

func (e *env) enroll(kind string) (string, []byte) {
	e.t.Helper()
	resp, body := e.admin("POST", "/api/v1/enroll-tokens", api.CreateTokenRequest{Name: "Familjen " + kind, Tags: []string{"Familj"}})
	mustStatus(e.t, resp, body, http.StatusCreated)
	var tok api.CreateTokenResponse
	_ = json.Unmarshal(body, &tok)
	if !tok.ExpiresAt.Equal(e.now.Add(DefaultTokenTTL)) {
		e.t.Fatalf("token expiry %v", tok.ExpiresAt)
	}
	if srv, token, err := api.ParseEnrollLink(tok.Link); err != nil || token != tok.Token || srv == "" {
		e.t.Fatalf("link %q: %q %q %v", tok.Link, srv, token, err)
	}

	resp, body = e.do("POST", api.PathEnroll, api.EnrollRequest{Token: tok.Token, Hostname: "ha-1", Kind: kind, AgentVersion: "0.1.0"}, nil)
	mustStatus(e.t, resp, body, http.StatusCreated)
	var er api.EnrollResponse
	_ = json.Unmarshal(body, &er)
	secret, err := base64.RawURLEncoding.DecodeString(er.Secret)
	if err != nil || len(secret) != 32 {
		e.t.Fatalf("bad secret %q", er.Secret)
	}

	// The token is single use.
	resp, body = e.do("POST", api.PathEnroll, api.EnrollRequest{Token: tok.Token, Hostname: "ha-2", Kind: kind}, nil)
	mustStatus(e.t, resp, body, http.StatusUnauthorized)
	return er.HostID, secret
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func validReport(kind string, now time.Time) []byte {
	b, _ := json.Marshal(report.Report{
		Schema:      report.SchemaVersion,
		Agent:       report.Agent{Kind: kind, Version: "0.1.1"},
		Host:        report.Host{Hostname: "ha-familjen"},
		CollectedAt: now,
	})
	return b
}

func TestEnrollReportFlow(t *testing.T) {
	e := newEnv(t)
	hostID, secret := e.enroll(report.KindLinux)

	resp := e.signed("POST", api.PathReport, hostID, secret, validReport(report.KindLinux, e.now))
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("report status %d", resp.StatusCode)
	}

	resp, body := e.admin("GET", "/api/v1/hosts", nil)
	mustStatus(t, resp, body, http.StatusOK)
	var hosts []store.HostSummary
	_ = json.Unmarshal(body, &hosts)
	if len(hosts) != 1 || hosts[0].Hostname != "ha-familjen" || hosts[0].AgentVersion != "0.1.1" || !hosts[0].LastSeen.Equal(e.now) {
		t.Fatalf("hosts = %+v", hosts)
	}
	if bytes.Contains(body, []byte(base64.RawURLEncoding.EncodeToString(secret))) || bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString(secret))) || bytes.Contains(body, []byte(`"secret":`)) {
		t.Fatal("host listing leaks the secret")
	}

	resp, body = e.admin("GET", "/api/v1/hosts/"+hostID+"/report", nil)
	mustStatus(t, resp, body, http.StatusOK)
	var got report.Report
	if err := json.Unmarshal(body, &got); err != nil || got.Agent.Version != "0.1.1" {
		t.Fatalf("stored report %s", body)
	}

	req, _ := http.NewRequest("GET", e.srv.URL+api.PathAgentConfig, nil)
	auth.Sign(req, hostID, secret, nil, e.now)
	cr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var cfg api.AgentConfig
	_ = json.NewDecoder(cr.Body).Decode(&cfg)
	cr.Body.Close()
	if cfg.IntervalSeconds != int(DefaultInterval.Seconds()) {
		t.Fatalf("config %+v", cfg)
	}
}

func TestReportRejections(t *testing.T) {
	e := newEnv(t)
	hostID, secret := e.enroll(report.KindLinux)
	good := validReport(report.KindLinux, e.now)

	cases := []struct {
		name   string
		host   string
		secret []byte
		body   []byte
		want   int
	}{
		{"wrong secret", hostID, []byte("nope"), good, http.StatusUnauthorized},
		{"unknown host", "h_missing", secret, good, http.StatusUnauthorized},
		{"invalid json", hostID, secret, []byte("{"), http.StatusBadRequest},
		{"invalid report", hostID, secret, []byte(`{"schema":1}`), http.StatusUnprocessableEntity},
		{"kind mismatch", hostID, secret, validReport(report.KindHAOS, e.now), http.StatusUnprocessableEntity},
	}
	for _, c := range cases {
		if resp := e.signed("POST", api.PathReport, c.host, c.secret, c.body); resp.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}

	// Unsigned request.
	resp, body := e.do("POST", api.PathReport, json.RawMessage(good), nil)
	mustStatus(t, resp, body, http.StatusUnauthorized)

	// Revoked host.
	resp, body = e.admin("POST", "/api/v1/hosts/"+hostID+"/revoke", nil)
	mustStatus(t, resp, body, http.StatusNoContent)
	if resp := e.signed("POST", api.PathReport, hostID, secret, good); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked host: status %d", resp.StatusCode)
	}
}

func TestAdminRequiresToken(t *testing.T) {
	e := newEnv(t)
	for _, hdr := range []map[string]string{nil, {"Authorization": "Bearer wrong"}, {"Authorization": adminToken}} {
		resp, body := e.do("GET", "/api/v1/hosts", nil, hdr)
		mustStatus(t, resp, body, http.StatusUnauthorized)
	}
	resp, body := e.admin("DELETE", "/api/v1/enroll-tokens/abcd", nil)
	mustStatus(t, resp, body, http.StatusNotFound)
	resp, body = e.admin("POST", "/api/v1/tags", api.CreateTagRequest{Name: "  "})
	mustStatus(t, resp, body, http.StatusBadRequest)
}

func TestEnrollValidation(t *testing.T) {
	e := newEnv(t)
	for _, req := range []api.EnrollRequest{
		{Hostname: "h", Kind: report.KindLinux},
		{Token: "t", Kind: report.KindLinux},
		{Token: "t", Hostname: "h", Kind: "windows"},
	} {
		resp, body := e.do("POST", api.PathEnroll, req, nil)
		mustStatus(t, resp, body, http.StatusBadRequest)
	}
	resp, body := e.do("POST", api.PathEnroll, api.EnrollRequest{Token: "never-issued", Hostname: "h", Kind: report.KindLinux}, nil)
	mustStatus(t, resp, body, http.StatusUnauthorized)
}

func TestHealthz(t *testing.T) {
	e := newEnv(t)
	resp, body := e.do("GET", "/healthz", nil, nil)
	mustStatus(t, resp, body, http.StatusOK)
}

// fileBackupStore writes an empty file as its "backup".
type fileBackupStore struct{ store.Store }

func (fileBackupStore) Backup(_ context.Context, path string) error {
	return os.WriteFile(path, nil, 0o600)
}

func TestBackupRotation(t *testing.T) {
	dir := t.TempDir()
	st := fileBackupStore{memstore.New()}
	start := time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if _, err := Backup(context.Background(), st, dir, 3, start.Add(time.Duration(i)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	names, _ := listBackups(dir)
	if len(names) != 3 || names[0] != "hafleet-20260103-030000.db" {
		t.Fatalf("backups = %v", names)
	}
	if !hasRecentBackup(dir, 24*time.Hour, start.Add(4*24*time.Hour+time.Hour)) {
		t.Fatal("recent backup not detected")
	}
	if hasRecentBackup(dir, 24*time.Hour, start.Add(6*24*time.Hour)) {
		t.Fatal("stale backup counted as recent")
	}
	if hasRecentBackup(filepath.Join(dir, "missing"), time.Hour, start) {
		t.Fatal("missing dir counted as recent")
	}
}

func TestSecretRotation(t *testing.T) {
	e := newEnv(t)
	hostID, oldSecret := e.enroll(report.KindLinux)
	report := validReport("linux", e.now)

	rotate := func(secret []byte) (int, []byte) {
		req, _ := http.NewRequest("POST", e.srv.URL+api.PathRotate, bytes.NewReader([]byte("{}")))
		auth.Sign(req, hostID, secret, []byte("{}"), e.now)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var rr api.RotateResponse
		json.NewDecoder(resp.Body).Decode(&rr)
		b, _ := base64.RawURLEncoding.DecodeString(rr.Secret)
		return resp.StatusCode, b
	}

	code, newSecret := rotate(oldSecret)
	if code != http.StatusOK || len(newSecret) != 32 {
		t.Fatalf("rotate: %d %x", code, newSecret)
	}
	// A retry (e.g. the response was lost) returns the same secret.
	if _, again := rotate(oldSecret); !bytes.Equal(again, newSecret) {
		t.Fatal("retried rotation returned a different secret")
	}
	// Both secrets work until the new one is used.
	if resp := e.signed("POST", api.PathReport, hostID, oldSecret, report); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("old secret before switch: %d", resp.StatusCode)
	}
	if resp := e.signed("POST", api.PathReport, hostID, newSecret, report); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("new secret: %d", resp.StatusCode)
	}
	// Now the old one is gone.
	if resp := e.signed("POST", api.PathReport, hostID, oldSecret, report); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old secret after switch: %d", resp.StatusCode)
	}

	// Admin-requested rotation shows up in the agent config until done.
	resp, body := e.admin("POST", "/api/v1/hosts/"+hostID+"/rotate", nil)
	mustStatus(t, resp, body, http.StatusNoContent)
	cfg := func(secret []byte) api.AgentConfig {
		req, _ := http.NewRequest("GET", e.srv.URL+api.PathAgentConfig, nil)
		auth.Sign(req, hostID, secret, nil, e.now)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var c api.AgentConfig
		json.NewDecoder(r.Body).Decode(&c)
		return c
	}
	if !cfg(newSecret).RotateSecret {
		t.Fatal("rotation request not passed to the agent")
	}
	_, third := rotate(newSecret)
	if c := cfg(third); c.RotateSecret {
		t.Fatal("rotation request not cleared after the new secret was used")
	}
	resp, body = e.admin("POST", "/api/v1/hosts/h_missing/rotate", nil)
	mustStatus(t, resp, body, http.StatusNotFound)
}

func TestAgentHandlerOnlyServesAgentAPI(t *testing.T) {
	s := New(memstore.New(), Config{AdminToken: adminToken}, nil, nil)
	srv := httptest.NewServer(s.AgentHandler())
	defer srv.Close()

	for path, want := range map[string]int{
		"/healthz":          http.StatusOK,
		"/":                 http.StatusNotFound,
		"/login":            http.StatusNotFound,
		"/alerts":           http.StatusNotFound,
		"/static/style.css": http.StatusNotFound,
		"/api/v1/hosts":     http.StatusNotFound,
	} {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	// Agent endpoints are there: an unknown token is rejected, not 404.
	resp, err := http.Post(srv.URL+api.PathEnroll, "application/json", strings.NewReader(`{"token":"x","hostname":"h","kind":"linux"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("enroll on agent listener: %d", resp.StatusCode)
	}
}

// The main handler serves the agent API too, so running a single listener
// (everything on the internet) works without HAFLEET_AGENT_LISTEN.
func TestMainHandlerAlsoServesAgentAPI(t *testing.T) {
	s := New(memstore.New(), Config{AdminToken: adminToken}, nil, nil)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	resp, err := http.Post(srv.URL+api.PathEnroll, "application/json", strings.NewReader(`{"token":"x","hostname":"h","kind":"linux"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("enroll on main handler: %d, want 401", resp.StatusCode)
	}
	for _, p := range []string{"/healthz", "/login"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			t.Errorf("GET %s missing on main handler", p)
		}
	}
}
